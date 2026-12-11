import contextlib
import json
import os
import pytest
import logging
import time
import ipaddress
import tempfile
import scapy.all as scapy
import ptf.testutils as testutils
import random
import re

from ptf.mask import Mask
from tests.common.config_reload import config_reload
from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import wait_until, get_dscp_to_queue_value
from tests.common.helpers.srv6_helper import dump_packet_detail, validate_srv6_in_appl_db, validate_srv6_in_asic_db
from tests.common.reboot import reboot
from tests.packet_trimming.constants import (DEFAULT_SRC_PORT, DEFAULT_DST_PORT, DEFAULT_TTL, DUMMY_MAC, DUMMY_IPV6,
                                             DUMMY_FILL_IPV6, DUMMY_IP, DUMMY_FILL_IP, BATCH_PACKET_COUNT,
                                             SEND_MAX_RETRIES, STATIC_THRESHOLD_MULTIPLIER,
                                             BLOCK_DATA_PLANE_SCHEDULER_NAME, PACKET_TYPE, SRV6_PACKETS,
                                             TRIM_QUEUE_PROFILE, TRIM_QUEUE_PROFILE_CONFIG, TRIMMING_CAPABILITY,
                                             ACL_TABLE_NAME,
                                             ACL_RULE_PRIORITY, ACL_TABLE_TYPE_NAME, ACL_RULE_NAME, SRV6_MY_SID_LIST,
                                             SRV6_ROUTE_PREFIX, SRV6_LOOP_BREAK_ACL_TABLE_TYPE_NAME,
                                             SRV6_LOOP_BREAK_ACL_TABLE_NAME, SRV6_LOOP_BREAK_ACL_RULE_NAME,
                                             SRV6_LOOP_BREAK_ACL_RULE_PRIORITY,
                                             SRV6_INNER_SRC_IP, SRV6_INNER_DST_IP, DEFAULT_QUEUE_SCHEDULER_CONFIG,
                                             SRV6_UNIFORM_MODE, SRV6_OUTER_SRC_IPV6, SRV6_INNER_SRC_IPV6, ECN,
                                             SRV6_INNER_DST_IPV6, SRV6_UN, ASYM_PORT_1_DSCP, ASYM_PORT_2_DSCP,
                                             SCHEDULER_TYPE, SCHEDULER_WEIGHT, SCHEDULER_PIR, MIRROR_SESSION_NAME,
                                             MIRROR_SESSION_SRC_IP, MIRROR_SESSION_DST_IP, MIRROR_SESSION_DSCP,
                                             MIRROR_SESSION_TTL, MIRROR_SESSION_GRE, MIRROR_SESSION_QUEUE,
                                             SCHEDULER_CIR, SCHEDULER_METER_TYPE, PACKET_SIZE_MARGIN,
                                             TRIMMING_COUNTER_INTERVAL, DEFAULT_DSCP, WARM_REBOOT_SCRIPT_NAME,
                                             WARM_REBOOT_SCRIPT_PATH, WARM_REBOOT_SENDER_LOG,
                                             WARM_REBOOT_CAPTURE_LOG, WARM_REBOOT_REPORT_FILE,
                                             WARM_REBOOT_PACKET_RATE, WARM_REBOOT_PACKET_SIZE,
                                             WARM_REBOOT_CAPTURE_SNAP_LEN, WARM_REBOOT_CAPTURE_BUFFER_SIZE,
                                             WARM_REBOOT_CAPTURE_START_WAIT, WARM_REBOOT_ANALYZER_WAIT,
                                             DYNAMIC_TH, FALLBACK_BLOCK_QUEUE_RESERVED_BYTES,
                                             QUEUE_LEVEL_TRIM_SENT_DROP_SUPPORTED_PLATFORMS)
from tests.packet_trimming.packet_trimming_config import PacketTrimmingConfig

logger = logging.getLogger(__name__)


def configure_trimming_global(duthost, size, queue, dscp=None, tc=None):
    """
    Configure global trimming settings.

    Args:
        duthost: DUT host object
        size (int): Trimming size in bytes
        queue (int): Queue index for trimmed packets
        dscp (int or str): DSCP value for trimmed packets or 'from-tc' to use TC-based DSCP
        tc (int): Traffic Class value, required when dscp='from-tc'

    Returns:
        bool: True if configuration succeeded, False if failed
    """
    try:
        if dscp == 'from-tc':
            if tc is None:
                raise ValueError("TC value must be provided when dscp is 'from-tc'")
            logger.info(f"Configuring trimming global: size={size}, queue={queue}, dscp=from-tc, tc={tc}")
            cmd = f"config switch-trimming global --size {size} --queue {queue} --dscp from-tc --tc {tc}"
        else:
            logger.info(f"Configuring trimming global: size={size}, queue={queue}, dscp={dscp}")
            cmd = f"config switch-trimming global --size {size} --queue {queue} --dscp {dscp}"

        duthost.shell(cmd)
        logger.info("Successfully configured global trimming")
        return True

    except Exception as e:
        logger.error(f"Exception occurred while configuring trimming global: {e}")
        return False


def get_trimming_global_status(duthost):
    """
    Get global trimming configuration status.

    Args:
        duthost: DUT host object

    Returns:
        dict: Dictionary containing trimming configuration or None if failed
    """
    try:
        result = duthost.shell("show switch-trimming global --json")
        logger.info(f"Trimming global status: {result['stdout']}")
        return json.loads(result['stdout'])

    except Exception as e:
        logger.error(f"Failed to get trimming global status: {e}")
        return None


def verify_trimming_config(duthost, size, queue, dscp=None, tc=None):
    """
    Verify global trimming configuration meets expected values.

    Args:
        duthost: DUT host object
        size (int): Expected trimming size in bytes
        queue (int): Expected queue index for trimmed packets
        dscp (int or str): Expected DSCP value for trimmed packets or 'from-tc' for TC-based DSCP
        tc (int): Expected Traffic Class value, required when dscp='from-tc'

    Returns:
        bool: True if configuration matches expected values, False otherwise

    Raises:
        AssertionError: If any configuration value does not match expected value
    """
    try:
        if dscp == 'from-tc':
            logger.info(f"Verifying trimming configuration: expected size={size}, queue={queue}, dscp=from-tc, tc={tc}")
        else:
            logger.info(f"Verifying trimming configuration: expected size={size}, queue={queue}, dscp={dscp}")

        # Get current trimming configuration
        trimming_config = get_trimming_global_status(duthost)

        # Verify trimming configuration meets expectations
        assert trimming_config is not None, "Failed to get trimming configuration status"

        # Check if configuration values match the expected values
        assert int(trimming_config.get("size", 0)) == int(size), \
            f"Trimming size mismatch: expected {size}, got {trimming_config.get('size')}"

        assert int(trimming_config.get("queue_index", 0)) == int(queue), \
            f"Queue index mismatch: expected {queue}, got {trimming_config.get('queue_index')}"

        if dscp == 'from-tc':
            # For from-tc configuration, verify dscp_mode and tc_value
            assert trimming_config.get("dscp_value") == "from-tc", \
                f"DSCP value mismatch: expected from-tc, got {trimming_config.get('dscp_value')}"
            assert int(trimming_config.get("tc_value", 0)) == int(tc), \
                f"TC value mismatch: expected {tc}, got {trimming_config.get('tc_value')}"
        else:
            # For direct DSCP configuration, verify dscp_value
            assert int(trimming_config.get("dscp_value", 0)) == int(dscp), \
                f"DSCP value mismatch: expected {dscp}, got {trimming_config.get('dscp_value')}"

        logger.info("Trimming configuration verification successful, all parameters match expected values")
        return True

    except Exception as e:
        logger.error(f"Exception occurred while verifying trimming configuration: {e}")
        raise


def generate_packet(duthost, packet_type, dst_addr, send_pkt_size, send_pkt_dscp, recv_pkt_size, recv_pkt_dscp):
    """
    Generate a packet of specified type and size.

    Args:
        duthost: DUT host object
        packet_type (str): Type of packet to construct ('ipv4_tcp', 'ipv4_udp', 'ipv6_tcp', 'ipv6_udp')
        dst_addr (str): Destination address (IPv4 address for ipv4_* types, IPv6 address for ipv6_* types)
        send_pkt_size (int): Send packet size.
        send_pkt_dscp (int): Send packet DSCP value.
        recv_pkt_size (int): Expected packet size after trimming
        recv_pkt_dscp (int): Expected DSCP value in received packets

    Returns:
        tuple: (pkt, exp_packet) - Generated packet and expected packet
    """
    # Set basic parameters
    src_port = DEFAULT_SRC_PORT
    dst_port = DEFAULT_DST_PORT
    router_mac = duthost.facts["router_mac"]
    src_mac = DUMMY_MAC
    ip_ttl = DEFAULT_TTL

    # Determine packet type flags
    is_ipv6 = packet_type.startswith('ipv6')
    is_tcp = packet_type.endswith('_tcp')

    # Get source and destination IP addresses based on packet type
    dst_ip = dst_addr
    src_ip = DUMMY_IPV6 if is_ipv6 else DUMMY_IP

    # For IPv6, convert DSCP to Traffic Class value (DSCP << 2)
    ipv6_send_tc = send_pkt_dscp << 2 if is_ipv6 else send_pkt_dscp
    ipv6_recv_tc = recv_pkt_dscp << 2 if is_ipv6 else recv_pkt_dscp

    # Prepare base parameters for send packet
    send_params = {
        'eth_src': src_mac,
        'eth_dst': router_mac,
        'pktlen': send_pkt_size
    }

    # Prepare base parameters for receive packet
    recv_params = {
        'eth_src': router_mac,
        'pktlen': recv_pkt_size
    }

    # Add IP layer parameters based on IP version
    if is_ipv6:  # IPv6
        send_params.update({
            'ipv6_src': src_ip,
            'ipv6_dst': dst_ip,
            'ipv6_hlim': ip_ttl,
            'ipv6_ecn': ECN,
            'ipv6_tc': ipv6_send_tc
        })
        recv_params.update({
            'ipv6_src': src_ip,
            'ipv6_dst': dst_ip,
            'ipv6_hlim': ip_ttl - 1,
            'ipv6_ecn': ECN,
            'ipv6_tc': ipv6_recv_tc
        })
    else:  # IPv4
        send_params.update({
            'ip_src': src_ip,
            'ip_dst': dst_ip,
            'ip_ttl': ip_ttl,
            'ip_ecn': ECN,
            'ip_dscp': send_pkt_dscp
        })
        recv_params.update({
            'ip_src': src_ip,
            'ip_dst': dst_ip,
            'ip_ttl': ip_ttl - 1,
            'ip_ecn': ECN,
            'ip_dscp': recv_pkt_dscp
        })

    # Add transport layer parameters based on protocol
    if is_tcp:  # TCP
        send_params.update({
            'tcp_sport': src_port,
            'tcp_dport': dst_port
        })
        recv_params.update({
            'tcp_sport': src_port,
            'tcp_dport': dst_port
        })
    else:  # UDP
        send_params.update({
            'udp_sport': src_port,
            'udp_dport': dst_port
        })
        recv_params.update({
            'udp_sport': src_port,
            'udp_dport': dst_port
        })

    # Create packets based on packet type
    if packet_type == 'ipv4_tcp':
        pkt = testutils.simple_tcp_packet(**send_params)
        exp_packet = testutils.simple_tcp_packet(**recv_params)
    elif packet_type == 'ipv4_udp':
        pkt = testutils.simple_udp_packet(**send_params)
        exp_packet = testutils.simple_udp_packet(**recv_params)
    elif packet_type == 'ipv6_tcp':
        pkt = testutils.simple_tcpv6_packet(**send_params)
        exp_packet = testutils.simple_tcpv6_packet(**recv_params)
    elif packet_type == 'ipv6_udp':
        pkt = testutils.simple_udpv6_packet(**send_params)
        exp_packet = testutils.simple_udpv6_packet(**recv_params)

    # Create masked expected packet
    masked_exp_packet = Mask(exp_packet, ignore_extra_bytes=True)

    # Set fields to ignore in packet matching
    # Common Ethernet header fields to ignore
    masked_exp_packet.set_do_not_care_packet(scapy.Ether, "src")
    masked_exp_packet.set_do_not_care_packet(scapy.Ether, "dst")

    # After packet is trimmed, the checksum and IP length fields are not recalculated
    # So ignore check them in the expected packet
    if is_tcp:
        masked_exp_packet.set_do_not_care_packet(scapy.TCP, "chksum")
    else:  # UDP
        masked_exp_packet.set_do_not_care_packet(scapy.UDP, "chksum")
        masked_exp_packet.set_do_not_care_packet(scapy.UDP, "len")

    if not is_ipv6:  # IPv4
        masked_exp_packet.set_do_not_care_packet(scapy.IP, "id")
        masked_exp_packet.set_do_not_care_packet(scapy.IP, "chksum")
        masked_exp_packet.set_do_not_care_packet(scapy.IP, "len")
    else:  # IPv6
        masked_exp_packet.set_do_not_care_packet(scapy.IPv6, "plen")

    return pkt, masked_exp_packet


def get_scheduler_oid_by_attributes(duthost, **kwargs):
    """
    Find scheduler OID in ASIC_DB by matching its attributes.

    Args:
        duthost: DUT host object
        **kwargs: Scheduler attributes to match
            - type: Scheduler type (e.g., "DWRR", "STRICT")
            - weight: Scheduling weight (e.g., 15)
            - pir: Peak Information Rate (e.g., 1)
            - cir: Committed Information Rate (e.g., 1)

    Returns:
        str: OID of the matched scheduler, or None if not found
    """
    # Mapping from CONFIG_DB parameters to ASIC_DB SAI attributes
    param_to_sai_attr = {
        'type': 'SAI_SCHEDULER_ATTR_SCHEDULING_TYPE',
        'weight': 'SAI_SCHEDULER_ATTR_SCHEDULING_WEIGHT',
        'pir': 'SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE',
        'cir': 'SAI_SCHEDULER_ATTR_MIN_BANDWIDTH_RATE'
    }

    # Mapping for type values
    type_value_mapping = {
        'DWRR': 'SAI_SCHEDULING_TYPE_DWRR',
        'STRICT': 'SAI_SCHEDULING_TYPE_STRICT'
    }

    # Build expected attributes dictionary
    expected_attrs = {}
    for param, value in kwargs.items():
        if param not in param_to_sai_attr:
            logger.warning(f"Unknown scheduler parameter: {param}")
            continue

        sai_attr = param_to_sai_attr[param]

        # Convert type value to SAI format
        if param == 'type':
            if value in type_value_mapping:
                expected_attrs[sai_attr] = type_value_mapping[value]
            else:
                logger.warning(f"Unknown scheduler type: {value}")
                continue
        else:
            # For numeric values, convert to string for comparison
            expected_attrs[sai_attr] = str(value)

    logger.info(f"Looking for scheduler with attributes: {expected_attrs}")

    # Get all scheduler OIDs from ASIC_DB
    cmd_get_oids = 'redis-cli -n 1 keys "ASIC_STATE:SAI_OBJECT_TYPE_SCHEDULER:oid*"'
    result = duthost.shell(cmd_get_oids)

    if not result["stdout"].strip():
        logger.warning("No schedulers found in ASIC_DB")
        return None

    oid_keys = result["stdout"].strip().split('\n')
    logger.info(f"Found {len(oid_keys)} schedulers in ASIC_DB")

    # Check each scheduler to find a match
    for oid_key in oid_keys:
        # Get all attributes of this scheduler
        cmd_get_attrs = f'redis-cli -n 1 hgetall "{oid_key}"'
        result = duthost.shell(cmd_get_attrs)

        if not result["stdout"].strip():
            continue

        # Parse the attributes
        lines = result["stdout"].strip().split('\n')
        scheduler_attrs = {}
        for i in range(0, len(lines), 2):
            if i + 1 < len(lines):
                scheduler_attrs[lines[i]] = lines[i + 1]

        # Check if all expected attributes match
        is_match = True
        for attr_name, expected_value in expected_attrs.items():
            actual_value = scheduler_attrs.get(attr_name)
            if actual_value != expected_value:
                is_match = False
                break

        if is_match:
            # Extract the OID value (e.g., "0x160000000059aa")
            oid_value = oid_key.split(':')[-1]
            logger.info(f"Found matching scheduler OID: {oid_value}")
            logger.debug(f"Scheduler attributes: {scheduler_attrs}")
            return oid_value

    logger.warning(f"No scheduler found matching attributes: {expected_attrs}")
    return None


def create_blocking_scheduler(duthost):
    """
    Create a blocking scheduler for limiting egress traffic

    Args:
        duthost: DUT host object
    """
    logger.info(f"Creating blocking scheduler: {BLOCK_DATA_PLANE_SCHEDULER_NAME}")

    # Check if scheduler already exists
    cmd_check = f"sonic-db-cli CONFIG_DB exists 'SCHEDULER|{BLOCK_DATA_PLANE_SCHEDULER_NAME}'"
    result = duthost.shell(cmd_check)

    if result["stdout"].strip() == "1":
        logger.info(f"Blocking scheduler {BLOCK_DATA_PLANE_SCHEDULER_NAME} already exists")
    else:
        # Create blocking scheduler
        cmd_create = (
            f'sonic-db-cli CONFIG_DB hset "SCHEDULER|{BLOCK_DATA_PLANE_SCHEDULER_NAME}" '
            f'"type" {SCHEDULER_TYPE} "weight" {SCHEDULER_WEIGHT} "pir" {SCHEDULER_PIR} "cir" {SCHEDULER_CIR}'
        )
        # meter_type is platform specific
        if duthost.get_asic_name() == 'th5':
            cmd_create += f' "meter_type" {SCHEDULER_METER_TYPE}'

        duthost.shell(cmd_create)
        logger.info(f"Successfully created blocking scheduler: {BLOCK_DATA_PLANE_SCHEDULER_NAME}")

    pytest_assert(
        wait_until(
            60, 5, 0, get_scheduler_oid_by_attributes, duthost,
            type=SCHEDULER_TYPE, weight=SCHEDULER_WEIGHT, pir=SCHEDULER_PIR
        ),
        f"Blocking scheduler {BLOCK_DATA_PLANE_SCHEDULER_NAME} was not programmed in ASIC_DB"
    )


def delete_blocking_scheduler(duthost):
    """
    Delete the blocking scheduler if it's not in use

    Args:
        duthost: DUT host object
    """
    logger.info(f"Checking if blocking scheduler {BLOCK_DATA_PLANE_SCHEDULER_NAME} can be deleted")

    # Check if scheduler is in use
    cmd_check = f"sonic-db-cli CONFIG_DB keys 'QUEUE|*' | grep -c '{BLOCK_DATA_PLANE_SCHEDULER_NAME}'"
    result = duthost.shell(cmd_check, module_ignore_errors=True)
    count = int(result["stdout"].strip())

    if count > 0:
        logger.info(f"Scheduler {BLOCK_DATA_PLANE_SCHEDULER_NAME} is still in use by {count} queues, not deleting")
    else:
        # Delete scheduler only if it's not in use
        logger.info(f"Deleting blocking scheduler: {BLOCK_DATA_PLANE_SCHEDULER_NAME}")
        cmd_delete = f"sonic-db-cli CONFIG_DB del 'SCHEDULER|{BLOCK_DATA_PLANE_SCHEDULER_NAME}'"
        duthost.shell(cmd_delete)
        logger.info(f"Successfully deleted blocking scheduler: {BLOCK_DATA_PLANE_SCHEDULER_NAME}")


def validate_packet_size(pkt_size, pkt_size_exp):
    """
    Validate packet size against expected size +/- PACKET_SIZE_MARGIN

    Args:
        pkt_size: the packet's actual size
        pkt_size_exp: the packet's expected size
    """
    pytest_assert(pkt_size_exp - PACKET_SIZE_MARGIN <= pkt_size <= pkt_size_exp + PACKET_SIZE_MARGIN,
                  f"Packet size expected {pkt_size_exp} +/- {PACKET_SIZE_MARGIN}, was: {pkt_size} ")


def validate_scheduler_configuration(duthost, dut_port, queue, expected_scheduler):
    """
    Validate that the scheduler configuration is applied correctly for a specific queue.

    Args:
        duthost: DUT host object
        dut_port (str): DUT port name
        queue (str): Queue index
        expected_scheduler (str): Expected scheduler name

    Returns:
        bool: True if scheduler matches expected value, False otherwise
    """
    cmd_verify_scheduler = f"sonic-db-cli CONFIG_DB hget 'QUEUE|{dut_port}|{queue}' scheduler"
    verify_result = duthost.shell(cmd_verify_scheduler)
    current_scheduler = verify_result["stdout"].strip()

    if current_scheduler == expected_scheduler:
        logger.debug(f"Scheduler validation successful for port {dut_port} queue {queue}: {current_scheduler}")
        return True
    else:
        logger.debug(f"Scheduler validation failed for port {dut_port} queue {queue}. "
                     f"Expected: {expected_scheduler}, Got: {current_scheduler}")
        return False


def get_scheduler_usage_count(duthost, scheduler_oid):
    """
    Get the count of scheduler groups using the specified scheduler in ASIC_DB.

    Args:
        duthost: DUT host object
        scheduler_oid (str): Scheduler OID to validate (e.g., "0x160000000059aa")

    Returns:
        int: Number of scheduler groups using this scheduler
    """
    # Dump ASIC_DB to a temporary file for faster searching
    tmp_file = "/tmp/asic_db_scheduler_check.json"
    dump_cmd = f"sonic-db-dump -n ASIC_DB -y > {tmp_file}"
    duthost.shell(dump_cmd)

    # Search for the scheduler OID in SAI_SCHEDULER_GROUP_ATTR_SCHEDULER_PROFILE_ID
    cmd_grep_oid = f'grep "SAI_SCHEDULER_GROUP_ATTR_SCHEDULER_PROFILE_ID" {tmp_file} | grep -c "{scheduler_oid}"'
    result = duthost.shell(cmd_grep_oid, module_ignore_errors=True)

    # Clean up temporary file
    duthost.shell(f"rm -f {tmp_file}")

    # Return the count
    count = int(result["stdout"].strip()) if result["stdout"].strip() else 0
    return count


def validate_scheduler_apply_to_queue_in_asic_db(duthost, scheduler_oid, expected_count=1):
    """
    Validate that the scheduler is applied to queue in ASIC_DB.

    Args:
        duthost: DUT host object
        scheduler_oid (str): Scheduler OID to validate (e.g., "0x160000000059aa")
        expected_count (int): Expected number of scheduler groups using this scheduler. Default is 1.

    Returns:
        bool: True if validation passes (count equals expected_count), False otherwise
    """
    logger.debug(f"Validating scheduler OID {scheduler_oid} in ASIC_DB (expected_count={expected_count})")

    # Get current usage count
    count = get_scheduler_usage_count(duthost, scheduler_oid)

    # Validate count matches expected
    if count == expected_count:
        logger.debug(f"ASIC_DB scheduler validation successful: "
                     f"OID {scheduler_oid} found in {count} scheduler groups (matches expected)")
        return True
    else:
        logger.debug(f"ASIC_DB scheduler validation failed: "
                     f"OID {scheduler_oid} found in {count} scheduler groups (expected {expected_count})")
        return False


def disable_egress_data_plane(duthost, dut_port, queue):
    """
    Disable egress data plane for a specific queue on a specific port.

    Args:
        duthost: DUT host object
        dut_port (str): DUT port name
        queue (str/int): Queue index to disable

    Returns:
        str: Original scheduler name for later restoration
    """
    # Convert queue to string format
    queue = str(queue)

    logger.info(f"Disabling egress data plane for port: {dut_port}, queue: {queue}")

    # Get original scheduler name
    cmd_get_scheduler = f"sonic-db-cli CONFIG_DB hget 'QUEUE|{dut_port}|{queue}' scheduler"
    result = duthost.shell(cmd_get_scheduler)

    original_scheduler = result["stdout"].strip()

    # Get the blocking scheduler OID from ASIC_DB
    scheduler_oid = get_scheduler_oid_by_attributes(duthost, type=SCHEDULER_TYPE,
                                                    weight=SCHEDULER_WEIGHT, pir=SCHEDULER_PIR)
    pytest_assert(scheduler_oid, "Failed to find blocking scheduler OID in ASIC_DB")

    # Get current scheduler usage count before applying scheduler to specific queue
    current_count = get_scheduler_usage_count(duthost, scheduler_oid)
    logger.info(f"Scheduler OID {scheduler_oid} current usage count before applying: {current_count}")

    # Apply blocking scheduler to the specified queue
    cmd_block_q = f"sonic-db-cli CONFIG_DB hset 'QUEUE|{dut_port}|{queue}' scheduler {BLOCK_DATA_PLANE_SCHEDULER_NAME}"
    duthost.shell(cmd_block_q)

    # Wait for the blocking scheduler configuration to take effect in CONFIG_DB
    pytest_assert(wait_until(60, 5, 0, validate_scheduler_configuration,
                             duthost, dut_port, queue, BLOCK_DATA_PLANE_SCHEDULER_NAME),
                  f"Blocking scheduler configuration failed for port {dut_port} queue {queue}")

    # Wait for the blocking scheduler configuration to take effect in ASIC_DB
    # Expected count should increase by 1 after applying scheduler to specific queue
    expected_count = current_count + 1
    pytest_assert(wait_until(60, 5, 0, validate_scheduler_apply_to_queue_in_asic_db, duthost, scheduler_oid,
                             expected_count),
                  f"Scheduler OID {scheduler_oid} validation in ASIC_DB failed for port {dut_port} "
                  f"queue {queue} (expected count: {expected_count})")

    logger.info(f"Successfully applied blocking scheduler to port {dut_port} queue {queue}")

    return original_scheduler


def enable_egress_data_plane(duthost, dut_port, queue, original_scheduler=None):
    """
    Restore egress data plane for a specific queue on a specific port.

    Args:
        duthost: DUT host object
        dut_port (str): DUT port name
        queue (str/int): Queue index to enable
        original_scheduler (str): Original scheduler name to restore. If None, will use default.
    """
    # Convert queue to string format
    queue = str(queue)

    logger.info(f"Enabling egress data plane for port: {dut_port}, queue: {queue}")

    # Determine scheduler to apply
    if original_scheduler is None:
        # Use default scheduler if original not provided
        original_scheduler = DEFAULT_QUEUE_SCHEDULER_CONFIG.get(queue)

    # Apply original or default scheduler
    if original_scheduler:
        cmd = f"sonic-db-cli CONFIG_DB hset 'QUEUE|{dut_port}|{queue}' scheduler {original_scheduler}"
        duthost.shell(cmd)
        logger.info(f"Restored scheduler '{original_scheduler}' for port {dut_port} queue {queue}")
    else:
        # Remove scheduler if no original or default found
        cmd = f"sonic-db-cli CONFIG_DB hdel 'QUEUE|{dut_port}|{queue}' scheduler"
        duthost.shell(cmd)
        logger.info(f"Removed scheduler for port {dut_port} queue {queue}")


def configure_trimming_action(duthost, buffer_profile_name, action):
    """
    Configure packet discard action for a specific buffer profile.

    Args:
        duthost: DUT host object
        buffer_profile_name: Name of the buffer profile to configure
        action: Packet discard action, must be either "trim" or "drop"
               - "on": Enable packet trimming
               - "off": Disable packet trimming (packets will be dropped)

    Returns:
        bool: True if configuration was successful, False otherwise
    """
    # Validate action parameter
    if action not in ["on", "off"]:
        logger.error(f"Invalid action: {action}. Must be either 'on' or 'off'")
        return False

    logger.info(f"Setting packet trimming action to '{action}' for buffer profile: {buffer_profile_name}")

    # Set packet trimming action using the new command format
    cmd_set = f"sudo config mmu -p {buffer_profile_name} -t {action}"
    duthost.shell(cmd_set)
    duthost.shell("show mmu")

    logger.info(f"Successfully set packet trimming action to '{action}' for buffer profile {buffer_profile_name}")
    return True


def get_buffer_profile_trimming_status(duthost, buffer_profile_name):
    """
    Get the current packet discard action for a specific buffer profile.

    Args:
        duthost: DUT host object
        buffer_profile_name: Name of the buffer profile to check

    Returns:
        str: Current packet discard action setting
             - "trim": Packet trimming is enabled
             - "drop": Packet trimming is disabled (packets are dropped)
             - None: If buffer profile doesn't exist or error occurred
    """
    logger.info(f"Checking packet discard action for buffer profile: {buffer_profile_name}")

    # Check if buffer profile exists
    cmd_check = f"redis-cli -n 4 exists 'BUFFER_PROFILE|{buffer_profile_name}'"
    result = duthost.shell(cmd_check)

    if result["stdout"].strip() == "0":
        logger.error(f"Buffer profile {buffer_profile_name} does not exist")
        return None

    # Get packet discard action
    cmd_get = f"redis-cli -n 4 hget 'BUFFER_PROFILE|{buffer_profile_name}' packet_discard_action"
    result = duthost.shell(cmd_get)
    action = result["stdout"].strip()

    # Validate the retrieved action
    if action not in ["trim", "drop"]:
        logger.warning(f"Unexpected packet discard action: {action}. Expected 'trim' or 'drop'")

    logger.info(f"Buffer profile {buffer_profile_name} has packet_discard_action set to: '{action}'")

    return action


def fill_egress_buffer(duthost, ptfadapter, port_id, buffer_size, target_queue, dst_addr, dscp_value, interfaces,
                       packet_size_in_queue=None):
    """
    Fill the specified port queue's buffer to trigger packet trimming.
    If multiple interfaces are provided, fill with the buffers of all interfaces.

    Args:
        duthost: DUT host object
        ptfadapter: PTF adapter object
        port_id: Source port ID for sending packets
        buffer_size: Buffer size to fill (in bytes)
        target_queue: Target queue number
        dst_addr: Destination address (IPv4 or IPv6)
        dscp_value: DSCP value used for classification to target queue
        interfaces: Single interface or list of interfaces to fill
        packet_size_in_queue: Packet size (bytes) as it lands on target_queue. Defaults to wire size
            (1500). When filling the trim queue, pass the trim size (e.g. 256) so the packet count is
            calculated correctly since trimmed packets are smaller than the original packets.

    Returns:
        int: Actual number of packets sent
    """
    # Convert single interface to list if necessary
    if isinstance(interfaces, str):
        interfaces = [interfaces]

    logger.info(f"Filling buffer to trigger packet trimming for interfaces: {interfaces}")

    # Check queue counters before filling
    for interface in interfaces:
        logger.info(f"Queue counters before filling for {interface}:")  # noqa: E231
        duthost.shell(f"show queue counters {interface}")
        duthost.shell(f"show queue counters {interface} --json")

    # Create a large packet to efficiently fill the buffer
    fill_packet_size = 1500  # Standard Ethernet MTU
    # Size as the packet lands on target_queue (e.g. trim_size when filling trim queue)
    effective_size = packet_size_in_queue or fill_packet_size
    fill_packet_count = buffer_size // effective_size * 3

    logger.info(f"Buffer size for queue {target_queue} is approximately {buffer_size} bytes")
    logger.info(f"Sending {fill_packet_count} packets of wire size {fill_packet_size} bytes "
                f"(effective in-queue size {effective_size} bytes) to fill the buffer")

    # Validate destination address
    if not dst_addr:
        raise ValueError("Destination address cannot be None")

    # Determine if destination address is IPv6
    ip_obj = ipaddress.ip_address(dst_addr)
    is_ipv6 = ip_obj.version == 6

    interface_packets = {}
    for interface_index, interface in enumerate(interfaces):
        # Use different source port for each interface to ensure proper hash distribution
        # This helps ensure packets go to the intended interface in PortChannel scenarios
        src_port = DEFAULT_SRC_PORT + interface_index
        if duthost.get_asic_name() == 'th5':
            src_port = DEFAULT_SRC_PORT + 10 * interface_index

        # Create packet for this specific interface based on address type
        common_params = {
            'eth_dst': duthost.facts["router_mac"],
            'eth_src': DUMMY_MAC,
            'udp_sport': src_port,
            'udp_dport': DEFAULT_DST_PORT,
            'pktlen': fill_packet_size
        }

        if is_ipv6:
            # Create IPv6 UDP packet
            ipv6_params = {
                'ipv6_src': DUMMY_FILL_IPV6,
                'ipv6_dst': dst_addr,
                'ipv6_hlim': DEFAULT_TTL,
                'ipv6_tc': dscp_value << 2,  # Convert DSCP to Traffic Class
                'ipv6_ecn': ECN
            }
            fill_packet = testutils.simple_udpv6_packet(**common_params, **ipv6_params)
        else:
            # Create IPv4 UDP packet
            ipv4_params = {
                'ip_src': DUMMY_FILL_IP,
                'ip_dst': dst_addr,
                'ip_ttl': DEFAULT_TTL,
                'ip_dscp': dscp_value,
                'ip_ecn': ECN
            }
            fill_packet = testutils.simple_udp_packet(**common_params, **ipv4_params)
        interface_packets[interface] = fill_packet
        logger.info(f"Created packet for interface {interface} with src_port={src_port}")

    # Send packets to fill the buffer in batches to avoid connection timeout
    ptfadapter.dataplane.flush()

    # Calculate number of batches
    num_batches = fill_packet_count // BATCH_PACKET_COUNT
    remaining_packets = fill_packet_count % BATCH_PACKET_COUNT

    total_sent_packets = 0

    # Send packets in batches
    logger.info(f"Sending packets in batches of {BATCH_PACKET_COUNT} packets each")

    batch_index = 0
    while batch_index < num_batches:
        retries = 0
        batch_success = False

        while not batch_success and retries < SEND_MAX_RETRIES:
            try:
                logger.info(f"Sending batch {batch_index + 1}/{num_batches} ({BATCH_PACKET_COUNT} packets)")
                for interface in interfaces:
                    fill_packet = interface_packets[interface]
                    testutils.send(
                        ptfadapter,
                        port_id=port_id,
                        pkt=fill_packet,
                        count=BATCH_PACKET_COUNT
                    )
                    total_sent_packets += BATCH_PACKET_COUNT
                    logger.info(f"Sent {BATCH_PACKET_COUNT} packets for {interface}")

                batch_success = True

            except Exception as e:
                retries += 1
                logger.warning(f"Batch {batch_index + 1} failed (attempt {retries}/{SEND_MAX_RETRIES}): {e}")
                # Wait before retry
                time.sleep(2)

                # Flush dataplane to clear any pending data
                ptfadapter.dataplane.flush()

        # Increment batch index only if successful or we've exhausted retries
        batch_index += 1

    # Try to send remaining packets if there are any and we haven't already given up
    if remaining_packets > 0 and batch_index >= num_batches:
        retries = 0
        remaining_success = False
        while not remaining_success and retries < SEND_MAX_RETRIES:
            try:
                logger.info(f"Sending remaining {remaining_packets} packets")
                for interface in interfaces:
                    fill_packet = interface_packets[interface]
                    testutils.send(
                        ptfadapter,
                        port_id=port_id,
                        pkt=fill_packet,
                        count=remaining_packets
                    )
                    total_sent_packets += remaining_packets
                    logger.info(f"Sent {remaining_packets} remaining packets for {interface}")
                remaining_success = True
            except Exception as e:
                retries += 1
                logger.warning(f"Remaining packets failed (attempt {retries}/{SEND_MAX_RETRIES}): {e}")
                # Wait before retry
                time.sleep(2)
                ptfadapter.dataplane.flush()

    logger.info(f"Buffer filling completed, sent {total_sent_packets} packets")
    sleep_time = TRIMMING_COUNTER_INTERVAL / 1000 + 1
    logger.info(f"Waiting {sleep_time} seconds for the counter to be updated")
    time.sleep(sleep_time)

    # Fail fast when nothing was sent so the buffer never gets filled
    if total_sent_packets == 0:
        raise RuntimeError("Buffer fill failed: 0 packets sent")

    # Check queue counters after filling
    for interface in interfaces:
        logger.info(f"Queue counters after filling for {interface}:")  # noqa: E231
        duthost.shell(f"show queue counters {interface}")
        duthost.shell(f"show queue counters {interface} --json")

    return total_sent_packets


def verify_packet_trimming(duthost, ptfadapter, ingress_port, egress_port, block_queue, send_pkt_size,
                           send_pkt_dscp, recv_pkt_size, recv_pkt_dscp, packet_count, timeout=5,
                           fill_buffer=True, expect_packets=True):
    """
    Verify packet trimming for all packet types with given parameters.

    Args:
        duthost: DUT host object
        ptfadapter: PTF adapter object
        ingress_port (dict): Ingress port
        egress_port (dict): Egress port
        block_queue (Queue): Queue for packet trimming
        send_pkt_size (int): Send packet size
        send_pkt_dscp (int): Send packet dscp
        recv_pkt_size (int): Expected packet size after trimming
        recv_pkt_dscp (int): Expected DSCP value in trimmed packets
        packet_count (int): Number of packets to send (default: 10)
        timeout (int): Timeout in seconds for packet verification (default: 5)
        fill_buffer (bool): Whether to fill buffer before testing trimming (default: True)
        expect_packets (bool): Whether to expect packets to be received (default: True)
                             If False, expects no packets to be received

    Returns:
        bool: True if all packet tests pass, False otherwise

    Raises:
        Exception: If packet verification fails
    """
    logger.info(f"Verifying trim packet on {egress_port['name']}")
    try:
        trimmed_ports = egress_port['dut_members']
        port_compute_buffer = egress_port['dut_members'][0]

        trimming_context = ConfigTrimming(
            duthost,
            trimmed_ports,
            block_queue
        )

        with trimming_context:
            # Fill the buffer first if requested
            if fill_buffer:
                # Get buffer configuration and size to calculate how many packets to send
                buffer_size = compute_buffer_threshold(
                    duthost,
                    port_compute_buffer,
                    block_queue
                )

                # Fill buffer
                dst_addr = egress_port['ipv4'] or egress_port['ipv6']
                if not dst_addr:
                    raise ValueError(f"Both IPv4 and IPv6 addresses are None for egress port {egress_port['name']}")
                fill_egress_buffer(
                    duthost,
                    ptfadapter,
                    ingress_port['ptf_id'],
                    buffer_size,
                    block_queue,
                    dst_addr,
                    send_pkt_dscp,
                    trimmed_ports
                )

            # Test each packet type for trimming
            for packet_type in PACKET_TYPE:
                logger.info(f"Testing packet type: {packet_type}")

                # Get dst address
                dst_addr = (egress_port['ipv4'] if packet_type.startswith('ipv4') else egress_port['ipv6'])
                if not dst_addr:
                    logger.info(f"Skipping {packet_type} test: IPv4 or IPv6 address is None")
                    continue

                # Generate packet
                pkt, exp_pkt = generate_packet(
                    duthost,
                    packet_type,
                    dst_addr,
                    send_pkt_size,
                    send_pkt_dscp,
                    recv_pkt_size - PACKET_SIZE_MARGIN,
                    recv_pkt_dscp
                )

                logger.info('Send packet format:\n ---------------------------')
                logger.info(f'{dump_packet_detail(pkt)}\n---------------------------')
                logger.info('Expect receive packet format:\n ---------------------------')
                logger.info(f'{dump_packet_detail(exp_pkt.exp_pkt)}\n---------------------------')

                # Flush data plane
                ptfadapter.dataplane.flush()

                # Send packet
                logger.info(f"Sending {packet_count} packets from port {ingress_port['ptf_id']}")
                testutils.send(
                    ptfadapter,
                    port_id=ingress_port['ptf_id'],
                    pkt=pkt,
                    count=packet_count
                )

                if isinstance(egress_port['ptf_id'], list):
                    verify_ports = egress_port['ptf_id']
                else:
                    verify_ports = [egress_port['ptf_id']]

                # Verify packet based on expectation
                if expect_packets is True:
                    logger.info(
                        f"Expecting packets on ports {verify_ports} with size {recv_pkt_size} and DSCP {recv_pkt_dscp}")
                    _, matched = testutils.verify_packet_any_port(
                        ptfadapter,
                        exp_pkt,
                        ports=verify_ports,
                        timeout=timeout
                    )
                    validate_packet_size(len(matched), recv_pkt_size)
                    logger.info(
                        f"Successfully verified {packet_type} packet trimming with size {recv_pkt_size} "
                        f"and DSCP {recv_pkt_dscp}")
                elif expect_packets is False:
                    logger.info(f"Expecting NO packets on any of ports {verify_ports}")
                    testutils.verify_no_packet_any(
                        ptfadapter,
                        exp_pkt,
                        ports=verify_ports,
                        timeout=timeout
                    )
                    logger.info(f"Successfully verified NO {packet_type} packets were received as expected")
                else:
                    logger.info(f"Skip capturing packets on ports {verify_ports}.")

        return True

    except Exception as e:
        logger.error(f"Packet trimming verification failed: {str(e)}")
        raise


def verify_srv6_packet_with_trimming(duthost, ptfadapter, config_setup, ingress_port, egress_port, block_queue,
                                     send_pkt_size, send_pkt_dscp, recv_pkt_size, recv_pkt_dscp, fill_buffer=True):
    """
    Verify trimmed SRv6 packets of every type in SRV6_PACKETS, and the trim counter deltas
    (verify_trim_counter_deltas) over the buffer fill and SRv6 bursts.

    Args:
        duthost: DUT host object
        ptfadapter: PTF adapter object
        config_setup: config_setup
        ingress_port (dict): Ingress port
        egress_port (dict): Egress port
        block_queue (Queue): Queue for packet trimming
        send_pkt_size (int): Send packet size
        send_pkt_dscp (int): Send packet dscp
        recv_pkt_size (int): Expected packet size after trimming
        recv_pkt_dscp (int): Expected DSCP value in trimmed packets
        fill_buffer (bool): Whether to fill buffer before testing trimming (default: True)

    Raises:
        AssertionError: If packet or counter verification fails
    """
    try:
        trimmed_ports = egress_port['dut_members']
        ingress_ports = ingress_port['dut_members']
        port_compute_buffer = egress_port['dut_members'][0]

        trimming_context = ConfigTrimming(
            duthost,
            trimmed_ports,
            block_queue
        )

        with trimming_context:
            counters_before = read_settled_trim_counters(duthost, trimmed_ports, ingress_ports)

            # Fill the buffer first if requested
            fill_sent = 0
            if fill_buffer:
                # Get buffer configuration and size to calculate how many packets to send
                buffer_size = compute_buffer_threshold(
                    duthost,
                    port_compute_buffer,
                    block_queue
                )

                # Fill buffer
                dst_addr = egress_port['ipv4'] or egress_port['ipv6']
                if not dst_addr:
                    raise ValueError(f"Both IPv4 and IPv6 addresses are None for egress port {egress_port['name']}")
                fill_sent = fill_egress_buffer(
                    duthost,
                    ptfadapter,
                    ingress_port['ptf_id'],
                    buffer_size,
                    block_queue,
                    dst_addr,
                    send_pkt_dscp,
                    trimmed_ports
                )

            check_burst_trims = (fill_buffer and len(trimmed_ports) == 1 and
                                 not PacketTrimmingConfig.has_leaky_block_scheduler(duthost))
            packet_count = PacketTrimmingConfig.get_verify_packet_count(duthost)
            burst_sent = 0
            for srv6_packet in SRV6_PACKETS:
                if check_burst_trims and srv6_packet['exp_process_result'] == 'forward':
                    burst_check = verify_burst_trimmed(duthost, trimmed_ports, packet_count,
                                                       srv6_packet['packet_type'])
                else:
                    burst_check = contextlib.nullcontext()
                with burst_check:
                    burst_sent += validate_srv6_function(duthost, ptfadapter, config_setup, ingress_port,
                                                         egress_port, send_pkt_size, send_pkt_dscp, recv_pkt_size,
                                                         recv_pkt_dscp, srv6_packets=[srv6_packet])

            verify_trim_counter_deltas(duthost, counters_before, trimmed_ports, ingress_ports,
                                       packets_sent=fill_sent + burst_sent, block_queue=block_queue)

    except Exception as e:
        logger.error(f"Packet trimming verification failed: {str(e)}")
        raise


def get_buffer_profile_name_for_queue(duthost, interface: str, queue_id: int):
    """
    Return (profile_name, redis_key) for BUFFER_QUEUE on <interface> covering queue_id,
    preferring range keys; among overlapping ranges choose the largest span first.
    Falls back to exact key if no matching range exists. Looks in CONFIG_DB (db 4).
    """
    list_cmd = f"redis-cli -n 4 KEYS 'BUFFER_QUEUE|{interface}|*'"
    res = duthost.shell(list_cmd)
    raw = (res.get("stdout") or "").strip()
    if not raw:
        return (None, None)

    keys = []
    for line in raw.splitlines():
        line = line.strip()
        line = re.sub(r'^\d+\)\s*', '', line).strip().strip('"').strip("'")
        if line.startswith("BUFFER_QUEUE|"):
            keys.append(line)

    if not keys:
        return (None, None)

    exact_match = None
    range_matches = []  # (span, lo, hi, key)

    for k in keys:
        suffix = k.split("|")[-1]

        if suffix.isdigit():
            if int(suffix) == queue_id:
                exact_match = k
            continue

        m = re.fullmatch(r'(\d+)\s*-\s*(\d+)', suffix)
        if m:
            a, b = int(m.group(1)), int(m.group(2))
            lo, hi = (a, b) if a <= b else (b, a)
            if lo <= queue_id <= hi:
                span = hi - lo
                range_matches.append((span, lo, hi, k))

    # Prefer the largest span; tie-break by lowest lo, then lowest hi for determinism
    if range_matches:
        range_matches.sort(key=lambda t: (-t[0], t[1], t[2]))
        chosen = range_matches[0][3]
    elif exact_match:
        chosen = exact_match
    else:
        return (None, None)

    hget_cmd = f"redis-cli -n 4 HGET '{chosen}' profile"
    res = duthost.shell(hget_cmd)
    profile_name = (res.get("stdout") or "").strip() or None
    return (profile_name, chosen)


def get_buffer_profile_for_queue(duthost, interface, queue_id):
    """
    Get buffer profile information for a specific queue on an interface.

    Args:
        duthost: DUT host object
        interface (str): Interface name
        queue_id (str): Queue ID

    Returns:
        dict: Buffer profile attributes including pool, size, dynamic_th, etc.
              Returns None if profile not found or error occurs
    """
    try:
        # Get buffer profile name for the queue
        profile_name, _ = get_buffer_profile_name_for_queue(duthost, interface, queue_id)
        if not profile_name:
            logger.warning(f"No buffer profile found for queue {queue_id} on {interface}")
            return None

        logger.info(f"Queue {queue_id} on {interface} uses buffer profile: {profile_name}")

        # Get buffer profile details
        cmd = f"redis-cli -n 4 HGETALL 'BUFFER_PROFILE|{profile_name}'"
        result = duthost.shell(cmd)

        # Parse the profile details
        profile_details = {}
        lines = result["stdout"].strip().split("\n")
        for i in range(0, len(lines), 2):
            if i + 1 < len(lines):
                profile_details[lines[i]] = lines[i + 1]

        if not profile_details:
            logger.warning(f"No buffer profile details found for {profile_name}")
            return None

        logger.info(f"Buffer profile details for {profile_name}: {profile_details}")
        return profile_details

    except Exception as e:
        logger.error(f"Error getting buffer profile for queue {queue_id} on {interface}: {str(e)}")
        return None


def get_buffer_pool_size(duthost, pool_name):
    """
    Get buffer pool size from database.

    Args:
        duthost: DUT host object
        pool_name (str): Buffer pool name

    Returns:
        int: Buffer pool size in bytes, or 0 if not found
    """
    try:
        cmd = f"redis-cli -n 4 HGET 'BUFFER_POOL|{pool_name}' size"
        result = duthost.shell(cmd)
        pool_size = int(result["stdout"].strip())
        logger.info(f"Buffer pool '{pool_name}' size: {pool_size}")
        return pool_size

    except Exception as e:
        logger.error(f"Error getting buffer pool size for '{pool_name}': {str(e)}")
        return 0


def compute_buffer_threshold(duthost, interface, queue_id):
    """
    Automatically select and call the appropriate buffer threshold computation function
    based on SAI profile configuration.

    Args:
        duthost: DUT host object
        interface (str): Interface name
        queue_id (str): Queue ID

    Returns:
        int: Computed buffer threshold in bytes
    """
    cmd = "docker exec syncd cat /usr/share/sonic/hwsku/sai.profile"
    if duthost.facts["asic_type"] == "mellanox" and "SAI_KEY_DISABLE_PORT_ALPHA=1" not in duthost.shell(cmd)['stdout']:
        logger.info("Compute buffer threshold algorithm for nvidia device disable hba")
        return compute_buffer_threshold_for_nvidia_device_disable_hba(duthost, interface, queue_id)
    else:
        logger.info("Compute buffer threshold algorithm for common device")
        return compute_buffer_threshold_for_common_device(duthost, interface, queue_id)


def compute_buffer_threshold_for_common_device(duthost, interface, queue_id):
    """
    Compute buffer threshold for dynamic threshold profiles.

    Args:
        duthost: DUT host object
        interface (str): Interface name
        queue_id (str): Queue ID

    Returns:
        int: Computed buffer threshold in bytes

    Raises:
        pytest.fail: If buffer profile is not found or computation fails
    """
    try:
        # Get buffer profile for the queue
        buffer_profile = get_buffer_profile_for_queue(duthost, interface, queue_id)
        if not buffer_profile:
            error_msg = f"No buffer profile found for queue {queue_id} on {interface}"
            logger.error(error_msg)
            pytest.fail(error_msg)

        logger.info(f"Queue {queue_id} on {interface} uses buffer profile: {buffer_profile}")

        # Get buffer pool size
        pool_size = get_buffer_pool_size(duthost, buffer_profile["pool"])

        # Calculate buffer scale
        buffer_scale = 2 ** float(buffer_profile["dynamic_th"])
        buffer_scale = buffer_scale / (buffer_scale + 1)

        # Calculate static threshold: profile_size + (buffer_scale * pool_size)
        static_threshold = int(buffer_profile["size"]) + int(buffer_scale * pool_size * STATIC_THRESHOLD_MULTIPLIER)

        logger.info(f"Computed buffer threshold for queue {queue_id} on {interface}: {static_threshold}")
        logger.info(f"Pool size: {pool_size}, Buffer scale: {buffer_scale:.4f}, "  # noqa: E231
                    f"Buffer size: {static_threshold}")

        return static_threshold

    except Exception as e:
        logger.error(f"Error computing buffer threshold for queue {queue_id} on {interface}: {str(e)}")
        # Fail the test case if computation fails
        pytest.fail(f"Failed to compute buffer threshold for queue {queue_id} on {interface}: {str(e)}")


def compute_buffer_threshold_for_nvidia_device_disable_hba(duthost, interface, queue_id):
    """
    Calculate the approximate buffer size for a specific queue on an interface.

    Args:
        duthost: DUT host object
        interface (str): Interface name
        queue_id (str): Queue ID

    Returns:
        int: Approximate buffer size in bytes
    """
    try:
        # Get buffer profile for the queue using the unified function
        profile_details = get_buffer_profile_for_queue(duthost, interface, queue_id)
        if not profile_details:
            error_msg = f"No buffer profile found for queue {queue_id} on {interface}"
            logger.error(error_msg)
            pytest.fail(error_msg)

        logger.info(f"Queue {queue_id} on {interface} uses buffer profile: {profile_details}")

        # Get buffer size from profile
        buffer_size = 0
        if "size" in profile_details:
            buffer_size = int(profile_details["size"])

        # Get pool name and its size
        if "pool" in profile_details:
            pool_name = profile_details["pool"]
            pool_size = get_buffer_pool_size(duthost, pool_name)

            # If the profile has dynamic threshold, calculate maximum size
            if "dynamic_th" in profile_details:
                dynamic_th = profile_details["dynamic_th"]
                if dynamic_th == "7":
                    alpha = 64
                else:
                    alpha = 2 ** float(dynamic_th)

                # Simplified calculation assuming port_alpha=1
                buffer_scale = alpha / (alpha + 1)
                max_size = int(pool_size * buffer_scale)

                # Use the max_size if it's larger than the static size
                if max_size > buffer_size:
                    buffer_size = max_size

            # If we have no buffer size but have pool size, use a portion of pool
            if buffer_size == 0 and pool_size > 0:
                buffer_size = pool_size // 4  # Use 25% of pool as an estimate

        # If we still have no buffer size, fail the test
        if buffer_size == 0:
            error_msg = f"Unable to determine buffer size for queue {queue_id} on {interface}"
            logger.error(error_msg)
            pytest.fail(error_msg)

        logger.info(f"Estimated buffer size for queue {queue_id} on {interface}, buffer_size: {buffer_size} bytes")
        return buffer_size

    except Exception as e:
        logger.error(f"Error calculating buffer size: {str(e)}")
        # Fail the test case if calculation fails
        pytest.fail(f"Failed to calculate buffer size for queue {queue_id} on {interface}: {str(e)}")


class ConfigTrimming:
    """
    Context manager for blocking and restoring multiple egress ports.
    This is used to trigger packet trimming by blocking the egress queues.
    """

    def __init__(self, duthost, ports, queue):
        """
        Initialize the context manager.

        Args:
            duthost: DUT host object
            ports (list or str): List of port names or single port name
                               (e.g., ["Ethernet0", "Ethernet4"] or "Ethernet0")
            queue (int): Queue index
        """
        self.duthost = duthost
        self.ports = [ports] if isinstance(ports, str) else ports
        self.queue = queue
        # Store the original scheduler configuration for each port
        self.original_schedulers = {}

    def __enter__(self):
        """
        Block all specified egress ports by applying blocking scheduler.
        """
        try:
            for port in self.ports:
                logger.info(f"Blocking egress port {port} queue {self.queue}")
                original_scheduler = disable_egress_data_plane(self.duthost, port, self.queue)

                if not original_scheduler:
                    raise Exception(f"Failed to block egress port {port} queue {self.queue}")

                # Save the original scheduler configuration
                self.original_schedulers[port] = original_scheduler
                logger.info(f"Successfully blocked port {port} (original scheduler: {original_scheduler})")

            return self

        except Exception as e:
            logger.error(f"Failed to block egress ports: {e}")
            # Try to cleanup if setup fails
            self.__exit__(None, None, None)
            raise

    def __exit__(self, exc_type, exc_val, exc_tb):
        """
        Restore original scheduler configuration for all ports when exiting the context.
        """
        restore_errors = []

        for port, original_scheduler in self.original_schedulers.items():
            try:
                if original_scheduler:
                    logger.info(f"Restoring original scheduler for port {port} queue {self.queue}")
                    enable_egress_data_plane(self.duthost, port, self.queue, original_scheduler)
                    logger.info(f"Successfully restored scheduler for port {port}")

            except Exception as e:
                error_msg = f"Exception while restoring port {port}: {str(e)}"
                logger.error(error_msg)
                restore_errors.append(error_msg)

        if restore_errors:
            raise Exception(f"Failed to restore some ports: {'; '.join(restore_errors)}")


def check_trimming_capability(duthost):
    """
    Check packet trimming capability in sai.profile.
    If the attribute is missing, add it and reload the configuration.

    Args:
        duthost: DUT host object

    Raises:
        RuntimeError: If any step in the check or update process fails
    """
    try:
        # Get platform and hwsku information
        platform = duthost.facts.get('platform')
        hwsku = duthost.facts.get('hwsku')

        if not platform or not hwsku:
            raise RuntimeError("Failed to get platform or hwsku information")

        # Construct SAI profile path
        sai_profile_path = f"/usr/share/sonic/device/{platform}/{hwsku}/sai.profile"
        logger.info(f"Checking SAI profile at: {sai_profile_path}")

        # Check if the file exists
        duthost.shell(f"ls {sai_profile_path}")

        # Check if configuration exists, if not add it
        # This uses shell || operator: if grep fails (left side), then execute right side
        cmd = (
            f"grep -q {TRIMMING_CAPABILITY} {sai_profile_path} || "
            f"(echo {TRIMMING_CAPABILITY} >> {sai_profile_path} && "
            f"echo 'added')"
        )
        result = duthost.shell(cmd)

        # If 'added' is in output, we added the configuration and need to reload
        if 'added' in result['stdout']:
            logger.info(f"Adding {TRIMMING_CAPABILITY} to SAI profile")

            # Reload configuration
            logger.info("Reloading configuration to apply changes...")
            config_reload(duthost, config_source='config_db', safe_reload=True)

            # Verify configuration was added
            duthost.shell(f"grep -q {TRIMMING_CAPABILITY} {sai_profile_path}")
            logger.info("SAI profile updated and configuration reloaded successfully")

        else:
            logger.info(f"Required configuration {TRIMMING_CAPABILITY} already exists in SAI profile")

    except Exception as e:
        if not isinstance(e, RuntimeError):
            error_msg = f"Exception occurred while checking/updating SAI profile: {str(e)}"
            logger.error(error_msg)
            raise RuntimeError(error_msg) from e
        raise


def configure_trimming_acl(duthost, test_ports):
    """
    Configure ACL rules for packet trimming tests with IPv4 and IPv6 support.
    Raises exceptions on failure instead of returning a status code.

    Args:
        duthost: DUT host object
        test_ports (list/str): Ports to apply ACL rules, can be a list or a single port name
    """
    logger.info(f"Configuring ACL rules for packet trimming with IPv4 and IPv6 support, ports: {test_ports}")

    # Ensure port list is in correct format (list of strings)
    if isinstance(test_ports, str):
        ports_list = [test_ports]
    else:
        ports_list = test_ports

    # Prepare ACL configuration with both IPv4 and IPv6 rules
    acl_config = {
        "ACL_RULE": {
            f"{ACL_TABLE_NAME}|{ACL_RULE_NAME}_ipv4": {
                "PACKET_ACTION": "DISABLE_TRIM",
                "PRIORITY": ACL_RULE_PRIORITY,
                "SRC_IP": f"{DUMMY_IP}/32"
            },
            f"{ACL_TABLE_NAME}|{ACL_RULE_NAME}_ipv6": {
                "PACKET_ACTION": "DISABLE_TRIM",
                "PRIORITY": ACL_RULE_PRIORITY,
                "SRC_IPV6": f"{DUMMY_IPV6}/128"
            }
        },
        "ACL_TABLE": {
            ACL_TABLE_NAME: {
                "policy_desc": "Packet trimming",
                "ports": ports_list,  # Using list format instead of comma-separated string
                "stage": "INGRESS",
                "type": ACL_TABLE_TYPE_NAME
            }
        },
        "ACL_TABLE_TYPE": {
            ACL_TABLE_TYPE_NAME: {
                "ACTIONS": [
                    "DISABLE_TRIM_ACTION",
                    "COUNTER"
                ],
                "BIND_POINTS": [
                    "PORT"
                ],
                "MATCHES": [
                    "SRC_IP",
                    "SRC_IPV6"
                ]
            }
        }
    }

    # Create temporary JSON file to store ACL configuration
    with tempfile.NamedTemporaryFile(mode='w+', suffix='.json', delete=False) as temp_file:
        temp_file_path = temp_file.name
        json.dump(acl_config, temp_file, indent=4)

    # Copy JSON file to DUT
    dut_json_path = f"/tmp/acl_config_{ACL_TABLE_NAME}.json"
    duthost.copy(src=temp_file_path, dest=dut_json_path)

    # Remove temporary local file
    os.unlink(temp_file_path)

    # Apply ACL configuration
    logger.info(f"Applying ACL configuration: {dut_json_path}")
    duthost.shell(f"sonic-cfggen -w -j {dut_json_path}")

    # Verify ACL configuration
    logger.info("Verifying ACL configuration")
    result = duthost.shell("show acl table")
    logger.info(f"ACL tables:\n{result['stdout']}")  # noqa: E231

    result = duthost.shell("show acl rule")
    logger.info(f"ACL rules:\n{result['stdout']}")  # noqa: E231

    # Verify table was created successfully
    if ACL_TABLE_NAME not in result["stdout"]:
        raise RuntimeError(f"ACL table {ACL_TABLE_NAME} was not created successfully")

    # Verify both IPv4 and IPv6 rules were created
    if f"{ACL_RULE_NAME}_ipv4" not in result["stdout"] or f"{ACL_RULE_NAME}_ipv6" not in result["stdout"]:
        logger.warning("One or both IP rules may not have been created correctly")

    logger.info("ACL configuration with IPv4 and IPv6 rules applied successfully")


def cleanup_trimming_acl(duthost):
    """
    Clean up ACL rules for packet trimming tests using sonic-cfggen.
    Raises exceptions on failure instead of returning a status code.

    Args:
        duthost: DUT host object
    """
    logger.info(f"Cleaning up ACL rules for packet trimming, table: {ACL_TABLE_NAME}")

    # Delete ACL rules
    logger.info("Deleting ACL rules...")
    duthost.shell(f"sonic-db-cli CONFIG_DB DEL 'ACL_RULE|{ACL_TABLE_NAME}|{ACL_RULE_NAME}_ipv4'")
    duthost.shell(f"sonic-db-cli CONFIG_DB DEL 'ACL_RULE|{ACL_TABLE_NAME}|{ACL_RULE_NAME}_ipv6'")

    # Delete ACL table
    logger.info("Deleting ACL table...")
    duthost.shell(f"sonic-db-cli CONFIG_DB DEL 'ACL_TABLE|{ACL_TABLE_NAME}'")

    # Delete ACL table type
    logger.info(f"Deleting ACL table type {ACL_TABLE_TYPE_NAME}...")
    duthost.shell(f"sonic-db-cli CONFIG_DB DEL 'ACL_TABLE_TYPE|{ACL_TABLE_TYPE_NAME}'")

    # Show ACL table and rules for verification
    duthost.shell("show acl table")
    duthost.shell("show acl rule")

    logger.info("ACL rules cleanup completed successfully")


def configure_srv6_loop_break_acl(duthost, egress_ports):
    """
    Add an ingress ACL on the SRv6 egress interface(s) to drop packets bounced
    back from the neighbor whose destination falls in SRV6_ROUTE_PREFIX. Without this
    filter, the DUT keeps re-forwarding bounced packets out the same interface, forming a
    DUT<->neighbor L3 ping-pong loop until hlim hits zero (~32 bounces per packet).

    Matching only on DST_IPV6 is sufficient: SRV6_ROUTE_PREFIX is exclusive to this
    test, and on this port's ingress side no legitimate traffic should carry such a
    destination (the legitimate flow is PTF -> DUT -> neighbor, not the reverse).

    The ACL is bound to the logical egress interface(s), i.e. the PortChannel or the
    physical Ethernet.

    Args:
        duthost: DUT host object
        egress_ports (list[str] or str): Logical egress interface name(s) to bind the ACL
            to as ingress. Accepts a single name or a list. For a PortChannel egress, pass
            the PortChannel name (e.g. test_params['egress_ports'][0]['name']), not its
            members.
    """
    if isinstance(egress_ports, str):
        ports_list = [egress_ports]
    else:
        ports_list = list(egress_ports)

    logger.info(f"Configuring SRv6 loop-break ACL on {ports_list}, drop dst={SRV6_ROUTE_PREFIX}")

    acl_config = {
        "ACL_RULE": {
            f"{SRV6_LOOP_BREAK_ACL_TABLE_NAME}|{SRV6_LOOP_BREAK_ACL_RULE_NAME}": {
                "PACKET_ACTION": "DROP",
                "PRIORITY": SRV6_LOOP_BREAK_ACL_RULE_PRIORITY,
                "DST_IPV6": SRV6_ROUTE_PREFIX
            }
        },
        "ACL_TABLE": {
            SRV6_LOOP_BREAK_ACL_TABLE_NAME: {
                "policy_desc": "Drop SRv6 bounced packets to break DUT<->neighbor L3 loop",
                "ports": ports_list,
                "stage": "INGRESS",
                "type": SRV6_LOOP_BREAK_ACL_TABLE_TYPE_NAME
            }
        },
        "ACL_TABLE_TYPE": {
            SRV6_LOOP_BREAK_ACL_TABLE_TYPE_NAME: {
                "ACTIONS": [
                    "PACKET_ACTION",
                    "COUNTER"
                ],
                "BIND_POINTS": [
                    "PORT",
                    "PORTCHANNEL"
                ],
                "MATCHES": [
                    "DST_IPV6"
                ]
            }
        }
    }

    with tempfile.NamedTemporaryFile(mode='w+', suffix='.json', delete=False) as temp_file:
        temp_file_path = temp_file.name
        json.dump(acl_config, temp_file, indent=4)

    dut_json_path = f"/tmp/acl_config_{SRV6_LOOP_BREAK_ACL_TABLE_NAME}.json"
    duthost.copy(src=temp_file_path, dest=dut_json_path)
    os.unlink(temp_file_path)

    duthost.shell(f"sonic-cfggen -w -j {dut_json_path}")

    # Remove the DUT-side JSON; sonic-cfggen has already loaded it into CONFIG_DB.
    duthost.shell(f"rm -f {dut_json_path}")

    # Verify the ACL table and rule were actually installed - silent apply failures
    # would let the bounce loop run unchecked and inflate egress queue counters.
    table_output = duthost.shell("show acl table")["stdout"]
    rule_output = duthost.shell("show acl rule")["stdout"]
    logger.info(f"ACL tables after apply:\n{table_output}")
    logger.info(f"ACL rules after apply:\n{rule_output}")

    if SRV6_LOOP_BREAK_ACL_TABLE_NAME not in table_output:
        raise RuntimeError(
            f"SRv6 loop-break ACL table {SRV6_LOOP_BREAK_ACL_TABLE_NAME} was not installed. "
            f"show acl table output:\n{table_output}"
        )
    if SRV6_LOOP_BREAK_ACL_RULE_NAME not in rule_output:
        raise RuntimeError(
            f"SRv6 loop-break ACL rule {SRV6_LOOP_BREAK_ACL_RULE_NAME} was not installed. "
            f"show acl rule output:\n{rule_output}"
        )

    logger.info("SRv6 loop-break ACL applied and verified")


def cleanup_srv6_loop_break_acl(duthost):
    """
    Remove the SRv6 loop-break ACL configuration installed by configure_srv6_loop_break_acl.
    """
    logger.info(f"Cleaning up SRv6 loop-break ACL, table: {SRV6_LOOP_BREAK_ACL_TABLE_NAME}")
    duthost.shell(
        f"sonic-db-cli CONFIG_DB DEL "
        f"'ACL_RULE|{SRV6_LOOP_BREAK_ACL_TABLE_NAME}|{SRV6_LOOP_BREAK_ACL_RULE_NAME}'"
    )
    duthost.shell(f"sonic-db-cli CONFIG_DB DEL 'ACL_TABLE|{SRV6_LOOP_BREAK_ACL_TABLE_NAME}'")
    duthost.shell(f"sonic-db-cli CONFIG_DB DEL 'ACL_TABLE_TYPE|{SRV6_LOOP_BREAK_ACL_TABLE_TYPE_NAME}'")
    logger.info("SRv6 loop-break ACL cleanup completed")


def ensure_block_queue_buffer_profile(duthost, block_queue_profile):
    """
    Ensure the buffer profile referenced by a blocking queue exists in CONFIG_DB.

    The suite references per-queue profiles named ``queue<N>_<uplink|downlink>_lossy_profile``.
    On the SKUs packet trimming normally targets (Mellanox SN5640, Arista 7060X6) those
    profiles are supplied by the platform ``buffers_defaults_objects.j2`` template. Minimal
    buffer configurations - such as the VPP virtual switch on the shared Force10-S6000 hwsku -
    do not define them, so the ``BUFFER_QUEUE`` reference would dangle and the subsequent
    ``config mmu -p <profile> -t on`` trimming-action configuration would fail. Create a lossy
    profile bound to the egress lossy pool on demand when the profile is missing. This is a
    no-op on platforms that already define the profile, so behavior on those SKUs is unchanged.

    The fallback reserves buffer memory, not a maximum packet length. It retains the
    shared Force10-S6000 egress-lossy profile's 1518-byte reservation; MTU changes do
    not require changing this value. VPP blocking is driven by the scheduler PIR,
    not by this reservation.

    Args:
        duthost: DUT host object
        block_queue_profile (str): Buffer profile name referenced by the blocking queue

    Returns:
        bool: True if this call created the profile (so teardown should remove it),
        False if the platform already defined it.
    """
    exists = duthost.shell(
        f"redis-cli -n 4 exists 'BUFFER_PROFILE|{block_queue_profile}'")["stdout"].strip()
    if exists == "1":
        return False

    pool = TRIM_QUEUE_PROFILE_CONFIG["pool"]
    fields = f"pool {pool} size {FALLBACK_BLOCK_QUEUE_RESERVED_BYTES} dynamic_th {DYNAMIC_TH}"
    duthost.shell(f"redis-cli -n 4 hset 'BUFFER_PROFILE|{block_queue_profile}' {fields}")
    logger.info(f"Created missing blocking-queue buffer profile '{block_queue_profile}': {fields}")
    return True


def set_buffer_profile_for_block_queue(duthost, interfaces, block_queue_id, block_queue_profile):
    """
    Set buffer profile for the blocked queue of interfaces.

    Args:
        duthost: DUT host object
        interfaces (list or str): Port names to configure, can be a list or single string
        block_queue_id: Queue index used for blocking traffic
        block_queue_profile (str): Buffer profile name to apply for blocking queue

    Returns:
        str or None: The buffer profile name if this call created it on demand (so teardown
        must delete it), otherwise None (the platform already defined it).

    Raises:
        RuntimeError: If any interface fails to be configured with the specified profile.
    """
    # Convert the queue index to string for the Redis command
    block_queue_id = str(block_queue_id)

    logger.info(f"Setting blocking queue ({block_queue_id}) buffer profile to '{block_queue_profile}', "
                f"ports: {interfaces}")

    # Create the referenced buffer profile when the platform does not already define it
    # (for example the VPP virtual switch), so blocking-queue setup is self-sufficient.
    created_profile = ensure_block_queue_buffer_profile(duthost, block_queue_profile)

    # Convert single interface to list
    if isinstance(interfaces, str):
        interfaces = [interfaces]

    for interface in interfaces:
        try:
            # Set buffer profile for the blocking queue
            block_cmd = f"redis-cli -n 4 hset 'BUFFER_QUEUE|{interface}|{block_queue_id}' profile {block_queue_profile}"
            duthost.shell(block_cmd)

            logger.info(
                f"Successfully set interface {interface} blocking queue {block_queue_id} "
                f"profile to {block_queue_profile}")

        except Exception as e:
            if not isinstance(e, RuntimeError):
                raise RuntimeError(f"Exception while configuring interface {interface} blocking queue: {str(e)}") from e
            raise

    return block_queue_profile if created_profile else None


def delete_buffer_queue_for_block_queue(duthost, interfaces, block_queue_id):
    """
    Remove the BUFFER_QUEUE entries created for a blocking queue during setup.

    Mirrors ``delete_buffer_queue_for_trim_queue``: ``config load`` of the pre-test backup
    merges rather than replaces, so BUFFER_QUEUE keys the test added on platforms whose base
    configuration does not define them (for example the VPP virtual switch on the shared
    Force10-S6000 hwsku) survive teardown and dangle once the on-demand blocking-queue profile
    is removed. Delete them explicitly, before the profile is removed, so teardown leaves a
    YANG-valid configuration on every platform. Platforms whose base configuration defines the
    queue restore it from the backup on ``config load``, so behavior there is unchanged.

    Args:
        duthost: DUT host object
        interfaces (list or str): Port names whose blocking-queue reference should be removed
        block_queue_id: Queue index used for blocking traffic
    """
    block_queue_id = str(block_queue_id)

    if isinstance(interfaces, str):
        interfaces = [interfaces]

    for interface in interfaces:
        duthost.shell(f"redis-cli -n 4 del 'BUFFER_QUEUE|{interface}|{block_queue_id}'")
        logger.info(f"Removed blocking-queue BUFFER_QUEUE|{interface}|{block_queue_id} during teardown")


def delete_created_block_queue_buffer_profiles(duthost, profiles):
    """
    Delete the blocking-queue buffer profiles created on demand during setup.

    Only profiles that ``set_buffer_profile_for_block_queue`` created (platforms whose base
    configuration lacked them, such as the VPP virtual switch) are passed here; on SKUs that
    already define these profiles nothing is created and nothing is deleted, so behavior there
    is unchanged. Removing them keeps CONFIG_DB clean and preserves test isolation across runs.

    Args:
        duthost: DUT host object
        profiles (set or list): Buffer profile names created during setup
    """
    for profile in sorted(set(p for p in profiles if p)):
        duthost.shell(f"redis-cli -n 4 del 'BUFFER_PROFILE|{profile}'")
        logger.info(f"Deleted on-demand blocking-queue buffer profile '{profile}' during teardown")


def create_trim_queue_test_buffer_profile(duthost):
    """
    Create the dedicated buffer profile used by the trim queue during packet trimming tests.
    """
    fields = " ".join(f"{k} {v}" for k, v in TRIM_QUEUE_PROFILE_CONFIG.items())
    cmd = f"redis-cli -n 4 hset 'BUFFER_PROFILE|{TRIM_QUEUE_PROFILE}' {fields}"
    duthost.shell(cmd)
    logger.info(f"Created trim queue test buffer profile '{TRIM_QUEUE_PROFILE}': {TRIM_QUEUE_PROFILE_CONFIG}")


def delete_trim_queue_test_buffer_profile(duthost):
    """
    Delete the dedicated trim queue buffer profile created for packet trimming tests.

    The profile is written directly to CONFIG_DB after the configuration backup is taken, so a plain
    "config load" of the backup does not remove it. Delete it explicitly during teardown to keep
    CONFIG_DB clean and preserve test isolation.
    """
    cmd = f"redis-cli -n 4 del 'BUFFER_PROFILE|{TRIM_QUEUE_PROFILE}'"
    duthost.shell(cmd)
    logger.info(f"Deleted trim queue test buffer profile '{TRIM_QUEUE_PROFILE}'")


def set_buffer_profile_for_trim_queue(duthost, interfaces, trim_queue_id=None, trim_queue_profile=TRIM_QUEUE_PROFILE):
    """
    Set buffer profile for the forward trimming packet queue of interfaces.

    Args:
        duthost: DUT host object
        interfaces (list or str): Port names to configure, can be a list or single string
        trim_queue_id (int): Queue index used for packet trimming (default: trim queue from packet_trimming_config)
        trim_queue_profile (str): Buffer profile name to apply for trimming queue (default: TRIM_QUEUE_PROFILE)

    Raises:
        RuntimeError: If any interface fails to be configured with the specified profile.
    """
    # Convert the queue index to string for the Redis command
    trim_queue_id = str(trim_queue_id) if trim_queue_id else str(PacketTrimmingConfig.get_trim_queue(duthost))

    logger.info(f"Setting trimming queue ({trim_queue_id}) buffer profile to '{trim_queue_profile}', "
                f"ports: {interfaces}")

    # Convert single interface to list
    if isinstance(interfaces, str):
        interfaces = [interfaces]

    for interface in interfaces:
        try:
            # Set buffer profile for the trimming queue
            trim_cmd = f"redis-cli -n 4 hset 'BUFFER_QUEUE|{interface}|{trim_queue_id}' profile {trim_queue_profile}"
            duthost.shell(trim_cmd)

            logger.info(
                f"Successfully set interface {interface} trimming queue {trim_queue_id} "
                f"profile to {trim_queue_profile}")

        except Exception as e:
            if not isinstance(e, RuntimeError):
                raise RuntimeError(f"Exception while configuring interface {interface} trimming queue: {str(e)}") from e
            raise


def delete_buffer_queue_for_trim_queue(duthost, interfaces, trim_queue_id=None):
    """
    Remove the BUFFER_QUEUE entries created for the trimming queue during setup.

    Teardown restores configuration with ``config load``, which merges the pre-test
    backup and does not delete BUFFER_QUEUE keys the test added on platforms whose base
    configuration does not already define them (for example the VPP virtual switch on
    the shared Force10-S6000 hwsku). Once ``trim_queue_test_profile`` is deleted, those
    leftover keys become a dangling BUFFER_QUEUE -> BUFFER_PROFILE leafref that fails the
    post-test YANG validation. Delete the entries explicitly, before the profile is
    removed, so teardown leaves a YANG-valid configuration on every platform. Platforms
    whose base configuration defines the queue restore it from the backup on ``config
    load``, so behavior there is unchanged.

    Args:
        duthost: DUT host object
        interfaces (list or str): Port names whose trimming-queue reference should be removed
        trim_queue_id (int): Queue index used for packet trimming (default: trim queue from config)
    """
    trim_queue_id = str(trim_queue_id) if trim_queue_id else str(PacketTrimmingConfig.get_trim_queue(duthost))

    if isinstance(interfaces, str):
        interfaces = [interfaces]

    for interface in interfaces:
        duthost.shell(f"redis-cli -n 4 del 'BUFFER_QUEUE|{interface}|{trim_queue_id}'")
        logger.info(f"Removed trimming-queue BUFFER_QUEUE|{interface}|{trim_queue_id} during teardown")


def prepare_service_port(duthost, service_port):
    """
    Prepare service port for packet trimming tests by checking existence,
    ensuring admin status is UP, and updating buffer configuration.

    Args:
        duthost: DUT host object
        service_port (str): Service port name

    Raises:
        RuntimeError: If service port does not exist or cannot be configured
    """
    logger.info(f"Preparing service port {service_port} for packet trimming tests")

    # Check if service port exists
    intfs_status = duthost.get_interfaces_status()
    if not intfs_status.get(service_port):
        pytest.fail("No service port exist")
    logger.info(f"Service port {service_port} exist")

    # Check if service port admin status is UP, if not, set admin status UP and update configurations
    if intfs_status[service_port]["admin"].upper() != "UP":
        logger.info(f"Service port {service_port} is not UP, configuring it")
        duthost.shell(f'config interface startup {service_port}')
    else:
        logger.info(f"Service port {service_port} is already UP, skipping configuration updates")

    # Update service port buffer configuration
    logger.info(f"Updating buffer configuration for {service_port}")
    update_service_port_buffer_profile(duthost, service_port)

    # Update service port QoS map configuration
    logger.info(f"Updating QoS map configuration for {service_port}")
    update_service_port_qos_map(duthost, service_port)

    logger.info(f"Service port {service_port} preparation completed successfully")


def update_service_port_buffer_profile(duthost, service_port):
    """
    Update service port buffer configuration.

    This function updates the buffer configuration for the service port by applying
    a specific buffer profile to its priority group and ingress profile list.

    Args:
        service_port:
        duthost: DUT host object

    Raises:
        RuntimeError: If configuration fails
    """
    logger.info(f"Updating buffer configuration for service port {service_port}")

    # Prepare buffer configuration for the service port
    buffer_config = {
        "BUFFER_PG": {
            f"{service_port}|0": {
                "profile": "ingress_lossy_profile"
            }
        },
        "BUFFER_PORT_INGRESS_PROFILE_LIST": {
            service_port: {
                "profile_list": "ingress_lossy_profile"
            }
        },
        "BUFFER_PORT_EGRESS_PROFILE_LIST": {
            service_port: {
                "profile_list": "egress_lossy_profile"
            }
        },
        "BUFFER_QUEUE": {
            f"{service_port}|1-6": {
                "profile": "egress_lossy_profile"
            }
        }
    }

    # Create temporary JSON file
    with tempfile.NamedTemporaryFile(mode='w+', suffix='.json', delete=False) as temp_file:
        temp_file_path = temp_file.name
        json.dump(buffer_config, temp_file, indent=4)

    # Copy the JSON file to DUT
    dut_json_path = "/tmp/update_service_port.json"
    duthost.copy(src=temp_file_path, dest=dut_json_path)

    # Remove temporary file from local system
    os.unlink(temp_file_path)

    # Apply buffer configuration using sonic-cfggen
    logger.info("Applying service port buffer configuration")
    duthost.shell(f"sonic-cfggen -w -j {dut_json_path}")

    # Verify buffer configuration
    logger.info("Verifying buffer configuration")
    result = duthost.shell(f"redis-cli -n 4 HGETALL 'BUFFER_PG|{service_port}|0'")
    logger.info(f"BUFFER_PG|{service_port}|0 configuration:\n{result['stdout']}")  # noqa: E231

    result = duthost.shell(f"redis-cli -n 4 HGETALL 'BUFFER_PORT_INGRESS_PROFILE_LIST|{service_port}'")
    logger.info(f"BUFFER_PORT_INGRESS_PROFILE_LIST|{service_port} configuration:\n{result['stdout']}")  # noqa: E231

    if "ingress_lossy_profile" not in result["stdout"]:
        raise RuntimeError(f"Buffer configuration for {service_port} was not applied successfully")

    logger.info(f"Service port {service_port} buffer configuration updated successfully")


def update_service_port_qos_map(duthost, service_port):
    """
    Update QoS map configuration for the service port.

    Args:
        duthost: DUT host object
        service_port (str): Service port name to configure

    Raises:
        RuntimeError: If configuration fails
    """
    logger.info(f"Updating QoS map configuration for service port {service_port}")

    # Prepare QoS map configuration for the service port
    qos_map_config = {
        "PORT_QOS_MAP": {
            service_port: {
                "dscp_to_tc_map": "AZURE",
                "pfc_enable": "",
                "pfc_to_pg_map": "AZURE",
                "pfc_to_queue_map": "AZURE",
                "pfcwd_sw_enable": "",
                "tc_to_pg_map": "AZURE",
                "tc_to_queue_map": "AZURE"
            }
        }
    }

    # Create temporary JSON file
    with tempfile.NamedTemporaryFile(mode='w+', suffix='.json', delete=False) as temp_file:
        temp_file_path = temp_file.name
        json.dump(qos_map_config, temp_file, indent=4)

    # Copy the JSON file to DUT
    dut_json_path = "/tmp/qos_map_service_port.json"
    duthost.copy(src=temp_file_path, dest=dut_json_path)

    # Remove temporary file from local system
    os.unlink(temp_file_path)

    # Apply QoS map configuration using sonic-cfggen
    logger.info("Applying service port QoS map configuration")
    duthost.shell(f"sonic-cfggen -w -j {dut_json_path}")

    # Verify QoS map configuration
    logger.info("Verifying QoS map configuration")
    result = duthost.shell(f"redis-cli -n 4 HGETALL 'PORT_QOS_MAP|{service_port}'")
    logger.info(f"PORT_QOS_MAP|{service_port} configuration:\n{result['stdout']}")  # noqa: E231

    if "AZURE" not in result["stdout"]:
        raise RuntimeError(f"QoS map configuration for {service_port} was not applied successfully")

    logger.info(f"Service port {service_port} QoS map configuration updated successfully")


def is_portchannel_member(interface_name, mg_facts):
    """
    Check if an interface is a member of any PortChannel.

    Args:
        interface_name (str): Interface name to check (e.g., "Ethernet100")
        mg_facts (dict): Minigraph facts containing PortChannel information (required)

    Returns:
        bool: True if interface is a PortChannel member, False otherwise
    """
    if 'minigraph_portchannels' not in mg_facts:
        return False

    portchannels = mg_facts['minigraph_portchannels']
    for pc_name, pc_info in portchannels.items():
        if interface_name in pc_info.get('members', []):
            logger.info(f"Interface {interface_name} is a member of {pc_name}")
            return True

    logger.info(f"Interface {interface_name} is not a PortChannel member")
    return False


def get_portchannel_info(interface_name, mg_facts):
    """
    Get PortChannel information for a given interface.

    Args:
        interface_name (str): Interface name to check (e.g., "Ethernet100")
        mg_facts (dict): Minigraph facts containing PortChannel information (required)

    Returns:
        tuple: (portchannel_name, portchannel_info) if interface is a PortChannel member,
               (None, None) otherwise
    """
    if 'minigraph_portchannels' not in mg_facts:
        return None, None

    portchannels = mg_facts['minigraph_portchannels']
    for pc_name, pc_info in portchannels.items():
        if interface_name in pc_info.get('members', []):
            return pc_name, pc_info

    return None, None


def get_portchannel_member_ptf_ids(portchannel_members, mg_facts):
    """
    Get PTF port IDs for all PortChannel members from mg_facts.

    Args:
        portchannel_members (list): List of PortChannel member interface names
        mg_facts (dict): Minigraph facts containing port indices information

    Returns:
        list: List of PTF port IDs for all PortChannel members
    """
    ptf_ids = []
    port_indices = mg_facts.get('minigraph_port_indices', {})

    for member in portchannel_members:
        if member in port_indices:
            ptf_ids.append(port_indices[member])
        else:
            logger.warning(f"PTF port ID not found for PortChannel member {member}")

    logger.info(f"Collected PTF IDs for PortChannel members {portchannel_members}: {ptf_ids}")
    return ptf_ids


def update_port_info_for_portchannel(port_dict, portchannel_name, portchannel_members, member_ptf_ids):
    """
    Update port information to PortChannel format.

    Args:
        port_dict (dict): Original port dictionary with interface name as key
        portchannel_name (str): Name of the PortChannel
        portchannel_members (list): List of PortChannel member interface names
        member_ptf_ids (list): List of PTF port IDs for all PortChannel members

    Returns:
        dict: Updated port dictionary with PortChannel name as key and enhanced information
    """
    interface_name = list(port_dict.keys())[0]
    port_info = port_dict[interface_name]

    # Create new port info with PortChannel as key
    new_port_info = port_info.copy()
    new_port_info['ptf_port_id'] = member_ptf_ids
    new_port_info['dut_members'] = portchannel_members

    logger.info(f"Updated port info for PortChannel {portchannel_name}: ptf_port_ids={member_ptf_ids},"  # noqa: E231
                f"dut_members={portchannel_members}")

    return {portchannel_name: new_port_info}


def update_port_with_portchannel_info(port_dict, interface_name, mg_facts):
    """
    Update port information with PortChannel details and all member interfaces.

    Args:
        port_dict (dict): Port dictionary with interface name as key
        interface_name (str): Interface name that is a PortChannel member
        mg_facts (dict): Minigraph facts containing PortChannel information

    Returns:
        dict: Updated port dict with PortChannel name as key and all member information
    """
    logger.info(f"The interface {interface_name} is a PortChannel member")
    pc_name, pc_info = get_portchannel_info(interface_name, mg_facts)

    # Get PTF port IDs for all PortChannel members from mg_facts
    member_ptf_ids = get_portchannel_member_ptf_ids(pc_info['members'], mg_facts)

    updated_port = update_port_info_for_portchannel(port_dict, pc_name, pc_info['members'], member_ptf_ids)
    logger.info(f"The interface {interface_name} is reorganized to PortChannel format: {updated_port}")
    return updated_port


def get_test_ports(upstream_links, downstream_links, peer_links, mg_facts):
    """
    Select test ports for packet trimming test.

    Args:
        upstream_links (dict): Dictionary of upstream links with interfaces as keys
        downstream_links (dict): Dictionary of downstream links with interfaces as keys
        peer_links (dict): Dictionary of service links with interfaces as keys
        mg_facts (dict): Minigraph facts containing PortChannel information

    Returns:
        dict: Dictionary containing selected test ports:
            - 'ingress_port': dict, the first interface in downstream_links
            - 'egress_port_1': dict, randomly selected from all interfaces in upstream_links and peer_links
            - 'egress_port_2': dict, randomly selected from all interfaces in downstream_links except the first one

    Example:
        uplink_port (Physical interface):
        {'Ethernet96': {'name': 'ARISTA01T2', 'ptf_port_id': 48, 'local_ipv4_addr': '10.0.0.97',
                         'peer_ipv4_addr': '10.0.0.96', 'upstream_port': 'Ethernet1', 'dut_members': ['Ethernet96']}}

        uplink_port (PortChannel member):
        {'PortChannel102': {'name': 'ARISTA01T2', 'ptf_port_id': [96, 97], 'local_ipv4_addr': '10.0.0.193',
                            'peer_ipv4_addr': '10.0.0.192', 'upstream_port': 'Ethernet2',
                            'dut_members': ['Ethernet96', 'Ethernet100']}}

        downlink_port:
        {'Ethernet192': {'name': 'ARISTA81T0', 'ptf_port_id': 84, 'downstream_port': 'Ethernet1',
        'dut_members': ['Ethernet192']}}
    """
    logger.info("Selecting test ports")
    logger.info(f"upstream_links: {upstream_links}")
    logger.info(f"downstream_links: {downstream_links}")
    logger.info(f"peer_links: {peer_links}")

    def add_dut_members_to_port(port_dict, mg_facts):
        """
        Add dut_members field to port dictionary.
        For PortChannel members: use all member interfaces
        For regular Ethernet interfaces: use the interface itself as a single-item list
        """
        interface_name = list(port_dict.keys())[0]
        port_info = port_dict[interface_name].copy()

        if is_portchannel_member(interface_name, mg_facts):
            # If it's a PortChannel member, update to PortChannel format
            updated_port = update_port_with_portchannel_info(port_dict, interface_name, mg_facts)
            return updated_port
        else:
            # For regular Ethernet interfaces, add dut_members field with the interface itself
            port_info['dut_members'] = [interface_name]
            return {interface_name: port_info}

    # ingress_port: the first downlink
    ingress_key = list(downstream_links.keys())[0]
    ingress_port = {ingress_key: downstream_links[ingress_key]}
    ingress_port = add_dut_members_to_port(ingress_port, mg_facts)
    logger.info(f"Selected ingress_port: {ingress_port}")

    # egress_port_1: all interfaces in upstream_links and peer_links are combined and randomly selected
    combined_links = {**upstream_links, **peer_links}
    combined_keys = list(combined_links.keys())
    if not combined_keys:
        raise ValueError("No available interfaces in upstream_links and peer_links for egress_port_1")
    egress1_key = random.choice(combined_keys)
    egress_port_1 = {egress1_key: combined_links[egress1_key]}
    egress_port_1 = add_dut_members_to_port(egress_port_1, mg_facts)
    logger.info(f"Selected egress_port_1: {egress_port_1}")

    # egress_port_2: all interfaces in downstream_links except the first interface are randomly selected
    downstream_keys = list(downstream_links.keys())
    candidate_downstream_keys = downstream_keys[1:]
    if not candidate_downstream_keys:
        raise ValueError("No available downstream_links for egress_port_2 except ingress_port")
    egress2_key = random.choice(candidate_downstream_keys)
    egress_port_2 = {egress2_key: downstream_links[egress2_key]}
    egress_port_2 = add_dut_members_to_port(egress_port_2, mg_facts)
    logger.info(f"Selected egress_port_2: {egress_port_2}")

    return {
        "ingress_port": ingress_port,
        "egress_port_1": egress_port_1,
        "egress_port_2": egress_port_2
    }


def get_interface_peer_addresses(mg_facts, interface_name):
    """
    Get IPv4 and IPv6 peer addresses of a specified interface from minigraph facts.

    Args:
        mg_facts (dict): Minigraph facts dictionary containing minigraph_interfaces
        interface_name (str): Interface name (e.g., "Ethernet96")

    Returns:
        tuple: (ipv4_peer_addr, ipv6_peer_addr)
              IPv4 and IPv6 peer addresses of the interface
              May return (None, None) if no peer addresses are found for the interface

    Note:
        This function assumes mg_facts contains valid 'minigraph_interfaces' data.
        It identifies IPv4 and IPv6 addresses by examining the IP version.
    """
    ipv4_peer_addr = None
    ipv6_peer_addr = None

    if "PortChannel" in interface_name:
        # Search in PortChannel interfaces
        interface_list_key = 'minigraph_portchannel_interfaces'
        logger.info(f"Searching for PortChannel interface {interface_name} in {interface_list_key}")
    else:
        # Search in regular interfaces
        interface_list_key = 'minigraph_interfaces'
        logger.info(f"Searching for regular interface {interface_name} in {interface_list_key}")

    # Check if the required interface list exists in mg_facts
    if interface_list_key not in mg_facts:
        logger.warning(f"Interface list '{interface_list_key}' not found in minigraph facts")  # noqa: E713
        return ipv4_peer_addr, ipv6_peer_addr

    for interface in mg_facts[interface_list_key]:
        if interface.get('attachto') == interface_name:
            # Check if this is an IPv4 or IPv6 address
            if 'peer_addr' in interface:
                # Create IP address object to determine version
                ip = ipaddress.ip_address(interface['peer_addr'])

                if ip.version == 4:
                    ipv4_peer_addr = interface['peer_addr']
                    logger.info(f"Found IPv4 peer address for {interface_name}: {ipv4_peer_addr}")
                elif ip.version == 6:
                    ipv6_peer_addr = interface['peer_addr']
                    logger.info(f"Found IPv6 peer address for {interface_name}: {ipv6_peer_addr}")

    if not ipv4_peer_addr and not ipv6_peer_addr:
        logger.warning(f"No peer addresses found for interface {interface_name}")

    return ipv4_peer_addr, ipv6_peer_addr


def verify_srv6_tables(duthost):
    logger.info('Validate SRv6 table in APPL DB')
    pytest_assert(wait_until(60, 5, 0, validate_srv6_in_appl_db, duthost, SRV6_MY_SID_LIST),
                  "SRv6 table in APPL DB is not as expected")

    logger.info('Validate SRv6 table in ASIC DB')
    pytest_assert(wait_until(60, 5, 0, validate_srv6_in_asic_db, duthost, SRV6_MY_SID_LIST),
                  "SRv6 table in ASIC DB is not as expected")


def validate_srv6_function(duthost, ptfadapter, dscp_mode, ingress_port, egress_port, send_pkt_size, send_pkt_dscp,
                           recv_pkt_size, recv_pkt_dscp, srv6_packets=SRV6_PACKETS):
    """
    Validate SRv6 functionality

    Args:
        duthost: DUT host object
        ptfadapter: PTF adapter object
        dscp_mode (str): DSCP mode ('pipe' or 'uniform')
        ingress_port (dict): Ingress port
        egress_port (dict): Egress port
        send_pkt_size (int): Size of the packet to send
        send_pkt_dscp (int): DSCP value of the packet to send
        recv_pkt_size (int): Expected size of the received packet after trimming
        recv_pkt_dscp (int): Expected DSCP value in the received packet
        srv6_packets (list): SRv6 packet types to send, from SRV6_PACKETS

    Returns:
        int: number of packets sent
    """
    router_mac = duthost.facts["router_mac"]

    packet_count = PacketTrimmingConfig.get_verify_packet_count(duthost)
    packets_sent = 0

    for srv6_packet in srv6_packets:
        logger.info('-------------------------------------------------------------------------')
        logger.info(f'SRv6 tunnel decapsulation mode: {dscp_mode}')
        logger.info(f'Send {packet_count} SRv6 packets with action: {srv6_packet["action"]}')
        logger.info(f'Pkt Src MAC: {DUMMY_MAC}')
        logger.info(f'Pkt Dst MAC: {router_mac}')
        if srv6_packet['action'] == SRV6_UN:
            logger.info(f'Outer Pkt Src IP: {SRV6_INNER_DST_IPV6}')
            logger.info(f'Outer Pkt Dst IP: {srv6_packet["dst_ipv6"]}')
            if srv6_packet["exp_dst_ipv6"]:
                logger.info(f'Expect Outer Pkt Dst IP: {srv6_packet["exp_dst_ipv6"]}')
        if dscp_mode == SRV6_UNIFORM_MODE:
            if srv6_packet['outer_dscp']:
                logger.info(f'Outer DSCP value: {srv6_packet["outer_dscp"]}')
            if srv6_packet['exp_outer_dscp_uniform']:
                logger.info(f'Expect inner DSCP value: {srv6_packet["exp_outer_dscp_uniform"]}')
        else:
            if srv6_packet['inner_dscp']:
                logger.info(f'Inner DSCP value: {srv6_packet["inner_dscp"]}')
            if srv6_packet['exp_inner_dscp_pipe']:
                logger.info(f'Expect inner DSCP value: {srv6_packet["exp_inner_dscp_pipe"]}')
        logger.info(f'SRH Segment List: {srv6_packet["srh_seg_list"]}')
        logger.info(f'SRH Segment Left: {srv6_packet["srh_seg_left"]}')

        logger.info(f'Expect Segment Left: {srv6_packet["exp_srh_seg_left"]}')
        logger.info(f'Expect process result: {srv6_packet["exp_process_result"]}')
        logger.info('-------------------------------------------------------------------------')

        # Determine the IPv6 header length based on whether SRH (Segment Routing Header) is present
        if not srv6_packet['srh_seg_list']:
            # SRv6 packet without SRH
            ipv6_header_len = 40
        else:
            # SRv6 packet with SRH
            ipv6_header_len = 80

        # - SRv6 packet without SRH: IPv6 (40) + IPv4 (20) + UDP (8) + Payload = 256
        # - SRv6 packet with SRH: IPv6 (40) + SRH (40) + IPv4 (20) + UDP (8) + Payload = 256
        actual_recv_pkt_size = recv_pkt_size - ipv6_header_len - PACKET_SIZE_MARGIN

        srv6_pkt, exp_pkt = create_srv6_packet_for_trimming(
            outer_src_mac=DUMMY_MAC,
            outer_dst_mac=router_mac,
            outer_src_pkt_ip=SRV6_OUTER_SRC_IPV6,
            outer_dst_pkt_ip=srv6_packet['dst_ipv6'],
            srv6_action=srv6_packet['action'],
            inner_dscp=srv6_packet['inner_dscp'],
            outer_dscp=send_pkt_dscp,
            exp_outer_dst_pkt_ip=srv6_packet['exp_dst_ipv6'],
            exp_seg_left=srv6_packet['exp_srh_seg_left'],
            exp_inner_dscp=srv6_packet['inner_dscp'],
            exp_outer_dscp=recv_pkt_dscp,
            seg_left=srv6_packet['srh_seg_left'],
            sef_list=srv6_packet['srh_seg_list'],
            inner_pkt_ver=srv6_packet['inner_pkt_ver'],
            dscp_mode=dscp_mode,
            router_mac=router_mac,
            inner_src_ip=SRV6_INNER_SRC_IP,
            inner_dst_ip=SRV6_INNER_DST_IP,
            inner_src_ipv6=SRV6_INNER_SRC_IPV6,
            inner_dst_ipv6=SRV6_INNER_DST_IPV6,
            pkt_len=send_pkt_size,
            exp_pkt_len=actual_recv_pkt_size
        )

        if isinstance(egress_port['ptf_id'], list):
            verify_ports = egress_port['ptf_id']
        else:
            verify_ports = [egress_port['ptf_id']]

        ptfadapter.dataplane.flush()

        logger.info(f"Send SRv6 packet(s) from PTF port {ingress_port['ptf_id']} to upstream")
        testutils.send(ptfadapter, ingress_port['ptf_id'], srv6_pkt, count=packet_count)
        packets_sent += packet_count

        logger.info('SRv6 packet format:\n ---------------------------')
        logger.info(f'{dump_packet_detail(srv6_pkt)}\n---------------------------')
        logger.info('Expect receive SRv6 packet format:\n ---------------------------')
        logger.info(f'{dump_packet_detail(exp_pkt.exp_pkt)}\n---------------------------')

        if srv6_packet['exp_process_result'] == 'forward':
            _, matched = testutils.verify_packet_any_port(ptfadapter, exp_pkt, ports=verify_ports)
            validate_packet_size(len(matched), recv_pkt_size)
            logger.info('Successfully received packets')
        elif srv6_packet['exp_process_result'] == 'drop':
            testutils.verify_no_packet_any(ptfadapter, exp_pkt, ports=verify_ports)
            logger.info(f'No packet received on {verify_ports}')
        else:
            logger.error(f"Wrong expected process result: {srv6_packet['exp_process_result']}")

    return packets_sent


def create_srv6_packet_for_trimming(
        outer_src_mac,
        outer_dst_mac,
        outer_src_pkt_ip,
        outer_dst_pkt_ip,
        srv6_action,
        inner_dscp,
        outer_dscp,
        exp_outer_dst_pkt_ip,
        exp_seg_left,
        exp_inner_dscp,
        exp_outer_dscp,
        seg_left,
        sef_list,
        inner_pkt_ver,
        dscp_mode,
        router_mac,
        inner_src_ip,
        inner_dst_ip,
        inner_src_ipv6,
        inner_dst_ipv6,
        pkt_len,
        exp_pkt_len):
    """
    Create SRv6 packets for testing

    Args:
        outer_src_mac (str): Outer source MAC address
        outer_dst_mac (str): Outer destination MAC address
        outer_src_pkt_ip (str): Outer source IP address
        outer_dst_pkt_ip (str): Outer destination IP address
        srv6_action (str): SRv6 action type
        inner_dscp (int): Inner DSCP value
        outer_dscp (int): Outer DSCP value
        exp_outer_dst_pkt_ip (str): Expected outer destination IP address
        exp_seg_left (int): Expected segment left value
        exp_inner_dscp (int): Expected inner DSCP value
        exp_outer_dscp (int): Expected outer DSCP value
        seg_left (int): Segment left value
        sef_list (list): Segment list
        inner_pkt_ver (str): Inner packet version ('4' for IPv4, '6' for IPv6)
        dscp_mode (str): DSCP mode ('pipe' or 'uniform')
        router_mac (str): Router MAC address
        inner_src_ip (str): Inner source IPv4 address
        inner_dst_ip (str): Inner destination IPv4 address
        inner_src_ipv6 (str): Inner source IPv6 address
        inner_dst_ipv6 (str): Inner destination IPv6 address
        pkt_len (int): Packet length
        exp_pkt_len (int): Expected packet length

    Returns:
        tuple: (srv6_pkt, exp_pkt) - Created SRv6 packet and expected packet
    """

    srv6_next_header = {
        scapy.IP: 4,
        scapy.IPv6: 41
    }

    if inner_pkt_ver == '4':
        inner_pkt = testutils.simple_udp_packet(
            eth_src=router_mac,
            ip_src=inner_src_ip,
            ip_dst=inner_dst_ip,
            ip_dscp=inner_dscp if inner_dscp else 0,
            ip_ecn=ECN,
            pktlen=pkt_len
        )

        exp_inner_pkt = testutils.simple_udp_packet(
            eth_src=router_mac,
            ip_src=inner_src_ip,
            ip_dst=inner_dst_ip,
            ip_dscp=exp_inner_dscp,
            ip_ecn=ECN,
            pktlen=exp_pkt_len
        )
        scapy_ver = scapy.IP

    else:
        inner_pkt = testutils.simple_udpv6_packet(
            eth_src=router_mac,
            ipv6_src=inner_src_ipv6,
            ipv6_dst=inner_dst_ipv6,
            ipv6_dscp=inner_dscp if inner_dscp else 0,
            ipv6_ecn=ECN,
            pktlen=pkt_len
        )

        exp_inner_pkt = testutils.simple_udpv6_packet(
            eth_src=router_mac,
            ipv6_src=inner_src_ipv6,
            ipv6_dst=inner_dst_ipv6,
            ipv6_dscp=exp_inner_dscp,
            ipv6_ecn=ECN,
            pktlen=exp_pkt_len
        )
        scapy_ver = scapy.IPv6

    if srv6_action == SRV6_UN:
        if exp_outer_dst_pkt_ip:
            if seg_left or sef_list:
                logger.info('Create SRv6 packets with SRH')
                srv6_pkt = testutils.simple_ipv6_sr_packet(
                    eth_dst=outer_dst_mac,
                    eth_src=outer_src_mac,
                    ipv6_src=outer_src_pkt_ip,
                    ipv6_dst=outer_dst_pkt_ip,
                    srh_seg_left=seg_left,
                    srh_seg_list=sef_list,
                    ipv6_tc=outer_dscp * 4 if outer_dscp else 0,
                    srh_nh=srv6_next_header[scapy_ver],
                    inner_frame=inner_pkt[scapy_ver],
                )
                exp_pkt = testutils.simple_ipv6_sr_packet(
                    eth_dst=outer_dst_mac,
                    eth_src=outer_src_mac,
                    ipv6_src=outer_src_pkt_ip,
                    ipv6_dst=exp_outer_dst_pkt_ip,
                    srh_seg_left=exp_seg_left,
                    srh_seg_list=sef_list,
                    ipv6_tc=exp_outer_dscp * 4,
                    srh_nh=srv6_next_header[scapy_ver],
                    inner_frame=exp_inner_pkt[scapy_ver],
                )
            else:
                logger.info('Create SRv6 packet with reduced SRH(no SRH header)')
                srv6_pkt = testutils.simple_ipv6ip_packet(
                    eth_dst=outer_dst_mac,
                    eth_src=outer_src_mac,
                    ipv6_src=outer_src_pkt_ip,
                    ipv6_dst=outer_dst_pkt_ip,
                    ipv6_tc=outer_dscp * 4 if outer_dscp else 0,
                    inner_frame=inner_pkt[scapy_ver],
                )
                exp_pkt = testutils.simple_ipv6ip_packet(
                    eth_dst=outer_dst_mac,
                    eth_src=outer_src_mac,
                    ipv6_src=outer_src_pkt_ip,
                    ipv6_dst=exp_outer_dst_pkt_ip,
                    ipv6_tc=exp_outer_dscp * 4,
                    inner_frame=exp_inner_pkt[scapy_ver],
                )

            exp_pkt['IPv6'].hlim -= 1
            exp_pkt = Mask(exp_pkt, ignore_extra_bytes=True)

            logger.info('Do not care packet ethernet destination address')
            exp_pkt.set_do_not_care_packet(scapy.Ether, 'dst')
            logger.info('Do not care packet ethernet source address')
            exp_pkt.set_do_not_care_packet(scapy.Ether, 'src')

        else:
            if seg_left or sef_list:
                logger.info('Create SRv6 packets with SRH for USD flavor validation')
                srv6_pkt = testutils.simple_ipv6_sr_packet(
                    eth_dst=outer_dst_mac,
                    eth_src=outer_src_mac,
                    ipv6_src=outer_src_pkt_ip,
                    ipv6_dst=outer_dst_pkt_ip,
                    srh_seg_left=seg_left,
                    srh_seg_list=sef_list,
                    ipv6_tc=outer_dscp * 4 if outer_dscp else 0,
                    srh_nh=srv6_next_header[scapy_ver],
                    inner_frame=inner_pkt[scapy_ver],
                )
            else:
                logger.info('Create SRv6 packets without SRH for USD flavor validation')
                srv6_pkt = testutils.simple_ipv6ip_packet(
                    eth_dst=outer_dst_mac,
                    eth_src=outer_src_mac,
                    ipv6_src=outer_src_pkt_ip,
                    ipv6_dst=outer_dst_pkt_ip,
                    ipv6_tc=outer_dscp * 4 if outer_dscp else 0,
                    inner_frame=inner_pkt[scapy_ver],
                )

            if inner_pkt_ver == '4':
                exp_inner_pkt['IP'].ttl -= 1
                exp_pkt = Mask(exp_inner_pkt)
                logger.info('Do not care packet checksum')
                exp_pkt.set_do_not_care_packet(scapy.IP, "chksum")
            else:
                exp_inner_pkt['IPv6'].hlim -= 1
                exp_pkt = Mask(exp_inner_pkt)
            logger.info('Do not care packet ethernet destination address')
            exp_pkt.set_do_not_care_packet(scapy.Ether, 'dst')

        exp_pkt.set_do_not_care_packet(scapy.IPv6, "plen")
        exp_pkt.set_do_not_care_packet(scapy.IP, "chksum")
        exp_pkt.set_do_not_care_packet(scapy.IP, "len")
        exp_pkt.set_do_not_care_packet(scapy.UDP, "chksum")
        exp_pkt.set_do_not_care_packet(scapy.UDP, "len")

    return srv6_pkt, exp_pkt


def check_connected_route_ready(duthost, egress_port):
    """
    Check if the route for the specified interface is ready.

    Args:
        duthost: DUT host object
        egress_port (dict): Egress port info
            - 'name' (str): Interface or PortChannel name (e.g., 'Ethernet96' or 'PortChannel102')
            - 'ipv4' (str, optional): IPv4 address of the interface
            - 'ipv6' (str, optional): IPv6 address of the interface
            - 'ptf_id' (int or list): PTF port ID(s)
            - 'dut_members' (list): List of DUT member interfaces

    Returns:
        bool: True if the route is ready, False otherwise
    """
    interface_name = egress_port['name']

    # Determine which address types to check based on configured addresses
    check_ipv4 = egress_port.get('ipv4') is not None
    check_ipv6 = egress_port.get('ipv6') is not None

    routes_ready = []

    if check_ipv4:
        # Check IPv4 connected routes
        ipv4_output = duthost.shell(f"show ip route connected | grep {interface_name}")['stdout']
        logger.info(f"IPv4 connected route output: {ipv4_output}")
        ipv4_ready = bool(ipv4_output and ipv4_output.strip())
        routes_ready.append(ipv4_ready)
        logger.info(f"IPv4 route ready for {interface_name}: {ipv4_ready}")

    if check_ipv6:
        # Check IPv6 connected routes
        ipv6_output = duthost.shell(f"show ipv6 route connected | grep {interface_name}")['stdout']
        logger.info(f"IPv6 connected route output: {ipv6_output}")
        ipv6_ready = bool(ipv6_output and ipv6_output.strip())
        routes_ready.append(ipv6_ready)
        logger.info(f"IPv6 route ready for {interface_name}: {ipv6_ready}")

    # All checked route types must be ready
    all_ready = all(routes_ready)
    logger.info(f"All configured routes ready for {interface_name}: {all_ready}")
    return all_ready


def reboot_dut(duthost, localhost, reboot_type):
    """
    Perform a reboot operation based on the specified type

    Args:
        duthost: DUT host object
        localhost: localhost object
        reboot_type: Type of reboot to perform. Options: 'reload', 'cold' or 'warm'
    """
    # Perform the selected reboot
    if reboot_type == "reload":
        logger.info('Performing config reload')
        config_reload(duthost, safe_reload=True, check_intf_up_ports=True, wait_for_bgp=True)
    else:  # cold or warm reboot
        logger.info(f'Performing {reboot_type} reboot')
        reboot(duthost, localhost, reboot_type=reboot_type, wait_warmboot_finalizer=True,
               safe_reboot=True, check_intf_up_ports=True, wait_for_bgp=True)


def start_warm_reboot_traffic(ptfhost, ingress_port, egress_port, router_mac, duration):
    """
    Start a continuous sequence numbered stream on the PTF host.

    The stream is sent with DEFAULT_DSCP, so that it lands on the blocked egress queue and every
    packet is trimmed. Each packet carries an incrementing counter at the beginning of the payload,
    so the counter survives the trimming and the trimmed copies can be checked for sequence gaps.

    Args:
        ptfhost: PTF host object
        ingress_port (dict): Ingress port
        egress_port (dict): Egress port
        router_mac (str): Router MAC address of the DUT
        duration (int): How long to keep sending the traffic, in seconds
    """
    script_src = os.path.join(os.path.dirname(__file__), "files", WARM_REBOOT_SCRIPT_NAME)
    ptfhost.copy(src=script_src, dest=WARM_REBOOT_SCRIPT_PATH)

    # Fall back to IPv6 for the v6 only topologies, where the egress port has no IPv4 address
    dst_ip = egress_port['ipv4'] or egress_port['ipv6']
    cmd = (f"nohup python3 {WARM_REBOOT_SCRIPT_PATH} send eth{ingress_port['ptf_id']} "
           f"{router_mac} {dst_ip} {DEFAULT_DSCP} {WARM_REBOOT_PACKET_RATE} "
           f"{duration} {WARM_REBOOT_PACKET_SIZE} > {WARM_REBOOT_SENDER_LOG} 2>&1 &")
    ptfhost.shell(cmd)

    logger.info(f"Started sequence numbered traffic on the PTF host: {cmd}")


def start_warm_reboot_capture(ptfhost, egress_port):
    """
    Start capturing the packets forwarded by the DUT on the PTF host, and pipe the capture into the
    analyzer, so that no large pcap file has to be stored on the PTF host or copied back.

    The filter matches the already decremented TTL, so that only the packets routed by the DUT are
    captured, and not the packets that the traffic generator puts on the wire. All the interfaces
    are captured because the egress port can be a PortChannel and the traffic can be hashed to any
    of its members.

    Args:
        ptfhost: PTF host object
        egress_port (dict): Egress port
    """
    # Fall back to IPv6 for the v6 only topologies, where the egress port has no IPv4 address
    dst_ip = egress_port['ipv4'] or egress_port['ipv6']
    # The hop limit sits at ip6[7] in IPv6 and the TTL sits at ip[8] in IPv4
    ttl_filter = f"ip6[7] == {DEFAULT_TTL - 1}" if ':' in dst_ip else f"ip[8] == {DEFAULT_TTL - 1}"
    capture_filter = f"udp and dst host {dst_ip} and {ttl_filter}"
    tcpdump_cmd = (f"tcpdump -i any -s {WARM_REBOOT_CAPTURE_SNAP_LEN} -B {WARM_REBOOT_CAPTURE_BUFFER_SIZE} "
                   f"-U -w - '{capture_filter}' 2> {WARM_REBOOT_CAPTURE_LOG}")
    analyzer_cmd = f"python3 {WARM_REBOOT_SCRIPT_PATH} analyze > {WARM_REBOOT_REPORT_FILE}"
    cmd = f"nohup sh -c \"{tcpdump_cmd} | {analyzer_cmd}\" > /dev/null 2>&1 &"
    ptfhost.shell(cmd)

    # Let tcpdump open its capture socket before the measurement starts
    time.sleep(WARM_REBOOT_CAPTURE_START_WAIT)
    logger.info(f"Started trimmed packet capture on the PTF host: {cmd}")


def stop_warm_reboot_traffic(ptfhost):
    """
    Stop the traffic and the capture started on the PTF host.

    Args:
        ptfhost: PTF host object
    """
    ptfhost.shell(f"pkill -f '{WARM_REBOOT_SCRIPT_NAME} send'", module_ignore_errors=True)
    ptfhost.shell("pkill -SIGINT tcpdump", module_ignore_errors=True)


def collect_warm_reboot_loss_report(ptfhost):
    """
    Stop the capture and the traffic on the PTF host, and return the trimmed packet loss report.

    Args:
        ptfhost: PTF host object

    Returns:
        dict: Loss report with the trimmed and untrimmed packet counts, the detected sequence gaps
              and the number of packets that the kernel dropped while capturing
    """
    # SIGINT makes tcpdump flush its buffers and close the pipe, so that the analyzer reports
    ptfhost.shell("pkill -SIGINT tcpdump", module_ignore_errors=True)
    time.sleep(WARM_REBOOT_ANALYZER_WAIT)
    stop_warm_reboot_traffic(ptfhost)

    capture_log = ptfhost.shell(f"cat {WARM_REBOOT_CAPTURE_LOG}", module_ignore_errors=True)['stdout']
    sender_log = ptfhost.shell(f"cat {WARM_REBOOT_SENDER_LOG}", module_ignore_errors=True)['stdout']
    logger.info(f"Capture log on the PTF host: {capture_log}")
    logger.info(f"Traffic generator log on the PTF host: {sender_log}")

    loss_report = json.loads(ptfhost.shell(f"cat {WARM_REBOOT_REPORT_FILE}")['stdout'])
    # The packets dropped by the kernel look exactly like the packets lost by the DUT, so report
    # them as well to tell an unreliable capture apart from a real trimming disruption
    kernel_drops = re.search(r"(\d+) packets dropped by kernel", capture_log)
    loss_report['kernel_drops'] = int(kernel_drops.group(1)) if kernel_drops else 0
    logger.info(f"Trimmed packet loss report: {loss_report}")

    return loss_report


def configure_tc_to_dscp_map(duthost, egress_ports):
    """
    Configure TC to DSCP mapping and apply it to the specified egress ports.

    Args:
        duthost: DUT host object
        egress_ports (list): List of egress port dicts

    Example:
        {
            "TC_TO_DSCP_MAP": {
                "spine_trim_map": {
                    "5": "10"
                },
                "host_trim_map": {
                    "5": "20"
                }
            },
            "PORT_QOS_MAP": {
                "Ethernet64": {
                    "tc_to_dscp_map": "spine_trim_map"
                },
                "Ethernet8": {
                    "tc_to_dscp_map": "host_trim_map"
                }
            }
        }
    """
    logger.info("Configuring TC_TO_DSCP_MAP for asymmetric DSCP")

    tc_to_dscp_map = {"spine_trim_map": {PacketTrimmingConfig.get_asym_tc(duthost): ASYM_PORT_1_DSCP}}
    port_qos_map = {}

    # Handle first egress port (spine_trim_map)
    # Apply to all member interfaces
    for member_interface in egress_ports[0]['dut_members']:
        port_qos_map[member_interface] = {"tc_to_dscp_map": "spine_trim_map"}
    logger.info(f"Applied spine_trim_map to interfaces: {egress_ports[0]['dut_members']}")

    if len(egress_ports) == 2:
        tc_to_dscp_map["host_trim_map"] = {PacketTrimmingConfig.get_asym_tc(duthost): ASYM_PORT_2_DSCP}

        # Handle second egress port (host_trim_map)
        # Apply to all member interfaces
        for member_interface in egress_ports[1]['dut_members']:
            port_qos_map[member_interface] = {"tc_to_dscp_map": "host_trim_map"}
        logger.info(f"Applied host_trim_map to interfaces: {egress_ports[1]['dut_members']}")

    if len(egress_ports) not in (1, 2):
        raise ValueError("egress_ports should have 1 or 2 ports")

    tc_to_dscp_config = {
        "TC_TO_DSCP_MAP": tc_to_dscp_map,
        "PORT_QOS_MAP": port_qos_map
    }
    logger.info(f"TC_TO_DSCP_MAP configuration: {tc_to_dscp_config}")

    # Create temporary JSON file
    with tempfile.NamedTemporaryFile(mode='w+', suffix='.json', delete=False) as temp_file:
        temp_file_path = temp_file.name
        json.dump(tc_to_dscp_config, temp_file, indent=4)

    # Copy JSON file to DUT
    dut_json_path = "/tmp/tc_to_dscp_map.json"
    duthost.copy(src=temp_file_path, dest=dut_json_path)

    # Remove local temporary file
    os.unlink(temp_file_path)

    # Apply configuration
    logger.info(f"Applying TC_TO_DSCP_MAP configuration: {dut_json_path}")
    duthost.shell(f"sonic-cfggen -w -j {dut_json_path}")

    logger.info("TC_TO_DSCP_MAP configuration applied successfully")


def remove_tc_to_dscp_map(duthost):
    """
    Remove TC_TO_DSCP_MAP configuration, but keep PORT_QOS_MAP.

    Args:
        duthost: DUT host object
    """
    logger.info("Removing TC_TO_DSCP_MAP configuration")

    # Construct configuration with empty TC_TO_DSCP_MAP
    tc_to_dscp_config = {
        "TC_TO_DSCP_MAP": {}
    }
    logger.info(f"TC_TO_DSCP_MAP removal config: {tc_to_dscp_config}")

    # Create temporary JSON file
    with tempfile.NamedTemporaryFile(mode='w+', suffix='.json', delete=False) as temp_file:
        temp_file_path = temp_file.name
        json.dump(tc_to_dscp_config, temp_file, indent=4)

    # Copy JSON file to DUT
    dut_json_path = "/tmp/tc_to_dscp_map_remove.json"
    duthost.copy(src=temp_file_path, dest=dut_json_path)

    # Remove local temporary file
    os.unlink(temp_file_path)

    # Apply configuration
    logger.info(f"Applying TC_TO_DSCP_MAP removal config: {dut_json_path}")
    duthost.shell(f"sonic-cfggen -w -j {dut_json_path}")

    logger.info("TC_TO_DSCP_MAP configuration removed successfully")


def verify_trimmed_packet(
        duthost, ptfadapter, ingress_port, egress_ports, block_queue, send_pkt_size, send_pkt_dscp, recv_pkt_size,
        recv_pkt_dscp_port1, recv_pkt_dscp_port2, expect_packets=True):
    """
    Verify packet trimming for one or two egress ports.

    Args:
        duthost: DUT host object
        ptfadapter: PTF adapter object
        ingress_port (dict): Ingress port
        egress_ports (list): List of egress port dicts
        block_queue: Queue for packet trimming
        send_pkt_size (int): Send packet size
        send_pkt_dscp (int): Send packet dscp
        recv_pkt_size (int): Expected packet size after trimming
        recv_pkt_dscp_port1 (int): DSCP value for the first egress port
        recv_pkt_dscp_port2 (int): DSCP value for the second egress port
        expect_packets (bool): Whether to expect packets to be received (default: True)
    """
    dscp_list = [recv_pkt_dscp_port1]
    if len(egress_ports) == 2:
        dscp_list.append(recv_pkt_dscp_port2)

    num_verify_packets = PacketTrimmingConfig.get_verify_packet_count(duthost)

    for egress_port, dscp in zip(egress_ports, dscp_list):
        logger.info(f"Verifying packet trimming for egress port {egress_port['name']} with DSCP {dscp}")
        verify_packet_trimming(
            duthost=duthost,
            ptfadapter=ptfadapter,
            ingress_port=ingress_port,
            egress_port=egress_port,
            block_queue=block_queue,
            send_pkt_size=send_pkt_size,
            send_pkt_dscp=send_pkt_dscp,
            recv_pkt_size=recv_pkt_size,
            recv_pkt_dscp=dscp,
            expect_packets=expect_packets,
            packet_count=num_verify_packets
        )


def verify_normal_packet(duthost, ptfadapter, ingress_port, egress_port, send_pkt_size, send_pkt_dscp, recv_pkt_size,
                         recv_pkt_dscp, packet_count, timeout=5, expect_packets=True):
    """
    Verify normal packet transmission and reception.

    Args:
        duthost: DUT host object
        ptfadapter: PTF adapter object
        ingress_port (dict): Ingress port
        egress_port (dict): Egress port
        send_pkt_size (int): Packet size to send
        send_pkt_dscp (int): DSCP value to send
        recv_pkt_size (int): Expected received packet size
        recv_pkt_dscp (int): Expected received DSCP value
        packet_count (int): Number of packets to send, default 10
        timeout (int): Verification timeout, default 5 seconds
        expect_packets (bool): Whether to expect packets, default True
    """
    for packet_type in PACKET_TYPE:
        logger.info(f"Testing normal packet type: {packet_type}")

        # Get destination address
        dst_addr = egress_port['ipv4'] if packet_type.startswith('ipv4') else egress_port['ipv6']
        if not dst_addr:
            logger.info(f"Skipping {packet_type} test: IPv4 or IPv6 address is None")
            continue

        # Generate packet
        pkt, exp_pkt = generate_packet(
            duthost,
            packet_type,
            dst_addr,
            send_pkt_size,
            send_pkt_dscp,
            recv_pkt_size - PACKET_SIZE_MARGIN,
            recv_pkt_dscp
        )

        logger.info('Send packet format:\n ---------------------------')
        logger.info(f'{dump_packet_detail(pkt)}\n---------------------------')
        logger.info('Expect receive packet format:\n ---------------------------')
        logger.info(f'{dump_packet_detail(exp_pkt.exp_pkt)}\n---------------------------')

        # Flush dataplane
        ptfadapter.dataplane.flush()

        # Send packet
        logger.info(f"Sending {packet_count} packets from port {ingress_port['ptf_id']}")
        retries = 0
        send_success = False
        last_exception = None
        while not send_success and retries < SEND_MAX_RETRIES:
            try:
                testutils.send(
                    ptfadapter,
                    port_id=ingress_port['ptf_id'],
                    pkt=pkt,
                    count=packet_count
                )
                send_success = True
            except Exception as e:
                last_exception = e
                retries += 1
                logger.warning(f"Send failed (attempt {retries}/{SEND_MAX_RETRIES}): {e}")
                time.sleep(2)
                ptfadapter.dataplane.flush()

        if not send_success:
            raise RuntimeError(
                f"Failed to send packets from port {ingress_port['ptf_id']} after {SEND_MAX_RETRIES} retries: "
                f"{last_exception}"
            ) from last_exception

        # Get verify port
        if isinstance(egress_port['ptf_id'], list):
            verify_ports = egress_port['ptf_id']
        else:
            verify_ports = [egress_port['ptf_id']]

        # Verify packet
        if expect_packets:
            logger.info(f"Expecting packets on ports {verify_ports} with size {recv_pkt_size} and DSCP {recv_pkt_dscp}")
            _, matched = testutils.verify_packet_any_port(
                ptfadapter,
                exp_pkt,
                ports=verify_ports,
                timeout=timeout
            )
            validate_packet_size(len(matched), recv_pkt_size)
            logger.info(f"Successfully verified normal packet with size {recv_pkt_size}")
        else:
            logger.info(f"Expecting NO packets on ports {verify_ports}")
            testutils.verify_no_packet_any(
                ptfadapter,
                exp_pkt,
                ports=verify_ports,
                timeout=timeout
            )
            logger.info(f"Successfully verified NO {packet_type} packets were received as expected")

    return True


def get_queue_id_by_dscp(dscp, ingress_port_name, dut_qos_maps_module):
    """
    Calculate the queue ID based on the DSCP value and ingress port name
    """
    # Get port QoS map for the downlink port
    port_qos_map = dut_qos_maps_module['port_qos_map']
    logger.info(f"Retrieving QoS maps for port: {ingress_port_name}")

    # Extract the DSCP to TC map name from the port QoS configuration
    dscp_to_tc_map_name = port_qos_map[ingress_port_name]['dscp_to_tc_map'].split('|')[-1].strip(']')
    logger.info(f"DSCP to TC map name: {dscp_to_tc_map_name}")

    # Extract the TC to Queue map name from the port QoS configuration
    tc_to_queue_map_name = port_qos_map[ingress_port_name]['tc_to_queue_map'].split('|')[-1].strip(']')
    logger.info(f"TC to Queue map name: {tc_to_queue_map_name}")

    # Get the actual DSCP to TC mapping from the QoS maps
    dscp_to_tc_map = dut_qos_maps_module['dscp_to_tc_map'][dscp_to_tc_map_name]
    logger.debug(f"DSCP to TC mapping details: {dscp_to_tc_map}")

    # Get the actual TC to Queue mapping from the QoS maps
    tc_to_queue_map = dut_qos_maps_module['tc_to_queue_map'][tc_to_queue_map_name]
    logger.debug(f"TC to Queue mapping details: {tc_to_queue_map}")

    # Calculate the queue ID, this queue will be blocked during testing
    queue_id = get_dscp_to_queue_value(dscp, dscp_to_tc_map, tc_to_queue_map)

    return queue_id


def convert_all_counter_values(data):
    """
    Convert all counter values in a dictionary, handle 'N/A' and comma-separated numbers.

    Args:
        data (dict): Dictionary containing counter values

    Returns:
        dict: Dictionary with all string values converted to integers.
              'N/A' values are converted to 0, comma-separated numbers are handled.
    """
    for field, value in data.items():
        if isinstance(value, str):
            if value == 'N/A':
                data[field] = 0
            else:
                data[field] = int(value.replace(',', ''))
    return data


def get_switch_trim_counters_json(duthost):
    """
    Get switch level trim counter using JSON format.

    Args:
        duthost: DUT host object

    Example:
        admin@r-bison-04:~$ show switch counters all --json
        {
            "trim_drop": "N/A",
            "trim_sent": "N/A"
        }

    Returns:
        dict: Switch trim counters with all values converted to integers.
              'N/A' values are converted to 0, comma-separated numbers are handled.
              Example: {"trim_drop": 0, "trim_sent": 0}
    """
    result = duthost.shell("show switch counters all --json")
    stdout = result['stdout'].strip()
    pytest_assert(stdout, "Command returned empty output.")

    json_data = json.loads(stdout)
    pytest_assert(json_data, "Parsed JSON data is empty for switch counters")

    # Convert all counter values, handle 'N/A' and comma-separated numbers
    convert_all_counter_values(json_data)

    logger.info(f"Switch trim counters (JSON): {json_data}")
    return json_data


def get_port_trim_counters_json(duthost, port):
    """
    Get specified port trim counters using JSON format.

    Args:
        duthost: DUT host object
        port (str): port name, e.g. Ethernet96

    Example:
        admin@r-bison-04:~$ show interfaces counters trim Ethernet0 --json
        {
            "Ethernet0": {
                "STATE": "U",
                "TRIM_DRP_PKTS": "N/A",
                "TRIM_PKTS": "0",
                "TRIM_TX_PKTS": "N/A"
            }
        }

    Return:
        {'TRIM_DRP_PKTS': '0', 'TRIM_PKTS': '100', 'TRIM_TX_PKTS': '100'}
    """
    port_data = get_raw_port_trim_counters(duthost, port)

    # Convert all counter values, handle 'N/A' and comma-separated numbers
    convert_all_counter_values(port_data)

    logger.info(f"Trim counters for port {port}: {port_data}")
    return port_data


def get_raw_port_trim_counters(duthost, port):
    result = duthost.shell(f"show interfaces counters trim {port} --json")

    # Extract JSON part from output (skip timestamp line if present)
    stdout = result['stdout'].strip()
    pytest_assert(stdout, "Command returned empty output.")
    lines = stdout.split('\n')

    # If first line starts with "Last cached time", skip it
    if lines and lines[0].startswith('Last cached time'):
        json_str = '\n'.join(lines[1:])
    else:
        json_str = stdout

    json_data = json.loads(json_str)
    port_data = json_data.get(port, {})
    pytest_assert(port_data, f"No data found for port {port} in JSON output")

    # Remove the STATE field from the returned data
    if "STATE" in port_data:
        del port_data["STATE"]
    return port_data


def get_queue_trim_counters_json(duthost, port):
    """
    Get specified port queue level trim counter using JSON format.

    Args:
        duthost: DUT host object
        port (str): port name, e.g. Ethernet96

    Example:
        admin@r-bison-04:~$ show queue counters Ethernet0 --all --json
        {
          "Ethernet0": {
            "UC0": {
              "dropbytes": "N/A",
              "droppacket": "0",
              "totalbytes": "0",
              "totalpacket": "0",
              "trimdroppacket": "N/A",
              "trimpacket": "0",
              "trimsentpacket": "N/A"
            },
            ...
          }
        }

    Returns:
        dict: Queue trim counters with all values converted to integers.
              'N/A' values are converted to 0, comma-separated numbers are handled.
              'time' field is excluded from the returned data.
              Example: {
                  "UC0": {
                      "dropbytes": 0,
                      "droppacket": 0,
                      "totalbytes": 0,
                      "totalpacket": 0,
                      "trimdroppacket": 0,
                      "trimpacket": 0,
                      "trimsentpacket": 0
                  },
                  ...
              }
    """
    result = duthost.shell(f"show queue counters {port} --all --json")
    stdout = result['stdout'].strip()
    pytest_assert(stdout, "Command returned empty output.")

    json_data = json.loads(stdout)
    port_data = json_data.get(port, {})
    pytest_assert(port_data, f"No queue data found for port {port} in JSON output")

    # Remove the time field from the returned data
    if "time" in port_data:
        del port_data["time"]

    # Convert all counter values from string to int for all fields
    for queue_id, queue_data in port_data.items():
        if isinstance(queue_data, dict):
            # Convert all counter values, handle 'N/A' and comma-separated numbers
            convert_all_counter_values(queue_data)

    logger.info(f"Queue trim counters for port {port} (JSON): {port_data}")
    return port_data


def compare_counters(counter1, counter2, keys_to_compare):
    """
    Compare specified keys between two counter dictionaries.

    Args:
        counter1 (dict): First counter dictionary
        counter2 (dict): Second counter dictionary
        keys_to_compare (list): List of keys to compare between the two counters

    Raises:
        AssertionError: If any specified key values don't match between the counters

    Example:
        counter1 = {'TRIM_DRP_PKTS': 167190, 'TRIM_PKTS': 166052, 'TRIM_TX_PKTS': 0}
        counter2 = {'TRIM_DRP_PKTS': 167190, 'TRIM_PKTS': 166052, 'TRIM_TX_PKTS': 5}
        compare_counters(counter1, counter2, ['TRIM_DRP_PKTS', 'TRIM_PKTS'])
    """
    logger.info(f"Comparing counters for keys: {keys_to_compare}")

    for key in keys_to_compare:
        if key not in counter1:
            raise KeyError(f"Key '{key}' not found in counter1")  # noqa: E713
        if key not in counter2:
            raise KeyError(f"Key '{key}' not found in counter2")  # noqa: E713

        value1 = counter1[key]
        value2 = counter2[key]

        logger.debug(f"Comparing {key}: counter1={value1}, counter2={value2}")

        pytest_assert(value1 == value2,
                      f"{key} counter is different between counter1 and counter2\n"
                      f"counter1 {key}: {value1}\n"
                      f"counter2 {key}: {value2}\n")

    logger.info("All specified counters match")


def has_non_zero_trim_counters(duthost, port):
    """
    Checks if port level trim counters are non-zero.

    Args:
        duthost: DUT host object
        port (str): port name, e.g. "Ethernet96"

    Returns:
        True if the counters are non-zero, otherwise False
    """
    port_trim_packets = get_port_trim_counters_json(duthost, port)
    if 'TRIM_PKTS' not in port_trim_packets:
        return False
    return int(port_trim_packets['TRIM_PKTS']) > 0


def verify_queue_and_port_trim_counter_consistency(duthost, port):
    """
    Verify the consistency of the trim counter on the queue and the port level.

    Args:
        duthost: DUT host object
        port (str): port name, e.g. "Ethernet96"

    Raises:
        AssertionError: If the trim counter on the queue is not equal to the trim counter on the port level
    """
    logger.info(f"Verify the consistency of the trim counter on the queue and the port level for port {port}")

    sleep_time = TRIMMING_COUNTER_INTERVAL / 1000 + 1
    logger.info(f"Waiting {sleep_time} seconds for the trim counter to be updated")
    time.sleep(sleep_time)

    # Get the trim counter information on the queue level
    queue_counters = get_queue_trim_counters_json(duthost, port)

    total_queue_trim_packets = sum_queue_counter(queue_counters, 'trimpacket')
    logger.info(f"Total trim packets on all queues for port {port}: {total_queue_trim_packets}")

    # Get the trim counter information on the port level
    port_trim_packets = get_port_trim_counters_json(duthost, port)['TRIM_PKTS']
    logger.info(f"Port {port} port level trim packets: {port_trim_packets}")

    # Verify the consistency
    pytest_assert(total_queue_trim_packets == port_trim_packets and total_queue_trim_packets > 0,
                  f"Total trim packets on all queues for port {port} is not equal to the port level")


def is_queue_level_trim_sent_drop_supported(duthost):
    """
    Check whether queue-level TrimSent and TrimDrop counters are supported on the current platform.
    """
    platform = duthost.facts["platform"].lower()
    for supported_platform in QUEUE_LEVEL_TRIM_SENT_DROP_SUPPORTED_PLATFORMS:
        if supported_platform.lower() in platform:
            return True
    return False


def sum_queue_counter(queue_counters, field):
    return sum(queue_data[field] for queue_data in queue_counters.values())


def read_settled(read, description, key=lambda counters: counters, is_complete=lambda counters: True, timeout=60):
    reads = []

    def settled():
        reads.append(read())
        return len(reads) > 1 and key(reads[-1]) == key(reads[-2]) and is_complete(reads[-1])

    if not wait_until(timeout, TRIMMING_COUNTER_INTERVAL / 1000 + 1, 0, settled):
        pytest_assert(len(reads) > 1, f"Could not read {description}")
        pytest_assert(key(reads[-1]) == key(reads[-2]), f"{description} did not settle within {timeout} seconds")
    return reads[-1]


def sum_settled_port_trims(duthost, ports):
    return sum(read_settled(lambda: [get_port_trim_counters_json(duthost, port)['TRIM_PKTS'] for port in ports],
                            f"Trim counters on {ports}"))


@contextlib.contextmanager
def verify_burst_trimmed(duthost, ports, packet_count, description):
    trims_before = sum_settled_port_trims(duthost, ports)
    yield
    burst_trims = sum_settled_port_trims(duthost, ports) - trims_before
    logger.info(f"{description}: {burst_trims} packets trimmed by the {packet_count} packet burst")
    pytest_assert(burst_trims == packet_count,
                  f"{description}: {burst_trims} packets trimmed by the {packet_count} packet burst "
                  f"into the full egress queue")


def read_egress_trim_counters(duthost, port):
    port_counters = get_raw_port_trim_counters(duthost, port)
    trim_tx_reported = port_counters.get('TRIM_TX_PKTS', 'N/A') != 'N/A'
    convert_all_counter_values(port_counters)
    logger.info(f"Trim counters for port {port}: {port_counters}")
    return {
        'port': port_counters,
        'queues': get_queue_trim_counters_json(duthost, port),
        'trim_tx_reported': trim_tx_reported,
    }


def read_settled_trim_counters(duthost, egress_ports, ingress_ports, is_complete=lambda counters: True):
    def read():
        return {
            'egress': {port: read_egress_trim_counters(duthost, port) for port in egress_ports},
            'ingress': {port: get_port_trim_counters_json(duthost, port) for port in ingress_ports},
        }

    def key(counters):
        egress = {port: (egress_counters['port'],
                         {queue: [queue_data[field] for field in
                                  ('trimpacket', 'trimsentpacket', 'trimdroppacket', 'droppacket')]
                          for queue, queue_data in egress_counters['queues'].items()})
                  for port, egress_counters in counters['egress'].items()}
        return egress, counters['ingress']

    return read_settled(read, f"Trim counters on {egress_ports + ingress_ports}", key=key, is_complete=is_complete)


def verify_queue_trim_counter_deltas(duthost, port, queues_before, queues_after, port_trim_sent, trim_queue,
                                     block_queue):
    """
    Cross-check a port's queue-scope trim counter deltas against its port-scope TRIM_TX_PKTS delta:
      block queue trimpacket == sum(queue trimpacket)   (the congested queue is the one that trimmed)
    Where queue-level TrimSent/TrimDrop are supported (is_queue_level_trim_sent_drop_supported):
      sum(queue trimsentpacket) == port TRIM_TX_PKTS   (the port's trims are the queues' trims; if reported)
      trim queue totalpacket >= sum(queue trimsentpacket)   (the trims left on the trim queue)
      sum(queue trimpacket) == trimsentpacket + trimdroppacket   (every trim is sent or dropped)
    Where PacketTrimmingConfig.counts_trims_as_queue_drops:
      block queue droppacket >= block queue trimpacket   (each trimmed original counts as a queue drop)
    Where PacketTrimmingConfig.counts_only_trims_as_queue_drops:
      block queue droppacket == block queue trimpacket   (and every drop on the congested queue is a trim)

    Args:
        duthost: DUT host object
        port (str): port name, e.g. "Ethernet96"
        queues_before (dict): the port's {queue: counters} before the traffic
        queues_after (dict): the port's {queue: counters} after the traffic
        port_trim_sent (int): the port's TRIM_TX_PKTS delta over the same window, None if not reported
        trim_queue (int): the configured trimming queue index
        block_queue (int): the queue held by the blocking scheduler
    """
    trim_queue_key = f"UC{trim_queue}"
    block_queue_key = f"UC{block_queue}"

    def total(field):
        return sum_queue_counter(queues_after, field) - sum_queue_counter(queues_before, field)

    def queue_delta(queue, field):
        return queues_after[queue][field] - queues_before[queue][field]

    queue_trim = total('trimpacket')
    queue_trim_sent = total('trimsentpacket')
    queue_trim_drop = total('trimdroppacket')
    trim_queue_tx = queue_delta(trim_queue_key, 'totalpacket')
    logger.info(f"{port} queue scope: trim={queue_trim} trim_sent={queue_trim_sent} trim_drop={queue_trim_drop}, "
                f"{trim_queue_key} tx={trim_queue_tx}, port trim_sent={port_trim_sent}")
    block_queue_trim = queue_delta(block_queue_key, 'trimpacket')
    block_queue_drop = queue_delta(block_queue_key, 'droppacket')
    logger.info(f"{port} {block_queue_key}: drop={block_queue_drop} trim={block_queue_trim}")

    pytest_assert(block_queue_trim == queue_trim,
                  f"{port}: {block_queue_key} trimmed {block_queue_trim} packets but the port's queues "
                  f"trimmed {queue_trim}; the congested queue must account for every trim")

    if is_queue_level_trim_sent_drop_supported(duthost):
        if port_trim_sent is not None:
            pytest_assert(queue_trim_sent == port_trim_sent,
                          f"{port}: queue trim sent {queue_trim_sent} != port trim sent {port_trim_sent}")
        pytest_assert(trim_queue_tx >= queue_trim_sent,
                      f"{port}: {trim_queue_key} transmitted {trim_queue_tx} packets, fewer than the "
                      f"{queue_trim_sent} trimmed packets sent")
        pytest_assert(queue_trim == queue_trim_sent + queue_trim_drop,
                      f"{port}: queue trimmed {queue_trim} != trim sent {queue_trim_sent} plus "
                      f"trim dropped {queue_trim_drop}")
    else:
        logger.info(f"{port}: queue-level TrimSent/TrimDrop not supported, skipping their cross-check")

    if PacketTrimmingConfig.counts_trims_as_queue_drops(duthost):
        pytest_assert(block_queue_drop >= block_queue_trim,
                      f"{port}: {block_queue_key} dropped {block_queue_drop} packets but trimmed "
                      f"{block_queue_trim}; every trimmed original must count as a queue drop")
    if PacketTrimmingConfig.counts_only_trims_as_queue_drops(duthost):
        pytest_assert(block_queue_drop == block_queue_trim,
                      f"{port}: {block_queue_key} dropped {block_queue_drop} packets but trimmed "
                      f"{block_queue_trim}; on a trim-enabled queue every drop must be a trim")


def verify_trim_counter_deltas(duthost, before, egress_ports, ingress_ports, packets_sent, block_queue):
    """
    Assert the port trim counter identities over `packets_sent` packets sent into the blocked queue
    since the `before` snapshot (read_settled_trim_counters):
      0 < sum(TRIM_PKTS over egress ports) <= packets_sent  (trimmed, and nothing counted twice)
      TRIM_PKTS == TRIM_TX_PKTS + TRIM_DRP_PKTS, where TRIM_TX_PKTS is reported (every trim is sent or dropped)
      ingress port TRIM_PKTS == 0                           (trimming is egress-only)

    Each egress port is also cross-checked against its queue-scope counters (verify_queue_trim_counter_deltas).
    """
    def delta(counters, port, field):
        return counters['egress'][port]['port'][field] - before['egress'][port]['port'][field]

    def trim_tx_reported(port):
        return before['egress'][port]['trim_tx_reported']

    def all_trims_sent_or_dropped(counters):
        return all(delta(counters, port, 'TRIM_PKTS') ==
                   delta(counters, port, 'TRIM_TX_PKTS') + delta(counters, port, 'TRIM_DRP_PKTS')
                   for port in egress_ports if trim_tx_reported(port))

    after = read_settled_trim_counters(duthost, egress_ports, ingress_ports, is_complete=all_trims_sent_or_dropped)
    trim_queue = PacketTrimmingConfig.get_trim_queue(duthost)
    total_trimmed = 0
    for port in egress_ports:
        trimmed = delta(after, port, 'TRIM_PKTS')
        trim_sent = delta(after, port, 'TRIM_TX_PKTS') if trim_tx_reported(port) else None
        trim_drop = delta(after, port, 'TRIM_DRP_PKTS')
        logger.info(f"{port}: trimmed={trimmed} trim_sent={trim_sent} trim_drop={trim_drop}; sent={packets_sent}")
        total_trimmed += trimmed
        if trim_sent is not None:
            pytest_assert(trimmed == trim_sent + trim_drop,
                          f"{port}: trimmed {trimmed} != trim sent {trim_sent} plus trim dropped {trim_drop}")
        else:
            logger.info(f"{port}: TRIM_TX_PKTS not reported, skipping the trimmed == sent + dropped check")
        verify_queue_trim_counter_deltas(duthost, port, before['egress'][port]['queues'],
                                         after['egress'][port]['queues'], trim_sent, trim_queue, block_queue)

    logger.info(f"Trimmed {total_trimmed} of {packets_sent} packets sent on {egress_ports}")
    pytest_assert(total_trimmed > 0, f"No packets trimmed on {egress_ports} during the burst")
    pytest_assert(total_trimmed <= packets_sent,
                  f"Trimmed {total_trimmed} packets on {egress_ports} but only {packets_sent} were sent")

    for port in ingress_ports:
        ingress_trimmed = after['ingress'][port]['TRIM_PKTS'] - before['ingress'][port]['TRIM_PKTS']
        pytest_assert(ingress_trimmed == 0,
                      f"Ingress port {port} trimmed {ingress_trimmed} packets; trimming is egress-only")


def verify_queue_and_port_trim_sent_counter_consistency(duthost, port, port_trim_sent_packets=None, supported=None):
    """
    Verify the consistency of the trim sent counter on the queue and the port level.

    Compares the sum of queue-level TrimSent against the port-level TrimSent, and asserts
    both are equal and greater than zero. Silently returns on platforms that do not support
    queue-level trim counters.

    Args:
        duthost: DUT host object
        port (str): port name, e.g. "Ethernet96"
        port_trim_sent_packets (int): Optional pre-fetched port-level TRIM_TX_PKTS value. If not
            provided, the function fetches it itself. Pass it when the caller already has it to
            avoid an extra "show interfaces counters trim" call.
        supported (bool): Optional pre-computed platform-support flag (e.g. the
            queue_level_trim_supported fixture value). If not provided, the function computes it
            itself; pass it to avoid repeating the platform lookup on every per-port call.

    Raises:
        AssertionError: If the queue-level sum does not equal the port-level value, or either is zero.
    """
    if supported is None:
        supported = is_queue_level_trim_sent_drop_supported(duthost)
    if not supported:
        logger.info(f"Skipping queue-level TrimSent consistency check on port {port} - platform not supported")
        return

    logger.info(f"Verify the consistency of the trim sent counter on the queue and the port level for port {port}")

    sleep_time = TRIMMING_COUNTER_INTERVAL / 1000 + 1
    logger.info(f"Waiting {sleep_time} seconds for the trim sent counter to be updated")
    time.sleep(sleep_time)

    # The counter DB can lag behind the data plane; retry a few times if the queue-level counters
    # are still all zero to avoid a false negative caused purely by counter polling delay.
    max_retries = 5
    total_queue_trim_sent_packets = 0
    for attempt in range(1, max_retries + 1):
        queue_counters = get_queue_trim_counters_json(duthost, port)
        total_queue_trim_sent_packets = sum_queue_counter(queue_counters, 'trimsentpacket')
        if total_queue_trim_sent_packets > 0:
            break
        logger.info(f"Queue trim sent counters still zero on port {port}, "
                    f"retry {attempt}/{max_retries} after waiting {sleep_time} seconds")
        time.sleep(sleep_time)
    logger.info(f"Total trim sent packets on all queues for port {port}: {total_queue_trim_sent_packets}")

    if port_trim_sent_packets is None:
        port_trim_sent_packets = get_port_trim_counters_json(duthost, port)['TRIM_TX_PKTS']
    logger.info(f"Port {port} port level trim sent packets: {port_trim_sent_packets}")

    pytest_assert(total_queue_trim_sent_packets == port_trim_sent_packets and total_queue_trim_sent_packets > 0,
                  f"Total trim sent packets on all queues for port {port} is not equal to the port level")


def verify_queue_and_port_trim_drop_counter_consistency(duthost, port, port_trim_drop_packets=None, supported=None):
    """
    Verify the consistency of the trim drop counter on the queue and the port level.

    Compares the sum of queue-level TrimDrop against the port-level TrimDrop, and asserts
    both are equal and greater than zero. Silently returns on platforms that do not support
    queue-level trim counters.

    Args:
        duthost: DUT host object
        port (str): port name, e.g. "Ethernet96"
        port_trim_drop_packets (int): Optional pre-fetched port-level TRIM_DRP_PKTS value. If not
            provided, the function fetches it itself.
        supported (bool): Optional pre-computed platform-support flag (e.g. the
            queue_level_trim_supported fixture value). If not provided, the function computes it
            itself; pass it to avoid repeating the platform lookup on every per-port call.

    Raises:
        AssertionError: If the queue-level sum does not equal the port-level value, or either is zero.
    """
    if supported is None:
        supported = is_queue_level_trim_sent_drop_supported(duthost)
    if not supported:
        logger.info(f"Skipping queue-level TrimDrop consistency check on port {port} - platform not supported")
        return

    logger.info(f"Verify the consistency of the trim drop counter on the queue and the port level for port {port}")

    sleep_time = TRIMMING_COUNTER_INTERVAL / 1000 + 1
    logger.info(f"Waiting {sleep_time} seconds for the trim drop counter to be updated")
    time.sleep(sleep_time)

    # The counter DB can lag behind the data plane; retry a few times if the queue-level counters
    # are still all zero to avoid a false negative caused purely by counter polling delay.
    max_retries = 5
    total_queue_trim_drop_packets = 0
    for attempt in range(1, max_retries + 1):
        queue_counters = get_queue_trim_counters_json(duthost, port)
        total_queue_trim_drop_packets = sum_queue_counter(queue_counters, 'trimdroppacket')
        if total_queue_trim_drop_packets > 0:
            break
        logger.info(f"Queue trim drop counters still zero on port {port}, "
                    f"retry {attempt}/{max_retries} after waiting {sleep_time} seconds")
        time.sleep(sleep_time)
    logger.info(f"Total trim drop packets on all queues for port {port}: {total_queue_trim_drop_packets}")

    if port_trim_drop_packets is None:
        port_trim_drop_packets = get_port_trim_counters_json(duthost, port)['TRIM_DRP_PKTS']
    logger.info(f"Port {port} port level trim drop packets: {port_trim_drop_packets}")

    pytest_assert(total_queue_trim_drop_packets == port_trim_drop_packets and total_queue_trim_drop_packets > 0,
                  f"Total trim drop packets on all queues for port {port} is not equal to the port level")


def configure_port_mirror_session(duthost):
    """
    Configure an ERSPAN mirror session on the DUT.
    """
    logger.info("Configuring ERSPAN mirror session")

    cmd = (f"sudo config mirror_session erspan add {MIRROR_SESSION_NAME} {MIRROR_SESSION_SRC_IP} "
           f"{MIRROR_SESSION_DST_IP} {MIRROR_SESSION_DSCP} {MIRROR_SESSION_TTL} {MIRROR_SESSION_GRE} "
           f"{MIRROR_SESSION_QUEUE}")
    duthost.shell(cmd)
    logger.info(f"Successfully configured mirror session: {MIRROR_SESSION_NAME}")

    # Verify mirror session is created
    result = duthost.shell("show mirror_session")
    pytest_assert(MIRROR_SESSION_NAME in result['stdout'],
                  f"Mirror session {MIRROR_SESSION_NAME} was not created successfully")


def remove_port_mirror_session(duthost):
    """
    Remove the ERSPAN mirror session from the DUT.
    """
    logger.info(f"Removing mirror session: {MIRROR_SESSION_NAME}")

    cmd = f"sudo config mirror_session remove {MIRROR_SESSION_NAME}"
    duthost.shell(cmd)
    logger.info(f"Successfully removed mirror session: {MIRROR_SESSION_NAME}")

    # Verify mirror session is removed
    result = duthost.shell("show mirror_session")
    pytest_assert(MIRROR_SESSION_NAME not in result['stdout'],
                  f"Mirror session {MIRROR_SESSION_NAME} was not removed successfully")
