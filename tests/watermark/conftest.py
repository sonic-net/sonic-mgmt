import pytest
import logging
import time
import ptf.testutils as testutils
import ast
import random

from abc import ABC, abstractmethod

# Renaming "pytest_assert" to avoid the "unknown hook 'pytest_assert'" error.
from tests.common.helpers.assertions import pytest_assert as py_assert
from tests.common.gu_utils import create_checkpoint, delete_checkpoint, rollback_or_reload
from tests.common.utilities import wait_until


logger = logging.getLogger(__name__)

ASIC_DB_SYNC_TIME = 10
WATERMARK_CLEAR_WAIT_TIME = 5  # Clearing watermarks is relatively fast
WATERMARK_UPDATE_WAIT_TIME = 120  # Updating watermarks can take much longer
# The COUNTERS_DB tables that `sonic-clear queue watermark` and `sonic-clear queue persistent-watermark` set to 0.
STORED_QUEUE_WATERMARK_TABLES = {"watermark": "USER_WATERMARKS", "persistent-watermark": "PERSISTENT_WATERMARKS"}
# Lines "<port> <value>": the stored value of unicast queue ARGV[1] on every port in table ARGV[2], read in one call
# (the key and field that `show queue watermark|persistent-watermark unicast` shows in column UC<ARGV[1]>).
STORED_QUEUE_WATERMARKS_LUA = (
    "local r = {} local m = redis.call('HGETALL', 'COUNTERS_QUEUE_NAME_MAP') for i = 1, #m, 2 do "
    "local p, q = string.match(m[i], '^(.+):(%d+)') local o = m[i + 1] if q == ARGV[1] and "
    "redis.call('HGET', 'COUNTERS_QUEUE_TYPE_MAP', o) == 'SAI_QUEUE_TYPE_UNICAST' and "
    "redis.call('HGET', 'COUNTERS_QUEUE_INDEX_MAP', o) == ARGV[1] then table.insert(r, p .. ' ' .. "
    "(redis.call('HGET', ARGV[2] .. ':' .. o, 'SAI_QUEUE_STAT_SHARED_WATERMARK_BYTES') or '')) end end return r")

# ASIC DB key patterns
SCHEDULER_PATTERN = "ASIC_STATE:SAI_OBJECT_TYPE_SCHEDULER:oid:*"

PACKET_COUNT = 1000
PACKET_SIZE = 128  # total size of each packet in bytes
BLOCKING_SCHEDULER = "SCHEDULER_BLOCK_DATA_PLANE"
# Number of containers (queues/PGs) to randomly select and test for each traffic_type/watermark_type combination.
NUM_CONTAINERS_TO_TEST = 3

# Traffic types the watermark tests are parametrized over.
TRAFFIC_TYPES = ["lossy", "lossless"]

sonic_db_cli = "sonic-db-cli"
namespace = ""


@pytest.fixture(scope="module", autouse=True)
def checkpoint(duthost):
    create_checkpoint(duthost)
    yield
    try:
        rollback_or_reload(duthost)
    finally:
        delete_checkpoint(duthost)


@pytest.fixture(scope="module", autouse=True)
def set_namespace(duthost, enum_frontend_asic_index):
    global namespace
    if duthost.is_multi_asic:
        namespace = duthost.get_namespace_from_asic_id(enum_frontend_asic_index)
    else:
        namespace = ""


def get_namespace_option():
    global namespace
    if namespace:
        return f"-n {namespace}"
    else:
        return ""


@pytest.fixture(scope="module", autouse=True)
def set_sonic_db_cli(set_namespace):
    global sonic_db_cli
    sonic_db_cli = f"sonic-db-cli {get_namespace_option()}"


@pytest.fixture(scope="module")
def minigraph_facts(duthost, tbinfo):
    return duthost.get_extended_minigraph_facts(tbinfo)


@pytest.fixture(scope="module")
def config_facts(duthost):
    return duthost.get_running_config_facts()


def count_keys(duthost, db, pattern):
    result = duthost.shell(f"{sonic_db_cli} {db} KEYS '{pattern}'")["stdout"].strip()
    if not result:
        return 0
    return len(result.splitlines())


@pytest.fixture(scope="module")
def create_blocking_scheduler(duthost):
    old_scheduler_count = count_keys(duthost, "ASIC_DB", SCHEDULER_PATTERN)
    logger.info(f"Creating the blocking scheduler '{BLOCKING_SCHEDULER}' on the DUT.")
    cmd = f"{sonic_db_cli} CONFIG_DB HSET 'SCHEDULER|{BLOCKING_SCHEDULER}' 'type' 'DWRR' 'weight' '15'" + \
        " 'pir' '1' 'cir' '1'"
    if duthost.facts["asic_type"] == "broadcom":
        cmd += " 'meter_type' 'packets'"
    duthost.shell(cmd)
    py_assert(
        wait_until(ASIC_DB_SYNC_TIME, 2, 0,
                   lambda: count_keys(duthost, "ASIC_DB", SCHEDULER_PATTERN) == old_scheduler_count + 1),
        f"Scheduler {BLOCKING_SCHEDULER} was not added to ASIC DB."
    )


def select_egress_interface_ipv4(duthost, portchannel_info):
    ip_interfaces = duthost.show_ip_interface()["ansible_facts"]["ip_interfaces"]
    for intf, info in ip_interfaces.items():
        if (intf.startswith("Ethernet") or intf.startswith("PortChannel")) and info["oper_state"].lower() == "up":
            neigh_ip = info.get("peer_ipv4", "")
            if not neigh_ip or neigh_ip.lower() == "n/a":
                continue

            if intf.startswith("PortChannel"):
                members = portchannel_info[intf]["members"]
            else:
                members = [intf]
            logger.info(f"Selected egress packet's dest IPv4 '{neigh_ip}' and egress interface '{intf}'.")
            return (neigh_ip, members)
    pytest.skip("No suitable egress interface found on the DUT.")


def select_egress_interface_ipv6(duthost, portchannel_info):
    ip_interfaces = duthost.show_ipv6_interfaces()
    for intf, info in ip_interfaces.items():
        if (intf.startswith("Ethernet") or intf.startswith("PortChannel")) and info["oper"].lower() == "up":
            neigh_ip = info.get("neighbor ip", "")
            if not neigh_ip or neigh_ip.lower() == "n/a":
                continue

            if intf.startswith("PortChannel"):
                members = portchannel_info[intf]["members"]
            else:
                members = [intf]
            logger.info(f"Selected egress packet's dest IPv6 '{neigh_ip}' and egress interface '{intf}'.")
            return (neigh_ip, members)
    pytest.skip("No suitable egress interface found on the DUT.")


def select_egress_interface(duthost, minigraph_facts, ipv4=True):
    """
    Find an Ethernet or a PortChannel interface that is oper UP and has a neighbor IP.
    Traffic sent to DUT will go out from this interface.
    """
    portchannel_info = minigraph_facts["minigraph_portchannels"]
    if ipv4:
        return select_egress_interface_ipv4(duthost, portchannel_info)
    else:
        return select_egress_interface_ipv6(duthost, portchannel_info)


def select_ingress_port(duthost, exclude_ports=[]):
    """
        Returns the name of an oper UP Ethernet interface that is not in the exclude_ports list.
        PTF will send traffic to this interface.
    """
    interfaces_status = duthost.show_interface(command="status")["ansible_facts"]["int_status"]
    for intf, info in interfaces_status.items():
        if info["oper_state"].lower() == "up" and intf.startswith("Ethernet") and intf not in exclude_ports:
            logger.info(f"Selected '{intf}' as ingress port.")
            return intf
    pytest.skip("No suitable ingress port found on the DUT.")


def get_dest_mac(duthost, tbinfo, minigraph_facts, ingress_port, router_mac):
    """
    Returns the destination MAC the ingress packet must have to be L3-routed (and therefore
    forwarded to the egress queue) when it ingresses on 'ingress_port'.

    On t1 the server/downlink ports are routed (L3) interfaces, so the global router MAC
    is the termination MAC. On t0/dualtor the server ports are VLAN member ports; routing
    for that subnet is done by the VLAN SVI, whose MAC may differ from the router MAC
    (on dualtor it is the shared gateway MAC). Using the router MAC on such a port leaves
    the frame at L2 and it gets flooded in the VLAN instead of being routed to the egress port.
    """
    if tbinfo["topo"]["type"] == "t0":
        for vlan_name, vlan_info in minigraph_facts.get("minigraph_vlans", {}).items():
            if ingress_port in vlan_info.get("members", []):
                return duthost.get_dut_iface_mac(vlan_name)
    return router_mac


def find_qos_mapping_table_name(duthost, ports, qos_mapping):
    qos_table_name = ""
    for port in ports:
        table = duthost.shell(f"{sonic_db_cli} CONFIG_DB HGET 'PORT_QOS_MAP|{port}' '{qos_mapping}'")["stdout"].strip()
        if not table:
            continue
        if qos_table_name and qos_table_name != table:
            pytest.fail(f"{qos_mapping} is not the same for all ports in {ports}.")
        qos_table_name = table
    if not qos_table_name:
        # Check the global table
        table = duthost.shell(f"{sonic_db_cli} CONFIG_DB HGET 'PORT_QOS_MAP|global' '{qos_mapping}'")["stdout"].strip()
        if not table:
            pytest.fail(f"{qos_mapping} is not defined for any port in {ports} or globally.")
        qos_table_name = table
    return qos_table_name


def collect_dut_all_prio(duthost, config_facts, ports):
    dscp_to_tc_map_lists = config_facts.get("DSCP_TO_TC_MAP")
    if not dscp_to_tc_map_lists:
        return []

    profile = find_qos_mapping_table_name(duthost, ports, "dscp_to_tc_map")
    dscp_to_tc_map = dscp_to_tc_map_lists[profile]

    tc = [int(p) for p in list(dscp_to_tc_map.values())]
    return list(set(tc))


def collect_dut_lossless_prio(config_facts, ports):
    port_qos_map = config_facts.get("PORT_QOS_MAP")
    if not port_qos_map:
        return []

    # lossless_prios will be set to the union of all PFC-enabled priorities across the ports
    lossless_prios = set()
    for port in ports:
        pfc_enable_str = port_qos_map.get(port, {}).get("pfc_enable")
        if pfc_enable_str:
            pfc_enable = pfc_enable_str.split(',')
            lossless_prios.update(int(x) for x in pfc_enable)
    return list(lossless_prios)


def collect_dut_lossy_prio(duthost, config_facts, ports):
    lossless_prio = collect_dut_lossless_prio(config_facts, ports)
    all_prio = collect_dut_all_prio(duthost, config_facts, ports)
    return list(set(all_prio) - set(lossless_prio))


def get_tc_to_container_mapping(duthost, ports, tc_map_name, tc_map_table):
    """
    Get the full mapping from traffic class (TC) to container (queue or priority group).

    Args:
        duthost: The DUT host object.
        ports: Ports whose PORT_QOS_MAP is used to locate the TC-to-container map table.
        tc_map_name: The PORT_QOS_MAP field name of the TC-to-container map (e.g., "tc_to_queue_map").
        tc_map_table: The CONFIG_DB table name of the TC-to-container map (e.g., "TC_TO_QUEUE_MAP").

    Returns:
        A dictionary mapping each TC to its corresponding container.
    """
    tc_to_container_table = find_qos_mapping_table_name(duthost, ports, tc_map_name)
    tc_to_container_str = \
        duthost.shell(f"{sonic_db_cli} CONFIG_DB HGETALL '{tc_map_table}|{tc_to_container_table}'")["stdout"].strip()
    tc_to_container = ast.literal_eval(tc_to_container_str)
    tc_to_container = {int(tc): int(cont) for tc, cont in tc_to_container.items()}
    logger.info(f"TC to container mapping: {tc_to_container}.")
    return tc_to_container


def get_container_to_dscp_mapping(duthost, ingress_port, container_ports, tc_list, tc_map_name, tc_map_table):
    """
    Get the mapping from container (queue or priority group) to DSCP values for the specified traffic classes (TCs).

    Args:
        duthost: The DUT host object.
        ingress_port: The ingress port.
        container_ports: Ports whose PORT_QOS_MAP is used to locate the TC-to-container map table.
        tc_list: List of traffic classes to retrieve the mapping for.
        tc_map_name: The PORT_QOS_MAP field name of the TC-to-container map (e.g., "tc_to_queue_map").
        tc_map_table: The CONFIG_DB table name of the TC-to-container map (e.g., "TC_TO_QUEUE_MAP").

    Returns:
        A dictionary mapping each container to a list of DSCP values that map to that container.
    """
    tc_to_container = get_tc_to_container_mapping(duthost, container_ports, tc_map_name, tc_map_table)
    dscp_to_tc_table = find_qos_mapping_table_name(duthost, [ingress_port], "dscp_to_tc_map")
    dscp_to_tc_map_str = \
        duthost.shell(f"{sonic_db_cli} CONFIG_DB HGETALL 'DSCP_TO_TC_MAP|{dscp_to_tc_table}'")["stdout"].strip()
    dscp_to_tc_map = ast.literal_eval(dscp_to_tc_map_str)
    dscp_to_tc_map = {int(dscp): int(tc) for dscp, tc in dscp_to_tc_map.items() if int(tc) in tc_list}
    container_to_dscp = {}  # Each container will be mapped to a list of DSCP values
    for dscp, tc in dscp_to_tc_map.items():
        container = tc_to_container.get(tc)
        if container is None:
            logger.warning(f"Traffic class {tc} is not mapped to any PG/queue.")
            continue
        container_to_dscp[container] = container_to_dscp.get(container, [])
        container_to_dscp[container].append(dscp)
    return container_to_dscp


def select_random_containers(duthost, ingress_port, container_ports, tc_list, tc_map_name, tc_map_table):
    """
    Returns a dictionary mapping each randomly-selected container (queue or priority group) to a DSCP value
    associated with that container.
    """
    if not tc_list:
        return {}

    container_to_dscp = get_container_to_dscp_mapping(duthost, ingress_port, container_ports, tc_list,
                                                      tc_map_name, tc_map_table)
    containers = list(container_to_dscp.keys())
    if not containers:
        return {}
    selected_containers = random.sample(containers, min(NUM_CONTAINERS_TO_TEST, len(containers)))

    return {container: random.choice(container_to_dscp[container]) for container in selected_containers}


def _find_range_queue_scheduler(duthost, queue_key, queue):
    """
    Returns the scheduler from a range-keyed or comma-joined port-list CONFIG_DB QUEUE entry
    covering ``queue``, supporting per-port range keys (e.g. 'QUEUE|Ethernet0|3-4'),
    comma-joined port-list range keys (e.g. 'QUEUE|Ethernet0,Ethernet1,...|3-4'), and
    singleton comma-joined port-list keys (e.g. 'QUEUE|Ethernet0,Ethernet4|7'), or an empty
    string if none exists.
    """
    key_prefix = queue_key.rsplit("|", 1)[0]
    base_prefix, target_port = key_prefix.rsplit("|", 1)
    keys = duthost.shell(
        f"{sonic_db_cli} CONFIG_DB KEYS '{base_prefix}|*|*'"
    )["stdout"].splitlines()
    queue_id = int(queue)
    for raw_key in keys:
        key = raw_key.strip()
        if not key or key == queue_key:
            continue
        cand_prefix, queue_spec = key.rsplit("|", 1)
        if "|" not in cand_prefix:
            continue
        cand_base, cand_ports = cand_prefix.rsplit("|", 1)
        if cand_base != base_prefix:
            continue
        if cand_prefix != key_prefix and target_port not in cand_ports.split(","):
            continue
        if queue_spec.isdigit():
            matches_queue = (int(queue_spec) == queue_id)
        else:
            parts = queue_spec.split("-")
            matches_queue = (
                len(parts) == 2
                and parts[0].isdigit()
                and parts[1].isdigit()
                and int(parts[0]) <= queue_id <= int(parts[1])
            )
        if matches_queue:
            sched = duthost.shell(
                f"{sonic_db_cli} CONFIG_DB HGET '{key}' 'scheduler'"
            )["stdout"].strip()
            if sched:
                return sched
    return ""


def apply_blocking_scheduler(duthost, egress_ports, queues):
    """
    For each egress port, sets the scheduler of each specified queue to the blocking scheduler
    and returns a mapping of CONFIG_DB queue key -> original scheduler name (or empty string if
    unset). Falls back to range-keyed or comma-joined port-list QUEUE entries (e.g.
    'QUEUE|<port>|3-4', 'QUEUE|<port1>,<port2>,...|3-4', or 'QUEUE|<port1>,<port2>|7') when
    an exact single-queue entry has no scheduler so restoration does not HDEL a queue back to NULL.
    Rolls back any queues already modified if a subsequent operation fails.
    """
    orig_schedulers = {}
    try:
        for port in egress_ports:
            for queue in queues:
                queue_key = f"QUEUE|{port}|{queue}"
                orig = duthost.shell(
                    f"{sonic_db_cli} CONFIG_DB HGET '{queue_key}' 'scheduler'"
                )["stdout"].strip()
                if not orig:
                    orig = _find_range_queue_scheduler(duthost, queue_key, queue)
                logger.info(f"Setting the scheduler of {queue_key} to '{BLOCKING_SCHEDULER}'...")
                orig_schedulers[queue_key] = orig
                duthost.shell(
                    f"{sonic_db_cli} CONFIG_DB HSET '{queue_key}' 'scheduler' '{BLOCKING_SCHEDULER}'"
                )
    except Exception:
        if orig_schedulers:
            try:
                restore_schedulers(duthost, orig_schedulers)
            except Exception:
                logger.exception("Failed to roll back blocking schedulers after apply failure")
        raise
    logger.info(f"Waiting {ASIC_DB_SYNC_TIME} seconds for the configuration to take effect...")
    time.sleep(ASIC_DB_SYNC_TIME)  # Wait for the configuration to take effect
    return orig_schedulers


def restore_schedulers(duthost, orig_schedulers):
    """
    Restores each queue's original scheduler so buffered packets drain and control-plane
    traffic (e.g. LACP/BGP on UC7) is not starved across subsequent watermark test cases.
    Continues restoring remaining queues if one command fails, then raises after the loop.
    """
    errors = []
    for queue_key, orig in orig_schedulers.items():
        try:
            if orig:
                logger.info(f"Restoring the scheduler of {queue_key} to '{orig}'...")
                duthost.shell(f"{sonic_db_cli} CONFIG_DB HSET '{queue_key}' 'scheduler' '{orig}'")
            else:
                logger.info(f"Removing blocking scheduler from {queue_key}...")
                duthost.shell(f"{sonic_db_cli} CONFIG_DB HDEL '{queue_key}' 'scheduler'")
        except Exception as e:
            logger.error(f"Failed to restore scheduler for {queue_key}: {e}")
            errors.append((queue_key, e))
    logger.info(f"Waiting {ASIC_DB_SYNC_TIME} seconds for scheduler restoration to take effect...")
    time.sleep(ASIC_DB_SYNC_TIME)
    if errors:
        raise RuntimeError(
            "Failed to restore schedulers for: " + ", ".join(f"{k} ({e})" for k, e in errors)
        ) from errors[0][1]


def get_egress_queues_for_pgs(duthost, ingress_port, egress_ports, pgs):
    """
    Returns the sorted list of egress queues that carry traffic for the given priority groups (PGs).

    Blocking these queues creates congestion in the shared buffers of those PGs on the ingress port. Each PG
    is mapped back to the traffic classes that use it (via the ingress port's TC-to-PG map), and each such
    traffic class is mapped to its egress queue (via the egress ports' TC-to-queue map).
    """
    tc_to_pg = get_tc_to_container_mapping(duthost, [ingress_port], "tc_to_pg_map", "TC_TO_PRIORITY_GROUP_MAP")
    tc_to_queue = get_tc_to_container_mapping(duthost, egress_ports, "tc_to_queue_map", "TC_TO_QUEUE_MAP")
    queues = set()
    for tc, pg in tc_to_pg.items():
        if pg in pgs and tc in tc_to_queue:
            queues.add(tc_to_queue[tc])
    logger.info(f"Egress queues associated with PGs {pgs}: {queues}.")
    return list(queues)


def get_congestion_packet(dest_mac, ip_version, dest_ip, dscp, pkt_len):
    if ip_version == "ipv4":
        pkt = testutils.simple_udp_packet(
            eth_dst=dest_mac,
            ip_dst=dest_ip,
            ip_dscp=dscp,
            pktlen=pkt_len
        )
    else:
        pkt = testutils.simple_udpv6_packet(
            eth_dst=dest_mac,
            ipv6_dst=dest_ip,
            ipv6_dscp=dscp,
            pktlen=pkt_len
        )
    return pkt


def create_congestion(ptfadapter, dest_mac, ip_version, neigh_ip, dscp, ingress_port_index):
    pkt = get_congestion_packet(dest_mac, ip_version, neigh_ip, dscp, pkt_len=PACKET_SIZE)
    logger.info(f"Congestion packet: {pkt}")
    logger.info(f"Sending {PACKET_COUNT} packets of size {PACKET_SIZE} to ingress port {ingress_port_index}...")
    testutils.send(ptfadapter, ingress_port_index, pkt, count=PACKET_COUNT)


def get_watermarks(duthost, watermark_type, container, subtype):
    """
    Get watermarks for all ports and containers (queues or priority groups).
    """
    watermarks_list_str = \
        duthost.shell(f"show {container} {watermark_type} {subtype} {get_namespace_option()} --json")["stdout"].strip()
    watermarks_list = ast.literal_eval(watermarks_list_str)
    # watermarks_list is a list of dictionaries, each representing the watermarks for a single port. Example
    # (for unicast queues; for shared priority groups the "UC<n>" keys are "PG<n>" instead):
    # [
    #   {
    #       "Port": "Ethernet0",
    #       "UC0": "0",
    #       "UC1": "0",
    #       ...
    #       "UC7": "0"
    #   },
    #   {
    #       "Port": "Ethernet4",
    #       "UC0": "0",
    #       "UC1": "0",
    #       ...
    #       "UC7": "0"
    #   }
    # ]
    watermarks = {}
    for port_watermarks in watermarks_list:
        port = port_watermarks.pop("Port")
        watermarks[port] = port_watermarks
    return watermarks


def check_watermarks(duthost, ports, container_id, watermark_type, container, subtype, column_prefix,
                     expected_value, reads=None):
    if reads is not None:
        reads.append(None)  # replaced by the watermarks read; stays None if the read fails
    watermarks = get_watermarks(duthost, watermark_type, container, subtype)
    if reads is not None:
        reads[-1] = watermarks
    watermark_str = "user-watermark" if watermark_type == "watermark" else watermark_type
    count = 0
    for port in ports:
        watermark_val_str = watermarks[port].get(f"{column_prefix}{container_id}", "N/A").replace(",", "")
        logger.info(f"{watermark_str} for {port}|{column_prefix}{container_id} is {watermark_val_str}.")
        py_assert(watermark_val_str.isdigit(),
                  f"Could not get the {watermark_str} for {port}|{column_prefix}{container_id}.")
        count += int(watermark_val_str)
    logger.info(f"Sum of {watermark_str}s for {column_prefix}{container_id} across ports "
                f"{ports} is {count}.")
    logger.info(f"Expected sum is {expected_value}.")
    if expected_value == 0:
        return count == 0
    else:
        return count >= expected_value


def clear_and_check_queue_watermarks(duthost, ports, queue_id, watermark_type, subtype, column_prefix,
                                     burst_threshold):
    """
    The clear check of a queue on cisco-8000 (see clear_watermarks()). It clears and checks a second time only when
    every read of the check shows what a watermark poll writes back.

    `sonic-clear` only publishes a request; orchagent then sets the stored user or persistent watermark to 0. The
    watermark counters are polled read-and-clear (every 60 s by default), and each poll writes the larger of the
    stored value and what the queue held since the previous poll. On cisco-8000 any packet that a queue transmitted
    since the previous poll reads as at least the lowest quantized level (see QSharedWatermarkQuantizedTest in
    tests/saitests/py3/sai_qos_tests.py), and the DUT's own control traffic does that on its queue on every port that
    is up. A check that reads across a poll then reads that level although the clear worked.

    So the clear command also reads the stored value of this queue on every port, in one call as soon as `sonic-clear`
    returns (if that read fails, there is no evidence). The read shows the stored value at that moment, not that this
    clear was applied: if orchagent has not applied it yet, the read shows the old value and the check stays the
    single clear and check; a value that was 0 before the clear reads 0 as well. The clear and the check are repeated
    once only if that value was 0 on every tested port and every read of the check shows one write-back at one level
    on every written port: on the other ports whose stored value read 0 in the same probe, every value that is a
    number is 0 or one and the same non-zero level, the level is the same in every read, and a port that showed it
    shows it in every later read; on the tested ports, numbers that are 0 or that level, at least one at the level,
    their sum below burst_threshold (the level that the test's own burst must reach), and none lower than in the read
    before. The level is not compared with the hardware's quantized thresholds: this test has no reader for them that
    works on every cisco-8000 platform and image (get_voq_quant_thresholds_cisco() in tests/common/cisco_data.py needs
    the JSON output of s1-cli-sonic). The second check must then read 0, with a number in every read: that shows a
    clear taking the written-back value to 0. Otherwise the check fails with its usual message. Not told apart: a
    tested port written after the clear at exactly the level that the poll wrote on those other ports.
    """
    watermark_str = "user-watermark" if watermark_type == "watermark" else watermark_type
    column = f"{column_prefix}{queue_id}"
    clear_cmd = f"sudo sonic-clear queue {watermark_type} {subtype} {get_namespace_option()}"
    probe = (f'{sonic_db_cli} COUNTERS_DB EVAL "{STORED_QUEUE_WATERMARKS_LUA}" 0 {queue_id} '
             f'{STORED_QUEUE_WATERMARK_TABLES[watermark_type]}')
    # Only a failing clear fails this command, as upstream's clear does; the probe's lines are kept only if it worked.
    result = duthost.shell(f'{clear_cmd} && {{ w=$({probe}) && echo "$w"; true; }}')
    stored = {}
    for line in result.get("stdout_lines", []):
        fields = line.split() if isinstance(line, str) else []
        if fields:
            stored[fields[0]] = fields[1] if len(fields) == 2 else ""

    def number(read, port):
        # The queue's value on a port in one read if it is a plain number (commas allowed, as the CLI prints them).
        row = read.get(port) if isinstance(read, dict) else None
        value = row.get(column) if isinstance(row, dict) else None
        value = value.replace(",", "") if isinstance(value, str) else ""
        return int(value) if value.isascii() and value.isdigit() else None

    def references(read):
        # The queue's values on the other ports whose stored value read 0 in the probe (None: not a number).
        return {port: number(read, port) for port in (read if isinstance(read, dict) else {})
                if port not in ports and stored.get(port) == "0"}

    def level(read):
        # The one non-zero value on those ports, or None if there is none or more than one.
        found = {value for value in references(read).values() if value}
        return found.pop() if len(found) == 1 else None

    def written_back(reads):
        before, shown = None, set()
        for read in reads:
            found, written, refs = [number(read, port) for port in ports], level(read), references(read)
            if written is None or None in found or not set(found) <= {0, written}:
                return False
            if not 0 < sum(found) < burst_threshold:
                return False
            if before and (written != before[1] or any(now < then for now, then in zip(found, before[0]))):
                return False
            if any(refs.get(port) != written for port in shown):  # a port that showed the level keeps it
                return False
            shown |= {port for port, value in refs.items() if value == written}
            before = found, written
        return before is not None

    check_args = (duthost, ports, queue_id, watermark_type, "queue", subtype, column_prefix)
    reads = []
    cleared = wait_until(WATERMARK_CLEAR_WAIT_TIME, 1, 0, check_watermarks, *check_args, expected_value=0,
                         reads=reads)
    if not cleared:
        tested_stored = [stored.get(port) for port in ports]
        retry = tested_stored == ["0"] * len(ports) and written_back(reads)
        logger.info(f"{watermark_str}s for {column} right after the clear: {tested_stored}; in each read since: "
                    f"{[[number(read, port) for port in ports] for read in reads]}, the one non-zero value on the "
                    f"other ports that were 0 right after the clear: {[level(read) for read in reads]}; written back "
                    f"by a watermark poll: {retry}." + (" Clearing them once more." if retry else ""))
        if retry and duthost.shell(clear_cmd, module_ignore_errors=True).get("rc") == 0:
            reads = []
            cleared = wait_until(WATERMARK_CLEAR_WAIT_TIME, 1, 0, check_watermarks, *check_args, expected_value=0,
                                 reads=reads) and all(None not in [number(read, port) for port in ports]
                                                      for read in reads)
    py_assert(cleared,
              f"{watermark_str}s for {column_prefix}{queue_id} across ports {ports} were not " +
              f"cleared after {WATERMARK_CLEAR_WAIT_TIME} seconds.")


def clear_watermarks(duthost, ports, container_id, watermark_type, container, subtype, column_prefix,
                     burst_threshold=None):
    watermark_str = "user-watermark" if watermark_type == "watermark" else watermark_type
    logger.info(f"Clearing {container} {watermark_str}s...")
    # On cisco-8000 a watermark poll can write a queue's value back between the clear and its check although the
    # clear worked: clear_and_check_queue_watermarks() then clears once more, only on evidence (see there).
    if burst_threshold is not None and container == "queue" and duthost.facts["asic_type"] == "cisco-8000":
        clear_and_check_queue_watermarks(duthost, ports, container_id, watermark_type, subtype, column_prefix,
                                         burst_threshold)
        return
    duthost.shell(f"sudo sonic-clear {container} {watermark_type} {subtype} {get_namespace_option()}")
    py_assert(wait_until(WATERMARK_CLEAR_WAIT_TIME, 1, 0, check_watermarks,
                         duthost, ports, container_id, watermark_type, container, subtype, column_prefix,
                         expected_value=0),
              f"{watermark_str}s for {column_prefix}{container_id} across ports {ports} were not " +
              f"cleared after {WATERMARK_CLEAR_WAIT_TIME} seconds.")


def min_watermark_value(tolerance):
    """The watermark that each burst must reach: the rise check's bound and the clear check's burst threshold."""
    return PACKET_COUNT * PACKET_SIZE * (1 - tolerance / 100)


def check_updated_watermarks(duthost, ports, containers, watermark_type, container, subtype, column_prefix,
                             tolerance):
    """
    Verifies that the persistent/user watermarks for the given containers (queues or priority groups) are
    increased as expected after the congestion packets were sent.
    """
    for container_id in containers:
        py_assert(wait_until(WATERMARK_UPDATE_WAIT_TIME, 10, 0, check_watermarks,
                             duthost, ports, container_id, watermark_type, container, subtype,
                             column_prefix, expected_value=min_watermark_value(tolerance)),
                  f"{watermark_type}s for {column_prefix}{container_id} across ports " +
                  f"{ports} were not updated correctly after " +
                  f"{WATERMARK_UPDATE_WAIT_TIME} seconds.")


def run_watermark_test(duthost, ptfadapter, test_params, watermark_type, container, subtype, column_prefix, tolerance):
    """
    Sends IPv4/IPv6 packets to blocked queues and verifies that the persistent/user watermarks for the
    corresponding containers (queues or priority groups) are increased as expected. It also checks that the
    watermarks can be cleared using the `sonic-clear` command.
    """
    ports = test_params["watermark_ports"]
    container_to_dscp = test_params["container_to_dscp"]
    containers = list(container_to_dscp.keys())
    # On cisco-8000 the packets held in a blocked queue show in its watermark only after they are transmitted,
    # so the queue watermarks are checked after the queues are unblocked (as the queue watermark tests of
    # qos/test_qos_sai.py do on this platform). This also keeps the queues blocked only briefly. The PG shared
    # watermark shows the held packets at once, so PGs, like every other platform, are checked while blocked.
    check_after_unblock = container == "queue" and duthost.facts["asic_type"] == "cisco-8000"

    orig_schedulers = apply_blocking_scheduler(
        duthost, test_params["egress_ports"], test_params["queues_to_block"]
    )
    test_failed = False
    try:
        for container_id in containers:
            clear_watermarks(duthost, ports, container_id, watermark_type, container, subtype, column_prefix,
                             burst_threshold=min_watermark_value(tolerance))

        for container_id, dscp in container_to_dscp.items():
            logger.info(f"Creating congestion in {column_prefix}{container_id} with DSCP {dscp}.")
            create_congestion(ptfadapter, test_params["dest_mac"], test_params["ip_version"],
                              test_params["neigh_ip"], dscp, test_params["ingress_port_index"])

        if not check_after_unblock:
            check_updated_watermarks(duthost, ports, containers, watermark_type, container, subtype, column_prefix,
                                     tolerance)
    except BaseException:
        test_failed = True
        raise
    finally:
        try:
            restore_schedulers(duthost, orig_schedulers)
        except Exception:
            if test_failed:
                logger.exception("Failed to restore schedulers during cleanup after test failure")
            else:
                raise
    if check_after_unblock:
        check_updated_watermarks(duthost, ports, containers, watermark_type, container, subtype, column_prefix,
                                 tolerance)


class WatermarkTestBase(ABC):
    """
    Base class for the queue and PG watermark tests. Concrete subclasses set the container-specific class
    attributes and the IP version (IPv4/IPv6 are split into separate subclasses).

    The expensive, read-only setup is done in module- and class-scoped fixtures so that it is not repeated
    for every parameter combination:
      - `minigraph_facts` and `config_facts` (module-scoped) are collected once per test module.
      - `egress_interface`, `ingress_port`, and `tc_lists` (class-scoped) are computed once per IP version.
    Only the container selection and queue-to-block resolution (which depend on the traffic type) are
    done per traffic type and shared across the two watermark types via the class-scoped `setup`;
    the blocking scheduler itself is applied and restored per test case inside `run_watermark_test`.
    """
    # These are overridden by the concrete subclasses.
    IP_VERSION = None
    CONTAINER = None
    SUBTYPE = None
    COLUMN_PREFIX = None
    TC_MAP_NAME = None
    TC_MAP_TABLE = None
    # Percentage tolerance for the watermark values (meaning that watermark values after sending all of the
    # congestion packets should be at most TOLERANCE% less than the number of bytes sent).
    TOLERANCE = None

    @abstractmethod
    def get_container_ports(self, ingress_port, egress_ports):
        """
        Returns one of the two arguments based on the container type.
        """
        raise NotImplementedError()

    @abstractmethod
    def get_queues_to_block(self, container_ids, duthost, ingress_port, egress_ports):
        """
        Returns the list of queues to block for the given container IDs.
        """
        raise NotImplementedError()

    @pytest.fixture(scope="class")
    def egress_interface(self, duthost, minigraph_facts):
        """Returns (neigh_ip, egress_ports). Selected once per class since it depends only on the IP version."""
        return select_egress_interface(duthost, minigraph_facts, ipv4=(self.IP_VERSION == "ipv4"))

    @pytest.fixture(scope="class")
    def ingress_port(self, duthost, egress_interface):
        _, egress_ports = egress_interface
        return select_ingress_port(duthost, exclude_ports=egress_ports)

    @pytest.fixture(scope="class")
    def tc_lists(self, duthost, config_facts, ingress_port):
        """Lossy/lossless traffic classes for the ingress port. Collected once per class."""
        return {
            "lossless": collect_dut_lossless_prio(config_facts, [ingress_port]),
            "lossy": collect_dut_lossy_prio(duthost, config_facts, [ingress_port]),
        }

    @pytest.fixture(scope="class", params=TRAFFIC_TYPES)
    def setup(self, request, duthost, tbinfo, minigraph_facts, egress_interface, ingress_port, tc_lists,
              create_blocking_scheduler):
        traffic_type = request.param
        ptf_indices = minigraph_facts["minigraph_ptf_indices"]
        neigh_ip, egress_ports = egress_interface

        # Queues are associated with egress ports; PGs are associated with the ingress port.
        container_ports = self.get_container_ports(ingress_port, egress_ports)
        container_to_dscp = select_random_containers(duthost, ingress_port, container_ports,
                                                     tc_lists[traffic_type], self.TC_MAP_NAME, self.TC_MAP_TABLE)
        if not container_to_dscp:
            pytest.skip(f"No {traffic_type} PG/queue found on DUT.")

        # The blocking scheduler is applied per test case inside run_watermark_test()
        # and restored immediately afterward so queues drain between tests.
        queues_to_block = self.get_queues_to_block(container_to_dscp.keys(), duthost, ingress_port, egress_ports)
        if not queues_to_block:
            pytest.skip(f"No queues associated with these priorities: {tc_lists[traffic_type]}.")

        # On t0/dualtor the ingress port may be a VLAN member, in which case the congestion packet must be
        # addressed to the VLAN SVI MAC (the L3 termination MAC) to be routed to the egress queue rather
        # than flooded in the VLAN.
        router_mac = duthost.facts["router_mac"]
        test_params = {
            "ip_version": self.IP_VERSION,
            "neigh_ip": neigh_ip,
            "ingress_port_index": ptf_indices[ingress_port],
            "container_to_dscp": container_to_dscp,
            # Watermarks for queues are read on the egress ports; watermarks for PGs are read on the ingress port.
            "watermark_ports": container_ports,
            "egress_ports": egress_ports,
            "queues_to_block": queues_to_block,
            "dest_mac": get_dest_mac(duthost, tbinfo, minigraph_facts, ingress_port, router_mac),
        }
        logger.info(f"Test parameters: {test_params}")
        return test_params

    @pytest.mark.dualtor_active_standby_toggle_to_upper_tor
    @pytest.mark.dualtor_active_active_setup_standby_on_lower_tor
    @pytest.mark.parametrize("watermark_type", ["persistent-watermark", "watermark"],
                             ids=["persistent-watermark", "user-watermark"])
    def test_watermarks(self, duthost, ptfadapter, setup, watermark_type):
        """
        Sends IPv4/IPv6 packets to blocked queues and verifies that the persistent/user watermarks for the
        corresponding containers (queues or priority groups) are increased as expected. It also checks that
        the watermarks can be cleared using the `sonic-clear` command.
        """
        run_watermark_test(duthost, ptfadapter, setup, watermark_type,
                           self.CONTAINER, self.SUBTYPE, self.COLUMN_PREFIX, self.TOLERANCE)
