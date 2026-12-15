import pytest
import logging
import math
import ast
import time
import ptf.testutils as testutils

from functools import lru_cache
from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import wait_until
from tests.watermark.conftest import (WatermarkTestBase, WATERMARK_TYPES, WATERMARK_UPDATE_WAIT_TIME,
                                      WATERMARK_TYPE_TO_STR, ASIC_DB_SYNC_TIME, BLOCKING_SCHEDULER,
                                      get_congestion_packet, check_watermarks, clear_watermarks,
                                      get_tc_to_container_mapping, find_qos_mapping_table_name,
                                      get_namespace, get_namespace_option, get_sonic_db_cli, normalize)


logger = logging.getLogger(__name__)

pytestmark = [pytest.mark.topology("t0", "t1", "lt2", "ft2")]

PACKET_SIZE = 1024             # Larger packets fill the (potentially large) PG buffers with fewer packets.
# PTF leaves nanomsg's send buffer (NN_SNDBUF) at its 128 KB default and only sets NN_SNDTIMEO=1s. If we
# enqueue packets faster than the ptf_nn_agent drains them, the send buffer stays full and even the small
# control messages (e.g. the port_remove sent when the dataplane is torn down between tests) time out. So
# keep each testutils.send() burst under half the send buffer and pause between bursts to let it drain.
NN_SNDBUF_BYTES = 128 * 1024
BATCH_COUNT = max(1, (NN_SNDBUF_BYTES // 8) // PACKET_SIZE)  # packets per send()
BATCH_PAUSE = 0.05             # Seconds to pause between batches so the PTF dataplane can drain its send queue.
MAX_PACKET_COUNT = 300000      # Safety cap on the number of packets sent per PG.
BUFFER_FILL_FACTOR = 1.1       # Send this many times the estimated PG capacity to guarantee overflow (drops).
PG_DROP_CLEAR_WAIT_TIME = 5    # Seconds to wait for PG drop counters to clear.
BUFFER_DRAIN_WAIT_TIME = 30    # Seconds to wait for a PG's buffers to drain after unblocking its queues.
COUNTER_UPDATE_WAIT_TIME = 10  # Updating PG drop counters is faster than updating watermarks.
# Percentage tolerance for PG shared watermark values (meaning that PG shared watermark values after
# sending all of the congestion packets should be at most TOLERANCE% less than the estimated size of
# the PG shared buffer). The PG shared buffer is estimated and SKU-dependent, so we allow a looser
# tolerance for it.
# This also accounts for the background traffic: The available shared buffer space for a PG/queue may be less than
# the amount that we calculate (since we assume that only one PG/queue is being used).
SHARED_TOLERANCE = 25
# We use 0% tolerance for headroom because the headroom size is read directly from the profile's xoff and is
# SKU-independent. Also, headroom is filled completely during the tests.
# Note: We still don't check for an exact match because SKUs typically allocate buffers in multiples of their
# cell size, so the actual headroom may be rounded up to the next multiple of the cell size. We simply check that
# the observed headroom watermark is >= the headroom buffer size (as in the profile's xoff).
HEADROOM_TOLERANCE = 0
DROP_TOLERANCE = SHARED_TOLERANCE  # Percentage tolerance for PG drop counters
# Some Broadcom SKUs have 2 Ingress Traffic Managers (ITMs), which means that each buffer pool is split
# among them. This is important for estimating the size of shared buffers for PGs and queues.
ITM_COUNT = {
    "th5": 2,
    "th4": 2,
    "th3": 2,
    "th2": 2,
    "td4": 2,
    "default": 1
}


def get_egress_queues_for_pgs(config_facts, ingress_port, egress_ports, pgs):
    """
    Returns the sorted list of egress queues that carry traffic for the given priority groups (PGs).

    Blocking these queues creates congestion in the shared buffers of those PGs on the ingress port. Each PG
    is mapped back to the traffic classes that use it (via the ingress port's TC-to-PG map), and each such
    traffic class is mapped to its egress queue (via the egress ports' TC-to-queue map).
    """
    tc_to_pg = get_tc_to_container_mapping(config_facts, [ingress_port], "tc_to_pg_map", "TC_TO_PRIORITY_GROUP_MAP")
    tc_to_queue = get_tc_to_container_mapping(config_facts, egress_ports, "tc_to_queue_map", "TC_TO_QUEUE_MAP")
    queues = set()
    for tc, pg in tc_to_pg.items():
        if pg in pgs and tc in tc_to_queue:
            queues.add(tc_to_queue[tc])
    logger.info(f"Egress queues associated with PGs {pgs}: {queues}.")
    return list(queues)


def get_egress_queue_for_dscp(config_facts, ingress_port, egress_ports, dscp):
    """
    Return the egress queue that carries the given DSCP's traffic: DSCP -> TC (ingress port's DSCP_TO_TC_MAP)
    -> queue (egress ports' TC_TO_QUEUE_MAP). Returns None if the DSCP is not mapped.
    """
    dscp_to_tc_table = find_qos_mapping_table_name(config_facts, [ingress_port], "dscp_to_tc_map")
    dscp_to_tc = config_facts.get("DSCP_TO_TC_MAP", {}).get(dscp_to_tc_table, {})
    tc = dscp_to_tc.get(str(dscp))
    if tc is None:
        return None
    tc_to_queue = get_tc_to_container_mapping(config_facts, egress_ports, "tc_to_queue_map", "TC_TO_QUEUE_MAP")
    return tc_to_queue.get(int(tc))


def _db_hget(duthost, db, key, field):
    return duthost.shell(f"{get_sonic_db_cli()} {db} HGET '{key}' '{field}'")["stdout"].strip()


def _db_hgetall(duthost, db, key):
    out = duthost.shell(f"{get_sonic_db_cli()} {db} HGETALL '{key}'")["stdout"].strip()
    return ast.literal_eval(out) if out else {}


def _db_keys(duthost, db, pattern):
    out = duthost.shell(f"{get_sonic_db_cli()} {db} KEYS '{pattern}'")["stdout"].strip()
    return [line.strip() for line in out.splitlines() if line.strip()]


def _get_effective_buffer_profile(duthost, table, port, container_id):
    """
    Return the effective buffer-profile attributes (from APPL_DB) for the given (port, container_id) in 'table'
    ('BUFFER_PG_TABLE' or 'BUFFER_QUEUE_TABLE'), resolving both exact ('3') and range ('3-4') keys. APPL_DB
    is used because it always reflects the values actually programmed to the ASIC in both the traditional
    and dynamic buffer models. Returns {} if none.
    """
    keys = _db_keys(duthost, "APPL_DB", f"{table}:{port}:*")
    exact_key = None
    range_matches = []  # (span, key)
    for key in keys:
        suffix = key.split(":")[-1]
        if suffix.isdigit():
            if int(suffix) == container_id:
                exact_key = key
        elif "-" in suffix:
            lo_str, hi_str = suffix.split("-", 1)
            lo, hi = int(lo_str), int(hi_str)
            lo, hi = min(lo, hi), max(lo, hi)
            if lo <= container_id <= hi:
                range_matches.append((hi - lo, key))
    if exact_key:
        container_key = exact_key
    elif range_matches:
        range_matches.sort()
        container_key = range_matches[0][1]  # pick the narrowest range that contains the container_id
    else:
        return {}
    profile_name = normalize(_db_hget(duthost, "APPL_DB", container_key, "profile"))
    if not profile_name or profile_name == "NULL":
        return {}
    return _db_hgetall(duthost, "APPL_DB", f"BUFFER_PROFILE_TABLE:{profile_name}")


def get_port_pg_buffer_profile(duthost, port, pg):
    """
    Effective buffer-profile attributes (from APPL_DB) for the given (port, PG).
    Returns {} if no such profile exists.
    """
    return _get_effective_buffer_profile(duthost, "BUFFER_PG_TABLE", port, pg)


def get_default_ingress_pg_profile(duthost):
    """
    Some SKUs have no BUFFER_PG table in CONFIG_DB (and thus no BUFFER_PG_TABLE in APPL_DB). On these SKUs
    there is a single ingress buffer profile shared by all PGs, whose name (like its pool's) starts with
    "ingress". Return that profile's attributes, or {} if it cannot be uniquely determined.
    """
    ingress_profiles = []
    for key in _db_keys(duthost, "APPL_DB", "BUFFER_PROFILE_TABLE:*"):
        profile_name = key.split(":", 1)[1]
        if profile_name.lower().startswith("ingress"):
            ingress_profiles.append(profile_name)
    if len(ingress_profiles) != 1:
        logger.warning(f"Expected exactly one ingress buffer profile but found {ingress_profiles}.")
        return {}
    return _db_hgetall(duthost, "APPL_DB", f"BUFFER_PROFILE_TABLE:{ingress_profiles[0]}")


def get_port_queue_buffer_profile(duthost, port, queue):
    """
    Effective buffer-profile attributes (from APPL_DB) for the given (port, queue).
    Returns {} if no such profile exists.
    """
    return _get_effective_buffer_profile(duthost, "BUFFER_QUEUE_TABLE", port, queue)


def _consistent_buffer_profile(duthost, ports, get_profile, container):
    """
    Return the buffer profile shared by 'container' (a PG or queue) across all given ports, or {} if it is
    missing on any port or differs across ports.
    """
    profile = {}
    for port in ports:
        port_profile = get_profile(duthost, port)
        if not port_profile:
            logger.warning(f"{container} on port {port} has no associated buffer profile.")
            return {}
        if not profile:
            profile = port_profile
        elif profile != port_profile:
            logger.warning(f"{container} has different buffer profiles across ports {ports}: "
                           f"{profile} vs {port_profile}.")
            return {}
    return profile


def get_pg_buffer_profile(duthost, ports, pg):
    """
    Buffer profile associated with the given PG across all ports, or {} if inconsistent/missing. On SKUs
    without a BUFFER_PG table there are no per-PG profiles, so fall back to the single ingress PG profile.
    """
    if not _db_keys(duthost, "APPL_DB", "BUFFER_PG_TABLE:*"):
        return get_default_ingress_pg_profile(duthost)
    return _consistent_buffer_profile(duthost, ports, lambda dh, port: get_port_pg_buffer_profile(dh, port, pg),
                                      f"PG{pg}")


def get_queue_buffer_profile(duthost, ports, queue):
    """Buffer profile associated with the given queue across all ports, or {} if inconsistent/missing."""
    return _consistent_buffer_profile(duthost, ports,
                                      lambda dh, port: get_port_queue_buffer_profile(dh, port, queue),
                                      f"Queue{queue}")


@lru_cache(maxsize=None)
def _is_mellanox_dynamic_alpha(duthost, namespace):
    """
    The shared-buffer formula is SKU-dependent: Mellanox/Nvidia SKUs that keep the port-level alpha enabled
    clamp dynamic_th==7 to alpha=64, whereas other SKUs use alpha=2**dynamic_th directly. The headroom size
    (xoff) is read straight from the profile and is therefore SKU-independent.
    """
    if duthost.facts["asic_type"] != "mellanox":
        return False
    # On multi-ASIC the syncd container is per-ASIC (e.g. 'syncd0'), not 'syncd'.
    syncd = f"syncd{namespace.replace('asic', '')}" if namespace else "syncd"
    sai_profile = duthost.shell(f"docker exec {syncd} cat /usr/share/sonic/hwsku/sai.profile",
                                module_ignore_errors=True)["stdout"]
    return "SAI_KEY_DISABLE_PORT_ALPHA=1" not in sai_profile


def is_mellanox_dynamic_alpha(duthost):
    return _is_mellanox_dynamic_alpha(duthost, get_namespace())


def get_alpha(duthost, dynamic_th):
    alpha = 2 ** float(dynamic_th)
    if is_mellanox_dynamic_alpha(duthost) and str(dynamic_th) == "7":
        alpha = 64
    return alpha


def get_itm_count(duthost):
    """Number of ITMs on the DUT, used to estimate the size of shared pools."""
    return ITM_COUNT.get(duthost.get_asic_name(), ITM_COUNT["default"])


def get_pool_size(duthost, pool_name):
    """Reported pool size in bytes per ITM, read from APPL_DB."""
    if not pool_name:
        return 0
    size = _db_hget(duthost, "APPL_DB", f"BUFFER_POOL_TABLE:{pool_name}", "size")
    return int(size) / get_itm_count(duthost) if size.isdigit() else 0


def index_count_in_key(suffix):
    """Number of indexes a key suffix covers (e.g., '0' -> 1, '3-4' -> 2)."""
    if "-" in suffix:
        lo_str, hi_str = suffix.split("-", 1)
        return abs(int(hi_str) - int(lo_str)) + 1
    return 1


def get_pool_reservation_deduction(duthost, config_facts, pool_name):
    """
    Return the reserved bytes to deduct from the reported pool size. Mellanox's dynamic buffer manager
    already excludes reservations when sizing pools without an explicit CONFIG_DB size. Otherwise, sum
    the reserved profile sizes of the PGs and queues bound to the pool.
    """
    if duthost.facts["asic_type"] == "mellanox":
        metadata = config_facts.get("DEVICE_METADATA", {}).get("localhost", {})
        pool = config_facts.get("BUFFER_POOL", {}).get(pool_name)
        if metadata.get("buffer_model") == "dynamic" and pool is not None and "size" not in pool:
            return 0

    profile_info = {}  # profile name -> (pool, reserved size per PG)

    def get_profile_pool_and_size(profile_name):
        if profile_name not in profile_info:
            attrs = _db_hgetall(duthost, "APPL_DB", f"BUFFER_PROFILE_TABLE:{profile_name}")
            profile_info[profile_name] = (normalize(attrs.get("pool", "")), int(attrs.get("size", 0)))
        return profile_info[profile_name]

    total = 0
    # In some situations, we may have no BUFFER_PG_TABLEs. In those cases, we assume the reserved pool size
    # for PGs is 0.
    for table in ("BUFFER_PG_TABLE", "BUFFER_QUEUE_TABLE"):
        for key in _db_keys(duthost, "APPL_DB", f"{table}:*"):
            profile_name = normalize(_db_hget(duthost, "APPL_DB", key, "profile"))
            if not profile_name or profile_name == "NULL":
                continue
            pool, size = get_profile_pool_and_size(profile_name)
            if pool == pool_name:
                total += size * index_count_in_key(key.split(":")[-1])
    return total


def get_available_shared_pool(duthost, profile, pool_deduction):
    """Shared pool available to a PG/queue after any reservation deduction not already reflected in APPL_DB."""
    pool_size = get_pool_size(duthost, normalize(profile.get("pool", "")))
    return max(pool_size - pool_deduction, 0)


def get_pg_headroom_bytes(profile):
    """Headroom size of a lossless PG == the profile's xoff (read directly; SKU-independent)."""
    xoff = profile.get("xoff")
    return int(xoff) if xoff else 0


def get_reserved_bytes(profile):
    """Size of the reserved buffer for a PG/queue == the profile's size (read directly; SKU-independent)."""
    size = profile.get("size")
    return int(size) if size else 0


def estimate_shared_bytes(duthost, profile, pool_deduction):
    """
    Estimate the shared-buffer occupancy a single, uncontended PG/queue reaches.

    - Static-threshold profile: the cap is the absolute static_th.
    - Dynamic-threshold profile: the SAI dynamic threshold lets a PG/queue occupy alpha*free of the shared pool,
      so a single congested PG/queue on an available pool A = pool_size - pool_deduction settles at O = alpha*(A - O),
      i.e. O = alpha/(alpha+1) * A = s*A. This estimation assumes that the rest of the pool is free.
    """
    static_th = profile.get("static_th")
    if static_th:
        return int(static_th)
    dynamic_th = profile.get("dynamic_th")
    if dynamic_th is None:
        return 0
    available = get_available_shared_pool(duthost, profile, pool_deduction)
    alpha = get_alpha(duthost, dynamic_th)
    scale = alpha / (alpha + 1)
    return int(scale * available)


def estimate_single_pg_capacity(duthost, profile, pool_deduction):
    """
    Estimated number of bytes a single, uncontended PG can hold in reserved, shared, and headroom buffers.
    These sizes help us fill a PG's buffers to trigger overflow (drops).
    """
    reserved = get_reserved_bytes(profile)
    headroom = get_pg_headroom_bytes(profile)
    shared_max = estimate_shared_bytes(duthost, profile, pool_deduction)
    return (reserved, shared_max, headroom)


def estimate_single_queue_capacity(duthost, profile, pool_deduction):
    """
    Estimated bytes a single, uncontended egress queue can hold in its reserved and shared buffers (queues
    have no headroom). Mirrors the PG estimate and assumes the pool's other queues are idle, so the shared
    math (reserved deduction + dynamic-threshold alpha) is identical to the PG case.
    """
    reserved = get_reserved_bytes(profile)
    shared_max = estimate_shared_bytes(duthost, profile, pool_deduction)
    return (reserved, shared_max)


def get_pg_drop_counters(duthost):
    """
    Parse 'show priority-group drop counters' into {port: {pg_index: dropped_packets}}. This command has no
    --json option, so its tabular output is parsed manually.
    """
    output = duthost.shell(f"show priority-group drop counters {get_namespace_option()}")["stdout"]
    result = {}
    pg_indices = []
    for line in output.splitlines():
        line = line.strip()
        if not line or line.lower().startswith("ingress"):
            continue
        if line.startswith("Port"):
            pg_indices = [col.replace("PG", "") for col in line.split()[1:]]
            continue
        if set(line) <= set("- "):
            continue
        parts = line.split()
        if not pg_indices or len(parts) < 1 + len(pg_indices):
            continue
        port = parts[0]
        result[port] = {}
        for pg_str, value in zip(pg_indices, parts[1:1 + len(pg_indices)]):
            value = value.replace(",", "")
            result[port][int(pg_str)] = int(value) if value.isdigit() else 0
    return result


def check_pg_drop_counter(duthost, ports, pg, expected_value):
    counters = get_pg_drop_counters(duthost)
    total = sum(counters.get(port, {}).get(pg, 0) for port in ports)
    logger.info(f"PG{pg} drop counter summed across {ports} is {total}.")
    if expected_value == 0:
        return total == 0
    else:
        return total >= expected_value


def clear_pg_drop_counters(duthost, ports, pgs):
    # Note: this command does not take a namespace option.
    duthost.shell("sudo sonic-clear priority-group drop counters")
    for pg in pgs:
        pytest_assert(wait_until(PG_DROP_CLEAR_WAIT_TIME, 1, 0, check_pg_drop_counter,
                                 duthost, ports, pg, expected_value=0),
                      f"PG{pg} drop counter across {ports} was not cleared after "
                      f"{PG_DROP_CLEAR_WAIT_TIME} seconds.")


def fill_pg_buffer(ptfadapter, dest_mac, ip_version, neigh_ip, dscp, ingress_port_index, total_bytes):
    """
    Send enough congestion traffic (in batches) to fill a PG's shared+headroom buffers and cause drops.
    Returns the total number of bytes sent.
    """
    pkt = get_congestion_packet(dest_mac, ip_version, neigh_ip, dscp, pkt_len=PACKET_SIZE)
    count = min(math.ceil(total_bytes / PACKET_SIZE), MAX_PACKET_COUNT)
    logger.info(f"Filling PG buffer: sending {count} packets of size {PACKET_SIZE} "
                f"(~{count * PACKET_SIZE} bytes) with DSCP {dscp} to ingress port {ingress_port_index}.")
    sent = 0
    while sent < count:
        batch = min(BATCH_COUNT, count - sent)
        testutils.send(ptfadapter, ingress_port_index, pkt, count=batch)
        sent += batch
        # Pace the injection so the PTF dataplane can drain its send queue; a sustained burst saturates the
        # nnpy socket and makes later operations (e.g. port_remove when the dataplane is reinitialized) time out.
        if sent < count:
            time.sleep(BATCH_PAUSE)
    return sent * PACKET_SIZE


def get_queue_scheduler(config_facts, port, queue):
    return config_facts.get("QUEUE", {}).get(port, {}).get(str(queue), {}).get("scheduler")


def block_queues(duthost, config_facts, egress_ports, queues):
    """Apply the blocking scheduler to 'queues' on 'egress_ports'; return the original schedulers to restore."""
    original_schedulers = {}
    for port in egress_ports:
        for queue in queues:
            original_schedulers[(port, queue)] = get_queue_scheduler(config_facts, port, queue)
            duthost.shell(f"{get_sonic_db_cli()} --authenticate CONFIG_DB HSET 'QUEUE|{port}|{queue}' "
                          f"scheduler {BLOCKING_SCHEDULER}")
    logger.info(f"Blocked queues {queues} on {egress_ports}; waiting {ASIC_DB_SYNC_TIME}s to take effect.")
    time.sleep(ASIC_DB_SYNC_TIME)
    return original_schedulers


def unblock_queues(duthost, original_schedulers):
    """Restore the schedulers saved by block_queues, re-enabling egress so the buffers drain."""
    for (port, queue), scheduler in original_schedulers.items():
        if scheduler:
            duthost.shell(f"{get_sonic_db_cli()} --authenticate CONFIG_DB HSET 'QUEUE|{port}|{queue}' "
                          f"scheduler '{scheduler}'")
        else:
            duthost.shell(f"{get_sonic_db_cli()} --authenticate CONFIG_DB HDEL 'QUEUE|{port}|{queue}' scheduler")
    logger.info(f"Unblocked queues; waiting {ASIC_DB_SYNC_TIME}s to take effect.")
    time.sleep(ASIC_DB_SYNC_TIME)


def is_pg_buffer_drained(duthost, ports, pg, subtype):
    """Clear the watermark peak, then report whether the PG's current 'subtype' occupancy is back to zero."""
    # The user watermark reflects live occupancy after a clear, so either watermark type works here.
    clear_watermarks(duthost, ports, pg, "watermark", "priority-group", subtype, "PG", verify=False)
    return check_watermarks(duthost, ports, pg, "watermark", "priority-group", subtype, "PG", expected_value=0)


def wait_for_pg_drain(duthost, ports, pg, is_lossless):
    """After unblocking, wait until the PG's shared (and headroom, if lossless) buffers have drained."""
    for subtype in ["shared"] + (["headroom"] if is_lossless else []):
        pytest_assert(wait_until(BUFFER_DRAIN_WAIT_TIME, 10, 0, is_pg_buffer_drained,
                                 duthost, ports, pg, subtype),
                      f"PG{pg} {subtype} buffer did not drain within {BUFFER_DRAIN_WAIT_TIME}s.")


def run_pg_watermark_and_drop_test(duthost, ptfadapter, config_facts, test_params):
    """
    For each selected PG, in isolation: block its egress queue(s), clear the counters, fill (and overflow)
    its buffers, verify both its persistent and user shared/headroom watermarks and its drop counter, then
    unblock and wait for the buffers to drain. Testing one PG at a time keeps the whole shared pool available
    to it so that the single-PG estimate is accurate.
    """
    ports = test_params["watermark_ports"]
    egress_ports = test_params["egress_ports"]
    ingress_port = ports[0]
    pg_to_dscp = test_params["container_to_dscp"]
    is_lossless = test_params["traffic_type"] == "lossless"
    pool_deductions = {}  # pool name -> reservation deduction (cached across PGs and their egress queues)
    tested_pgs = []  # List of PGs for which the test was run

    for pg, dscp in pg_to_dscp.items():
        profile = get_pg_buffer_profile(duthost, ports, pg)
        if not profile:
            logger.warning(f"Skipping PG{pg}: no consistent buffer profile across {ports}.")
            continue
        queues = get_egress_queues_for_pgs(config_facts, ingress_port, egress_ports, {pg})
        if not queues:
            logger.warning(f"Skipping PG{pg}: no associated egress queues.")
            continue
        tested_pgs.append(pg)

        original_schedulers = block_queues(duthost, config_facts, egress_ports, queues)
        try:
            # Clear the shared/headroom watermarks (both persistent and user) and drop counters before
            # congesting this PG.
            for watermark_type in WATERMARK_TYPES:
                clear_watermarks(duthost, ports, pg, watermark_type, "priority-group", "shared", "PG")
                if is_lossless:
                    clear_watermarks(duthost, ports, pg, watermark_type, "priority-group", "headroom", "PG")
            if is_lossless:
                clear_pg_drop_counters(duthost, ports, [pg])

            # Estimate the buffers and fill this PG past its capacity.
            pool_name = normalize(profile.get("pool", ""))
            if pool_name not in pool_deductions:
                pool_deductions[pool_name] = get_pool_reservation_deduction(duthost, config_facts, pool_name)
            pg_reserved, shared_estimate, headroom = estimate_single_pg_capacity(
                duthost, profile, pool_deductions[pool_name])
            if not is_lossless:
                headroom = 0
            fill_bytes = (pg_reserved + shared_estimate + headroom) * BUFFER_FILL_FACTOR
            logger.info(f"PG{pg}: estimated shared={shared_estimate} bytes, "
                        f"headroom={headroom} bytes, fill target={fill_bytes} bytes.")
            sent_bytes = fill_pg_buffer(ptfadapter, test_params["dest_mac"], test_params["ip_version"],
                                        test_params["neigh_ip"], dscp, test_params["ingress_port_index"],
                                        fill_bytes)

            # The blocked egress queue can cap how much the PG shared pool fills: if the queue admits fewer
            # bytes than the PG's own shared estimate, the queue (not the PG) is the bottleneck. Estimate the
            # queue's shared capacity (assuming the pool's other queues are idle) and cap min_shared with it.
            queue = get_egress_queue_for_dscp(config_facts, ingress_port, egress_ports, dscp)
            queue_profile = get_queue_buffer_profile(duthost, egress_ports, queue) if queue is not None else {}
            queue_reserved = queue_shared = None
            if queue_profile:
                queue_pool = normalize(queue_profile.get("pool", ""))
                if queue_pool not in pool_deductions:
                    pool_deductions[queue_pool] = get_pool_reservation_deduction(duthost, config_facts, queue_pool)
                queue_reserved, queue_shared = estimate_single_queue_capacity(
                    duthost, queue_profile, pool_deductions[queue_pool])
                logger.info(f"PG{pg}: egress queue {queue} estimated reserved={queue_reserved} "
                            f"shared={queue_shared} bytes.")

            # Check PG shared watermarks.
            if queue_shared is not None:
                queue_cap = queue_reserved + queue_shared - pg_reserved
                min_shared = min(shared_estimate, queue_cap) * (1 - SHARED_TOLERANCE / 100)
            else:
                min_shared = shared_estimate * (1 - SHARED_TOLERANCE / 100)
            for watermark_type in WATERMARK_TYPES:
                pytest_assert(wait_until(WATERMARK_UPDATE_WAIT_TIME, 10, 0, check_watermarks,
                                         duthost, ports, pg, watermark_type, "priority-group", "shared", "PG",
                                         expected_value=min_shared),
                              f"PG{pg} shared {WATERMARK_TYPE_TO_STR[watermark_type]} across {ports} did not reach "
                              f"the estimated shared-buffer size ({min_shared} bytes).")

            if is_lossless:
                # Check PG headroom watermarks (lossless only).
                if duthost.facts["asic_type"].lower() == "cisco-8000":
                    logger.warning("PG headroom watermarks are currently not supported on Cisco-8000. "
                                   "Skipping the check.")
                elif headroom == 0:
                    logger.warning(f"PG{pg} has no headroom (xoff=0) in its buffer profile. Skipping the check.")
                else:
                    min_headroom = headroom * (1 - HEADROOM_TOLERANCE / 100)
                    for watermark_type in WATERMARK_TYPES:
                        pytest_assert(wait_until(WATERMARK_UPDATE_WAIT_TIME, 10, 0, check_watermarks,
                                                 duthost, ports, pg, watermark_type, "priority-group", "headroom",
                                                 "PG", expected_value=min_headroom),
                                      f"PG{pg} headroom {WATERMARK_TYPE_TO_STR[watermark_type]} across {ports} did not "
                                      f"reach the estimated headroom size ({min_headroom} bytes).")

                # Check PG drop counters (lossless only).
                if duthost.facts["asic_type"].lower() == "broadcom":
                    logger.warning("PG drop counters are currently not supported on Broadcom. Skipping the check.")
                else:
                    expected_drops = (sent_bytes - (pg_reserved + shared_estimate + headroom)) / PACKET_SIZE
                    min_drops = expected_drops * (1 - DROP_TOLERANCE / 100)
                    pytest_assert(wait_until(COUNTER_UPDATE_WAIT_TIME, 2, 0, check_pg_drop_counter,
                                             duthost, ports, pg, expected_value=min_drops),
                                  f"PG{pg} drop counter across {ports} did not reach the estimated value "
                                  f"({min_drops} packets) after congestion.")
        finally:
            # Unblock the queues and wait for this PG's buffers to drain before moving to the next PG.
            unblock_queues(duthost, original_schedulers)
            wait_for_pg_drain(duthost, ports, pg, is_lossless)
    if not tested_pgs:
        pytest.skip(f"Skipped for all PGs: {list(pg_to_dscp.keys())}")
    else:
        logger.info(f"Tested PGs: {tested_pgs}")
        logger.info(f"All PGs: {list(pg_to_dscp.keys())}")


class PgWatermarkTest(WatermarkTestBase):
    """
    Tests each selected PG in isolation: blocks its egress queue(s), fills and overflows its buffers, and
    checks the PG shared watermark, the PG headroom watermark (lossless priorities only) and the PG drop
    counter, then unblocks and drains before the next PG. Isolating each PG keeps the whole shared pool
    available to it so that the single-PG estimate is accurate.

    Shared occupancy is only estimated (it depends on the live free-pool size and is SKU-dependent via the
    dynamic-threshold alpha), so a looser tolerance is used; the headroom is read exactly from the profile's
    xoff and is SKU-independent, so a tighter tolerance is used.
    """
    TC_MAP_NAME = "tc_to_pg_map"
    TC_MAP_TABLE = "TC_TO_PRIORITY_GROUP_MAP"

    def get_container_ports(self, ingress_port, egress_ports):  # noqa F811
        return [ingress_port]

    @pytest.mark.dualtor_active_standby_toggle_to_upper_tor
    @pytest.mark.dualtor_active_active_setup_standby_on_lower_tor
    def test_pg_watermarks_and_drops(self, duthost, ptfadapter, config_facts, setup):
        run_pg_watermark_and_drop_test(duthost, ptfadapter, config_facts, setup)


class TestPgWatermarkIpv4(PgWatermarkTest):
    IP_VERSION = "ipv4"


class TestPgWatermarkIpv6(PgWatermarkTest):
    IP_VERSION = "ipv6"
