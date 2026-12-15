import pytest
import logging
import time
import ptf.testutils as testutils
from functools import partial
from shlex import quote

from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import wait_until
from tests.watermark.conftest import (WatermarkTestBase, WATERMARK_TYPES, WATERMARK_UPDATE_WAIT_TIME,
                                      WATERMARK_TYPE_TO_STR, BLOCKING_SCHEDULER, ASIC_DB_SYNC_TIME,
                                      get_congestion_packet, check_watermarks, clear_watermarks,
                                      get_sonic_db_cli)


logger = logging.getLogger(__name__)

pytestmark = [pytest.mark.topology("t0", "t1", "lt2", "ft2")]

PACKET_COUNT = 1000
PACKET_SIZE = 128  # total size of each packet in bytes
# Percentage tolerance for watermark values (meaning that watermark values after sending all of the
# congestion packets should be at most TOLERANCE% less than the number of bytes sent).
TOLERANCE = 5


def apply_blocking_scheduler(request, duthost, egress_ports, queues):
    """
    For each egress port, sets the scheduler of each specified queue to the blocking scheduler.
    """
    sonic_db_cli = get_sonic_db_cli()
    for port in egress_ports:
        for queue in queues:
            # Unblock each queue before the next traffic type or IP version reuses it.
            field = f"'QUEUE|{port}|{queue}' 'scheduler'"
            original = duthost.shell(f"{sonic_db_cli} CONFIG_DB HGET {field}")["stdout"].strip()
            restore = f"HSET {field} {quote(original)}" if original else f"HDEL {field}"
            request.addfinalizer(partial(duthost.shell, f"{sonic_db_cli} CONFIG_DB {restore}"))
            logger.info(f"Setting the scheduler of {port}|{queue} to '{BLOCKING_SCHEDULER}'...")
            duthost.shell(f"{sonic_db_cli} CONFIG_DB HSET {field} '{BLOCKING_SCHEDULER}'")
    logger.info(f"Waiting {ASIC_DB_SYNC_TIME} seconds for the configuration to take effect...")
    time.sleep(ASIC_DB_SYNC_TIME)  # Wait for the configuration to take effect


def create_congestion(ptfadapter, dest_mac, ip_version, neigh_ip, dscp, ingress_port_index):
    pkt = get_congestion_packet(dest_mac, ip_version, neigh_ip, dscp, pkt_len=PACKET_SIZE)
    logger.info(f"Congestion packet: {pkt}")
    logger.info(f"Sending {PACKET_COUNT} packets of size {PACKET_SIZE} to ingress port {ingress_port_index}...")
    testutils.send(ptfadapter, ingress_port_index, pkt, count=PACKET_COUNT)


def run_queue_watermark_test(duthost, ptfadapter, test_params):
    """
    Sends IPv4/IPv6 packets to blocked queues and verifies that both the persistent and user watermarks for
    the corresponding queues are increased as expected. It also checks that the watermarks can be cleared
    using the `sonic-clear` command.
    """
    ports = test_params["watermark_ports"]
    queue_to_dscp = test_params["container_to_dscp"]
    queues = list(queue_to_dscp.keys())

    for watermark_type in WATERMARK_TYPES:
        for queue_id in queues:
            clear_watermarks(duthost, ports, queue_id, watermark_type, "queue", "unicast", "UC")

    for queue_id, dscp in queue_to_dscp.items():
        logger.info(f"Creating congestion in UC{queue_id} with DSCP {dscp}.")
        create_congestion(ptfadapter, test_params["dest_mac"], test_params["ip_version"],
                          test_params["neigh_ip"], dscp, test_params["ingress_port_index"])

    min_watermark_value = PACKET_COUNT * PACKET_SIZE * (1 - TOLERANCE / 100)
    for watermark_type in WATERMARK_TYPES:
        for queue_id in queues:
            pytest_assert(wait_until(WATERMARK_UPDATE_WAIT_TIME, 10, 0, check_watermarks,
                                     duthost, ports, queue_id, watermark_type, "queue", "unicast",
                                     "UC", expected_value=min_watermark_value),
                          f"{WATERMARK_TYPE_TO_STR[watermark_type]}s for UC{queue_id} across ports "
                          f"{ports} were not updated correctly after "
                          f"{WATERMARK_UPDATE_WAIT_TIME} seconds.")


class QueueWatermarkTest(WatermarkTestBase):
    # Queue-specific parameters for unicast queue watermarks.
    TC_MAP_NAME = "tc_to_queue_map"
    TC_MAP_TABLE = "TC_TO_QUEUE_MAP"

    def get_container_ports(self, ingress_port, egress_ports):  # noqa F811
        return egress_ports

    @pytest.mark.dualtor_active_standby_toggle_to_upper_tor
    @pytest.mark.dualtor_active_active_setup_standby_on_lower_tor
    def test_watermarks(self, request, duthost, ptfadapter, setup):
        """
        Blocks selected egress queues and then sends IPv4/IPv6 packets to the blocked queues and verifies
        that both the persistent and user watermarks for the corresponding queues are increased as expected,
        and that they can be cleared using `sonic-clear`.
        """
        queues = list(setup["container_to_dscp"].keys())
        ports = setup["egress_ports"]
        apply_blocking_scheduler(request, duthost, ports, queues)
        run_queue_watermark_test(duthost, ptfadapter, setup)


class TestQueueWatermarkIpv4(QueueWatermarkTest):
    IP_VERSION = "ipv4"


class TestQueueWatermarkIpv6(QueueWatermarkTest):
    IP_VERSION = "ipv6"
