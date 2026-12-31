import pytest
import logging
import ptf.testutils as testutils

from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import wait_until
from tests.watermark.conftest import (WatermarkTestBase, WATERMARK_TYPES, WATERMARK_UPDATE_WAIT_TIME,
                                      WATERMARK_TYPE_TO_STR, apply_blocking_scheduler, restore_schedulers,
                                      get_congestion_packet, check_watermarks, clear_watermarks)


logger = logging.getLogger(__name__)

pytestmark = [pytest.mark.topology("t0", "t1", "lt2", "ft2")]

PACKET_COUNT = 1000
PACKET_SIZE = 128  # total size of each packet in bytes
# Percentage tolerance for watermark values (meaning that watermark values after sending all of the
# congestion packets should be at most TOLERANCE% less than the number of bytes sent).
TOLERANCE = 5
# The watermark that each burst must reach: the rise check's bound and the clear check's burst threshold.
MIN_WATERMARK_VALUE = PACKET_COUNT * PACKET_SIZE * (1 - TOLERANCE / 100)


def create_congestion(ptfadapter, dest_mac, ip_version, neigh_ip, dscp, ingress_port_index):
    pkt = get_congestion_packet(dest_mac, ip_version, neigh_ip, dscp, pkt_len=PACKET_SIZE)
    logger.info(f"Congestion packet: {pkt}")
    logger.info(f"Sending {PACKET_COUNT} packets of size {PACKET_SIZE} to ingress port {ingress_port_index}...")
    testutils.send(ptfadapter, ingress_port_index, pkt, count=PACKET_COUNT)


def fill_queues(duthost, ptfadapter, test_params):
    """
    Checks that the persistent and user watermarks of the selected queues can be cleared using the
    `sonic-clear` command, and then sends IPv4/IPv6 packets to the (blocked) queues.
    """
    ports = test_params["watermark_ports"]
    queue_to_dscp = test_params["container_to_dscp"]
    queues = list(queue_to_dscp.keys())

    for watermark_type in WATERMARK_TYPES:
        for queue_id in queues:
            clear_watermarks(duthost, ports, queue_id, watermark_type, "queue", "unicast", "UC",
                             burst_threshold=MIN_WATERMARK_VALUE)

    for queue_id, dscp in queue_to_dscp.items():
        logger.info(f"Creating congestion in UC{queue_id} with DSCP {dscp}.")
        create_congestion(ptfadapter, test_params["dest_mac"], test_params["ip_version"],
                          test_params["neigh_ip"], dscp, test_params["ingress_port_index"])


def check_queue_watermarks(duthost, test_params):
    """
    Verifies that both the persistent and user watermarks of the selected queues are increased as expected.
    """
    ports = test_params["watermark_ports"]
    queues = list(test_params["container_to_dscp"].keys())
    for watermark_type in WATERMARK_TYPES:
        for queue_id in queues:
            pytest_assert(wait_until(WATERMARK_UPDATE_WAIT_TIME, 10, 0, check_watermarks,
                                     duthost, ports, queue_id, watermark_type, "queue", "unicast",
                                     "UC", expected_value=MIN_WATERMARK_VALUE),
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
    def test_watermarks(self, duthost, ptfadapter, setup):
        """
        Blocks selected egress queues and then sends IPv4/IPv6 packets to the blocked queues and verifies
        that both the persistent and user watermarks for the corresponding queues are increased as expected,
        and that they can be cleared using `sonic-clear`.
        """
        queues = list(setup["container_to_dscp"].keys())
        ports = setup["egress_ports"]
        # On cisco-8000 the packets held in a blocked queue show in its watermark only after they are
        # transmitted, so the watermarks are checked after the queues are unblocked (as the queue watermark
        # tests of qos/test_qos_sai.py do on this platform). This also keeps the queues blocked only briefly.
        check_after_unblock = duthost.facts["asic_type"] == "cisco-8000"
        orig_schedulers = apply_blocking_scheduler(duthost, ports, queues)
        test_failed = False
        try:
            fill_queues(duthost, ptfadapter, setup)
            if not check_after_unblock:
                check_queue_watermarks(duthost, setup)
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
            check_queue_watermarks(duthost, setup)


class TestQueueWatermarkIpv4(QueueWatermarkTest):
    IP_VERSION = "ipv4"


class TestQueueWatermarkIpv6(QueueWatermarkTest):
    IP_VERSION = "ipv6"
