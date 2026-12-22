import logging
import pytest
import time
import re
import json

from tests.common.fixtures.conn_graph_facts import enum_fanout_graph_facts      # noqa: F401
from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.pfc_storm import PFCStorm
from tests.common.helpers.pfcwd_helper import start_wd_on_ports  # noqa: F401
from tests.common.helpers.pfcwd_helper import calculate_pfcwd_default_timers
from tests.common.helpers.pfcwd_helper import is_pfcwd_hw_recovery_enabled, get_pfcwd_hw_timers

from tests.common.plugins.loganalyzer import DisableLogrotateCronContext
from tests.common.helpers.pfcwd_helper import send_background_traffic
from tests.common.helpers.sonic_db import redis_hget
from tests.common import config_reload
from tests.common.utilities import wait_until

pytestmark = [
    pytest.mark.topology('any')
]

ITERATION_NUM = 20
STORM_DURATION = 20
TOLERANCE = 0.3
PFC_RX_TS = "/tmp/pfc_first_rx.ts"
PFC_RX_PID = "/tmp/pfc_first_rx.pid"
PFC_RX_WAIT_SEC = 15
PFC_RX_READ_SEC = PFC_RX_WAIT_SEC + 2

logger = logging.getLogger(__name__)


@pytest.fixture(autouse=True)
def ignore_loganalyzer_exceptions(enum_rand_one_per_hwsku_frontend_hostname, loganalyzer):
    """
    Fixture that ignores expected failures during test execution.

    Args:
        duthost (AnsibleHost): DUT instance
        loganalyzer (loganalyzer): Loganalyzer utility fixture
    """
    if loganalyzer:
        ignoreRegex = [
            (".*ERR syncd#syncd: :- process_on_fdb_event: "
             "invalid OIDs in fdb notifications, NOT translating and NOT storing in ASIC DB.*"),
            (".*ERR syncd#syncd: :- process_on_fdb_event: "
             "FDB notification was not sent since it contain invalid OIDs, bug.*")
        ]
        loganalyzer[enum_rand_one_per_hwsku_frontend_hostname].ignore_regex.extend(ignoreRegex)

    yield


@pytest.fixture(scope='module', autouse=True)
def pfcwd_timer_setup_restore(setup_pfc_test, enum_fanout_graph_facts, duthosts,        # noqa: F811
                              enum_rand_one_per_hwsku_frontend_hostname, fanouthosts):
    """
    Fixture that inits the test vars, start PFCwd on ports and cleans up after the test run

    Args:
        setup_pfc_test (fixture): module scoped, autouse PFC fixture
        enum_fanout_graph_facts (fixture): fanout graph info
        duthost (AnsibleHost): DUT instance
        fanouthosts (AnsibleHost): fanout instance

    Yields:
        timers (dict): pfcwd timer values
        storm_handle (PFCStorm): class PFCStorm instance
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    asic_type = duthost.facts['asic_type']
    logger.info("--- Pfcwd timer test setup ---")
    # Set syncd log level to INFO on each ASIC.
    # On multi-ASIC platforms, the host-level swssloglevel wrapper requires
    # '-n <asic_id>' to target the correct swss container.
    if duthost.is_multi_asic:
        for asic in duthost.asics:
            duthost.shell(f"swssloglevel -n {asic.asic_index} -l INFO -c syncd")
    else:
        duthost.command("swssloglevel -l INFO -c syncd")
    setup_info = setup_pfc_test
    test_ports = setup_info['test_ports']
    timers = setup_info['pfc_timers']
    eth0_ip = setup_info['eth0_ip']
    # In Python2, dict.keys() returns list object, but in Python3 returns an iterable but not indexable object.
    # So that convert to list explicitly.
    pfc_wd_test_port = list(test_ports.keys())[0]
    hw_pfcwd = is_pfcwd_hw_recovery_enabled(duthost, pfc_wd_test_port)
    if hw_pfcwd:
        # Hardware timers are programmed in the ASIC: the port-count scaling does not
        # apply, and the timers must be within the published ranges.
        timers['pfc_wd_detect_time'], timers['pfc_wd_restore_time'] = get_pfcwd_hw_timers(
            duthost, timers['pfc_wd_detect_time'], timers['pfc_wd_restore_time'], pfc_wd_test_port)
        logger.info(f"Hardware PFC watchdog: timers {timers}")
    else:
        dynamic_timers = calculate_pfcwd_default_timers(duthost)
        logger.info(f"Updating timers: original={timers}, dynamic={dynamic_timers}")
        timers.update(dynamic_timers)
    neighbors = setup_info['neighbors']
    fanout_info = enum_fanout_graph_facts
    dut = duthost
    fanout = fanouthosts
    peer_params = populate_peer_info(asic_type, neighbors, fanout_info, pfc_wd_test_port)
    storm_handle = set_storm_params(dut, fanout_info, fanout, peer_params)
    # 'pfcwd interval' is software-mode only; the CLI rejects it on hardware.
    if not hw_pfcwd:
        dut.command("pfcwd interval {}".format(timers['pfc_wd_poll_time']))
    start_wd_on_ports(dut, pfc_wd_test_port, timers['pfc_wd_restore_time'],
                      timers['pfc_wd_detect_time'])
    # enable routing from mgmt interface to localhost
    dut.sysctl(name="net.ipv4.conf.eth0.route_localnet", value=1, sysctl_set=True)
    # rule to forward syslog packets from mgmt interface to localhost
    syslog_ip = duthost.get_rsyslog_ipv4()
    dut.iptables(action="insert", chain="PREROUTING", table="nat", protocol="udp",
                 destination=eth0_ip, destination_port=514, jump="DNAT",
                 to_destination="{}:514".format(syslog_ip))

    logger.info("--- Pfcwd Timer Testrun ---")
    yield {'timers': timers,
           'hw_pfcwd': hw_pfcwd,
           'storm_handle': storm_handle,
           'test_ports': test_ports,
           'selected_test_port': pfc_wd_test_port
           }

    logger.info("--- Pfcwd timer test cleanup ---")
    # clear pfcwd stats and reset to default for next run
    config_reload(duthost, safe_reload=True, check_intf_up_ports=True, wait_for_bgp=True)
    dut.iptables(table="nat", flush="yes")
    dut.sysctl(name="net.ipv4.conf.eth0.route_localnet", value=0, sysctl_set=True)
    storm_handle.stop_storm()


def populate_peer_info(asic_type, neighbors, fanout_info, port):
    """
    Build the peer_info map which will be used by the storm generation class

    Args:
        neighbors (dict): fanout info for each DUT port
        fanout_info (dict): fanout graph info
        port (string): test port

    Returns:
        peer_info (dict): all PFC params needed for fanout for storm generation
    """
    if asic_type == 'vs':
        return {}
    peer_dev = neighbors[port]['peerdevice']
    peer_port = neighbors[port]['peerport']
    peer_info = {'peerdevice': peer_dev,
                 'hwsku': fanout_info[peer_dev]['device_info']['HwSku'],
                 'pfc_fanout_interface': peer_port
                 }
    return peer_info


def set_storm_params(dut, fanout_info, fanout, peer_params):
    """
    Setup storm parameters

    Args:
        dut (AnsibleHost): DUT instance
        fanout_info (fixture): fanout graph info
        fanout (AnsibleHost): fanout instance
        peer_params (dict): all PFC params needed for fanout for storm generation

    Returns:
        storm_handle (PFCStorm): class PFCStorm intance
    """
    logger.info("Setting up storm params")
    pfc_queue_index = 4
    pfc_frames_count = 1000000
    peer_device = peer_params['peerdevice'] if dut.facts['asic_type'] != 'vs' else ""
    if dut.topo_type == 't2' and fanout[peer_device].os == 'sonic':
        pfc_gen_file = 'pfc_gen_t2.py'
        pfc_send_time = 8
    else:
        pfc_gen_file = 'pfc_gen.py'
        pfc_send_time = None
    storm_handle = PFCStorm(dut, fanout_info, fanout, pfc_queue_idx=pfc_queue_index,
                            pfc_frames_number=pfc_frames_count, pfc_gen_file=pfc_gen_file,
                            pfc_send_period=pfc_send_time, peer_info=peer_params)
    storm_handle.deploy_pfc_gen()
    return storm_handle


def save_test_results_to_file(test_func_name, test_data):
    """
    Save test results to JSON file in the /tmp directory.
    Noted that the file will not be saved if option '--save-timer-results' is not provided.
    Also, the file will be overwritten after each test run.

    Args:
        test_func_name (str): test function name
        test_data (dict): metrics to persist
    """
    try:
        formatted_data = {}
        for key, value in test_data.items():
            if isinstance(value, float):
                formatted_data[key] = round(value, 2)
            else:
                formatted_data[key] = value
        report_filename = f'/tmp/test_pfcwd_timer_accuracy_{test_func_name}.json'
        with open(report_filename, 'w') as f:
            json.dump(formatted_data, f, indent=2)
        logger.info("Saved test results to: %s", report_filename)
    except Exception as err:
        logger.error("Failed to save test results to file. Error: %s", err)


@pytest.mark.usefixtures('pfcwd_timer_setup_restore')
class TestPfcwdAllTimer(object):
    """ PFCwd timer test class """
    def run_test(self, setup_info):
        """
        Test execution
        """
        with DisableLogrotateCronContext(self.dut):
            logger.info("Flush logs")
            self.dut.shell("logrotate -f /etc/logrotate.conf")

        selected_test_ports = [setup_info['selected_test_port']]
        test_ports_info = setup_info['test_ports']
        queues = [self.storm_handle.pfc_queue_idx]

        with send_background_traffic(self.dut, self.ptf, queues, selected_test_ports, test_ports_info, pkt_count=500):
            if self.use_first_pfc_rx_as_start_time:
                self.arm_first_pfc_rx(setup_info['selected_test_port'], queues[0])
            self.storm_handle.start_storm()
            first_pfc_rx_ms = self.read_first_pfc_rx() if self.use_first_pfc_rx_as_start_time else 0
            logger.info("Wait for queue to recover from PFC storm")
            time.sleep(32)
            self.storm_handle.stop_storm()
            time.sleep(16)

        if self.dut.facts['asic_type'] == 'vs':
            logger.info("Skip time detect for VS")
            return

        skip_this_loop = False
        if self.dut.topo_type == 't2' and self.storm_handle.peer_device.os == 'sonic':
            storm_detect_ms = self.retrieve_timestamp("[d]etected PFC storm")
        else:
            storm_start_syslog_ms = self.retrieve_timestamp("[P]FC_STORM_START")
            storm_detect_ms = self.retrieve_timestamp("[d]etected PFC storm")
            storm_start_ms = first_pfc_rx_ms if self.use_first_pfc_rx_as_start_time else storm_start_syslog_ms
            logger.info(
                "Detect start time: first_pfc_rx_ms=%s pfc_storm_start_syslog_ms=%s detect_ms=%s",
                first_pfc_rx_ms, storm_start_syslog_ms, storm_detect_ms)

        logger.info("Wait for PFC storm end marker to appear in logs")
        time.sleep(16)

        if self.dut.topo_type == 't2' and self.storm_handle.peer_device.os == 'sonic':
            storm_restore_ms = self.retrieve_timestamp("[s]torm restored")
        else:
            storm_end_ms = self.retrieve_timestamp("[P]FC_STORM_END")
            storm_restore_ms = self.retrieve_timestamp("[s]torm restored")

        if self.dut.topo_type == 't2' and self.storm_handle.peer_device.os == 'sonic':
            if storm_detect_ms == 0 or storm_restore_ms == 0:
                logging.warning("storm_detect_ms {} or storm_restore_ms {} is 0".format(
                    storm_detect_ms, storm_restore_ms))
                skip_this_loop = True
        else:
            if storm_start_ms == 0 or storm_detect_ms == 0 or storm_end_ms == 0 or storm_restore_ms == 0:
                logging.warning("storm_start_ms {} or storm_detect_ms {} or "
                                "storm_end_ms {} or storm_restore_ms {} is 0".format(
                                    storm_start_ms, storm_detect_ms, storm_end_ms, storm_restore_ms))
                skip_this_loop = True

        if skip_this_loop:
            logger.warning("Skip this loop due to missing timestamps")
            return

        if not (self.dut.topo_type == 't2' and self.storm_handle.peer_device.os == 'sonic'):
            real_detect_time = storm_detect_ms - storm_start_ms
            real_restore_time = storm_restore_ms - storm_end_ms
            self.all_detect_time.append(real_detect_time)
            self.all_restore_time.append(real_restore_time)

        dut_detect_restore_time = storm_restore_ms - storm_detect_ms
        logger.info(
            "Iteration all_dut_detect_time list {} and length {}".format(
                ",".join(str(i) for i in self.all_detect_time), len(self.all_detect_time)))
        self.all_dut_detect_restore_time.append(dut_detect_restore_time)
        logger.info(
            "Iteration all_dut_detect_restore_time list {} and length {}".format(
                ",".join(str(i) for i in self.all_dut_detect_restore_time), len(self.all_dut_detect_restore_time)))

    def verify_pfcwd_timers(self):
        """
        Compare the timestamps obtained and verify the timer accuracy
        """
        if self.dut.facts['asic_type'] == 'vs':
            logger.info("Skip timer verify for VS")
            return

        self.all_detect_time.sort()
        self.all_restore_time.sort()
        logger.info("Verify that real detection time is not greater than configured")
        logger.info("sorted all detect time {}".format(self.all_detect_time))
        logger.info("sorted all restore time {}".format(self.all_restore_time))

        check_point = ITERATION_NUM // 2 - 1
        config_detect_time = self.timers['pfc_wd_detect_time'] + self.timers['pfc_wd_poll_time']
        # Loose the check if two conditions are met
        # 1. Leaf-fanout is Non-Onyx or non-Mellanox SONiC devices
        # 2. Device is Mellanox plaform, Loose the check
        # 3. Device is broadcom plaform, add half of polling time as compensation for the detect config time
        # It's because the pfc_gen.py running on leaf-fanout can't guarantee the PFCWD is triggered consistently
        logger.debug("dut asic_type {}".format(self.dut.facts['asic_type']))
        for fanouthost in list(self.fanout.values()):
            if fanouthost.get_fanout_os() != "onyx" or \
                    fanouthost.get_fanout_os() == "sonic" and fanouthost.facts['asic_type'] != "mellanox":
                if self.dut.facts['asic_type'] == "mellanox":
                    logger.info("Loose the check for non-Onyx or non-Mellanox leaf-fanout testbed")
                    check_point = ITERATION_NUM // 3 - 1
                    break
                elif self.dut.facts['asic_type'] == "broadcom":
                    logger.info("Configuring detect time for broadcom DUT")
                    config_detect_time = (
                        self.timers['pfc_wd_detect_time'] +
                        self.timers['pfc_wd_poll_time'] +
                        (self.timers['pfc_wd_poll_time'] // 2)
                    )
                    break

        # Validate that we have enough samples before accessing list by index
        # If more than half of iterations failed to collect timestamps, fail with a clear message
        required_samples = check_point + 1
        detect_count = len(self.all_detect_time)
        restore_count = len(self.all_restore_time)
        if detect_count < required_samples or restore_count < required_samples:
            detect_failures = ITERATION_NUM - detect_count
            restore_failures = ITERATION_NUM - restore_count
            pytest.fail(
                "Too many iterations failed to collect PFCWD timestamps. "
                "Detect time samples: {}/{} (failures: {}), Restore time samples: {}/{} (failures: {}). "
                "Required at least {} samples. This may indicate environment or timing issues.".format(
                    detect_count, ITERATION_NUM, detect_failures,
                    restore_count, ITERATION_NUM, restore_failures,
                    required_samples))

        if self.save_timer_results:
            data = {
                'detect_time_min': self.all_detect_time[0],
                'detect_time_max': self.all_detect_time[-1],
                'detect_time_check': self.all_detect_time[check_point],
                'restore_time_min': self.all_restore_time[0],
                'restore_time_max': self.all_restore_time[-1],
                'restore_time_check': self.all_restore_time[check_point],
            }
            logger.info("Saving timer results to file")
            save_test_results_to_file('test_pfcwd_timer_accuracy', data)
        else:
            logger.info("Timer results will not be saved to file due to --save-timer-results not set")

        err_msg = ("Real detection time is greater than configured: Real detect time: {} "
                   "Expected: {} (wd_detect_time + wd_poll_time)".format(self.all_detect_time[check_point],
                                                                         config_detect_time))
        pytest_assert(self.all_detect_time[check_point] < config_detect_time, err_msg)

        if self.timers['pfc_wd_poll_time'] < self.timers['pfc_wd_detect_time']:
            logger.info("Verify that real detection time is not less than configured")
            err_msg = ("Real detection time is less than configured: Real detect time: {} "
                       "Expected: {} (wd_detect_time)".format(self.all_detect_time[check_point],
                                                              self.timers['pfc_wd_detect_time']))
            pytest_assert(self.all_detect_time[check_point] > self.timers['pfc_wd_detect_time'], err_msg)

        if self.timers['pfc_wd_poll_time'] < self.timers['pfc_wd_restore_time']:
            logger.info("Verify that real restoration time is not less than configured")
            err_msg = ("Real restoration time is less than configured: Real restore time: {} "
                       "Expected: {} (wd_restore_time)".format(self.all_restore_time[check_point],
                                                               self.timers['pfc_wd_restore_time']))
            pytest_assert(self.all_restore_time[check_point] > self.timers['pfc_wd_restore_time'], err_msg)

        logger.info("Verify that real restoration time is less than configured")
        config_restore_time = self.timers['pfc_wd_restore_time'] + self.timers['pfc_wd_poll_time']
        err_msg = ("Real restoration time is greater than configured: Real restore time: {} "
                   "Expected: {} (wd_restore_time + wd_poll_time)".format(self.all_restore_time[check_point],
                                                                          config_restore_time))
        pytest_assert(self.all_restore_time[check_point] < config_restore_time, err_msg)

    def verify_pfcwd_timers_t2(self):
        """
        Compare the timestamps obtained and verify the timer accuracy for t2 chassis
        """
        if self.dut.facts['asic_type'] == 'vs':
            logger.info("Skip timer verify for VS")
            return

        self.all_dut_detect_restore_time.sort()
        # Detect to restore elapsed time should always be less than 10 seconds since
        # storm is sent for 8 seconds
        dut_config_pfcwd_time = 10000

        logger.info(
            "all_dut_detect_restore_time sorted list {} and length {}".format(
                ",".join(str(i) for i in self.all_dut_detect_restore_time), len(self.all_dut_detect_restore_time)))

        logger.info("Verify that real dut detection-restoration time is less than expected value")
        err_msg = ("Real dut detection-restoration time is greater than configured: Real dut detection-restore time: {}"
                   " Expected: {}".format(self.all_dut_detect_restore_time[5], dut_config_pfcwd_time))
        pytest_assert(self.all_dut_detect_restore_time[5] < dut_config_pfcwd_time, err_msg)

    def retrieve_timestamp(self, pattern):
        """
        Retreives the syslog timestamp in ms associated with the pattern

        Args:
            pattern (string): pattern to be searched in the syslog

        Returns:
            timestamp_ms (int): syslog timestamp in ms for the line matching the pattern
        """
        try:
            cmd = "grep \"{}\" /var/log/syslog".format(pattern)
            syslog_msg = self.dut.shell(cmd)['stdout']

            # Regular expressions for the two timestamp formats
            regex = re.compile(r'\b[A-Za-z]{3}\s{1,2}\d{1,2} \d{2}:\d{2}:\d{2}\.\d{6}\b')
            search_string = regex.search(syslog_msg)
            if search_string:
                timestamp = search_string.group()
            else:
                logger.warning("Get timestamp: Unexpected syslog message format, syslog_msg {}".format(syslog_msg))
                return int(0)

            timestamp_ms = self.dut.shell("date -d '{}' +%s%3N".format(timestamp))['stdout']
            return int(timestamp_ms)
        except Exception as e:
            logger.warning("Get timestamp: An unexpected error occurred: pattern {} err {}".format(pattern, str(e)))
            return int(0)

    def get_port_oid(self, asic, port):
        """
        Get port OID from COUNTERS_PORT_NAME_MAP of the ASIC instance the port belongs to
        """
        port_oid = redis_hget(asic, "COUNTERS_DB", "COUNTERS_PORT_NAME_MAP", port)
        pytest_assert(port_oid, f"Port {port} is not found in COUNTERS_PORT_NAME_MAP")
        return port_oid

    def get_port_counter(self, asic, port_oid, counter_name):
        """
        Get a port counter from COUNTERS_DB of the ASIC instance the port belongs to
        """
        value = redis_hget(asic, "COUNTERS_DB", f"COUNTERS:{port_oid}", counter_name)
        pytest_assert(value.isdigit(), f"{counter_name} is not available for port OID {port_oid}: '{value}'")
        return int(value)

    def get_pfc_rx_pause_duration(self, asic, port_oid, queue):
        """
        Get PFC RX pause duration counter
        """
        return self.get_port_counter(asic, port_oid, f"SAI_PORT_STAT_PFC_{queue}_RX_PAUSE_DURATION_US")

    def get_pfc_rx_frames(self, asic, port_oid, queue):
        """
        Get PFC RX frames counter
        """
        return self.get_port_counter(asic, port_oid, f"SAI_PORT_STAT_PFC_{queue}_RX_PKTS")

    def arm_first_pfc_rx(self, port, queue):
        """Start DUT polling of PFC RX pkts before the storm, so the detect start time is the first counter bump."""
        asic = self.dut.get_port_asic_instance(port)
        oid = self.get_port_oid(asic, port)
        baseline = self.get_pfc_rx_frames(asic, oid, queue)
        key = "SAI_PORT_STAT_PFC_{}_RX_PKTS".format(queue)
        logger.info("PFC RX baseline port=%s queue=%s oid=%s pkts=%s", port, queue, oid, baseline)
        self.dut.shell("rm -f {}".format(PFC_RX_TS))
        self.dut.shell(
            "timeout {wait} bash -c 'while true; do "
            "c=$({cli} COUNTERS_DB HGET COUNTERS:{oid} {key}); "
            "[ -n \"$c\" ] && [ \"$c\" -gt {base} ] && date +%s%3N && break; "
            "sleep 0.001; done' > {ts} 2>/dev/null & echo $! > {pid}".format(
                cli=asic.sonic_db_cli, ts=PFC_RX_TS, oid=oid, key=key, base=baseline,
                wait=PFC_RX_WAIT_SEC, pid=PFC_RX_PID))

    def read_first_pfc_rx(self):
        """Return DUT epoch ms of first PFC RX bump, or 0 on timeout."""
        out = self.dut.shell(
            "timeout {wait} bash -c 'until [ -s {ts} ]; do sleep 0.02; done; cat {ts}'".format(
                wait=PFC_RX_READ_SEC, ts=PFC_RX_TS),
            module_ignore_errors=True)['stdout'].strip()
        self.dut.shell(
            "kill $(cat {pid}) 2>/dev/null || true".format(pid=PFC_RX_PID),
            module_ignore_errors=True)
        first_rx_ms = int(out) if out.isdigit() else 0
        logger.info("First DUT PFC RX timestamp_ms=%s", first_rx_ms)
        return first_rx_ms

    def test_pfc_rx_pause_duration_accuracy(self, duthosts, enum_rand_one_per_hwsku_frontend_hostname,
                                            pfcwd_timer_setup_restore):
        """
        Test PFC RX pause duration counter accuracy

        This test relies on the software PFC watchdog polling the RX pause duration counter.

        Test Steps:
            1. PFC watchdog is started on the test port by the pfcwd_timer_setup_restore fixture
            2. Start PFC storm on the test port and queue, and wait for the first PFC frame on the DUT
            3. Read the PFC RX pause duration counter twice, STORM_DURATION seconds apart, while the
               storm is running
            4. Confirm PFC frames are still arriving, then check the duration increase against the time between reads
        """
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        logger.info("--- Test PFC RX Duration Counter Accuracy ---")

        setup_info = pfcwd_timer_setup_restore
        if setup_info['hw_pfcwd']:
            pytest.skip("PFC RX pause duration accuracy requires software PFC watchdog counter polling")

        storm_handle = setup_info['storm_handle']
        pfc_wd_test_port = setup_info['selected_test_port']
        pfc_queue = storm_handle.pfc_queue_idx
        # arm_first_pfc_rx() and read_first_pfc_rx() run on self.dut
        self.dut = duthost
        # COUNTERS_DB is per ASIC instance on multi-asic DUTs
        asic = duthost.get_port_asic_instance(pfc_wd_test_port)

        logger.info("Test port: {}, Queue: {}".format(pfc_wd_test_port, pfc_queue))

        original_frames_number = storm_handle.pfc_frames_number
        original_send_period = storm_handle.pfc_send_period
        try:
            # Allow for both counter reads and the 20-second measurement on count- and time-limited fanouts.
            storm_handle.pfc_frames_number = 100_000_000
            if original_send_period is not None:
                storm_handle.pfc_send_period = 60

            # Get port OID
            port_oid = self.get_port_oid(asic, pfc_wd_test_port)

            # Start PFC storm and wait until the DUT receives the first PFC frame
            self.arm_first_pfc_rx(pfc_wd_test_port, pfc_queue)
            storm_handle.start_storm()
            pytest_assert(self.read_first_pfc_rx() > 0, "Did not receive any PFC frames")

            # Both reads are done while the storm is running, so the time the fanout needs to start and
            # stop the storm is not part of the measurement. The counter is read at some point inside
            # the call, so take the time before and after each read.
            first_read_start = time.time()
            counter_before = self.get_pfc_rx_pause_duration(asic, port_oid, pfc_queue)
            first_read_end = time.time()
            logger.info(f"PFC RX duration at the first read: {counter_before} us")

            time.sleep(STORM_DURATION)

            second_read_start = time.time()
            counter_after = self.get_pfc_rx_pause_duration(asic, port_oid, pfc_queue)
            second_read_end = time.time()
            logger.info(f"PFC RX duration at the second read: {counter_after} us")

            rx_frames = self.get_pfc_rx_frames(asic, port_oid, pfc_queue)
            pytest_assert(wait_until(PFC_RX_WAIT_SEC, 1, 0,
                                     lambda: self.get_pfc_rx_frames(asic, port_oid, pfc_queue) > rx_frames),
                          f"PFC RX frames stopped increasing on {pfc_wd_test_port} queue {pfc_queue} "
                          f"after the second duration read (RX_PKTS={rx_frames})")

            # The port is paused for the whole time between the two reads
            duration_diff = counter_after - counter_before
            min_elapsed_us = (second_read_start - first_read_end) * 1000000
            max_elapsed_us = (second_read_end - first_read_start) * 1000000
            logger.info(f"Duration difference: {duration_diff} us, time between the two reads: "
                        f"{min_elapsed_us:.0f} - {max_elapsed_us:.0f} us")
            pytest_assert(min_elapsed_us * (1 - TOLERANCE) <= duration_diff <= max_elapsed_us * (1 + TOLERANCE),
                          f"PFC RX duration counter is not accurate: {duration_diff} us, expected "
                          f"{min_elapsed_us:.0f} - {max_elapsed_us:.0f} us (+-{TOLERANCE * 100:.0f}%)")

        finally:
            try:
                # The stop template matches the parameters used to start the generator.
                storm_handle.stop_storm()
            finally:
                storm_handle.pfc_frames_number = original_frames_number
                storm_handle.pfc_send_period = original_send_period
                # Keep the fixture's watchdog timers for the next test.
                start_wd_on_ports(duthost, pfc_wd_test_port, setup_info['timers']['pfc_wd_restore_time'],
                                  setup_info['timers']['pfc_wd_detect_time'])

    def test_pfcwd_timer_accuracy(self, duthosts, ptfhost, enum_rand_one_per_hwsku_frontend_hostname,
                                  pfcwd_timer_setup_restore, fanouthosts, set_pfc_time_cisco_8000, save_timer_results):
        """
        Tests PFCwd timer accuracy

        Args:
            duthost (AnsibleHost): DUT instance
            pfcwd_timer_setup_restore (fixture): class scoped autouse setup fixture
        """
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        setup_info = pfcwd_timer_setup_restore
        self.storm_handle = setup_info['storm_handle']
        self.timers = setup_info['timers']
        self.dut = duthost
        self.ptf = ptfhost
        self.fanout = fanouthosts
        self.save_timer_results = save_timer_results
        self.all_detect_time = list()
        self.all_restore_time = list()
        self.all_dut_detect_restore_time = list()
        self.use_first_pfc_rx_as_start_time = not (
            setup_info['hw_pfcwd'] or self.dut.facts['asic_type'] == 'vs' or
            (self.dut.topo_type == 't2' and self.storm_handle.peer_device.os == 'sonic'))
        try:
            if self.dut.topo_type == 't2' and self.storm_handle.peer_device.os == 'sonic':
                for i in range(1, 11):
                    logger.info("--- Pfcwd Timer Test iteration #{}".format(i))
                    self.run_test(setup_info)
                self.verify_pfcwd_timers_t2()
            else:
                for i in range(1, ITERATION_NUM):
                    logger.info("--- Pfcwd Timer Test iteration #{}".format(i))

                    cmd = "show pfc counters"
                    pfcwd_cmd_response = self.dut.shell(cmd, module_ignore_errors=True)
                    logger.debug("loop {} cmd {} rsp {}".format(i, cmd, pfcwd_cmd_response.get('stdout', None)))

                    cmd = "show pfcwd stats"
                    pfcwd_cmd_response = self.dut.shell(cmd, module_ignore_errors=True)
                    logger.debug("loop {} cmd {} rsp {}".format(i, cmd, pfcwd_cmd_response.get('stdout', None)))

                    self.run_test(setup_info)
                self.verify_pfcwd_timers()

        except Exception as e:
            logger.info("exception: ")
            cmd = "show pfc counters"
            pfcwd_cmd_response = self.dut.shell(cmd, module_ignore_errors=True)
            logger.info("pfcwd_cmd {} response: {}".format(cmd, pfcwd_cmd_response.get('stdout', None)))

            cmd = "show pfcwd stats"
            pfcwd_cmd_response = self.dut.shell(cmd, module_ignore_errors=True)
            logger.info("pfcwd_cmd {} response: {}".format(cmd, pfcwd_cmd_response.get('stdout', None)))

            pytest.fail(str(e))

        finally:
            if self.storm_handle:
                self.storm_handle.stop_storm()
