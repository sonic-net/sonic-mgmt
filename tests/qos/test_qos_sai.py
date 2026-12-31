"""SAI thrift-based tests for the QoS feature in SONiC.

This set of test cases verifies QoS, buffer behavior, and buffer drop counter behavior. These are dataplane
tests that depend on the SAI thrift library in order to pause ports/queues and read buffer drop counters as well
as generic drop counters.

Parameters:
    --ptf_portmap <filename> (str): file name of port index to DUT interface alias map. Default is None.
        In case a filename is not provided, a file containing a port indices to aliases map will be generated.

    --disable_test (bool): Disables experimental QoS SAI test cases. Default is True.

    --qos_swap_syncd (bool): Used to install the RPC syncd image before running the tests. Default is True.

    --qos_dst_ports (list) Indices of available DUT test ports to serve as destination ports. Note: This is not port
        index on DUT, rather an index into filtered (excludes lag member ports) DUT ports. Plan is to randomize port
        selection. Default is [0, 1, 3].

    --qos_src_ports (list) Indices of available DUT test ports to serve as source port. Similar note as in
        qos_dst_ports applies. Default is [2].
"""

import ipaddress
import logging
import pytest
import time
import json
import re
from tabulate import tabulate

from tests.common.fixtures.conn_graph_facts import fanout_graph_facts, conn_graph_facts, get_graph_facts    # noqa: F401
from tests.common.fixtures.duthost_utils import (dut_qos_maps,  # noqa: F401
                                                 separated_dscp_to_tc_map_on_uplink, load_dscp_to_pg_map)
from tests.common.fixtures.ptfhost_utils import copy_ptftests_directory                     # noqa: F401
from tests.common.fixtures.ptfhost_utils import copy_saitests_directory                     # noqa: F401
from tests.common.fixtures.ptfhost_utils import copy_tai_directory                          # noqa: F401
from tests.common.fixtures.ptfhost_utils import change_mac_addresses                        # noqa: F401
from tests.common.fixtures.ptfhost_utils import ptf_portmap_file                            # noqa: F401
from tests.common.fixtures.ptfhost_utils import iptables_drop_ipv6_tx                       # noqa: F401
from tests.common.dualtor.dual_tor_utils import dualtor_ports, is_tunnel_qos_remap_enabled  # noqa: F401
from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.pfc_storm import PFCStorm
from tests.common.helpers.pfcwd_helper import set_pfc_timers, start_wd_on_ports
from tests.common.platform.device_utils import list_dut_fanout_connections
from tests.common.utilities import wait_until
from .qos_sai_base import QosSaiBase
from tests.common.helpers.ptf_tests_helper import (downstream_links, upstream_links, select_random_link,  # noqa: F401
                                                   get_stream_ptf_ports, apply_dscp_cfg_setup, apply_dscp_cfg_teardown,
                                                   fetch_test_logs_ptf, select_test_interface_and_ptf_port,
                                                   get_interface_ip_address, detect_portchannel_egress_member)
from tests.common.utilities import get_ipv4_loopback_ip
from tests.common.helpers.base_helper import read_logs
from tests.common.mellanox_data import is_mellanox_device
from tests.common.cisco_data import get_voq_quant_thresholds_cisco, get_device_property

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology('any')
]

PTF_PORT_MAPPING_MODE = 'use_orig_interface'

# Constants for DSCP to PG mapping test
DUMMY_OUTER_SRC_IP = '8.8.8.8'
DUMMY_INNER_SRC_IP = '9.9.9.9'
DUMMY_INNER_DST_IP = '10.10.10.10'
# SAI profile key for lossy headroom counter (PG xoff headroom watermark)
SAI_KEY_INGRESS_PG_XOFF_STAT_LOSSY_HR_ENABLED = "SAI_KEY_INGRESS_PG_XOFF_STAT_LOSSY_HR_ENABLED=1"


def _sai_profile_has_lossy_hr_enabled(duthost):
    """Check if sai.profile on DUT has SAI_KEY_INGRESS_PG_XOFF_STAT_LOSSY_HR_ENABLED=1."""
    if not is_mellanox_device(duthost):
        return False
    platform = duthost.facts.get("platform")
    hwsku = duthost.facts.get("hwsku")
    if not platform or not hwsku:
        return False
    sai_profile_path = f"/usr/share/sonic/device/{platform}/{hwsku}/sai.profile"
    try:
        out = duthost.shell(f"cat {sai_profile_path}", module_ignore_errors=True)
        if out["rc"] != 0:
            return False
        return SAI_KEY_INGRESS_PG_XOFF_STAT_LOSSY_HR_ENABLED in out.get("stdout", "")
    except Exception:
        return False


def _sai_mmu_custom_config_enabled(duthost):
    """Check if the SAI init config on DUT sets sai_mmu_custom_config to 1."""
    sku_dir = "/usr/share/sonic/device/{}/{}".format(duthost.facts.get("platform"), duthost.facts.get("hwsku"))
    out = duthost.shell("cat {}/sai.profile".format(sku_dir), module_ignore_errors=True)
    match = re.search(r"^SAI_INIT_CONFIG_FILE=\S*/([^/\s]+)$", out.get("stdout", ""), re.M)
    if out["rc"] != 0 or not match:
        return False
    out = duthost.shell("grep -Eq '^\\s*sai_mmu_custom_config\\s*[:=]\\s*1\\b' {}/{}".format(sku_dir, match.group(1)),
                        module_ignore_errors=True)
    return out["rc"] == 0


@pytest.fixture(autouse=False)
def enable_lossy_pg_headroom(get_src_dst_asic_and_duts):
    duthost = get_src_dst_asic_and_duts["src_dut"]
    is_enable_lossy_pg_headroom = _sai_profile_has_lossy_hr_enabled(duthost)
    if is_enable_lossy_pg_headroom:
        watermark_stat_type = "PG_WATERMARK_STAT"
        original_interval = duthost.get_counter_poll_status()[watermark_stat_type]["interval"]
        original_status = duthost.get_counter_poll_status()[watermark_stat_type]["status"]
        if original_status == "disable":
            duthost.set_counter_poll_status(watermark_stat_type, "enable")
        new_poll_interval = 5000  # 5 seconds
        duthost.set_counter_poll_interval(watermark_stat_type, new_poll_interval)

    yield is_enable_lossy_pg_headroom

    if is_enable_lossy_pg_headroom:
        duthost.set_counter_poll_interval(watermark_stat_type, original_interval)
        if original_status == "disable":
            duthost.set_counter_poll_status(watermark_stat_type, "disable")


@pytest.fixture(autouse=True)
def ignore_expected_loganalyzer_exception(get_src_dst_asic_and_duts, loganalyzer, duthosts):
    """ignore the syslog ERR syncd0#syncd: [03:00.0] brcm_sai_set_switch_
       attribute:1920 updating switch mac addr failed with error -2"""
    ignore_regex = [
        ".*ERR syncd[0-9]*#syncd.*brcm_sai_set_switch_attribute.*updating switch mac addr failed with error.*",
        # The following error log is related to the bug of https://github.com/sonic-net/sonic-buildimage/issues/13265
        ".*ERR lldp[0-9]*#lldpmgrd.*Command failed.*lldpcli.*configure.*ports.*unable to connect to socket.*",
        ".*ERR lldp[0-9]*#lldpmgrd.*Command failed.*lldpcli.*configure.*ports.*lldp.*unknown command from argument"
        ".*configure.*command was failed.*times, disabling retry.*",
        # Error related to syncd socket-timeout intermittenly
        ".*ERR syncd[0-9]*#dsserve: _ds2tty broken pipe.*"
    ]

    if loganalyzer:
        for a_dut in get_src_dst_asic_and_duts['all_duts']:
            hwsku = a_dut.facts["hwsku"]
            if "7050" in hwsku and "QX" in hwsku.upper():
                logger.info("ignore memory threshold check for 7050qx")
                # ERR memory_threshold_check: Free memory 381608 is less then free memory threshold 400382.4
                ignore_regex.append(".*ERR memory_threshold_check: Free memory .* is less then free memory threshold.*")
            loganalyzer[a_dut.hostname].ignore_regex.extend(ignore_regex)
        if 't2' in duthosts.tbinfo['topo']['name']:
            for duthost in duthosts.frontend_nodes:
                if (duthost.sonichost.facts['platform_asic'] == 'broadcom-dnx'
                        and duthost not in get_src_dst_asic_and_duts['all_duts']):
                    igx = [".*ERR syncd[0-9]*#syncd.*brcm_sai_set_switch_attribute.*updating switch mac addr"
                           " failed with error.*"]
                    loganalyzer[duthost.hostname].ignore_regex.extend(igx)


@pytest.fixture(autouse=False)
def check_skip_shared_res_test(
        sharedResSizeKey, dutQosConfig,
        get_src_dst_asic_and_duts, dutConfig):
    qosConfig = dutQosConfig["param"]
    src_dut_index = get_src_dst_asic_and_duts['src_dut_index']
    src_asic_index = get_src_dst_asic_and_duts['src_asic_index']
    dst_dut_index = get_src_dst_asic_and_duts['dst_dut_index']
    dst_asic_index = get_src_dst_asic_and_duts['dst_asic_index']
    src_testPortIps = dutConfig["testPortIps"][src_dut_index][src_asic_index]
    dst_testPortIps = dutConfig["testPortIps"][dst_dut_index][dst_asic_index]

    if sharedResSizeKey not in qosConfig.keys():
        pytest.skip(
            "Shared reservation size parametrization '%s' "
            "is not enabled" % sharedResSizeKey)

    if "skip" in qosConfig[sharedResSizeKey]:
        # Skip if buffer pools and profiles are not be present,
        # marked by qos param generator
        pytest.skip(qosConfig[sharedResSizeKey]["skip"])

    src_port_idx_to_id = list(src_testPortIps.keys())
    dst_port_idx_to_id = list(dst_testPortIps.keys())
    # Translate requested port indices to available port IDs
    try:
        src_port_ids = [src_port_idx_to_id[idx] for idx in qosConfig[sharedResSizeKey]["src_port_i"]]
        dst_port_ids = [dst_port_idx_to_id[idx] for idx in qosConfig[sharedResSizeKey]["dst_port_i"]]
        return (True, src_port_ids, dst_port_ids)
    except IndexError:
        # Not enough ports.
        pytest.skip(
            "This test cannot be run since there are not enough ports."
            " Pls see qos.yaml for the port idx's that are needed.")


def get_portspeed_cablelen(asic_instance):
    config_facts = asic_instance.config_facts(source="running")["ansible_facts"]
    buffer_pg = config_facts["BUFFER_PG"]
    for intf, value_of_intf in buffer_pg.items():
        if "Ethernet-BP" in intf:
            continue
        for _, v in value_of_intf.items():
            if "pg_lossless" in v['profile']:
                profileName = v['profile']
                logger.info("Lossless Buffer profile is {}".format(profileName))
                m = re.search("^pg_lossless_([0-9]+_[0-9]+m)_profile", profileName)
                pytest_assert(m.group(1), "Cannot find port speed cable length")
                return m.group(1)
    return ""


@pytest.fixture(autouse=False)
def check_skip_xon_hysteresis_test(xonHysteresisKey, dutQosConfig,
                                   get_src_dst_asic_and_duts, dutConfig):
    portSpeedCableLength = dutQosConfig["portSpeedCableLength"]
    qosConfig = dutQosConfig["param"][portSpeedCableLength]
    src_dut_index = get_src_dst_asic_and_duts['src_dut_index']
    src_asic_index = get_src_dst_asic_and_duts['src_asic_index']
    dst_dut_index = get_src_dst_asic_and_duts['dst_dut_index']
    dst_asic_index = get_src_dst_asic_and_duts['dst_asic_index']
    src_testPortIps = dutConfig["testPortIps"][src_dut_index][src_asic_index]
    dst_testPortIps = dutConfig["testPortIps"][dst_dut_index][dst_asic_index]

    if xonHysteresisKey not in qosConfig.keys():
        pytest.skip(
            "Xon Hysteresis parametrization '%s' "
            "is not enabled" % xonHysteresisKey)

    src_port_idx_to_id = list(src_testPortIps.keys())
    dst_port_idx_to_id = list(dst_testPortIps.keys())
    # Translate requested port indices to available port IDs
    try:
        src_port_ids = [src_port_idx_to_id[idx] for idx in qosConfig[xonHysteresisKey]["src_port_i"]]
        dst_port_ids = [dst_port_idx_to_id[idx] for idx in qosConfig[xonHysteresisKey]["dst_port_i"]]
        return (True, src_port_ids, dst_port_ids)
    except IndexError:
        # Not enough ports.
        pytest.skip(
            "This test cannot be run since there are not enough ports."
            " Pls see qos.yaml for the port idx's that are needed.")


def skip_test_on_no_lossless_pg(portSpeedCableLength):
    if portSpeedCableLength == "0_0m":
        pytest.skip("skip the test due to no buffer lossless pg")


class TestQosSai(QosSaiBase):
    """TestQosSai derives from QosSaiBase and contains collection of QoS SAI test cases.

    Note:
        This test implicitly verifies that buffer drop counters (i.e. SAI_PORT_IN/OUT_DROPPED_PKTS)
        are working as expected by verifying the drop counters everywhere that normal drop counters
        are verified.
    """

    @pytest.fixture(scope="class", autouse=True)
    def setup(self, disable_voq_watchdog_class_scope):
        return

    @pytest.fixture(scope='function')
    def change_port_speed(
            self, request, ptfhost, duthosts, dutTestParams, dutConfig, tbinfo,
            get_src_dst_asic_and_duts, releaseAllPorts, handleFdbAging, lower_tor_host):
        """When port_target_speed is not None, change dut dst port speed and the corresponding port speed,
           and then recover them.
        """
        target_speed = request.config.getoption("--port_target_speed")
        is_change_sport_speed = False

        if target_speed:
            logger.info("target speed is {}".format(target_speed))
            duthost = get_src_dst_asic_and_duts['src_dut']
            dut_dst_port = dutConfig['dutInterfaces'][dutConfig["testPorts"]["dst_port_id"]]
            dut_int_status = duthost.get_interfaces_status()
            original_speed = dut_int_status[dut_dst_port]["speed"].replace("G", "000")

            if int(target_speed) < int(original_speed):
                fanouthosts = request.getfixturevalue("fanouthosts")
                fanout_port_list = []

                def _get_dut_change_speed_port_list():
                    src_mgFacts = duthost.get_extended_minigraph_facts(tbinfo)
                    portchannels = src_mgFacts["minigraph_portchannels"]
                    dut_port_list = [dut_dst_port]
                    for po, po_info in portchannels.items():
                        if dut_dst_port in po_info['members']:
                            dut_port_list = po_info['members']
                            break
                    logger.info("dut port list :{}".format(dut_port_list))
                    return dut_port_list

                def _get_fanout_and_fanout_change_speed_port_list(dut_port_list):
                    for dut_port, fanout, fanout_port in list_dut_fanout_connections(duthost, fanouthosts):
                        if dut_port in dut_port_list:
                            fanout_port_list.append(fanout_port)
                            fanout_host = fanout
                    logger.info("fanout port list :{}".format(fanout_port_list))
                    return fanout_host

                def _update_target_speed(fanout_host, target_speed, dut_port_list):
                    logger.info("Get one speed that is smaller or equal than target speed")
                    all_dut_speeds = duthost.get_supported_speeds(dut_port_list[0])
                    all_fanout_speeds = fanout_host.get_supported_speeds(fanout_port_list[0])
                    common_speeds = list(set(all_dut_speeds).intersection(set(all_fanout_speeds)))
                    if target_speed not in common_speeds:
                        min_speed = common_speeds[0]
                        for speed in common_speeds:
                            if int(min_speed) > int(speed):
                                min_speed = speed
                            target_speed = min_speed
                    logger.info("Updated target_speed is {}".format(target_speed))
                    return target_speed

                def _set_speed_and_populate_arp(fanout_host, speed, dut_port_list):
                    for dut_port in dut_port_list:
                        logger.info('DUT: Set {} speed to {}'.format(dut_port, speed))
                        duthost.shell("sudo config interface speed {} {}".format(dut_port, speed))
                    for fanout_port in fanout_port_list:
                        logger.info('Fanout: Set {} speed to {}'.format(fanout_host, speed))
                        fanout_host.set_speed(fanout_port, speed)
                    wait_until(60, 1, 0, duthost.links_status_up, dut_port_list)

                    logger.info("populate arp, because change speed will cause port flap")
                    self.populate_arp_entries(
                        get_src_dst_asic_and_duts, ptfhost, dutTestParams, dutConfig,
                        releaseAllPorts, handleFdbAging, tbinfo, lower_tor_host)

                dut_port_list = _get_dut_change_speed_port_list()
                fanout_host = _get_fanout_and_fanout_change_speed_port_list(dut_port_list)
                target_speed = _update_target_speed(fanout_host, target_speed, dut_port_list)

                if int(target_speed) < int(original_speed):
                    logger.info("Change speed to {}".format(target_speed))
                    is_change_sport_speed = True
                    _set_speed_and_populate_arp(fanout_host, target_speed, dut_port_list)

        yield

        if is_change_sport_speed:
            logger.info("Restore speed to {}".format(original_speed))
            _set_speed_and_populate_arp(fanout_host, original_speed, dut_port_list)

    def check_and_set_ecn_status(self, duthost, qosConfig, expected_status='on'):
        ecn_status = ''
        if duthost.sonichost.is_multi_asic:
            status = []
            for asic in duthost.asics:
                cmd_output = duthost.shell("sudo ecnconfig -n asic{} -q {}".format(
                    asic.asic_index, qosConfig["dscp"]), module_ignore_errors=True)
                if cmd_output['rc'] != 0:
                    pytest.skip("command failed for ecnconfig on/off status")
                else:
                    ecn_status = cmd_output['stdout_lines'][1].split(':')[1].strip()
                    if ecn_status != expected_status:
                        duthost.shell("sudo ecnconfig -n asic{} -q {} {}".format(
                            asic.asic_index, qosConfig["dscp"], expected_status), module_ignore_errors=True)
                cmd_output = duthost.shell("sudo ecnconfig -n asic{} -q {}".format(
                    asic.asic_index, qosConfig["dscp"]), module_ignore_errors=True)
                status.append(cmd_output['stdout_lines'][1].split(':')[1].strip())
            ecn_status = 'on' if all("on" in status for status in status) else 'off'

        else:
            cmd_output = duthost.shell("sudo ecnconfig -q {}".format(qosConfig["dscp"]), module_ignore_errors=True)
            if cmd_output['rc'] != 0:
                pytest.skip("command failed for ecnconfig on/off status")
            else:
                ecn_status = cmd_output['stdout_lines'][1].split(':')[1].strip()
                if ecn_status != expected_status:
                    duthost.shell("sudo ecnconfig -q {} {}".format(qosConfig["dscp"], expected_status),
                                  module_ignore_errors=True)
                cmd_output = duthost.shell("sudo ecnconfig -q {}".format(qosConfig["dscp"]), module_ignore_errors=True)
            ecn_status = 'on' if "on" in cmd_output['stdout_lines'][1].split(':')[1].strip() else 'off'

        return ecn_status

    def testParameter(
        self, duthosts, get_src_dst_asic_and_duts, dutConfig, dutQosConfig, ingressLosslessProfile,
        ingressLossyProfile, egressLosslessProfile, dualtor_ports_for_duts
    ):
        logger.info("asictype {}".format(get_src_dst_asic_and_duts['src_dut'].facts["asic_type"]))
        logger.info("config {}".format(dutConfig))
        logger.info("qosConfig {}".format(dutQosConfig))
        logger.info("dualtor_ports {}".format(dualtor_ports_for_duts))

    @pytest.mark.parametrize("xoffProfile", ["xoff_1", "xoff_2", "xoff_3", "xoff_4"])
    def testQosSaiPfcXoffLimit(
        self, xoffProfile, duthosts, get_src_dst_asic_and_duts,
        ptfhost, dutTestParams, dutConfig, dutQosConfig,
        ingressLosslessProfile, egressLosslessProfile, change_lag_lacp_timer
    ):
        # NOTE: this test will be skipped for t2 cisco 8800 if it's not xoff_1 or xoff_2
        """
            Test QoS SAI XOFF limits

            Args:
                xoffProfile (pytest parameter): XOFF profile
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                dutQosConfig (Fixture, dict): Map containing DUT host QoS configuration
                ingressLosslessProfile (Fxiture): Map of egress lossless buffer profile attributes
                egressLosslessProfile (Fxiture): Map of egress lossless buffer profile attributes
                set_static_route (Fixture): Setup the static route if the src
                                            and dst ASICs are different.

            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        normal_profile = ["xoff_1", "xoff_2"]
        if not dutConfig["dualTor"] and xoffProfile not in normal_profile:
            pytest.skip(
                "Additional DSCPs are not supported on non-dual ToR ports")

        portSpeedCableLength = dutQosConfig["portSpeedCableLength"]
        skip_test_on_no_lossless_pg(portSpeedCableLength)
        if dutTestParams['hwsku'] in self.BREAKOUT_SKUS and 'backend' not in dutTestParams['topo']:
            qosConfig = dutQosConfig["param"][portSpeedCableLength]["breakout"]
        else:
            qosConfig = dutQosConfig["param"][portSpeedCableLength]

        self.updateTestPortIdIp(dutConfig, get_src_dst_asic_and_duts)

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update({"test_port_ids": dutConfig["testPortIds"]})
        testParams.update({
            "dut_asic": dutConfig["dutAsic"],
            "dscp": qosConfig[xoffProfile]["dscp"],
            "ecn": qosConfig[xoffProfile]["ecn"],
            "pg": qosConfig[xoffProfile]["pg"],
            "buffer_max_size": ingressLosslessProfile["size"],
            "queue_max_size": egressLosslessProfile["static_th"],
            "dst_port_id": dutConfig["testPorts"]["dst_port_id"],
            "dst_port_ip": dutConfig["testPorts"]["dst_port_ip"],
            "src_port_id": dutConfig["testPorts"]["src_port_id"],
            "src_port_ip": dutConfig["testPorts"]["src_port_ip"],
            "src_port_vlan": dutConfig["testPorts"]["src_port_vlan"],
            "pkts_num_leak_out": qosConfig["pkts_num_leak_out"],
            "pkts_num_trig_pfc": qosConfig[xoffProfile]["pkts_num_trig_pfc"],
            "pkts_num_trig_ingr_drp": qosConfig[xoffProfile]["pkts_num_trig_ingr_drp"],
            "hwsku": dutTestParams['hwsku'],
            "src_dst_asic_diff": get_src_dst_asic_and_duts['src_asic'] != get_src_dst_asic_and_duts['dst_asic']
        })

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
        else:
            testParams["platform_asic"] = None

        if "pkts_num_egr_mem" in list(qosConfig.keys()):
            testParams["pkts_num_egr_mem"] = qosConfig["pkts_num_egr_mem"]

        if "pkts_num_margin" in list(qosConfig[xoffProfile].keys()):
            testParams["pkts_num_margin"] = qosConfig[xoffProfile]["pkts_num_margin"]

        if "packet_size" in list(qosConfig[xoffProfile].keys()):
            testParams["packet_size"] = qosConfig[xoffProfile]["packet_size"]

        if 'cell_size' in list(qosConfig[xoffProfile].keys()):
            testParams["cell_size"] = qosConfig[xoffProfile]["cell_size"]

        self.set_test_params_descriptor_size(dutQosConfig, testParams)

        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.PFCtest", testParams=testParams
        )

    @pytest.mark.parametrize("xonProfile", ["xon_1", "xon_2", "xon_3", "xon_4"])
    def testPfcStormWithSharedHeadroomOccupancy(
        self, xonProfile, ptfhost, fanouthosts, conn_graph_facts,  fanout_graph_facts,              # noqa: F811
        dutTestParams, dutConfig, dutQosConfig, sharedHeadroomPoolSize, ingressLosslessProfile, localhost
    ):
        """
            Verify if the PFC Frames are not sent from the DUT after a PFC Storm from peer link.
            Ingress PG occupancy must cross into shared headroom region when the PFC Storm is seen
            Only for MLNX Platforms

            Args:
                xonProfile (pytest parameter): XON profile
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                fanout_graph_facts(fixture) : fanout graph info
                fanouthosts(AnsibleHost): fanout instance
                dutQosConfig (Fixture, dict): Map containing DUT host QoS configuration
                ingressLosslessProfile (Fxiture): Map of egress lossless buffer profile attributes

            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        # NOTE: this is a mellanox test only and will be skipped for cisco 8800
        normal_profile = ["xon_1", "xon_2"]
        if not dutConfig["dualTor"] and xonProfile not in normal_profile:
            pytest.skip(
                "Additional DSCPs are not supported on non-dual ToR ports")

        if dutTestParams["basicParams"]["sonic_asic_type"] != "mellanox":
            pytest.skip("This Test Case is only meant for Mellanox ASIC")

        if not sharedHeadroomPoolSize or sharedHeadroomPoolSize == "0":
            pytest.skip("Shared Headroom has to be enabled for this test")

        portSpeedCableLength = dutQosConfig["portSpeedCableLength"]
        skip_test_on_no_lossless_pg(portSpeedCableLength)
        if xonProfile in list(dutQosConfig["param"][portSpeedCableLength].keys()):
            qosConfig = dutQosConfig["param"][portSpeedCableLength]
        else:
            if dutTestParams['hwsku'] in self.BREAKOUT_SKUS and 'backend' not in dutTestParams['topo']:
                qosConfig = dutQosConfig["param"][portSpeedCableLength]["breakout"]
            else:
                qosConfig = dutQosConfig["param"]

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update({
            "dscp": qosConfig[xonProfile]["dscp"],
            "ecn": qosConfig[xonProfile]["ecn"],
            "pg": qosConfig[xonProfile]["pg"],
            "buffer_max_size": ingressLosslessProfile["size"],
            "dst_port_id": dutConfig["testPorts"]["dst_port_id"],
            "dst_port_ip": dutConfig["testPorts"]["dst_port_ip"],
            "src_port_id": dutConfig["testPorts"]["src_port_id"],
            "src_port_ip": dutConfig["testPorts"]["src_port_ip"],
            "src_port_vlan": dutConfig["testPorts"]["src_port_vlan"],
            "pkts_num_trig_pfc": qosConfig[xonProfile]["pkts_num_trig_pfc"],
            "pkts_num_private_headrooom": dutQosConfig["param"]["pkts_num_private_headrooom"]
        })

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
        else:
            testParams["platform_asic"] = None

        if "packet_size" in list(qosConfig[xonProfile].keys()):
            testParams["packet_size"] = qosConfig[xonProfile]["packet_size"]
        if 'cell_size' in list(qosConfig[xonProfile].keys()):
            testParams["cell_size"] = qosConfig[xonProfile]["cell_size"]

        self.set_test_params_descriptor_size(dutQosConfig, testParams)

        # Params required for generating a PFC Storm
        duthost = dutConfig["srcDutInstance"]
        pfcwd_timers = set_pfc_timers()
        pfcwd_test_port_id = dutConfig["testPorts"]["src_port_id"]
        pfcwd_test_port = dutConfig["dutInterfaces"][pfcwd_test_port_id]
        fanout_neighbors = conn_graph_facts["device_conn"][duthost.hostname]
        peerdevice = fanout_neighbors[pfcwd_test_port]["peerdevice"]
        peerport = fanout_neighbors[pfcwd_test_port]["peerport"]
        peerdevice_hwsku = get_graph_facts(duthost, localhost, peerdevice)["device_info"][peerdevice]["HwSku"]
        peer_info = {
            'peerdevice': peerdevice,
            'hwsku': peerdevice_hwsku,
            'pfc_fanout_interface': peerport
        }
        queue_index = qosConfig[xonProfile]["pg"]
        frames_number = 100000000

        logging.info("PFC Storm Gen Params \n DUT iface: {} Fanout iface : {}\
                      queue_index: {} peer_info: {}".format(pfcwd_test_port,
                                                            peerport,
                                                            queue_index,
                                                            peer_info))

        # initialize PFC Storm Handler
        storm_hndle = PFCStorm(duthost, fanout_graph_facts, fanouthosts,
                               pfc_queue_idx=queue_index,
                               pfc_frames_number=frames_number,
                               peer_info=peer_info)
        storm_hndle.deploy_pfc_gen()

        # check if pfcwd status is enabled before running the test
        prev_state = duthost.shell(
            'sonic-db-cli CONFIG_DB HGETALL "PFC_WD|{}"'.format(pfcwd_test_port))['stdout']
        prev_poll_interval = duthost.shell(
            'sonic-db-cli CONFIG_DB HGET "PFC_WD|GLOBAL" POLL_INTERVAL')['stdout']

        try:
            prev_state = json.loads(prev_state)
        except Exception as e:
            logging.debug(
                "Exception: {}, PFC_WD State: {}".format(str(e), prev_state))
            prev_state = {}

        try:
            prev_poll_interval = int(prev_poll_interval)
            if int(pfcwd_timers['pfc_wd_poll_time']) > prev_poll_interval:
                pfcwd_timers['pfc_wd_poll_time'] = str(prev_poll_interval)
        except Exception as e:
            logging.debug("Exception: {}, Poll Interval: {}".format(
                str(e), prev_poll_interval))
            prev_poll_interval = 0

        # set poll interval for pfcwd
        duthost.command("pfcwd interval {}".format(
            pfcwd_timers['pfc_wd_poll_time']))

        logger.info("--- Start Pfcwd on port {}".format(pfcwd_test_port))
        start_wd_on_ports(duthost,
                          pfcwd_test_port,
                          pfcwd_timers['pfc_wd_restore_time'],
                          pfcwd_timers['pfc_wd_detect_time'])

        try:
            logger.info("---  Fill the ingress buffers ---")
            self.runPtfTest(
                ptfhost, testCase="sai_qos_tests.PtfFillBuffer", testParams=testParams
            )

            # Trigger PfcWd
            storm_hndle.start_storm()
            logger.info("PfcWd Status: {}".format(
                duthost.command("pfcwd show stats")["stdout_lines"]))
            time.sleep(10)
            storm_hndle.stop_storm()
            logger.info("PfcWd Status: {}".format(
                duthost.command("pfcwd show stats")["stdout_lines"]))

            logger.info(
                "---  Enable dst iface and verify if the PFC frames are not sent from src port ---")
            self.runPtfTest(
                ptfhost, testCase="sai_qos_tests.PtfReleaseBuffer", testParams=testParams
            )
        except Exception as e:
            raise e
        finally:
            if prev_state:
                logger.info(
                    "--- Restore original config {} for PfcWd on {} ---".format(prev_state, pfcwd_test_port))
                start_wd_on_ports(duthost,
                                  pfcwd_test_port,
                                  prev_state.get("restoration_time", "200"),
                                  prev_state.get("detection_time", "200"),
                                  prev_state.get("action", "drop"))
            else:
                logger.info("--- Stop PfcWd on {} ---".format(pfcwd_test_port))
                duthost.command("pfcwd stop {}".format(pfcwd_test_port))

            if prev_poll_interval:
                logger.info(
                    "--- Restore original poll interval {} ---".format(prev_poll_interval))
                duthost.command("pfcwd interval {}".format(prev_poll_interval))
            else:
                logger.info("--- Set Default Polling Interval ---".format())
                duthost.command("pfcwd interval {}".format("200"))

            self.runPtfTest(
                ptfhost, testCase="sai_qos_tests.PtfEnableDstPorts", testParams=testParams
            )

    @pytest.mark.parametrize("xonProfile", ["xon_1", "xon_2", "xon_3", "xon_4"])
    def testQosSaiPfcXonLimit(
        self, get_src_dst_asic_and_duts, xonProfile, ptfhost, dutTestParams, dutConfig, dutQosConfig,
        ingressLosslessProfile, change_lag_lacp_timer
    ):
        # NOTE: cisco 8800 will skip this test if it's not xon_1 or xon_2
        """
            Test QoS SAI XON limits

            Args:
                xonProfile (pytest parameter): XON profile
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                dutQosConfig (Fixture, dict): Map containing DUT host QoS configuration
                ingressLosslessProfile (Fxiture): Map of egress lossless buffer profile attributes

            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        normal_profile = ["xon_1", "xon_2"]
        if not dutConfig["dualTor"] and xonProfile not in normal_profile:
            pytest.skip(
                "Additional DSCPs are not supported on non-dual ToR ports")

        portSpeedCableLength = dutQosConfig["portSpeedCableLength"]
        skip_test_on_no_lossless_pg(portSpeedCableLength)
        if xonProfile in list(dutQosConfig["param"][portSpeedCableLength].keys()):
            qosConfig = dutQosConfig["param"][portSpeedCableLength]
        else:
            if dutTestParams['hwsku'] in self.BREAKOUT_SKUS and 'backend' not in dutTestParams['topo']:
                qosConfig = dutQosConfig["param"][portSpeedCableLength]["breakout"]
            else:
                qosConfig = dutQosConfig["param"]

        self.updateTestPortIdIp(dutConfig, get_src_dst_asic_and_duts)

        dst_port_count = set([
            dutConfig["testPorts"]["dst_port_id"],
            dutConfig["testPorts"]["dst_port_2_id"],
            dutConfig["testPorts"]["dst_port_3_id"],
        ])

        if len(dst_port_count) != 3:
            pytest.skip(
                "PFC Xon Limit test: Need at least 3 destination ports")

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update({"test_port_ids": dutConfig["testPortIds"]})
        testParams.update({
            "dscp": qosConfig[xonProfile]["dscp"],
            "ecn": qosConfig[xonProfile]["ecn"],
            "pg": qosConfig[xonProfile]["pg"],
            "buffer_max_size": ingressLosslessProfile["size"],
            "dst_port_id": dutConfig["testPorts"]["dst_port_id"],
            "dst_port_ip": dutConfig["testPorts"]["dst_port_ip"],
            "dst_port_2_id": dutConfig["testPorts"]["dst_port_2_id"],
            "dst_port_2_ip": dutConfig["testPorts"]["dst_port_2_ip"],
            "dst_port_3_id": dutConfig["testPorts"]["dst_port_3_id"],
            "dst_port_3_ip": dutConfig["testPorts"]["dst_port_3_ip"],
            "src_port_id": dutConfig["testPorts"]["src_port_id"],
            "src_port_ip": dutConfig["testPorts"]["src_port_ip"],
            "src_port_vlan": dutConfig["testPorts"]["src_port_vlan"],
            "pkts_num_trig_pfc": qosConfig[xonProfile]["pkts_num_trig_pfc"],
            "pkts_num_dismiss_pfc": qosConfig[xonProfile]["pkts_num_dismiss_pfc"],
            "pkts_num_leak_out": dutQosConfig["param"][portSpeedCableLength]["pkts_num_leak_out"],
            "hwsku": dutTestParams['hwsku'],
            "pkts_num_egr_mem": qosConfig[xonProfile].get('pkts_num_egr_mem', None),
            "src_dst_asic_diff": get_src_dst_asic_and_duts['src_asic'] != get_src_dst_asic_and_duts['dst_asic'],
            "dut_asic": dutConfig["dutAsic"]
        })

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
        else:
            testParams["platform_asic"] = None

        if "pkts_num_egr_mem" in list(qosConfig.keys()):
            testParams["pkts_num_egr_mem"] = qosConfig["pkts_num_egr_mem"]

        if "pkts_num_hysteresis" in list(qosConfig[xonProfile].keys()):
            testParams["pkts_num_hysteresis"] = qosConfig[xonProfile]["pkts_num_hysteresis"]

        if "pkts_num_margin" in list(qosConfig[xonProfile].keys()):
            testParams["pkts_num_margin"] = qosConfig[xonProfile]["pkts_num_margin"]

        if "packet_size" in list(qosConfig[xonProfile].keys()):
            testParams["packet_size"] = qosConfig[xonProfile]["packet_size"]

        if 'cell_size' in list(qosConfig[xonProfile].keys()):
            testParams["cell_size"] = qosConfig[xonProfile]["cell_size"]

        self.set_test_params_descriptor_size(dutQosConfig, testParams)

        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.PFCXonTest", testParams=testParams
        )

    @pytest.mark.parametrize(
        "LosslessVoqProfile",
        ["lossless_voq_1", "lossless_voq_2",
         "lossless_voq_3", "lossless_voq_4"])
    def testQosSaiLosslessVoq(
            self, LosslessVoqProfile, ptfhost, dutTestParams, dutConfig,
            dutQosConfig, get_src_dst_asic_and_duts
    ):
        """
            Test QoS SAI XOFF limits for various voq mode configurations
            Args:
                LosslessVoqProfile (pytest parameter): LosslessVoq Profile
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut
                    interfaces, test port IDs, test port IPs, configuration.
                dutQosConfig (Fixture, dict): Map containing DUT host QoS
                    configuration
                get_src_dst_asic_and_duts(Fixture, dict): Map containing the
                    src/dst asics, and duts.
            Returns:
                None
            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        if not get_src_dst_asic_and_duts['single_asic_test']:
            pytest.skip(
                "This test needs to be revisited later, for the case "
                "where src and dst ASICs are different.")
        if dutTestParams["basicParams"]["sonic_asic_type"] == 'cisco-8000':
            # This test is applicable for fair-voq (src_port) and split-voq (src_port_flow_hash).
            src_dut = get_src_dst_asic_and_duts['src_dut']
            src_asic = src_dut.asic_instance()
            asic_index = src_asic.asic_index if src_asic.get_asic_namespace() else None
            voq_allocation_mode = get_device_property(src_dut, "voq_allocation_mode", asic_index)
            if voq_allocation_mode not in ("src_port", "src_port_flow_hash"):
                pytest.skip("LosslessVoq: requires fair-voq (src_port) or split-voq "
                            "(src_port_flow_hash), found '{}'.".format(voq_allocation_mode))
        portSpeedCableLength = dutQosConfig["portSpeedCableLength"]
        if dutTestParams['hwsku'] in self.BREAKOUT_SKUS and 'backend' not in dutTestParams['topo']:
            qosConfig = dutQosConfig["param"][portSpeedCableLength]["breakout"]
        else:
            qosConfig = dutQosConfig["param"][portSpeedCableLength]
        self.updateTestPortIdIp(dutConfig, get_src_dst_asic_and_duts,
                                portSpeedCableLength, qosConfig[LosslessVoqProfile])

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        # Swapping the src_port_*_id with all available src ports, src_port* are
        # not available in this structure anymore.
        testParams.update({
            "dscp": qosConfig[LosslessVoqProfile]["dscp"],
            "ecn": qosConfig[LosslessVoqProfile]["ecn"],
            "pg": qosConfig[LosslessVoqProfile]["pg"],
            "dst_port_id": dutConfig["testPorts"]["dst_port_id"],
            "dst_port_ip": dutConfig["testPorts"]["dst_port_ip"],
            "src_port_id": dutConfig["testPorts"]["src_port_id"],
            "src_port_ip": dutConfig["testPorts"]["src_port_ip"],
            "src_port_1_id": dutConfig["testPorts"]["dst_port_2_id"],
            "src_port_1_ip": dutConfig["testPorts"]["dst_port_2_ip"],
            "src_port_2_id": dutConfig["testPorts"]["dst_port_3_id"],
            "src_port_2_ip": dutConfig["testPorts"]["dst_port_3_ip"],
            "num_of_flows": qosConfig[LosslessVoqProfile]["num_of_flows"],
            "pkts_num_leak_out": qosConfig["pkts_num_leak_out"],
            "pkts_num_trig_pfc": qosConfig[LosslessVoqProfile]
            ["pkts_num_trig_pfc"]
        })

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = \
                dutTestParams["basicParams"]["platform_asic"]
        else:
            testParams["platform_asic"] = None

        if "pkts_num_margin" in qosConfig[LosslessVoqProfile].keys():
            testParams["pkts_num_margin"] = \
                qosConfig[LosslessVoqProfile]["pkts_num_margin"]

        if "packet_size" in qosConfig[LosslessVoqProfile].keys():
            testParams["packet_size"] = \
                qosConfig[LosslessVoqProfile]["packet_size"]

        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.LosslessVoq", testParams=testParams
        )

    def testQosSaiHeadroomPoolSize(
        self, duthosts, get_src_dst_asic_and_duts, ptfhost, dutTestParams, dutConfig, dutQosConfig,
            ingressLosslessProfile, iptables_drop_ipv6_tx, change_lag_lacp_timer,  # noqa: F811
            permit_only_test_traffic_on_fanout):
        # NOTE: cisco-8800 will skip this test since there are no headroom pool
        """
            Test QoS SAI Headroom pool size

            Args:
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                dutQosConfig (Fixture, dict): Map containing DUT host QoS configuration
                ingressLosslessProfile (Fxiture): Map of egress lossless buffer profile attributes

            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """

        portSpeedCableLength = dutQosConfig["portSpeedCableLength"]
        skip_test_on_no_lossless_pg(portSpeedCableLength)
        qosConfig = dutQosConfig["param"][portSpeedCableLength]
        testPortIps = dutConfig["testPortIps"]

        if 'hdrm_pool_size' not in list(qosConfig.keys()):
            pytest.skip("Headroom pool size is not enabled on this DUT")

        # if no enough ports, src_port_ids is empty list, skip the test
        if not qosConfig['hdrm_pool_size'].get('src_port_ids', None):
            pytest.skip("No enough test ports on this DUT")

        # run 4 pgs and 4 dscps test for dualtor and T1 dualtor scenario
        if not dutConfig['dualTor'] and not dutConfig['dualTorScenario']:
            qosConfig['hdrm_pool_size']['pgs'] = qosConfig['hdrm_pool_size']['pgs'][:2]
            qosConfig['hdrm_pool_size']['dscps'] = qosConfig['hdrm_pool_size']['dscps'][:2]

        src_dut_index = get_src_dst_asic_and_duts['src_dut_index']
        dst_dut_index = get_src_dst_asic_and_duts['dst_dut_index']
        src_asic_index = get_src_dst_asic_and_duts['src_asic_index']
        dst_asic_index = get_src_dst_asic_and_duts['dst_asic_index']

        if ('platform_asic' in dutTestParams["basicParams"] and
                dutTestParams["basicParams"]["platform_asic"] == "broadcom"):
            pytest.skip("No enough test ports on this DUT")

        if dutTestParams["basicParams"].get("platform_asic") == 'broadcom-dnx' \
                and get_src_dst_asic_and_duts['src_dut'].facts.get('modular_chassis'):
            # for 100G port speed the number of ports required to fill headroom is huge,
            # hence skipping the test with speed 100G or cable length of 2k
            if portSpeedCableLength not in ['400000_120000m']:
                pytest.skip("Insufficient number of ports to fill the headroom")
            # Need to adjust hdrm_pool_size src_port_ids, dst_port_id and pgs_num based on how many source and dst ports
            # present
            src_ports = dutConfig['testPortIds'][src_dut_index][src_asic_index]
            if len(duthosts) == 1:
                if len(src_ports) < 3:
                    pytest.skip("Insufficient number of src ports for testQosSaiHeadroomPoolSize")
                qosConfig["hdrm_pool_size"]["src_port_ids"] = src_ports[1:3]
                qosConfig["hdrm_pool_size"]["pgs_num"] = 2 * len(qosConfig["hdrm_pool_size"]["src_port_ids"])
            else:
                if len(src_ports) < 5:
                    pytest.skip("Insufficient number of src ports for testQosSaiHeadroomPoolSize")
                qosConfig["hdrm_pool_size"]["src_port_ids"] = src_ports[1:5]
                qosConfig["hdrm_pool_size"]["pgs_num"] = 2 * len(qosConfig["hdrm_pool_size"]["src_port_ids"])

            if get_src_dst_asic_and_duts['src_asic'] == get_src_dst_asic_and_duts['dst_asic']:
                # Src and dst are the same asics, leave one for dst port and the rest for src ports
                qosConfig["hdrm_pool_size"]["dst_port_id"] = src_ports[0]

            else:
                qosConfig["hdrm_pool_size"]["dst_port_id"] = dutConfig['testPortIds'][dst_dut_index][dst_asic_index][0]

        src_port_vlans = [
            testPortIps[src_dut_index][src_asic_index][port]['vlan_id']
            if port in testPortIps[src_dut_index][src_asic_index] and
            'vlan_id' in testPortIps[src_dut_index][src_asic_index][port]
            else None for port in qosConfig["hdrm_pool_size"]["src_port_ids"]]

        self.updateTestPortIdIp(dutConfig, get_src_dst_asic_and_duts, portSpeedCableLength, qosConfig["hdrm_pool_size"])

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update({
            "testbed_type": dutTestParams["topo"],
            "dscps": qosConfig["hdrm_pool_size"]["dscps"],
            "ecn": qosConfig["hdrm_pool_size"]["ecn"],
            "pgs": qosConfig["hdrm_pool_size"]["pgs"],
            "src_port_ids": qosConfig["hdrm_pool_size"]["src_port_ids"],
            "src_port_ips": [testPortIps[src_dut_index][src_asic_index][port]['peer_addr']
                             for port in qosConfig["hdrm_pool_size"]["src_port_ids"]],
            "dst_port_id": qosConfig["hdrm_pool_size"]["dst_port_id"],
            "dst_port_ip":
                testPortIps[dst_dut_index][dst_asic_index][qosConfig["hdrm_pool_size"]["dst_port_id"]]['peer_addr'],
            "pgs_num": qosConfig["hdrm_pool_size"]["pgs_num"],
            "pkts_num_trig_pfc": qosConfig["hdrm_pool_size"]["pkts_num_trig_pfc"],
            "pkts_num_leak_out": qosConfig["pkts_num_leak_out"],
            "pkts_num_hdrm_full": qosConfig["hdrm_pool_size"]["pkts_num_hdrm_full"],
            "pkts_num_hdrm_partial": qosConfig["hdrm_pool_size"]["pkts_num_hdrm_partial"],
            "hwsku": dutTestParams['hwsku'],
            "src_port_vlan": dutConfig["testPorts"]["src_port_vlan"]
        })

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
        else:
            testParams["platform_asic"] = None

        pkts_num_trig_pfc_shp = qosConfig["hdrm_pool_size"].get(
            "pkts_num_trig_pfc_shp")
        if pkts_num_trig_pfc_shp:
            testParams["pkts_num_trig_pfc_shp"] = pkts_num_trig_pfc_shp

        packet_size = qosConfig["hdrm_pool_size"].get("packet_size")
        if packet_size:
            testParams["packet_size"] = packet_size
            testParams["cell_size"] = qosConfig["hdrm_pool_size"]["cell_size"]

        margin = qosConfig["hdrm_pool_size"].get("margin")
        if margin:
            testParams["margin"] = margin

        if "pkts_num_egr_mem" in list(qosConfig.keys()):
            testParams["pkts_num_egr_mem"] = qosConfig["pkts_num_egr_mem"]

        if "pkts_num_trig_pfc_multi" in qosConfig["hdrm_pool_size"]:
            testParams.update({"pkts_num_trig_pfc_multi": qosConfig["hdrm_pool_size"]["pkts_num_trig_pfc_multi"]})

        self.set_test_params_descriptor_size(dutQosConfig, testParams)

        if ('platform_asic' in dutTestParams["basicParams"] and
                dutTestParams["basicParams"]["platform_asic"] == "broadcom-dnx"):
            testParams['src_port_vlan'] = src_port_vlans
            self.runPtfTest(
                ptfhost, testCase="sai_qos_tests.HdrmPoolSizeTest_withDynamicBufferCacl",
                testParams=testParams)
        else:
            self.runPtfTest(
                ptfhost, testCase="sai_qos_tests.HdrmPoolSizeTest",
                testParams=testParams)

    @pytest.mark.parametrize("sharedResSizeKey", ["shared_res_size_1", "shared_res_size_2"])
    def testQosSaiSharedReservationSize(
        self, sharedResSizeKey, ptfhost, dutTestParams, dutConfig, dutQosConfig,
        get_src_dst_asic_and_duts, check_skip_shared_res_test
    ):
        # NOTE: Cisco T2 skip due to reduced number of port in multi asic
        """
            Test QoS SAI shared reservation size
            Args:
                sharedResSizeKey: qos.yml entry lookup key
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                dutQosConfig (Fixture, dict): Map containing DUT host QoS configuration
            Returns:
                None
            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        if ('modular_chassis' in get_src_dst_asic_and_duts['src_dut'].facts and
                get_src_dst_asic_and_duts['src_dut'].facts["modular_chassis"]):
            if dutConfig['dstDutAsic'] != "pac":
                # Skipped due to reduced number of ports in multi-asic platforms
                pytest.skip("This test is skipped since not enough ports on cisco-8000 "
                            "T2 Q200.")
            if "shared_res_size_2" in sharedResSizeKey:
                # Skipped due to reduced number of ports in multi-asic platforms
                pytest.skip("This test is skipped since on cisco-8000 Q100, "
                            "SQG thresholds have no impact on XOFF thresholds.")

        qosConfig = dutQosConfig["param"]
        src_dut_index = get_src_dst_asic_and_duts['src_dut_index']
        src_asic_index = get_src_dst_asic_and_duts['src_asic_index']
        dst_dut_index = get_src_dst_asic_and_duts['dst_dut_index']
        dst_asic_index = get_src_dst_asic_and_duts['dst_asic_index']
        src_testPortIps = dutConfig["testPortIps"][src_dut_index][src_asic_index]
        dst_testPortIps = dutConfig["testPortIps"][dst_dut_index][dst_asic_index]
        (_, src_port_ids, dst_port_ids) = check_skip_shared_res_test

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update({
            "testbed_type": dutTestParams["topo"],
            "dscps": qosConfig[sharedResSizeKey]["dscps"],
            "ecn": qosConfig[sharedResSizeKey]["ecn"],
            "pgs": qosConfig[sharedResSizeKey]["pgs"],
            "queues": qosConfig[sharedResSizeKey]["queues"],
            "src_port_ids": src_port_ids,
            "src_port_ips": [src_testPortIps[port]['peer_addr'] for port in src_port_ids],
            "dst_port_ids": dst_port_ids,
            "dst_port_ips": [dst_testPortIps[port]['peer_addr'] for port in dst_port_ids],
            "pkt_counts":  qosConfig[sharedResSizeKey]["pkt_counts"],
            "shared_limit_bytes": qosConfig[sharedResSizeKey]["shared_limit_bytes"],
            "hwsku": dutTestParams['hwsku']
        })

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
        else:
            testParams["platform_asic"] = None

        if "packet_size" in qosConfig[sharedResSizeKey]:
            testParams["packet_size"] = qosConfig[sharedResSizeKey]["packet_size"]

        if "cell_size" in qosConfig[sharedResSizeKey]:
            testParams["cell_size"] = qosConfig[sharedResSizeKey]["cell_size"]

        if "pkts_num_margin" in qosConfig[sharedResSizeKey]:
            testParams["pkts_num_margin"] = qosConfig[sharedResSizeKey]["pkts_num_margin"]

        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.SharedResSizeTest",
            testParams=testParams
        )

    def testQosSaiHeadroomPoolWatermark(
        self, duthosts, get_src_dst_asic_and_duts,  ptfhost, dutTestParams,
        dutConfig, dutQosConfig, ingressLosslessProfile, sharedHeadroomPoolSize,
        resetWatermark, permit_only_test_traffic_on_fanout
    ):
        # NOTE: cisco 8800 will skip this test since there is no headroom pool
        """
            Test QoS SAI Headroom pool watermark

            Args:
                duthosts (AnsibleHost): Dut hosts
                enum_rand_one_per_hwsku_frontend_hostname (AnsibleHost): select one of the frontend node
                    in multi dut testbed
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                dutQosConfig (Fixture, dict): Map containing DUT host QoS configuration
                ingressLosslessProfile (Fxiture): Map of egress lossless buffer profile attributes
                resetWatermark (Fixture): reset watermarks

            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        duthost = get_src_dst_asic_and_duts['src_dut']
        cmd_output = duthost.shell("show headroom-pool watermark", module_ignore_errors=True)
        if cmd_output['rc'] != 0:
            pytest.skip("Headroom pool watermark is not supported")

        portSpeedCableLength = dutQosConfig["portSpeedCableLength"]
        qosConfig = dutQosConfig["param"][portSpeedCableLength]
        testPortIps = dutConfig["testPortIps"]
        if 'hdrm_pool_size' not in list(qosConfig.keys()):
            pytest.skip("Headroom pool size is not enabled on this DUT")

        # if no enough ports, src_port_ids is empty list, skip the test
        if not qosConfig['hdrm_pool_size'].get('src_port_ids', None):
            pytest.skip("No enough test ports on this DUT")

        src_dut_index = get_src_dst_asic_and_duts['src_dut_index']
        dst_dut_index = get_src_dst_asic_and_duts['dst_dut_index']
        src_asic_index = get_src_dst_asic_and_duts['src_asic_index']
        dst_asic_index = get_src_dst_asic_and_duts['dst_asic_index']

        if ('platform_asic' in dutTestParams["basicParams"] and
                dutTestParams["basicParams"]["platform_asic"] == "broadcom-dnx"):
            # Need to adjust hdrm_pool_size src_port_ids, dst_port_id and pgs_num based on how many source and dst ports
            # present
            src_ports = dutConfig['testPortIds'][src_dut_index][src_asic_index]
            if get_src_dst_asic_and_duts['src_asic'] == get_src_dst_asic_and_duts['dst_asic']:
                # Src and dst are the same asics, leave one for dst port and the rest for src ports
                qosConfig["hdrm_pool_size"]["src_port_ids"] = src_ports[:-1]
                qosConfig["hdrm_pool_size"]["dst_port_id"] = src_ports[-1]
                qosConfig["hdrm_pool_size"]["pgs_num"] = 2 * len(qosConfig["hdrm_pool_size"]["src_port_ids"])
            else:
                qosConfig["hdrm_pool_size"]["src_port_ids"] = src_ports
                qosConfig["hdrm_pool_size"]["dst_port_id"] = dutConfig['testPortIds'][dst_dut_index][dst_asic_index][-1]
                qosConfig["hdrm_pool_size"]["pgs_num"] = 2 * len(qosConfig["hdrm_pool_size"]["src_port_ids"])

        self.updateTestPortIdIp(dutConfig, get_src_dst_asic_and_duts, portSpeedCableLength, qosConfig["hdrm_pool_size"])

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update({
            "testbed_type": dutTestParams["topo"],
            "dscps": qosConfig["hdrm_pool_size"]["dscps"],
            "ecn": qosConfig["hdrm_pool_size"]["ecn"],
            "pgs": qosConfig["hdrm_pool_size"]["pgs"],
            "src_port_ids": qosConfig["hdrm_pool_size"]["src_port_ids"],
            "src_port_ips": [testPortIps[src_dut_index][src_asic_index][port]['peer_addr']
                             for port in qosConfig["hdrm_pool_size"]["src_port_ids"]],
            "dst_port_id": qosConfig["hdrm_pool_size"]["dst_port_id"],
            "dst_port_ip":
                testPortIps[dst_dut_index][dst_asic_index][qosConfig["hdrm_pool_size"]["dst_port_id"]]['peer_addr'],
            "pgs_num": qosConfig["hdrm_pool_size"]["pgs_num"],
            "pkts_num_leak_out": qosConfig["pkts_num_leak_out"],
            "pkts_num_trig_pfc": qosConfig["hdrm_pool_size"]["pkts_num_trig_pfc"],
            "pkts_num_hdrm_full": qosConfig["hdrm_pool_size"]["pkts_num_hdrm_full"],
            "pkts_num_hdrm_partial": qosConfig["hdrm_pool_size"]["pkts_num_hdrm_partial"],
            "hdrm_pool_wm_multiplier": dutQosConfig["param"]["hdrm_pool_wm_multiplier"],
            "cell_size": dutQosConfig["param"]["cell_size"],
            "buf_pool_roid": ingressLosslessProfile["bufferPoolRoid"],
            "max_headroom": sharedHeadroomPoolSize,
            "hwsku": dutTestParams['hwsku']
        })

        margin = qosConfig["hdrm_pool_size"].get("margin")
        if margin:
            testParams["margin"] = margin

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
        else:
            testParams["platform_asic"] = None

        if "pkts_num_egr_mem" in list(qosConfig.keys()):
            testParams["pkts_num_egr_mem"] = qosConfig["pkts_num_egr_mem"]

        if "pkts_num_trig_pfc_multi" in qosConfig["hdrm_pool_size"]:
            testParams.update({"pkts_num_trig_pfc_multi": qosConfig["hdrm_pool_size"]["pkts_num_trig_pfc_multi"]})

        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.HdrmPoolSizeTest",
            testParams=testParams
        )

    @pytest.mark.parametrize("bufPool", ["wm_buf_pool_lossless", "wm_buf_pool_lossy"])
    def testQosSaiBufferPoolWatermark(
        self, request, get_src_dst_asic_and_duts, bufPool, ptfhost, dutTestParams, dutConfig, dutQosConfig,
        ingressLosslessProfile, egressLossyProfile, resetWatermark,
        skip_src_dst_different_asic, permit_only_test_traffic_on_fanout
    ):
        """
            Test QoS SAI Queue buffer pool watermark for lossless/lossy traffic

            Args:
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                dutQosConfig (Fixture, dict): Map containing DUT host QoS configuration
                ingressLosslessProfile (Fixture): Map of ingress lossless buffer profile attributes
                egressLossyProfile (Fixture): Map of egress lossy buffer profile attributes
                resetWatermark (Fixture): reset watermarks

            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        disableTest = request.config.getoption("--disable_test")
        if dutTestParams["basicParams"]["sonic_asic_type"] == 'cisco-8000' or \
                ('platform_asic' in dutTestParams["basicParams"] and
                 dutTestParams["basicParams"]["platform_asic"] in ["broadcom-dnx", "marvell-teralynx"]):
            disableTest = False
        if disableTest:
            pytest.skip("Buffer Pool watermark test is disabled")

        portSpeedCableLength = dutQosConfig["portSpeedCableLength"]
        if "wm_buf_pool_lossless" in bufPool:
            if dutTestParams["basicParams"]["sonic_asic_type"] == 'cisco-8000' and \
                    not get_src_dst_asic_and_duts['single_asic_test']:
                dstPortSpeedCableLength = get_portspeed_cablelen(
                    get_src_dst_asic_and_duts['dst_asic'])
                if dstPortSpeedCableLength != portSpeedCableLength:
                    pytest.skip("Skip buffer pool watermark lossless test since port speed "
                                "cable length is different between src and dst asic")
            qosConfig = dutQosConfig["param"][portSpeedCableLength]
            triggerDrop = qosConfig[bufPool]["pkts_num_trig_pfc"]
            fillMin = qosConfig[bufPool]["pkts_num_fill_ingr_min"]
            buf_pool_roid = ingressLosslessProfile["bufferPoolRoid"]
        elif "wm_buf_pool_lossy" in bufPool:
            # The lossy egress buffer pool to be tested is on the ingress asic; when src/dst are on
            # different asics, disabling tx on the egress port won't hold packets in the ingress asic.
            if dutTestParams["basicParams"]["sonic_asic_type"] == 'cisco-8000' and \
                    not get_src_dst_asic_and_duts['single_asic_test']:
                pytest.skip("Skip buffer pool watermark lossy test on cisco-8000 cross-asic: "
                            "tx-disabled egress port won't keep lossy packets in the ingress asic")
            baseQosConfig = dutQosConfig["param"]
            qosConfig = baseQosConfig.get(portSpeedCableLength, baseQosConfig)
            try:
                triggerDrop = qosConfig[bufPool]["pkts_num_trig_egr_drp"]
            except KeyError:
                qosConfig = baseQosConfig
                triggerDrop = qosConfig[bufPool]["pkts_num_trig_egr_drp"]
            fillMin = qosConfig[bufPool]["pkts_num_fill_egr_min"]
            buf_pool_roid = egressLossyProfile["bufferPoolRoid"]
        else:
            pytest.fail("Unknown pool type")

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update(qosConfig[bufPool])
        testParams.update({
            "pkts_num_margin": qosConfig[bufPool].get("pkts_num_margin", 0),
            "dst_port_id": dutConfig["testPorts"]["dst_port_id"],
            "dst_port_ip": dutConfig["testPorts"]["dst_port_ip"],
            "src_port_id": dutConfig["testPorts"]["src_port_id"],
            "src_port_ip": dutConfig["testPorts"]["src_port_ip"],
            "pkts_num_leak_out": dutQosConfig["param"][portSpeedCableLength]["pkts_num_leak_out"],
            "pkts_num_fill_min": fillMin,
            "pkts_num_fill_shared": triggerDrop - 1,
            "buf_pool_roid": buf_pool_roid,
            "dut_asic": dutConfig["dutAsic"]
        })

        egr_mem = dutQosConfig["param"][portSpeedCableLength].get("pkts_num_egr_mem")
        if egr_mem is not None:
            testParams["pkts_num_egr_mem"] = egr_mem

        if "wm_buf_pool_lossy" in bufPool:
            testParams["lossy_buf_pool_roid"] = egressLossyProfile["bufferPoolRoid"]

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
        else:
            testParams["platform_asic"] = None

        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.BufferPoolWatermarkTest",
            testParams=testParams
        )

    def testQosSaiLossyQueue(
        self, ptfhost, get_src_dst_asic_and_duts, dutTestParams, dutConfig, dutQosConfig,
        ingressLossyProfile, egressLossyProfile, skip_src_dst_different_asic, change_lag_lacp_timer,
        blockGrpcTraffic, enable_lossy_pg_headroom
    ):
        """
            Test QoS SAI Lossy queue, shared buffer dynamic allocation

            Args:
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                dutQosConfig (Fixture, dict): Map containing DUT host QoS configuration
                ingressLosslessProfile (Fxiture): Map of egress lossless buffer profile attributes

            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        portSpeedCableLength = dutQosConfig["portSpeedCableLength"]
        if "lossy_queue_1" in list(dutQosConfig["param"][portSpeedCableLength].keys()):
            qosConfig = dutQosConfig["param"][portSpeedCableLength]
        else:
            qosConfig = dutQosConfig["param"]

        self.updateTestPortIdIp(dutConfig, get_src_dst_asic_and_duts)

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update({"test_port_ids": dutConfig["testPortIds"]})
        testParams.update({
            "dscp": qosConfig["lossy_queue_1"]["dscp"],
            "ecn": qosConfig["lossy_queue_1"]["ecn"],
            "pg": qosConfig["lossy_queue_1"]["pg"],
            "buffer_max_size": ingressLossyProfile["static_th"],
            "headroom_size": ingressLossyProfile["size"],
            "dst_port_id": dutConfig["testPorts"]["dst_port_id"],
            "dst_sys_ports": dutConfig["testPorts"]["dst_sys_ports"],
            "dst_port_ip": dutConfig["testPorts"]["dst_port_ip"],
            "dst_port_2_id": dutConfig["testPorts"]["dst_port_2_id"],
            "dst_port_2_ip": dutConfig["testPorts"]["dst_port_2_ip"],
            "src_port_id": dutConfig["testPorts"]["src_port_id"],
            "src_port_ip": dutConfig["testPorts"]["src_port_ip"],
            "src_port_vlan": dutConfig["testPorts"]["src_port_vlan"],
            "pkts_num_leak_out": dutQosConfig["param"][portSpeedCableLength]["pkts_num_leak_out"],
            "pkts_num_trig_egr_drp": qosConfig["lossy_queue_1"]["pkts_num_trig_egr_drp"],
            "hwsku": dutTestParams['hwsku'],
            "ip_type": dutConfig["ip_type"],
            "dut_asic": dutConfig["dutAsic"],
            "lossy_buf_pool_roid": egressLossyProfile["bufferPoolRoid"]
        })

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
        else:
            testParams["platform_asic"] = None

        if "pkts_num_egr_mem" in list(qosConfig.keys()):
            testParams["pkts_num_egr_mem"] = qosConfig["pkts_num_egr_mem"]

        if "packet_size" in list(qosConfig["lossy_queue_1"].keys()):
            testParams["packet_size"] = qosConfig["lossy_queue_1"]["packet_size"]

        for cfg in (qosConfig["lossy_queue_1"], qosConfig, dutQosConfig["param"]):
            if cfg.get("cell_size") is not None:
                testParams["cell_size"] = cfg["cell_size"]
                break

        if "pkts_num_margin" in list(qosConfig["lossy_queue_1"].keys()):
            testParams["pkts_num_margin"] = qosConfig["lossy_queue_1"]["pkts_num_margin"]

        self.set_test_params_descriptor_size(dutQosConfig, testParams)

        duthost = get_src_dst_asic_and_duts["src_dut"]

        if enable_lossy_pg_headroom:
            clear_pg_headroom_cmd = "sudo sonic-clear priority-group watermark headroom"
            duthost.shell(clear_pg_headroom_cmd)
            logger.info("Cleared PG headroom watermark before LossyQueueTest (lossy HR enabled)")

        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.LossyQueueTest",
            testParams=testParams
        )

        def check_lossy_pg_hd_watermark(duthost, src_port_name, show_cmd, packet_size):
            pg0_headroom = 0
            pg_headroom_counter = duthost.show_and_parse(show_cmd, start_line_index=1)
            for counter_info in pg_headroom_counter:
                if counter_info["port"] == src_port_name:
                    pg0_headroom = int(counter_info["pg0"])
                    break
            else:
                pytest.fail("Failed to find PG0 headroom watermark for port {}".format(src_port_name))
            pytest_assert(
                pg0_headroom is not None and pg0_headroom >= packet_size,
                "When SAI_KEY_INGRESS_PG_XOFF_STAT_LOSSY_HR_ENABLED=1, PG0 headroom watermark on {} ({}) "
                "must be >= packet_size ({}).".format(
                    src_port_name, pg0_headroom if pg0_headroom is not None else "N/A", packet_size
                )
            )

        if enable_lossy_pg_headroom:
            packet_size = int(testParams["packet_size"])
            src_port_id = dutConfig["testPorts"]["src_port_id"]
            src_port_name = dutConfig["dutInterfaces"][src_port_id]

            show_pg_headroom_cmd = "show priority-group watermark headroom"
            check_lossy_pg_hd_watermark(duthost, src_port_name, show_pg_headroom_cmd, packet_size)

            show_pg_persistent_hd_watermark_cmd = "show priority-group persistent-watermark headroom"
            check_lossy_pg_hd_watermark(duthost, src_port_name, show_pg_persistent_hd_watermark_cmd, packet_size)

    @pytest.mark.parametrize("LossyVoq", ["lossy_queue_voq_1", "lossy_queue_voq_2"])
    def testQosSaiLossyQueueVoq(
        self, LossyVoq, ptfhost, dutTestParams, dutConfig, dutQosConfig,
            ingressLossyProfile, duthost, localhost, get_src_dst_asic_and_duts,
            skip_src_dst_different_asic, dut_qos_maps,       # noqa:  F811
            permit_only_test_traffic_on_fanout       # noqa:  F811
    ):
        # NOTE: cisco 8800 will skip this test, this test only for single asic with long link
        """
            Test QoS SAI Lossy queue with non_default voq and default voq
            Args:
                LossyVoq : qos.yml entry lookup key
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                dutQosConfig (Fixture, dict): Map containing DUT host QoS configuration
                ingressLossyProfile (Fxiture): Map of ingress lossy buffer profile attributes
                duthost : DUT host params
                localhost : local host params
            Returns:
                None
            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        if not get_src_dst_asic_and_duts['single_asic_test']:
            pytest.skip("Lossy Queue Voq test is only supported on cisco-8000 single-asic")
        if dutTestParams["basicParams"]["sonic_asic_type"] == 'cisco-8000':
            # voq_1 is only valid in split-voq mode; voq_2 is only valid in non split-voq mode.
            src_dut = get_src_dst_asic_and_duts['src_dut']
            src_asic = src_dut.asic_instance()
            asic_index = src_asic.asic_index if src_asic.get_asic_namespace() else None
            voq_allocation_mode = get_device_property(src_dut, "voq_allocation_mode", asic_index)
            is_split_voq = voq_allocation_mode == "src_port_flow_hash"
            if "lossy_queue_voq_1" in LossyVoq and not is_split_voq:
                pytest.skip("LossyQueueVoq: lossy_queue_voq_1 requires split-voq "
                            "(voq_allocation_mode=src_port_flow_hash), found '{}'.".format(voq_allocation_mode))
            if "lossy_queue_voq_2" in LossyVoq and is_split_voq:
                pytest.skip("LossyQueueVoq: lossy_queue_voq_2 requires non split-voq "
                            "(voq_allocation_mode!=src_port_flow_hash), found '{}'.".format(voq_allocation_mode))
        portSpeedCableLength = dutQosConfig["portSpeedCableLength"]
        qosConfig = dutQosConfig["param"][portSpeedCableLength]
        flow_config = qosConfig[LossyVoq]["flow_config"]
        # OQ ASICs (gr2/gr2x) don't have VOQs; generator returns flow_config=None.
        if flow_config is None:
            pytest.skip("LossyQueueVoq: not applicable on Output-Queued (non-VOQ) ASICs.")
        assert flow_config in ["separate", "shared"], "Invalid flow config '{}'".format(
            flow_config)

        self.updateTestPortIdIp(dutConfig, get_src_dst_asic_and_duts, portSpeedCableLength, qosConfig[LossyVoq])

        dst_port_id = dutConfig["testPorts"]["dst_port_id"]
        dst_port_ip = dutConfig["testPorts"]["dst_port_ip"]
        src_port_id = dutConfig["testPorts"]["src_port_id"]
        src_port_ip = dutConfig["testPorts"]["src_port_ip"]

        if separated_dscp_to_tc_map_on_uplink(dut_qos_maps):
            # We need to choose only the downlink port ids, which are associated
            # with AZURE dscp_to_tc mapping. The uplink ports have a
            # different mapping.
            if src_port_id not in dutConfig["testPorts"]["downlink_port_ids"]:
                for port_index, port_id in enumerate(dutConfig["testPorts"]["downlink_port_ids"]):
                    if port_id != dst_port_id:
                        src_port_id = port_id
                        src_port_ip = dutConfig["testPorts"]["downlink_port_ips"][port_index]
                        break
            if dst_port_id not in dutConfig["testPorts"]["downlink_port_ids"]:
                for port_index, port_id in enumerate(dutConfig["testPorts"]["downlink_port_ids"]):
                    if port_id != src_port_id:
                        dst_port_id = port_id
                        dst_port_ip = dutConfig["testPorts"]["downlink_port_ips"][port_index]
                        break

        try:
            testParams = dict()
            testParams.update(dutTestParams["basicParams"])
            testParams.update({
                "dscp": qosConfig[LossyVoq]["dscp"],
                "ecn": qosConfig[LossyVoq]["ecn"],
                "pg": qosConfig[LossyVoq]["pg"],
                "src_port_id": src_port_id,
                "src_port_ip": src_port_ip,
                "dst_port_id": dst_port_id,
                "dst_port_ip": dst_port_ip,
                "pkts_num_leak_out": dutQosConfig["param"][portSpeedCableLength]["pkts_num_leak_out"],
                "flow_config": flow_config,
                "pkts_num_trig_egr_drp": qosConfig[LossyVoq]["pkts_num_trig_egr_drp"]
            })

            if "platform_asic" in dutTestParams["basicParams"]:
                testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
            else:
                testParams["platform_asic"] = None

            if "packet_size" in qosConfig[LossyVoq].keys():
                testParams["packet_size"] = qosConfig[LossyVoq]["packet_size"]
                testParams["cell_size"] = qosConfig[LossyVoq]["cell_size"]

            if "pkts_num_margin" in list(qosConfig[LossyVoq].keys()):
                testParams["pkts_num_margin"] = qosConfig[LossyVoq]["pkts_num_margin"]

            self.runPtfTest(
                ptfhost, testCase="sai_qos_tests.LossyQueueVoqTest",
                testParams=testParams
            )

        except Exception:
            raise

    def testQosSaiDscpQueueMapping(
        self, ptfhost, get_src_dst_asic_and_duts, dutTestParams, dutConfig, dut_qos_maps,  # noqa: F811
        tc_to_dscp_count, change_lag_lacp_timer,
        permit_only_test_traffic_on_fanout
    ):
        """
            Test QoS SAI DSCP to queue mapping

            Args:
                duthost (AnsibleHost): The DUT host
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                dut_qos_maps(Fixture): A fixture, return qos maps on DUT host
                tc_to_dscp_count(Fixture): A fixture, return tc to dscp_count map on DUT host
            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        # Skip the regular dscp to pg mapping test. Will run another test case instead.
        duthost = get_src_dst_asic_and_duts['src_dut']    # noqa: F841
        if separated_dscp_to_tc_map_on_uplink(dut_qos_maps):
            pytest.skip(
                "Skip this test since separated DSCP_TO_TC_MAP is applied")

        self.updateTestPortIdIp(dutConfig, get_src_dst_asic_and_duts)

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update({
            "dst_port_id": dutConfig["testPorts"]["dst_port_id"],
            "dst_port_ip": dutConfig["testPorts"]["dst_port_ip"],
            "src_port_id": dutConfig["testPorts"]["src_port_id"],
            "src_port_ip": dutConfig["testPorts"]["src_port_ip"],
            "hwsku": dutTestParams['hwsku'],
            "dual_tor": dutConfig['dualTor'],
            "dual_tor_scenario": dutConfig['dualTorScenario'],
            "tc_to_dscp_count_map": tc_to_dscp_count,
            'ip_type': dutConfig["ip_type"]
        })

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
        else:
            testParams["platform_asic"] = None

        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.DscpMappingPB",
            testParams=testParams
        )

    @pytest.mark.parametrize("direction", ["downstream", "upstream"])
    def testQosSaiSeparatedDscpQueueMapping(self, duthost, ptfhost, dutTestParams,
                                            dutConfig, direction, dut_qos_maps):        # noqa: F811
        # NOTE: cisco t2 8800 will skip this test since because of the topology
        """
            Test QoS SAI DSCP to queue mapping.
            We will have separated DSCP_TO_TC_MAP for uplink/downlink ports on T1 if PCBB enabled.
            This test case will generate both upstream and downstream traffic to verify the behavior

            Args:
                duthost (AnsibleHost): The DUT host
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                direction (str): upstream/downstream
                dut_qos_maps(Fixture): A fixture, return qos maps on DUT host
            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        # Only run this test on T1 testbed when separated DSCP_TO_TC_MAP is defined
        if not separated_dscp_to_tc_map_on_uplink(dut_qos_maps):
            pytest.skip(
                "Skip this test since separated DSCP_TO_TC_MAP is not applied")
        if "dualtor" in dutTestParams['topo']:
            pytest.skip("Skip this test case on dualtor testbed")

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update({
            "hwsku": dutTestParams['hwsku'],
            "dual_tor_scenario": True
        })
        if direction == "downstream":
            testParams.update({
                "dst_port_id": dutConfig["testPorts"]["downlink_port_ids"][0],
                "dst_port_ip": dutConfig["testPorts"]["downlink_port_ips"][0],
                "src_port_id": dutConfig["testPorts"]["uplink_port_ids"][0],
                "src_port_ip": dutConfig["testPorts"]["uplink_port_ips"][0]
            })
            testParams.update({"leaf_downstream": True})
        else:
            testParams.update({
                "dst_port_id": dutConfig["testPorts"]["uplink_port_ids"][0],
                "dst_port_ip": dutConfig["testPorts"]["uplink_port_ips"][0],
                "src_port_id": dutConfig["testPorts"]["downlink_port_ids"][0],
                "src_port_ip": dutConfig["testPorts"]["downlink_port_ips"][0]
            })
            testParams.update({"leaf_downstream": False})

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
        else:
            testParams["platform_asic"] = None

        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.DscpMappingPB",
            testParams=testParams
        )

    def testQosSaiDot1pQueueMapping(
        self, ptfhost, dutTestParams, dutConfig
    ):
        # NOTE: cisco 8800 will skip this test Dot1p-PG mapping is only supported on backend
        """
            Test QoS SAI Dot1p to queue mapping

            Args:
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports

            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update({
            "dst_port_id": dutConfig["testPorts"]["dst_port_id"],
            "dst_port_ip": dutConfig["testPorts"]["dst_port_ip"],
            "src_port_id": dutConfig["testPorts"]["src_port_id"],
            "src_port_ip": dutConfig["testPorts"]["src_port_ip"],
            "vlan_id": dutConfig["testPorts"]["src_port_vlan"]
        })

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
        else:
            testParams["platform_asic"] = None

        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.Dot1pToQueueMapping",
            testParams=testParams
        )

    def testQosSaiDot1pPgMapping(
        self, ptfhost, dutTestParams, dutConfig
    ):
        # NOTE: cisco 8800 will skip this test Dot1p-PG mapping is only supported on backend
        """
            Test QoS SAI Dot1p to PG mapping
            Args:
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports

            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update({
            "dst_port_id": dutConfig["testPorts"]["dst_port_id"],
            "dst_port_ip": dutConfig["testPorts"]["dst_port_ip"],
            "src_port_id": dutConfig["testPorts"]["src_port_id"],
            "src_port_ip": dutConfig["testPorts"]["src_port_ip"],
            "vlan_id": dutConfig["testPorts"]["src_port_vlan"]
        })

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
        else:
            testParams["platform_asic"] = None

        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.Dot1pToPgMapping",
            testParams=testParams
        )

    def testQosSaiDwrr(
        self, ptfhost, duthosts, get_src_dst_asic_and_duts, dutTestParams, dutConfig, dutQosConfig, change_port_speed,
            skip_src_dst_different_asic, set_cir_change, change_lag_lacp_timer
    ):
        """
            Test QoS SAI DWRR

            Args:
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                duthost (AnsibleHost): The DUT for testing
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                dutQosConfig (Fixture, dict): Map containing DUT host QoS configuration

            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        portSpeedCableLength = dutQosConfig["portSpeedCableLength"]
        skip_test_on_no_lossless_pg(portSpeedCableLength)
        qosConfig = dutQosConfig["param"]
        if "wrr" in qosConfig[portSpeedCableLength]:
            qosConfigWrr = qosConfig[portSpeedCableLength]["wrr"]
        else:
            qosConfigWrr = qosConfig["wrr"]
        duthost = get_src_dst_asic_and_duts['src_dut']
        qos_remap_enable = is_tunnel_qos_remap_enabled(duthost)

        self.updateTestPortIdIp(dutConfig, get_src_dst_asic_and_duts)

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update(qosConfigWrr)
        testParams.update({
            "dst_port_id": dutConfig["testPorts"]["dst_port_id"],
            "dst_port_ip": dutConfig["testPorts"]["dst_port_ip"],
            "src_port_id": dutConfig["testPorts"]["src_port_id"],
            "src_port_ip": dutConfig["testPorts"]["src_port_ip"],
            "src_port_vlan": dutConfig["testPorts"]["src_port_vlan"],
            "pkts_num_leak_out": qosConfig[portSpeedCableLength]["pkts_num_leak_out"],
            "hwsku": dutTestParams['hwsku'],
            "topo": dutTestParams["topo"],
            "qos_remap_enable": qos_remap_enable,
            "dut_asic": dutConfig.get("dutAsic", "")
        })

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
        else:
            testParams["platform_asic"] = None

        if "lossy_queue_1" in list(dutQosConfig["param"][portSpeedCableLength].keys()):
            testParams["ecn"] = qosConfig[portSpeedCableLength]["lossy_queue_1"]["ecn"]
        else:
            testParams["ecn"] = qosConfig["lossy_queue_1"]["ecn"]

        if "pkts_num_egr_mem" in list(qosConfig[portSpeedCableLength].keys()):
            testParams["pkts_num_egr_mem"] = qosConfig[portSpeedCableLength]["pkts_num_egr_mem"]

        # To overcome this case:
        # When the previous test case just sends a large of packets only by one queue such as queue1,
        # then Dwrr test might fail, because queue1 has got much chance to send packets before,
        # so it will get less chance to send packets than expected.
        # Therefore the first run is a dry run, and will not check Dwrr function.
        # After the dry run, all tested queues can be scheduled so that all queues are at the same start.
        testParams["dry_run"] = True
        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.WRRtest", testParams=testParams
        )

        testParams["dry_run"] = False
        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.WRRtest", testParams=testParams
        )

    @pytest.mark.parametrize("pgProfile", ["wm_pg_shared_lossless", "wm_pg_shared_lossy"])
    def testQosSaiPgSharedWatermark(
        self, pgProfile, ptfhost, get_src_dst_asic_and_duts, dutTestParams, dutConfig, dutQosConfig,
        egressLossyProfile, resetWatermark, skip_src_dst_different_asic, change_lag_lacp_timer,
        blockGrpcTraffic, clear_pg_wm, iptables_drop_ipv6_tx  # noqa: F811
    ):
        """
            Test QoS SAI PG shared watermark test for lossless/lossy traffic

            Args:
                pgProfile (pytest parameter): priority group profile
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                dutQosConfig (Fixture, dict): Map containing DUT host QoS configuration
                resetWatermark (Fxiture): reset queue watermarks

            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """

        portSpeedCableLength = dutQosConfig["portSpeedCableLength"]
        if pgProfile == "wm_pg_shared_lossless":
            skip_test_on_no_lossless_pg(portSpeedCableLength)

        if pgProfile in list(dutQosConfig["param"][portSpeedCableLength].keys()):
            qosConfig = dutQosConfig["param"][portSpeedCableLength]
        else:
            if dutTestParams['hwsku'] in self.BREAKOUT_SKUS and 'backend' not in dutTestParams['topo'] \
                    and pgProfile in list(dutQosConfig["param"][portSpeedCableLength]["breakout"].keys()):
                qosConfig = dutQosConfig["param"][portSpeedCableLength]["breakout"]
            else:
                qosConfig = dutQosConfig["param"]

        if dutTestParams["basicParams"].get("platform_asic", None) \
                == "cisco-8000":
            if not get_src_dst_asic_and_duts['single_asic_test']:
                if pgProfile == "wm_pg_shared_lossy":
                    pytest.skip("The lossy test is not valid for multiAsic configuration.")

        if "wm_pg_shared_lossless" in pgProfile:
            pktsNumFillShared = qosConfig[pgProfile]["pkts_num_trig_pfc"]
        elif "wm_pg_shared_lossy" in pgProfile:
            if dutConfig.get('dstDutAsic', 'UnknownDstDutAsic') == "pac":
                pytest.skip(
                    "PGSharedWatermark: Lossy test is not applicable in "
                    "cisco-8000 Q100 platform.")
            if not get_src_dst_asic_and_duts['single_asic_test'] and \
                dutTestParams["basicParams"].get("platform_asic", None) \
                    == "cisco-8000":
                pytest.skip(
                    "PGSharedWatermark: Lossy test is not applicable in "
                    "cisco-8000 multi_asic scenarios.")
            pktsNumFillShared = int(
                qosConfig[pgProfile]["pkts_num_trig_egr_drp"]) - 1

        self.updateTestPortIdIp(dutConfig, get_src_dst_asic_and_duts)

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update(qosConfig[pgProfile])
        testParams.update({
            "dst_port_id": dutConfig["testPorts"]["dst_port_id"],
            "dst_port_ip": dutConfig["testPorts"]["dst_port_ip"],
            "src_port_id": dutConfig["testPorts"]["src_port_id"],
            "src_port_ip": dutConfig["testPorts"]["src_port_ip"],
            "src_port_vlan": dutConfig["testPorts"]["src_port_vlan"],
            "pkts_num_leak_out": dutQosConfig["param"][portSpeedCableLength]["pkts_num_leak_out"],
            "pkts_num_fill_shared": pktsNumFillShared,
            "hwsku": dutTestParams['hwsku'],
            "ip_type": dutConfig["ip_type"],
            "dut_asic": dutConfig["dutAsic"]
        })

        if "wm_pg_shared_lossy" in pgProfile:
            testParams["lossy_buf_pool_roid"] = egressLossyProfile["bufferPoolRoid"]

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
        else:
            testParams["platform_asic"] = None

        if "pkts_num_egr_mem" in list(qosConfig.keys()):
            testParams["pkts_num_egr_mem"] = qosConfig["pkts_num_egr_mem"]

        # For J2C+ we need the internal header size in calculating the shared watermarks
        if "internal_hdr_size" in list(qosConfig.keys()):
            testParams["internal_hdr_size"] = qosConfig["internal_hdr_size"]

        self.set_test_params_descriptor_size(dutQosConfig, testParams)

        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.PGSharedWatermarkTest",
            testParams=testParams
        )

    def testQosSaiPgHeadroomWatermark(
        self, ptfhost, get_src_dst_asic_and_duts, dutTestParams, dutConfig, dutQosConfig, resetWatermark,
            change_lag_lacp_timer):
        """
            Test QoS SAI PG headroom watermark test

            Args:
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                dutQosConfig (Fixture, dict): Map containing DUT host QoS configuration
                resetWatermark (Fxiture): reset queue watermarks

            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        portSpeedCableLength = dutQosConfig["portSpeedCableLength"]
        skip_test_on_no_lossless_pg(portSpeedCableLength)
        if dutTestParams['hwsku'] in self.BREAKOUT_SKUS and 'backend' not in dutTestParams['topo']:
            qosConfig = dutQosConfig["param"][portSpeedCableLength]["breakout"]
        else:
            qosConfig = dutQosConfig["param"][portSpeedCableLength]

        self.updateTestPortIdIp(dutConfig, get_src_dst_asic_and_duts)

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update({
            "dscp": qosConfig["wm_pg_headroom"]["dscp"],
            "ecn": qosConfig["wm_pg_headroom"]["ecn"],
            "pg": qosConfig["wm_pg_headroom"]["pg"],
            "dst_port_id": dutConfig["testPorts"]["dst_port_id"],
            "dst_port_ip": dutConfig["testPorts"]["dst_port_ip"],
            "src_port_id": dutConfig["testPorts"]["src_port_id"],
            "src_port_ip": dutConfig["testPorts"]["src_port_ip"],
            "src_port_vlan": dutConfig["testPorts"]["src_port_vlan"],
            "pkts_num_leak_out": qosConfig["pkts_num_leak_out"],
            "pkts_num_trig_pfc": qosConfig["wm_pg_headroom"]["pkts_num_trig_pfc"],
            "pkts_num_trig_ingr_drp": qosConfig["wm_pg_headroom"]["pkts_num_trig_ingr_drp"],
            "cell_size": qosConfig["wm_pg_headroom"]["cell_size"],
            "hwsku": dutTestParams['hwsku']
        })

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
        else:
            testParams["platform_asic"] = None

        if "pkts_num_egr_mem" in list(qosConfig.keys()):
            testParams["pkts_num_egr_mem"] = qosConfig["pkts_num_egr_mem"]

        if "pkts_num_margin" in list(qosConfig["wm_pg_headroom"].keys()):
            testParams["pkts_num_margin"] = qosConfig["wm_pg_headroom"]["pkts_num_margin"]

        if "packet_size" in list(qosConfig["wm_pg_headroom"].keys()):
            testParams["packet_size"] = qosConfig["wm_pg_headroom"]["packet_size"]

        self.set_test_params_descriptor_size(dutQosConfig, testParams)

        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.PGHeadroomWatermarkTest",
            testParams=testParams
        )

    def testQosSaiPGDrop(
        self, ptfhost, dutTestParams, dutConfig, dutQosConfig
    ):
        """
            Test QoS SAI PG drop counter
            Args:
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                dutQosConfig (Fixture, dict): Map containing DUT host QoS configuration
            Returns:
                None
            Raises:
                RunAnsibleModuleFail if ptf test fails
        """

        portSpeedCableLength = dutQosConfig["portSpeedCableLength"]
        if "pg_drop" in list(dutQosConfig["param"][portSpeedCableLength].keys()):
            qosConfig = dutQosConfig["param"][portSpeedCableLength]
        else:
            qosConfig = dutQosConfig["param"]

        if "skip" in qosConfig["pg_drop"]:
            pytest.skip(qosConfig["pg_drop"]["skip"])

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update(qosConfig['pg_drop'])
        testParams.update({
            "dst_port_id": dutConfig["testPorts"]["dst_port_id"],
            "dst_port_ip": dutConfig["testPorts"]["dst_port_ip"],
            "src_port_id": dutConfig["testPorts"]["src_port_id"],
            "src_port_ip": dutConfig["testPorts"]["src_port_ip"],
            "src_port_vlan": dutConfig["testPorts"]["src_port_vlan"],
            "hwsku": dutTestParams['hwsku']
        })

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
        else:
            testParams["platform_asic"] = None

        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.PGDropTest", testParams=testParams
        )

    def testQosSaiPgMinThreshold(
        self, ptfhost, dutTestParams, dutConfig, dutQosConfig,
        get_src_dst_asic_and_duts
    ):
        """
            Test QoS SAI PG MIN threshold behavior

            This test validates that:
            1. PG without MIN threshold can use shared pool but drops excess packets
            2. PG with MIN threshold gets guaranteed bandwidth

            Args:
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                dutQosConfig (Fixture, dict): Map containing DUT host QoS configuration
                get_src_dst_asic_and_duts: Fixture for getting source/destination ASIC and DUTs
            Returns:
                None
            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        qosConfig = dutQosConfig["param"]

        if "pg_min_threshold" not in qosConfig:
            pytest.skip("PG MIN threshold test parameters not configured for this platform")

        src_dut_index = get_src_dst_asic_and_duts['src_dut_index']
        src_asic_index = get_src_dst_asic_and_duts['src_asic_index']
        dst_dut_index = get_src_dst_asic_and_duts['dst_dut_index']
        dst_asic_index = get_src_dst_asic_and_duts['dst_asic_index']

        src_testPortIps = dutConfig["testPortIps"][src_dut_index][src_asic_index]
        dst_testPortIps = dutConfig["testPortIps"][dst_dut_index][dst_asic_index]
        src_testPortIds = list(src_testPortIps.keys())
        dst_testPortIds = list(dst_testPortIps.keys())

        # Use first available source and destination ports
        src_port_id = src_testPortIds[0]
        dst_port_id = dst_testPortIds[0]

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update({
            "testbed_type": dutTestParams["topo"],
            "pg0_dscp": qosConfig["pg_min_threshold"]["pg0_dscp"],
            "pg1_dscp": qosConfig["pg_min_threshold"]["pg1_dscp"],
            "pg0": qosConfig["pg_min_threshold"]["pg0"],
            "pg1": qosConfig["pg_min_threshold"]["pg1"],
            "src_port_id": src_port_id,
            "src_port_ip": src_testPortIps[src_port_id]['peer_addr'],
            "dst_port_id": dst_port_id,
            "dst_port_ip": dst_testPortIps[dst_port_id]['peer_addr'],
            "shared_pool_size": qosConfig["pg_min_threshold"]["shared_pool_size"],
            "pg1_min_size": qosConfig["pg_min_threshold"]["pg1_min_size"],
            "pg0_pkts_to_fill": qosConfig["pg_min_threshold"]["pg0_pkts_to_fill"],
            "pg0_pkts_to_drop": qosConfig["pg_min_threshold"]["pg0_pkts_to_drop"],
            "pg1_pkts_to_fill": qosConfig["pg_min_threshold"]["pg1_pkts_to_fill"],
            "pg1_pkts_to_drop": qosConfig["pg_min_threshold"]["pg1_pkts_to_drop"],
        })

        if "packet_size" in qosConfig["pg_min_threshold"]:
            testParams["packet_size"] = qosConfig["pg_min_threshold"]["packet_size"]

        if "cell_size" in qosConfig["pg_min_threshold"]:
            testParams["cell_size"] = qosConfig["pg_min_threshold"]["cell_size"]

        if "pkts_num_margin" in qosConfig["pg_min_threshold"]:
            testParams["pkts_num_margin"] = qosConfig["pg_min_threshold"]["pkts_num_margin"]

        # Note: Not passing log_file to avoid pcap generation for this high-volume test
        # With 2M packets, pcap files become too large and cause OOM during compression
        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.PgMinThresholdTest",
            testParams=testParams,
            skip_pcap=True
        )

    def testQosSaiPgMinThresholdTAI(
        self, ptfhost, dutTestParams, dutConfig, dutQosConfig,
        get_src_dst_asic_and_duts, tbinfo, ptfadapter,
        releaseAllPorts, handleFdbAging, lower_tor_host,                             # noqa: F811
        copy_tai_directory                                                          # noqa: F811
    ):
        """
            TAI variant of testQosSaiPgMinThreshold that runs the PgMinThresholdTestTAI PTF case.
        """
        import ptf.testutils as testutils

        qosConfig = dutQosConfig["param"]

        if "pg_min_threshold" not in qosConfig:
            pytest.skip("PG MIN threshold test parameters not configured for this platform")

        # Get source DUT
        src_dut = get_src_dst_asic_and_duts['src_dut']

        # Select test interface and PTF port using the helper function
        test_interface, ptf_port_index = select_test_interface_and_ptf_port(src_dut, tbinfo)
        pytest_assert(test_interface and ptf_port_index is not None,
                      "Could not find test interface with PTF port mapping")

        # Get IP address for the selected interface
        mg_facts = src_dut.get_extended_minigraph_facts(tbinfo)
        interface_ip = get_interface_ip_address(test_interface, mg_facts)
        pytest_assert(interface_ip,
                      "Could not find IP address for interface {}".format(test_interface))

        # Calculate source and destination IPs from interface network
        interface_network = ipaddress.ip_interface(interface_ip)
        src_ip = str(interface_network.ip - 1)
        dst_ip = str(interface_network.ip + 1)

        logger.info("Selected test interface: {} (PTF port: {}), IP: {}".format(
            test_interface, ptf_port_index, interface_ip))
        logger.info("Source IP: {}, Destination IP: {}".format(src_ip, dst_ip))

        # Create test packet for PortChannel detection
        router_mac = src_dut.facts["router_mac"]
        test_packet = testutils.simple_tcp_packet(
            eth_dst=router_mac,
            ip_src=src_ip,
            ip_dst=dst_ip,
            ip_dscp=0,
        )

        # If PortChannel, detect actual egress member
        portchannels = mg_facts.get('minigraph_portchannels', {})
        if test_interface in portchannels:
            logger.info("{} is a PortChannel, detecting egress member".format(test_interface))

            # Detect actual egress member
            detected_interface, detected_ptf_port = detect_portchannel_egress_member(
                src_dut, tbinfo, ptfadapter, test_interface, test_packet
            )
            if detected_interface and detected_ptf_port is not None:
                logger.info("Detected egress member: {} (PTF port {})".format(
                    detected_interface, detected_ptf_port))
                test_interface = detected_interface
                ptf_port_index = detected_ptf_port
            else:
                pytest.fail("Could not detect egress member for PortChannel {}".format(test_interface))

        logger.info("Final test interface: {} (PTF port: {})".format(
            test_interface, ptf_port_index))

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update({
            "testbed_type": dutTestParams["topo"],
            "hwsku": dutTestParams['hwsku'],
            "platform": src_dut.facts.get("platform", ""),
            "pg0_dscp": qosConfig["pg_min_threshold"]["pg0_dscp"],
            "pg1_dscp": qosConfig["pg_min_threshold"]["pg1_dscp"],
            "pg0": qosConfig["pg_min_threshold"]["pg0"],
            "pg1": qosConfig["pg_min_threshold"]["pg1"],
            "src_port_id": ptf_port_index,
            "src_port_ip": src_ip,
            "dst_port_id": ptf_port_index,
            "dst_port_ip": dst_ip,
            "router_mac": router_mac,
            "pg1_min_size": qosConfig["pg_min_threshold"]["pg1_min_size"],
            "pg_pkts_to_fill": qosConfig["pg_min_threshold"]["pg_pkts_to_fill"],
            "pkt_count_tolerance": qosConfig["pg_min_threshold"]["pkt_count_tolerance"],
            "test_interface": test_interface,
        })

        if "packet_size" in qosConfig["pg_min_threshold"]:
            testParams["packet_size"] = qosConfig["pg_min_threshold"]["packet_size"]

        if "cell_size" in qosConfig["pg_min_threshold"]:
            testParams["cell_size"] = qosConfig["pg_min_threshold"]["cell_size"]

        if "pkts_num_margin" in qosConfig["pg_min_threshold"]:
            testParams["pkts_num_margin"] = qosConfig["pg_min_threshold"]["pkts_num_margin"]

        # Note: Not passing log_file to avoid pcap generation for this high-volume test
        # With 2M packets, pcap files become too large and cause OOM during compression
        try:
            self.runPtfTest(
                ptfhost, testCase="sai_qos_tests.PgMinThresholdTestTAI",
                testParams=testParams,
                skip_pcap=True
            )
        finally:
            # PgMinThresholdTestTAI restarts swss, which wipes ASIC neighbor/FDB state.
            # Repopulate ARP so subsequent tests in the class (e.g. LossyQueue) have
            # resolved next-hops; otherwise routed traffic gets dropped at L3 lookup.
            self.populate_arp_entries(
                get_src_dst_asic_and_duts, ptfhost, dutTestParams, dutConfig,
                releaseAllPorts, handleFdbAging, tbinfo, lower_tor_host)
            # Wait for ARP entries to come back before the next test runs.
            time.sleep(60)

    def testQosSaiQSharedWatermark(
        self, get_src_dst_asic_and_duts, queueProfile, ptfhost, dutTestParams, dutConfig, dutQosConfig,
        egressLossyProfile, resetWatermark, skip_src_dst_different_asic, skip_pacific_dst_asic,
        change_lag_lacp_timer, blockGrpcTraffic, iptables_drop_ipv6_tx  # noqa: F811
    ):
        """
            Test QoS SAI Queue shared watermark test for lossless/lossy traffic

            Args:
                queueProfile (pytest parameter): queue profile
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                dutQosConfig (Fixture, dict): Map containing DUT host QoS configuration
                resetWatermark (Fixture): reset queue watermarks

            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        portSpeedCableLength = dutQosConfig["portSpeedCableLength"]
        if queueProfile == "wm_q_shared_lossless":
            skip_test_on_no_lossless_pg(portSpeedCableLength)

        if queueProfile == "wm_q_shared_lossless":
            if dutTestParams["basicParams"]["sonic_asic_type"] == 'cisco-8000' and \
                  not get_src_dst_asic_and_duts['single_asic_test']:
                dstPortSpeedCableLength = get_portspeed_cablelen(
                    get_src_dst_asic_and_duts['dst_asic'])
                if dstPortSpeedCableLength != portSpeedCableLength:
                    pytest.skip("Skip queue watermark lossless test since port speed "
                                "cable length is different between src and dst asic")
            if dutTestParams['hwsku'] in self.BREAKOUT_SKUS and 'backend' not in dutTestParams['topo']:
                qosConfig = dutQosConfig["param"][portSpeedCableLength]["breakout"]
            else:
                qosConfig = dutQosConfig["param"][portSpeedCableLength]
            triggerDrop = qosConfig[queueProfile]["pkts_num_trig_ingr_drp"]
        else:
            if queueProfile in list(dutQosConfig["param"][portSpeedCableLength].keys()):
                qosConfig = dutQosConfig["param"][portSpeedCableLength]
            else:
                qosConfig = dutQosConfig["param"]
            triggerDrop = qosConfig[queueProfile]["pkts_num_trig_egr_drp"]

        self.updateTestPortIdIp(dutConfig, get_src_dst_asic_and_duts)

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update({
            "dscp": qosConfig[queueProfile]["dscp"],
            "ecn": qosConfig[queueProfile]["ecn"],
            "queue": qosConfig[queueProfile]["queue"],
            "dst_port_id": dutConfig["testPorts"]["dst_port_id"],
            "dst_port_ip": dutConfig["testPorts"]["dst_port_ip"],
            "src_port_id": dutConfig["testPorts"]["src_port_id"],
            "src_port_ip": dutConfig["testPorts"]["src_port_ip"],
            "src_port_vlan": dutConfig["testPorts"]["src_port_vlan"],
            "pkts_num_leak_out": dutQosConfig["param"][portSpeedCableLength]["pkts_num_leak_out"],
            "pkts_num_fill_min": qosConfig[queueProfile]["pkts_num_fill_min"],
            "pkts_num_trig_drp": triggerDrop,
            "cell_size": qosConfig[queueProfile]["cell_size"],
            "hwsku": dutTestParams['hwsku'],
            "dut_asic": dutConfig["dutAsic"],
            "ip_type": dutConfig["ip_type"]
        })

        if "wm_q_shared_lossy" in queueProfile:
            testParams["lossy_buf_pool_roid"] = egressLossyProfile["bufferPoolRoid"]

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
        else:
            testParams["platform_asic"] = None

        if "pkts_num_egr_mem" in list(qosConfig.keys()):
            testParams["pkts_num_egr_mem"] = qosConfig["pkts_num_egr_mem"]

        # The egress path holds a different number of packets past the MMU for a
        # watermark fill than for the trigger tests the speed block is calibrated
        # against, so a per-profile value wins over the speed-block one.
        if "pkts_num_egr_mem" in list(qosConfig[queueProfile].keys()):
            testParams["pkts_num_egr_mem"] = qosConfig[queueProfile]["pkts_num_egr_mem"]

        if "packet_size" in list(qosConfig[queueProfile].keys()):
            testParams["packet_size"] = qosConfig[queueProfile]["packet_size"]

        if "pkts_num_margin" in list(qosConfig[queueProfile].keys()):
            testParams["pkts_num_margin"] = qosConfig[queueProfile]["pkts_num_margin"]

        self.set_test_params_descriptor_size(dutQosConfig, testParams)

        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.QSharedWatermarkTest",
            testParams=testParams
        )

    @pytest.mark.parametrize("queueProfile", ["wm_q_shared_quant_lossless", "wm_q_shared_quant_lossy"])
    def testQosSaiQSharedWatermarkQuantized(
        self, get_src_dst_asic_and_duts, queueProfile, ptfhost, dutTestParams, dutConfig, dutQosConfig,
        resetWatermark, skip_src_dst_different_asic, skip_pacific_dst_asic, change_lag_lacp_timer,
        blockGrpcTraffic
    ):
        """
            Test QoS SAI quantized queue shared watermark for lossless/lossy traffic.

            Some asics have a quantized queue watermark that jumps between a list of
            thresholds. This test reads the exact congestion level thresholds at runtime
            from an asic-specific CLI and verifies that the watermark jumps to the next
            threshold as occupancy crosses each boundary.

            Args:
                queueProfile (pytest parameter): queue profile
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                dutQosConfig (Fixture, dict): Map containing DUT host QoS configuration
                resetWatermark (Fixture): reset queue watermarks

            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        if dutConfig["dutAsic"] != "p200":
            pytest.skip("Quantized queue watermark test is only supported on the Cisco-8000 p200 ASIC")

        portSpeedCableLength = dutQosConfig["portSpeedCableLength"]
        if queueProfile == "wm_q_shared_quant_lossless":
            skip_test_on_no_lossless_pg(portSpeedCableLength)

        qosConfig = dutQosConfig["param"][portSpeedCableLength]
        if queueProfile not in list(qosConfig.keys()):
            pytest.skip("Queue profile {} is not defined for this testbed".format(queueProfile))

        self.updateTestPortIdIp(dutConfig, get_src_dst_asic_and_duts)

        duthost = get_src_dst_asic_and_duts['dst_dut']
        dst_asic_index = get_src_dst_asic_and_duts['dst_asic_index']
        dst_port_id = dutConfig["testPorts"]["dst_port_id"]
        dst_port_name = dutConfig["dutInterfaces"][dst_port_id]
        queue = qosConfig[queueProfile]["queue"]
        quant_thresholds = get_voq_quant_thresholds_cisco(duthost, dst_port_name, queue, dst_asic_index)

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update({
            "dscp": qosConfig[queueProfile]["dscp"],
            "ecn": qosConfig[queueProfile]["ecn"],
            "queue": queue,
            "dst_port_id": dst_port_id,
            "dst_port_ip": dutConfig["testPorts"]["dst_port_ip"],
            "src_port_id": dutConfig["testPorts"]["src_port_id"],
            "src_port_ip": dutConfig["testPorts"]["src_port_ip"],
            "src_port_vlan": dutConfig["testPorts"]["src_port_vlan"],
            "pkts_num_leak_out": dutQosConfig["param"][portSpeedCableLength]["pkts_num_leak_out"],
            "cell_size": qosConfig[queueProfile]["cell_size"],
            "fill_margin": qosConfig[queueProfile]["fill_margin"],
            "quant_thresholds": quant_thresholds,
            "hwsku": dutTestParams['hwsku'],
            "dut_asic": dutConfig["dutAsic"],
            "ip_type": dutConfig["ip_type"]
        })

        if "packet_size" in list(qosConfig[queueProfile].keys()):
            testParams["packet_size"] = qosConfig[queueProfile]["packet_size"]

        self.set_test_params_descriptor_size(dutQosConfig, testParams)

        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.QSharedWatermarkQuantizedTest",
            testParams=testParams
        )

    def testQosSaiDscpToPgMapping(
        self, get_src_dst_asic_and_duts, duthost,
        request, ptfhost, dutTestParams, dutConfig, dut_qos_maps,  # noqa: F811
        change_lag_lacp_timer, dutQosConfig,
        permit_only_test_traffic_on_fanout, disable_lldp_transmit_on_src_vm
    ):
        """
            Test QoS SAI DSCP to PG mapping ptf test

            Args:
                duthost (AnsibleHost): The DUT host
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                dut_qos_maps(Fixture): A fixture, return qos maps on DUT host
            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        disableTest = request.config.getoption("--disable_test")
        portSpeedCableLength = dutQosConfig["portSpeedCableLength"]
        skip_test_on_no_lossless_pg(portSpeedCableLength)
        if dutTestParams["basicParams"]["sonic_asic_type"] == 'cisco-8000' or \
                ('platform_asic' in dutTestParams["basicParams"] and
                 dutTestParams["basicParams"]["platform_asic"] in ["broadcom-dnx", "broadcom",
                                                                   "mellanox", "marvell-teralynx"]):
            disableTest = False
        if disableTest:
            pytest.skip("DSCP to PG mapping test disabled")
        # Skip the regular dscp to pg mapping test. Will run another test case instead.
        if separated_dscp_to_tc_map_on_uplink(dut_qos_maps):
            pytest.skip(
                "Skip this test since separated DSCP_TO_TC_MAP is applied")

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update({
            "dst_port_id": dutConfig["testPorts"]["dst_port_id"],
            "dst_port_ip": dutConfig["testPorts"]["dst_port_ip"],
            "src_port_id": dutConfig["testPorts"]["src_port_id"],
            "src_port_ip": dutConfig["testPorts"]["src_port_ip"]
        })

        if dutTestParams["basicParams"]["sonic_asic_type"] == 'cisco-8000':
            src_port_name = dutConfig["dutInterfaces"][testParams["src_port_id"]]
            testParams['dscp_to_pg_map'] = load_dscp_to_pg_map(duthost, src_port_name, dut_qos_maps)

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
        else:
            testParams["platform_asic"] = None

        testParams["sai_mmu_custom_config"] = _sai_mmu_custom_config_enabled(
            get_src_dst_asic_and_duts["src_dut"])

        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.DscpToPgMapping",
            testParams=testParams
        )

    @pytest.mark.parametrize("decap_mode", ["uniform", "pipe"])
    def testIPIPQosSaiDscpToPgMapping(
        self, duthost, ptfhost, dutTestParams, downstream_links, upstream_links, dut_qos_maps, decap_mode,  # noqa: F811
        loganalyzer
    ):
        """
            Test QoS SAI DSCP to PG mapping ptf test
            Args:
                duthost (AnsibleHost): The DUT host
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                downstream_links (Fixture): Dict containing DUT host downstream links
                upstream_links (Fixture): Dict containing DUT host upstream links
                dut_qos_maps(Fixture): A fixture, return qos maps on DUT host
                decap_mode (str): decap mode for DSCP
            Returns:
                None
            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        if separated_dscp_to_tc_map_on_uplink(dut_qos_maps):
            pytest.skip("Skip this test since separated DSCP_TO_TC_MAP is applied")

        # Setup DSCP decap config on DUT
        apply_dscp_cfg_setup(duthost, decap_mode, loganalyzer)

        loopback_ip = get_ipv4_loopback_ip(duthost)
        downlink = select_random_link(downstream_links)
        uplink_ptf_ports = get_stream_ptf_ports(upstream_links)
        router_mac = duthost.facts["router_mac"]

        pytest_assert(downlink is not None, "No downlink found")
        pytest_assert(uplink_ptf_ports is not None, "No uplink found")
        pytest_assert(loopback_ip is not None, "No loopback IP found")
        pytest_assert(router_mac is not None, "No router MAC found")

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update({
            "router_mac": router_mac,
            "src_port_id": downlink.get("ptf_port_id"),
            "upstream_ptf_ports": uplink_ptf_ports,
            "inner_dst_port_ip": DUMMY_INNER_DST_IP,
            "inner_src_port_ip": DUMMY_INNER_SRC_IP,
            "outer_dst_port_ip": loopback_ip,
            "outer_src_port_ip": DUMMY_OUTER_SRC_IP,
            "decap_mode": decap_mode
        })

        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.DscpToPgMappingIPIP",
            testParams=testParams,
            relax=True
        )

        output_table_path = fetch_test_logs_ptf(ptfhost, ptf_location="./dscp_to_pg_mapping_ipip.txt",
                                                dest_dir="/logs/dscp_to_pg_mapping_ipip.txt")
        fail_logs_path = fetch_test_logs_ptf(ptfhost, ptf_location="./dscp_to_pg_mapping_ipip_failures.txt",
                                             dest_dir="/logs/dscp_to_pg_mapping_ipip_failures.txt")
        local_logs = read_logs(output_table_path)
        local_fail_logs = read_logs(fail_logs_path)
        headers = local_logs[0]
        data = local_logs[1:]
        logger.info(tabulate(data, headers=headers))

        # Teardown DSCP decap config on DUT
        apply_dscp_cfg_teardown(duthost, loganalyzer)

        if local_fail_logs:
            pytest.fail("Test Failed: {}".format(local_fail_logs))

    @pytest.mark.parametrize("direction", ["downstream", "upstream"])
    def testQosSaiSeparatedDscpToPgMapping(self, duthost, request, ptfhost,
                                           dutTestParams, dutConfig, direction, dut_qos_maps):      # noqa: F811
        # NOTE: cisco 8800 will skip this test for both upstream and downstream
        """
            Test QoS SAI DSCP to PG mapping ptf test.
            Since we are using different DSCP_TO_TC_MAP on uplink/downlink port, the test case also need to
            run separately

            Args:
                duthost (AnsibleHost)
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                direction (str): downstream or upstream
                dut_qos_maps(Fixture): A fixture, return qos maps on DUT host
            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        if not separated_dscp_to_tc_map_on_uplink(dut_qos_maps):
            pytest.skip(
                "Skip this test since separated DSCP_TO_TC_MAP is not applied")
        if "dualtor" in dutTestParams['topo']:
            pytest.skip("Skip this test case on dualtor testbed")

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        if direction == "downstream":
            testParams.update({
                "dst_port_id": dutConfig["testPorts"]["downlink_port_ids"][0],
                "dst_port_ip": dutConfig["testPorts"]["downlink_port_ips"][0],
                "src_port_id": dutConfig["testPorts"]["uplink_port_ids"][0],
                "src_port_ip": dutConfig["testPorts"]["uplink_port_ips"][0]
            })
            src_port_name = dutConfig["testPorts"]["uplink_port_names"][0]
        else:
            testParams.update({
                "dst_port_id": dutConfig["testPorts"]["uplink_port_ids"][0],
                "dst_port_ip": dutConfig["testPorts"]["uplink_port_ips"][0],
                "src_port_id": dutConfig["testPorts"]["downlink_port_ids"][0],
                "src_port_ip": dutConfig["testPorts"]["downlink_port_ips"][0]
            })
            src_port_name = dutConfig["testPorts"]["downlink_port_names"][0]

        testParams['dscp_to_pg_map'] = load_dscp_to_pg_map(
            duthost, src_port_name, dut_qos_maps)

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
        else:
            testParams["platform_asic"] = None

        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.DscpToPgMapping",
            testParams=testParams
        )

    def testQosSaiDwrrWeightChange(
        self, get_src_dst_asic_and_duts, ptfhost, dutTestParams, dutConfig, dutQosConfig,
            updateSchedProfile, skip_src_dst_different_asic, set_cir_change,
            change_lag_lacp_timer
    ):
        """
            Test QoS SAI DWRR runtime weight change

            Args:
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                dutQosConfig (Fixture, dict): Map containing DUT host QoS configuration
                updateSchedProfile (Fxiture): Updates lossless/lossy scheduler profiles

            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """

        portSpeedCableLength = dutQosConfig["portSpeedCableLength"]
        qosConfig = dutQosConfig["param"]
        if "wrr_chg" in qosConfig[portSpeedCableLength]:
            qosConfigWrrChg = qosConfig[portSpeedCableLength]["wrr_chg"]
        else:
            qosConfigWrrChg = qosConfig["wrr_chg"]

        duthost = get_src_dst_asic_and_duts['src_dut']
        qos_remap_enable = is_tunnel_qos_remap_enabled(duthost)
        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update(qosConfigWrrChg)
        testParams.update({
            "ecn": qosConfigWrrChg["ecn"],
            "dst_port_id": dutConfig["testPorts"]["dst_port_id"],
            "dst_port_ip": dutConfig["testPorts"]["dst_port_ip"],
            "src_port_id": dutConfig["testPorts"]["src_port_id"],
            "src_port_ip": dutConfig["testPorts"]["src_port_ip"],
            "src_port_vlan": dutConfig["testPorts"]["src_port_vlan"],
            "pkts_num_leak_out": qosConfig[portSpeedCableLength]["pkts_num_leak_out"],
            "hwsku": dutTestParams['hwsku'],
            "topo": dutTestParams["topo"],
            "qos_remap_enable": qos_remap_enable
        })

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
        else:
            testParams["platform_asic"] = None

        if "pkts_num_egr_mem" in list(qosConfig[portSpeedCableLength].keys()):
            testParams["pkts_num_egr_mem"] = qosConfig[portSpeedCableLength]["pkts_num_egr_mem"]

        testParams["dry_run"] = True
        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.WRRtest", testParams=testParams
        )

        testParams["dry_run"] = False
        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.WRRtest", testParams=testParams
        )

    @pytest.mark.parametrize("queueProfile", ["wm_q_wm_all_ports"])
    def testQosSaiQWatermarkAllPorts(
        self, queueProfile, ptfhost, dutTestParams, dutConfig, dutQosConfig,
        get_src_dst_asic_and_duts, resetWatermark, _skip_watermark_multi_DUT,
        skip_pacific_dst_asic, dut_qos_maps, egressLossyProfile    # noqa: F811
    ):
        """
            Test QoS SAI Queue watermark test for lossless/lossy traffic on all ports

            Args:
                queueProfile (pytest parameter): queue profile
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut
                    interfaces, test port IDs, test port IPs, and test ports
                dutQosConfig (Fixture, dict): Map containing DUT host QoS
                    configuration
                resetWatermark (Fixture): reset queue watermarks
                dut_qos_maps (Fixture):  A fixture, return qos maps on DUT host

            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        portSpeedCableLength = dutQosConfig["portSpeedCableLength"]

        if dutTestParams['hwsku'] in self.BREAKOUT_SKUS and 'backend' not in dutTestParams['topo']:
            qosConfig = dutQosConfig["param"][portSpeedCableLength]["breakout"]
        else:
            qosConfig = dutQosConfig["param"][portSpeedCableLength]

        allTestPorts = []
        allTestPortIps = []
        testPortIps = dutConfig["testPortIps"]
        all_dst_info = dutConfig['testPortIps'][get_src_dst_asic_and_duts['dst_dut_index']]
        allTestPorts.extend(list(all_dst_info[get_src_dst_asic_and_duts['dst_asic_index']].keys()))
        allTestPortIps.extend([
            x['peer_addr'] for x in
            all_dst_info[get_src_dst_asic_and_duts['dst_asic_index']].values()])

        src_port_id = dutConfig["testPorts"]["src_port_id"]
        src_port_ip = dutConfig["testPorts"]["src_port_ip"]
        if separated_dscp_to_tc_map_on_uplink(dut_qos_maps):
            # Remove the upstream ports from the test port list.
            allTestPorts = list(set(allTestPorts) - set(dutConfig['testPorts']['uplink_port_ids']))
            allTestPortIps = [
                testPortIps[get_src_dst_asic_and_duts['dst_dut_index']]
                [get_src_dst_asic_and_duts['dst_asic_index']][port]['peer_addr']
                for port in allTestPorts]
            src_port_id = allTestPorts[0]
            src_port_ip = allTestPortIps[0]
        try:
            tc_to_q_map = dut_qos_maps['tc_to_queue_map']['AZURE']
            tc_to_dscp_map = {v: k for k, v in dut_qos_maps['dscp_to_tc_map']['AZURE'].items()}
        except KeyError:
            pytest.skip(
                "Need both TC_TO_PRIORITY_GROUP_MAP and DSCP_TO_TC_MAP"
                "and key AZURE to run this test.")
        dscp_to_q_map = {tc_to_dscp_map[tc]: tc_to_q_map[tc] for tc in tc_to_dscp_map}
        if get_src_dst_asic_and_duts['single_asic_test']:
            if dutConfig["testPorts"]["src_port_id"] in allTestPorts:
                allTestPorts.remove(dutConfig["testPorts"]["src_port_id"])
            if dutConfig["testPorts"]["src_port_ip"] in allTestPortIps:
                allTestPortIps.remove(dutConfig["testPorts"]["src_port_ip"])

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update({
            "ecn": qosConfig[queueProfile]["ecn"],
            "dst_port_ids": allTestPorts,
            "dst_port_ips": allTestPortIps,
            "src_port_id": src_port_id,
            "src_port_ip": src_port_ip,
            "src_port_vlan": dutConfig["testPorts"]["src_port_vlan"],
            "pkts_num_leak_out":  qosConfig[queueProfile]["pkts_num_leak_out"]
            if ("pkts_num_leak_out" in qosConfig[queueProfile]) else
            qosConfig["pkts_num_leak_out"],
            "pkt_count": qosConfig[queueProfile]["pkt_count"],
            "cell_size": qosConfig[queueProfile]["cell_size"],
            "hwsku": dutTestParams['hwsku'],
            "dscp_to_q_map": dscp_to_q_map,
            "dut_asic": dutConfig["dutAsic"],
            "lossy_buf_pool_roid": egressLossyProfile["bufferPoolRoid"]
        })

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
        else:
            testParams["platform_asic"] = None

        if "packet_size" in qosConfig[queueProfile].keys():
            testParams["packet_size"] = qosConfig[queueProfile]["packet_size"]

        if "pkts_num_margin" in qosConfig[queueProfile].keys():
            testParams["pkts_num_margin"] = qosConfig[queueProfile]["pkts_num_margin"]

        if "ignore_upper_bound" in qosConfig[queueProfile].keys():
            testParams["ignore_upper_bound"] = qosConfig[queueProfile]["ignore_upper_bound"]

        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.QWatermarkAllPortTest",
            testParams=testParams
        )

    def testQosSaiLossyQueueVoqMultiSrc(
        self, ptfhost, dutTestParams, dutConfig, dutQosConfig,
            get_src_dst_asic_and_duts
    ):
        # NOTE: testQosSaiLossyQueueVoqMultiSrc[lossy_queue_voq_3] will be skipped for t2 cisco since it's multi-asic
        """
            Test QoS SAI Lossy queue with multiple source ports, applicable for fair-voq and split-voq
            Args:
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                dutQosConfig (Fixture, dict): Map containing DUT host QoS configuration
            Returns:
                None
            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        if not get_src_dst_asic_and_duts['single_asic_test']:
            pytest.skip("LossyQueueVoqMultiSrc: This test is skipped on multi-asic,"
                        "since same ingress backplane port will be used on egress asic.")
        if dutTestParams["basicParams"]["sonic_asic_type"] == 'cisco-8000':
            # This test is applicable for fair-voq (src_port) and split-voq (src_port_flow_hash).
            src_dut = get_src_dst_asic_and_duts['src_dut']
            src_asic = src_dut.asic_instance()
            asic_index = src_asic.asic_index if src_asic.get_asic_namespace() else None
            voq_allocation_mode = get_device_property(src_dut, "voq_allocation_mode", asic_index)
            if voq_allocation_mode not in ("src_port", "src_port_flow_hash"):
                pytest.skip("LossyQueueVoqMultiSrc: requires fair-voq (src_port) or split-voq "
                            "(src_port_flow_hash), found '{}'.".format(voq_allocation_mode))
        portSpeedCableLength = dutQosConfig["portSpeedCableLength"]
        LossyVoq = "lossy_queue_voq_3"
        if LossyVoq in dutQosConfig["param"][portSpeedCableLength].keys():
            qosConfig = dutQosConfig["param"][portSpeedCableLength]
        else:
            qosConfig = dutQosConfig["param"]

        self.updateTestPortIdIp(dutConfig, get_src_dst_asic_and_duts, portSpeedCableLength, qosConfig[LossyVoq])

        src_dut_index = get_src_dst_asic_and_duts['src_dut_index']
        src_asic_index = get_src_dst_asic_and_duts['src_asic_index']

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        all_src_ports = dutConfig["testPortIps"][src_dut_index][src_asic_index]
        all_src_port_ids = set(all_src_ports.keys())
        if get_src_dst_asic_and_duts['single_asic_test']:
            all_src_port_ids = set(all_src_ports.keys()) - \
                    set([dutConfig["testPorts"]["src_port_id"],
                        dutConfig["testPorts"]["dst_port_id"],
                        dutConfig["testPorts"]["dst_port_2_id"],
                        dutConfig["testPorts"]["dst_port_3_id"]])
        all_src_port_ids = list(all_src_port_ids)
        testParams.update({
            "dscp": qosConfig[LossyVoq]["dscp"],
            "ecn": qosConfig[LossyVoq]["ecn"],
            "pg": qosConfig[LossyVoq]["pg"],
            "src_port_id": dutConfig["testPorts"]["src_port_id"],
            "src_port_ip": dutConfig["testPorts"]["src_port_ip"],
            "src_port_2_id": all_src_port_ids[0],
            "src_port_2_ip":  all_src_ports[all_src_port_ids[0]]['peer_addr'],
            "dst_port_id": dutConfig["testPorts"]["dst_port_id"],
            "dst_port_ip": dutConfig["testPorts"]["dst_port_ip"],
            "pkts_num_leak_out": dutQosConfig["param"][portSpeedCableLength]["pkts_num_leak_out"],
            "pkts_num_trig_egr_drp": qosConfig[LossyVoq]["pkts_num_trig_egr_drp"]
        })

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
        else:
            testParams["platform_asic"] = None

        if "packet_size" in qosConfig[LossyVoq].keys():
            testParams["packet_size"] = qosConfig[LossyVoq]["packet_size"]
            testParams["cell_size"] = qosConfig[LossyVoq]["cell_size"]

        if "pkts_num_margin" in qosConfig[LossyVoq].keys():
            testParams["pkts_num_margin"] = qosConfig[LossyVoq]["pkts_num_margin"]

        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.LossyQueueVoqMultiSrcTest",
            testParams=testParams
        )

    def testQosSaiFullMeshTrafficSanity(
            self, ptfhost, dutTestParams, dutConfig, dutQosConfig,
            get_src_dst_asic_and_duts, dut_qos_maps,  # noqa: F811
            set_static_route_ptf64
    ):
        # NOTE: this test will skip for t2 cisco 8800 since it requires ptf64 topo
        """
            Test QoS SAI traffic sanity
            Args:
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                dutQosConfig (Fixture, dict): Map containing DUT host QoS configuration
            Returns:
                None
            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        # Execution with a specific set of dst port
        def run_test_for_dst_port(start, end):
            test_params = dict()
            test_params.update(dutTestParams["basicParams"])
            test_params.update({
                "testbed_type": dutTestParams["topo"],
                "all_src_port_id_to_ip": all_src_port_id_to_ip,
                "all_src_port_id_to_name": all_src_port_id_to_name,
                "all_dst_port_id_to_ip": {port_id: all_dst_port_id_to_ip[port_id] for port_id in range(start, end)},
                "all_dst_port_id_to_name": {port_id: all_dst_port_id_to_name[port_id] for port_id in range(start, end)},
                "dscp_to_q_map": dscp_to_q_map,
                # Add a log_suffix to have separate log and pcap file name
                "log_suffix": "_".join([str(port_id) for port_id in range(start, end)]),
                "hwsku": dutTestParams['hwsku']
            })

            self.runPtfTest(ptfhost, testCase="sai_qos_tests.FullMeshTrafficSanity", testParams=test_params)

        src_dut_index = get_src_dst_asic_and_duts['src_dut_index']
        dst_dut_index = get_src_dst_asic_and_duts['dst_dut_index']
        src_asic_index = get_src_dst_asic_and_duts['src_asic_index']
        dst_asic_index = get_src_dst_asic_and_duts['dst_asic_index']

        src_testPortIps = dutConfig["testPortIps"][src_dut_index][src_asic_index]
        dst_testPortIps = dutConfig["testPortIps"][dst_dut_index][dst_asic_index]

        # Fetch all port IDs and IPs
        all_src_port_id_to_ip = {port_id: src_testPortIps[port_id]['peer_addr'] for port_id in src_testPortIps.keys()}

        all_src_port_id_to_name = {
                                    port_id: dutConfig["dutInterfaces"][port_id]
                                    for port_id in all_src_port_id_to_ip.keys()
                                  }

        all_dst_port_id_to_ip = {
                                    port_id: set_static_route_ptf64[port_id]['generated_ip']
                                    for port_id in dst_testPortIps.keys()
                                }

        all_dst_port_id_to_name = {
                                    port_id: dutConfig["dutInterfaces"][port_id]
                                    for port_id in all_dst_port_id_to_ip.keys()
                                  }

        try:
            tc_to_q_map = dut_qos_maps['tc_to_queue_map']['AZURE']
            tc_to_dscp_map = {v: k for k, v in dut_qos_maps['dscp_to_tc_map']['AZURE'].items()}
        except KeyError:
            pytest.skip(
                "Need both TC_TO_PRIORITY_GROUP_MAP and DSCP_TO_TC_MAP"
                "and key AZURE to run this test.")

        dscp_to_q_map = {tc_to_dscp_map[tc]: tc_to_q_map[tc] for tc in tc_to_dscp_map if tc != 7}

        # Define the number of splits
        # for the dst port list
        num_splits = 4

        # Get all keys and sort them
        all_keys = sorted(all_dst_port_id_to_ip.keys())

        # Calculate the split points
        split_points = [all_keys[i * len(all_keys) // num_splits] for i in range(1, num_splits)]

        # Execute with one set of dst port at a time,  avoids ptf run getting timed out
        for start, end in zip([0] + split_points, split_points + [len(all_keys)]):
            run_test_for_dst_port(start, end)

    @pytest.mark.parametrize("xonHysteresisKey", ["xon_hysteresis_1", "xon_hysteresis_2",
                                                  "xon_hysteresis_3", "xon_hysteresis_4",
                                                  "xon_hysteresis_5", "xon_hysteresis_6",
                                                  "xon_hysteresis_7", "xon_hysteresis_8",
                                                  "xon_hysteresis_9"])
    def testQosSaiXonHysteresis(
            self, xonHysteresisKey, ptfhost, dutTestParams, dutConfig, dutQosConfig,
            get_src_dst_asic_and_duts, check_skip_xon_hysteresis_test
    ):
        """
            Test QoS SAI SQG transitions
            Args:
                xonHysteresisKey (pytest parameter): XON hysteresis profile
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                dutQosConfig (Fixture, dict): Map containing DUT host QoS configuration
            Returns:
                None
            Raises:
                RunAnsibleModuleFail if ptf test fails
        """

        if dutTestParams["basicParams"]["sonic_asic_type"] != "cisco-8000":
            pytest.skip("Xon Hysteresis test is not supported")

        src_dut_index = get_src_dst_asic_and_duts['src_dut_index']
        src_asic_index = get_src_dst_asic_and_duts['src_asic_index']
        dst_dut_index = get_src_dst_asic_and_duts['dst_dut_index']
        dst_asic_index = get_src_dst_asic_and_duts['dst_asic_index']
        src_testPortIps = dutConfig["testPortIps"][src_dut_index][src_asic_index]
        dst_testPortIps = dutConfig["testPortIps"][dst_dut_index][dst_asic_index]
        (_, src_port_ids, dst_port_ids) = check_skip_xon_hysteresis_test

        portSpeedCableLength = dutQosConfig["portSpeedCableLength"]
        qosConfig = dutQosConfig["param"][portSpeedCableLength]

        test_params = dict()
        test_params.update(dutTestParams["basicParams"])
        test_params.update(qosConfig[xonHysteresisKey])
        test_params.update({
            "testbed_type": dutTestParams["topo"],
            "src_port_ids": src_port_ids,
            "src_port_ips": [src_testPortIps[port]['peer_addr'] for port in src_port_ids],
            "dst_port_ids": dst_port_ids,
            "dst_port_ips": [dst_testPortIps[port]['peer_addr'] for port in dst_port_ids]
        })

        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.XonHysteresisTest",
            testParams=test_params)

    @pytest.mark.parametrize("ecn", ["ecn_1", "ecn_2", "ecn_3", "ecn_4", "ecn_5"])
    def testQosSaiDscpEcn(
        self, ecn, duthosts, get_src_dst_asic_and_duts,
        ptfhost, dutTestParams, dutConfig, dutQosConfig, ecnLosslessProfile, enableECN,
        change_lag_lacp_timer
    ):
        """
            Test QoS SAI ECN CONFIG

            Args:
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                dutQosConfig (Fixture, dict): Map containing DUT host QoS configuration
                ecnLosslessProfile (Fxiture): Map of ecn marking for lossless queue
                enable_ecn (Fixture): enables the ecnconfig on each asic

            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        duthost = dutConfig["dstDutInstance"]
        portSpeedCableLength = dutQosConfig["portSpeedCableLength"]
        skip_test_on_no_lossless_pg(portSpeedCableLength)
        if dutTestParams['hwsku'] in self.BREAKOUT_SKUS and 'backend' not in dutTestParams['topo']:
            qosConfig = dutQosConfig["param"][portSpeedCableLength]["breakout"]
        else:
            qosConfig = dutQosConfig["param"][ecn]

        self.updateTestPortIdIp(dutConfig, get_src_dst_asic_and_duts)

        testParams = dict()
        testParams.update(dutTestParams["basicParams"])
        testParams.update({"test_port_ids": dutConfig["testPortIds"]})
        testParams.update({
            "dscp": qosConfig["dscp"],
            "ecn": qosConfig["ecn"],
            "dst_port_id": dutConfig["testPorts"]["dst_port_id"],
            "dst_port_ip": dutConfig["testPorts"]["dst_port_ip"],
            "src_port_id": dutConfig["testPorts"]["src_port_id"],
            "src_port_ip": dutConfig["testPorts"]["src_port_ip"],
            "src_port_vlan": dutConfig["testPorts"]["src_port_vlan"],
            "num_of_pkts": qosConfig["num_of_pkts"],
            "limit": qosConfig["limit"],
            "min_limit": qosConfig["min_limit"],
            "cell_size": qosConfig["cell_size"],
            "hwsku": dutTestParams['hwsku']
        })

        if "platform_asic" in dutTestParams["basicParams"]:
            testParams["platform_asic"] = dutTestParams["basicParams"]["platform_asic"]
            testParams["ecn_queue_status"] = self.check_and_set_ecn_status(duthost, qosConfig)
        else:
            testParams["platform_asic"] = None
        self.runPtfTest(
            ptfhost, testCase="sai_qos_tests.DscpEcnSend", testParams=testParams
        )
        # Run ecn_3 scenario with ecn_status off
        if ecn == "ecn_3":
            testParams["ecn_queue_status"] = self.check_and_set_ecn_status(duthost, qosConfig, 'off')
            self.runPtfTest(
                ptfhost, testCase="sai_qos_tests.DscpEcnSend", testParams=testParams
            )
            self.check_and_set_ecn_status(duthost, qosConfig, 'on')
        elif ecn == "ecn_5":
            self.check_and_set_ecn_status(duthost, qosConfig, 'off')

    def set_test_params_descriptor_size(self, dutQosConfig, testParams):
        if 'descriptor_size' in dutQosConfig["param"]:
            testParams["descriptor_size"] = dutQosConfig["param"]["descriptor_size"]
