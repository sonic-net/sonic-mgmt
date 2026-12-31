import ipaddress
import json
import logging
import pytest
import re
import shlex
import yaml
import random
import os
import sys
import six
import copy
import time
import collections

from tests.common.fixtures.ptfhost_utils import ptf_portmap_file  # noqa: F401
from tests.common.helpers.assertions import pytest_assert, pytest_require
from tests.common.helpers.counterpoll_helper import ConterpollHelper
from tests.common.helpers.multi_thread_utils import SafeThreadPoolExecutor
from tests.common.mellanox_data import is_mellanox_device as isMellanoxDevice
from tests.common.cisco_data import is_cisco_device, copy_dshell_script_cisco_8000, run_dshell_command, \
    get_device_property
from tests.common.dualtor.dual_tor_common import (ActiveActivePortID, active_active_ports,  # noqa: F401
                                                  active_standby_ports)
from tests.common.dualtor.dual_tor_utils import (upper_tor_host,  # noqa: F401
                                                 lower_tor_host, dualtor_ports, is_tunnel_qos_remap_enabled)
from tests.common.dualtor.mux_simulator_control import (toggle_all_simulator_ports,  # noqa: F401
                                                        check_mux_status, validate_check_result)
from tests.common.dualtor.constants import UPPER_TOR, LOWER_TOR  # noqa: F401
from tests.common.utilities import check_qos_db_fv_reference_with_table
from tests.common.fixtures.duthost_utils import dut_qos_maps, separated_dscp_to_tc_map_on_uplink  # noqa: F401
from tests.common.utilities import wait_until
from tests.ptf_runner import ptf_runner
from tests.common.system_utils import docker  # noqa: F401
from tests.common.errors import RunAnsibleModuleFail
from tests.common import config_reload
from tests.common.devices.eos import EosHost
from .qos_helpers import dutBufferConfig, disable_voq_watchdog
from tests.common.snappi_tests.qos_fixtures import get_pfcwd_config, reapply_pfcwd
from tests.common.snappi_tests.common_helpers import \
        stop_pfcwd, disable_packet_aging, enable_packet_aging
from tests.common.utilities import is_ipv6_only_topology


logger = logging.getLogger(__name__)


class QosBase:
    """
    Common APIs
    """
    SUPPORTED_T0_TOPOS = [
        "t0", "t0-56", "t0-56-po2vlan", "t0-64", "t0-116", "t0-118", "t0-35", "t0-d18u8s4", "dualtor-56", "dualtor-64",
        "dualtor-120", "dualtor", "dualtor-64-breakout", "dualtor-aa", "dualtor-aa-56", "dualtor-aa-64-breakout",
        "dualtor-aa-72",
        "dualtor-aa-o32v192",
        "t0-120", "t0-80", "t0-backend", "t0-56-o8v48", "t0-8-lag", "t0-standalone-32", "t0-standalone-64",
        "t0-standalone-128", "t0-standalone-256", "t0-28", "t0-isolated-d16u16s1", "t0-isolated-d16u16s2",
        "t0-isolated-d96u32s2",  "t0-isolated-d32u32s2", "t0-isolated-d32u32s2-mix",
        "t0-88-o8c80", "t0-f2-d40u8", "t0-f2-d40u8-32", "t0-f2-d40u8-po2vlan"
    ]
    SUPPORTED_T1_TOPOS = ["t1", "t1-lag", "t1-64-lag", "t1-56-lag", "t1-backend", "t1-28-lag", "t1-32-lag", "t1-48-lag",
                          "t1-f2-d10u8", "t1-f2-d10u8-32", "t1-isolated-d32u1s2",
                          "t1-isolated-d28u1", "t1-isolated-v6-d28u1", "t1-isolated-d56u2", "t1-isolated-v6-d56u2",
                          "t1-isolated-d56u1-lag", "t1-isolated-v6-d56u1-lag", "t1-isolated-d128", "t1-isolated-d32",
                          "t1-isolated-d448u15-lag", "t1-isolated-v6-d448u15-lag", 't1-d96u4']
    SUPPORTED_PTF_TOPOS = ['ptf32', 'ptf64']
    SUPPORTED_ASIC_LIST = ["pac", "gr", "gr2", "gr2x", "gb", "p200", "td2", "th", "th2", "spc1", "spc2", "spc3",
                           "spc4", "spc5", "spc6", "td3", "th3", "j2c+", "jr2", "th5", "th6", "q3d"]

    BREAKOUT_SKUS = ['Arista-7050-QX-32S']
    LOW_SPEED_PORT_SKUS = ['Arista-7050CX3-32S-C28S4', 'Arista-7050CX3-32C-C28S4']

    TARGET_QUEUE_WRED = 3
    TARGET_LOSSY_QUEUE_SCHED = 0
    TARGET_LOSSLESS_QUEUE_SCHED = 3

    buffer_model_initialized = False
    buffer_model = None

    def isBufferInApplDb(self, dut_asic):
        if not self.buffer_model_initialized:
            self.buffer_model = dut_asic.run_redis_cmd(
                argv=[
                    "redis-cli", "-n", "4", "hget",
                    "DEVICE_METADATA|localhost", "buffer_model"
                ]
            )

            self.buffer_model_initialized = True
            logger.info(
                "Buffer model is {}, buffer tables will be fetched from {}".format(
                    self.buffer_model or "not defined",
                    "APPL_DB" if self.buffer_model else "CONFIG_DB"
                )
            )
        return self.buffer_model

    @pytest.fixture(scope='class', autouse=True)
    def dutTestParams(self, duthosts, dut_test_params_qos, tbinfo, get_src_dst_asic_and_duts,
                      lossy_queue_traffic_direction, request):
        """
            Prepares DUT host test params
            Returns:
                dutTestParams (dict): DUT host test params
        """
        # update router mac
        duthost = get_src_dst_asic_and_duts['src_dut']
        dualTor = request.config.getoption("--qos_dual_tor")
        dut_mac = duthost.shell('sonic-db-cli CONFIG_DB hget "DEVICE_METADATA|localhost" mac')['stdout']
        if "t0-backend" in dut_test_params_qos["topo"]:
            dut_test_params_qos["basicParams"]["router_mac"] = duthost.shell(
                    'sonic-db-cli CONFIG_DB hget "DEVICE_METADATA|localhost" mac')['stdout']

        elif dut_test_params_qos["topo"] in self.SUPPORTED_T0_TOPOS:
            if lossy_queue_traffic_direction in ["src_uplink_dst_downlink", "src_downlink_dst_uplink"]:
                dut_test_params_qos["basicParams"]["router_mac"] = dut_mac
            else:
                dut_test_params_qos["basicParams"]["router_mac"] = ''

            if "dualtor" in tbinfo["topo"]["name"]:
                if dualTor:
                    # If dualTor is True, the source port is the uplink port with additional lossless PGs.
                    # The router mac is the dut mac
                    dut_test_params_qos["basicParams"]["router_mac"] = dut_mac
                else:
                    # If dualTor is False, the source port is the vlan port, need update the mac.
                    # For dualtor qos test scenario, DMAC of test traffic is default vlan interface's MAC address.
                    # To reduce duplicated code, put "is_dualtor" and "def_vlan_mac" into dutTestParams['basicParams'].
                    dut_test_params_qos["basicParams"]["is_dualtor"] = True

                    vlan_cfgs = tbinfo['topo']['properties']['topology']['DUT']['vlan_configs']
                    if vlan_cfgs and 'default_vlan_config' in vlan_cfgs:
                        default_vlan_name = vlan_cfgs['default_vlan_config']
                        if default_vlan_name:
                            for vlan in vlan_cfgs[default_vlan_name].values():
                                if 'mac' in vlan and vlan['mac']:
                                    dut_test_params_qos["basicParams"]["def_vlan_mac"] = vlan['mac']
                                    break

                    pytest_assert(dut_test_params_qos["basicParams"]["def_vlan_mac"] is not None,
                                  "Dual-TOR miss default VLAN MAC address")
        else:
            try:
                asic = duthost.asic_instance().asic_index
                dut_test_params_qos['basicParams']["router_mac"] = duthost.shell(
                    'sonic-db-cli -n asic{} CONFIG_DB hget "DEVICE_METADATA|localhost" mac'.format(asic))['stdout']
            except RunAnsibleModuleFail:
                dut_test_params_qos['basicParams']["router_mac"] = duthost.shell(
                    'sonic-db-cli CONFIG_DB hget "DEVICE_METADATA|localhost" mac')['stdout']

        yield dut_test_params_qos

    def runPtfTest(self, ptfhost, testCase='', testParams={}, relax=False, pdb=False,
                   skip_pcap=False, test_subdir='py3'):
        """
            Runs QoS SAI test case on PTF host

            Args:
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                testCase (str): SAI tests test case name
                testParams (dict): Map of test params required by testCase
                relax (bool): Relax ptf verify packet requirements (default: False)
                skip_pcap (bool): Skip pcap file generation to avoid OOM with high packet counts (default: False)

            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        ip_type = testParams.get("ip_type", "ipv4")
        custom_options = " --disable-vxlan --disable-geneve" \
                         " --disable-erspan --disable-mpls --disable-nvgre"
        if ip_type != "ipv6":
            custom_options += " --disable-ipv6"
        # Append a suffix to the logfile name if log_suffix is present in testParams
        log_suffix = testParams.get("log_suffix", "")
        logfile_suffix = "_{0}".format(log_suffix) if log_suffix else ""

        # Skip log_file (and thus pcap generation) if skip_pcap is True
        log_file = None if skip_pcap else "/tmp/{0}{1}.log".format(testCase, logfile_suffix)
        ptf_runner(
            ptfhost,
            "saitests",
            testCase,
            platform_dir="ptftests",
            params=testParams,
            log_file=log_file,
            qlen=10000,
            is_python3=True,
            relax=relax,
            timeout=1850,
            socket_recv_size=16384,
            custom_options=custom_options,
            pdb=pdb,
            test_subdir=test_subdir
        )


class QosSaiBase(QosBase):
    """
        QosSaiBase contains collection of pytest fixtures that ready the
        testbed for QoS SAI test cases.
    """

    # SONiC fanout ACL constants (used in create + teardown; keep in sync)
    _SONIC_ACL_TABLE_TYPE = "QOS_NOISE_FILTER"
    _SONIC_ACL_RULE_SUFFIXES = ["DENY_LLDP", "DENY_LACP"]

    def __computeBufferThreshold(self, dut_asic, bufferProfile):
        """
            Computes buffer threshold for dynamic threshold profiles

            Args:
                dut_asic (SonicAsic): Device ASIC Under Test (DUT)
                bufferProfile (dict, inout): Map of puffer profile attributes

            Returns:
                Updates bufferProfile with computed buffer threshold
        """
        if self.isBufferInApplDb(dut_asic):
            db = "0"
            keystr = "BUFFER_POOL_TABLE:"
        else:
            db = "4"
            keystr = "BUFFER_POOL|"
        if check_qos_db_fv_reference_with_table(dut_asic):
            if six.PY2:
                pool = bufferProfile["pool"].encode("utf-8").translate(None, "[]")
            else:
                pool = bufferProfile["pool"].translate({ord(i): None for i in '[]'})
        else:
            pool = keystr + bufferProfile["pool"]
        bufferSize = int(
            dut_asic.run_redis_cmd(
                argv=["redis-cli", "-n", db, "HGET", pool, "size"]
            )[0]
        )
        bufferScale = 2 ** float(bufferProfile["dynamic_th"])
        bufferScale /= (bufferScale + 1)
        bufferProfile.update(
            {"static_th": int(
                bufferProfile["size"]) + int(bufferScale * bufferSize)}
        )

    def __compute_buffer_threshold_for_nvidia_device(self, dut_asic, table, port, pg_q_buffer_profile):
        """
        Computes buffer threshold for dynamic threshold profiles for nvidia device

        Args:
            dut_asic (SonicAsic): Device ASIC Under Test (DUT)
            table (str): Redis table name
            port (str): DUT port alias
            pg_q_buffer_profile (dict, inout): Map of pg or q buffer profile attributes

        Returns:
            Updates bufferProfile with computed buffer threshold
        """

        port_table_name = "BUFFER_PORT_EGRESS_PROFILE_LIST_TABLE" if \
            table == "BUFFER_QUEUE_TABLE" else "BUFFER_PORT_INGRESS_PROFILE_LIST_TABLE"
        db = "0"
        port_profile_res = dut_asic.run_redis_cmd(
            argv=["redis-cli", "-n", db, "HGET", f"{port_table_name}: {port}", "profile_list"]
        )[0]
        port_profile_list = port_profile_res.split(",")

        port_dynamic_th = ''
        for port_profile in port_profile_list:
            buffer_pool_name = dut_asic.run_redis_cmd(
                argv=["redis-cli", "-n", db, "HGET", f'BUFFER_PROFILE_TABLE:{port_profile}', "pool"]
            )[0]
            if buffer_pool_name == pg_q_buffer_profile["pool"]:
                port_dynamic_th = dut_asic.run_redis_cmd(
                    argv=["redis-cli", "-n", db, "HGET", f'BUFFER_PROFILE_TABLE:{port_profile}', "dynamic_th"]
                )[0]
                port_profile_reserved_size = dut_asic.run_redis_cmd(
                    argv=["redis-cli", "-n", db, "HGET", f'BUFFER_PROFILE_TABLE:{port_profile}', "size"]
                )[0]
                break
        if port_dynamic_th:

            def calculate_alpha(dynamic_th):
                if dynamic_th == "7":
                    alpha = 64
                else:
                    alpha = 2 ** float(dynamic_th)
                return alpha

            pg_q_alpha = calculate_alpha(pg_q_buffer_profile['dynamic_th'])
            port_alpha = calculate_alpha(port_dynamic_th)
            pool = f'BUFFER_POOL_TABLE: {pg_q_buffer_profile["pool"]}'
            buffer_size = int(
                dut_asic.run_redis_cmd(
                    argv=["redis-cli", "-n", db, "HGET", pool, "size"]
                )[0]
            )

            pg_q_reserved_size = int(port_profile_reserved_size) * pg_q_alpha / (1 + pg_q_alpha)
            reserved_size = pg_q_reserved_size if pg_q_reserved_size > int(pg_q_buffer_profile["size"]) \
                else int(pg_q_buffer_profile["size"])

            if pg_q_buffer_profile['dynamic_th'] == "7" and port_dynamic_th != "7":
                buffer_scale = port_alpha / (1 + port_alpha)
            else:
                buffer_scale = port_alpha * pg_q_alpha / (port_alpha * pg_q_alpha + pg_q_alpha + 1)

            pg_q_max_occupancy = int(buffer_size * buffer_scale)

            pg_q_buffer_profile.update(
                {"static_th": int(pg_q_max_occupancy) + int(reserved_size)}
            )
            pg_q_buffer_profile["pg_q_alpha"] = pg_q_alpha
            pg_q_buffer_profile["port_alpha"] = port_alpha
            pg_q_buffer_profile["pool_size"] = buffer_size
            logger.info(f'pg_q_buffer_profile: {pg_q_buffer_profile}')
        else:
            raise Exception("Not found port dynamic th")

    def __updateVoidRoidParams(self, dut_asic, bufferProfile):
        """
            Updates buffer profile with VOID/ROID params

            Args:
                dut_asic (SonicAsic): Device Under Test (DUT)
                bufferProfile (dict, inout): Map of puffer profile attributes

            Returns:
                Updates bufferProfile with VOID/ROID obtained from Redis db
        """
        if check_qos_db_fv_reference_with_table(dut_asic):
            if self.isBufferInApplDb(dut_asic):
                if six.PY2:
                    bufferPoolName = bufferProfile["pool"].encode("utf-8").translate(
                        None, "[]").replace("BUFFER_POOL_TABLE:", '')
                else:
                    bufferPoolName = bufferProfile["pool"].translate(
                        {ord(i): None for i in '[]'}).replace("BUFFER_POOL_TABLE:", '')
            else:
                if six.PY2:
                    bufferPoolName = bufferProfile["pool"].encode("utf-8").translate(
                        None, "[]").replace("BUFFER_POOL|", '')
                else:
                    bufferPoolName = bufferProfile["pool"].translate(
                        {ord(i): None for i in '[]'}).replace("BUFFER_POOL|", '')
        else:
            bufferPoolName = six.text_type(bufferProfile["pool"])

        bufferPoolVoid = six.text_type(dut_asic.run_redis_cmd(
            argv=[
                "redis-cli", "-n", "2", "HGET",
                "COUNTERS_BUFFER_POOL_NAME_MAP", bufferPoolName
            ]
        )[0])
        bufferProfile.update({"bufferPoolVoid": bufferPoolVoid})

        bufferPoolRoid = six.text_type(dut_asic.run_redis_cmd(
            argv=["redis-cli", "-n", "1", "HGET", "VIDTORID", bufferPoolVoid]
        )[0]).replace("oid:", '')
        bufferProfile.update({"bufferPoolRoid": bufferPoolRoid})

    def __getBufferProfile(self, dut_asic, os_version, table, port, priorityGroup):
        """
            Get buffer profile attribute from Redis db

            Args:
                dut_asic(SonicAsic): Device Under Test (DUT)
                table (str): Redis table name
                port (str): DUT port alias
                priorityGroup (str): QoS priority group

            Returns:
                bufferProfile (dict): Map of buffer profile attributes
        """

        if table == "BUFFER_QUEUE_TABLE" and dut_asic.sonichost.facts['switch_type'] == 'voq':
            # For VoQ chassis, the buffer queues config is based on system port
            if dut_asic.sonichost.is_multi_asic:
                port = "{}:{}:{}".format(
                    dut_asic.sonichost.hostname, dut_asic.namespace, port)
            else:
                port = "{}:Asic0:{}".format(dut_asic.sonichost.hostname, port)

        if self.isBufferInApplDb(dut_asic):
            db = "0"
            keystr = "{0}:{1}:{2}".format(table, port, priorityGroup)
            bufkeystr = "BUFFER_PROFILE_TABLE:"
        else:
            db = "4"
            keystr = "{0}|{1}|{2}".format(table, port, priorityGroup)
            bufkeystr = "BUFFER_PROFILE|"

        if check_qos_db_fv_reference_with_table(dut_asic):
            out = dut_asic.run_redis_cmd(argv=["redis-cli", "-n", db, "HGET", keystr, "profile"])[0]
            if six.PY2:
                bufferProfileName = out.encode("utf-8").translate(None, "[]")
            else:
                bufferProfileName = out.translate({ord(i): None for i in '[]'})
        else:
            profile_content = dut_asic.run_redis_cmd(argv=["redis-cli", "-n", db, "HGET", keystr, "profile"])
            if profile_content:
                bufferProfileName = bufkeystr + profile_content[0]
            else:
                logger.info("No lossless buffer. To compatible the existing case, return dump bufferProfilfe")
                dump_buffer_profile = {
                    "profileName": f"{bufkeystr}pg_lossless_0_0m_profile",
                    "pool": "ingress_lossless_pool",
                    "xon": "0",
                    "xoff": "0",
                    "xon_offset": "0",  # Required for Cisco 8000 gr2/gr2x/p200 ASICs
                    "size": "0",
                    "dynamic_th": "0",
                    "pg_q_alpha": "0",
                    "port_alpha": "0",
                    "pool_size": "0",
                    "static_th": "0"
                }
                return dump_buffer_profile

        result = dut_asic.run_redis_cmd(
            argv=["redis-cli", "-n", db, "HGETALL", bufferProfileName]
        )
        it = iter(result)
        bufferProfile = dict(list(zip(it, it)))
        bufferProfile.update({"profileName": bufferProfileName})

        # Update profile static threshold value if  profile threshold is dynamic
        if "dynamic_th" in list(bufferProfile.keys()):
            platform_support_nvidia_new_algorithm_cal_buffer_thr = ["x86_64-nvidia_sn5600-r0",
                                                                    "x86_64-nvidia_sn5640-r0",
                                                                    "x86_64-nvidia_sn5400-r0"]
            if dut_asic.sonichost.facts['platform'] in platform_support_nvidia_new_algorithm_cal_buffer_thr \
                    and self.is_port_alpha_enabled(dut_asic):
                self.__compute_buffer_threshold_for_nvidia_device(dut_asic, table, port, bufferProfile)
            else:
                self.__computeBufferThreshold(dut_asic, bufferProfile)

        if "pg_lossless" in bufferProfileName:
            pytest_assert(
                "xon" in list(bufferProfile.keys()) and "xoff" in list(
                    bufferProfile.keys()),
                "Could not find xon and/or xoff values for profile '{0}'".format(
                    bufferProfileName
                )
            )

        if "201811" not in os_version:
            self.__updateVoidRoidParams(dut_asic, bufferProfile)

        return bufferProfile

    def __getSharedHeadroomPoolSize(self, request, dut_asic):
        """
            Get shared headroom pool size from Redis db

            Args:
                request (Fixture): pytest request object
                dut_asic (SonicAsic): Device Under Test (DUT)

            Returns:
                size (str) size of shared headroom pool
                None if shared headroom pool isn't enabled
        """
        if self.isBufferInApplDb(dut_asic):
            db = "0"
            keystr = "BUFFER_POOL_TABLE:ingress_lossless_pool"
        else:
            db = "4"
            keystr = "BUFFER_POOL|ingress_lossless_pool"
        result = dut_asic.run_redis_cmd(
            argv=["redis-cli", "-n", db, "HGETALL", keystr]
        )
        it = iter(result)
        ingressLosslessPool = dict(list(zip(it, it)))
        return ingressLosslessPool.get("xoff")

    def __getEcnWredParam(self, dut_asic, table, port):
        """
            Get ECN/WRED parameters from Redis db

            Args:
                dut_asic (SonicAsic): Device Under Test (DUT)
                table (str): Redis table name
                port (str): DUT port alias

            Returns:
                wredProfile (dict): Map of ECN/WRED attributes
        """
        if table == "QUEUE" and dut_asic.sonichost.facts['switch_type'] == 'voq':
            # For VoQ chassis, the buffer queues config is based on system port
            if dut_asic.sonichost.is_multi_asic:
                port = "{}|{}|{}".format(
                    dut_asic.sonichost.hostname, dut_asic.namespace, port)
            else:
                port = "{}|Asic0|{}".format(dut_asic.sonichost.hostname, port)
        if check_qos_db_fv_reference_with_table(dut_asic):
            out = dut_asic.run_redis_cmd(
                argv=[
                    "redis-cli", "-n", "4", "HGET",
                    "{0}|{1}|{2}".format(table, port, self.TARGET_QUEUE_WRED),
                    "wred_profile"
                ]
            )[0]
            if six.PY2:
                wredProfileName = out.encode("utf-8").translate(None, "[]")
            else:
                wredProfileName = out.translate({ord(i): None for i in '[]'})
        else:
            wredProfileName = "WRED_PROFILE|" + six.text_type(dut_asic.run_redis_cmd(
                argv=[
                    "redis-cli", "-n", "4", "HGET",
                    "{0}|{1}|{2}".format(table, port, self.TARGET_QUEUE_WRED),
                    "wred_profile"
                ]
            )[0])

        result = dut_asic.run_redis_cmd(
            argv=["redis-cli", "-n", "4", "HGETALL", wredProfileName]
        )
        it = iter(result)
        wredProfile = dict(list(zip(it, it)))

        return wredProfile

    def __getWatermarkStatus(self, dut_asic):
        """
            Get watermark status from Redis db

            Args:
                dut_asic (SonicAsic): Device Under Test (DUT)

            Returns:
                watermarkStatus (str): Watermark status
        """
        watermarkStatus = six.text_type(dut_asic.run_redis_cmd(
            argv=[
                "redis-cli", "-n", "4", "HGET",
                "FLEX_COUNTER_TABLE|QUEUE_WATERMARK", "FLEX_COUNTER_STATUS"
            ]
        )[0])

        return watermarkStatus

    def __getSchedulerParam(self, dut_asic, port, queue):
        """
            Get scheduler parameters from Redis db

            Args:
                dut_asic (SonicAsic): Device Under Test (DUT)
                port (str): DUT port alias
                queue (str): QoS queue

            Returns:
                SchedulerParam (dict): Map of scheduler parameters
        """
        if check_qos_db_fv_reference_with_table(dut_asic):
            out = dut_asic.run_redis_cmd(
                argv=[
                    "redis-cli", "-n", "4", "HGET",
                    "QUEUE|{0}|{1}".format(port, queue), "scheduler"
                ]
            )[0]
            if six.PY2:
                schedProfile = out.encode("utf-8").translate(None, "[]")
            else:
                schedProfile = out.translate({ord(i): None for i in '[]'})
        else:
            if dut_asic.sonichost.facts['switch_type'] == 'voq':
                # For VoQ chassis, the scheduler queues config is based on system port
                if dut_asic.sonichost.is_multi_asic:
                    schedProfile = "SCHEDULER|" + six.text_type(dut_asic.run_redis_cmd(
                        argv=[
                            "redis-cli", "-n", "4", "HGET",
                            "QUEUE|{0}|{1}|{2}|{3}"
                            .format(dut_asic.sonichost.hostname, dut_asic.namespace, port, queue), "scheduler"
                        ]
                    )[0])
                else:
                    schedProfile = "SCHEDULER|" + six.text_type(dut_asic.run_redis_cmd(
                        argv=[
                            "redis-cli", "-n", "4", "HGET",
                            "QUEUE|{0}|Asic0|{1}|{2}"
                            .format(dut_asic.sonichost.hostname, port, queue), "scheduler"
                        ]
                    )[0])
            else:
                schedProfile = "SCHEDULER|" + six.text_type(dut_asic.run_redis_cmd(
                    argv=[
                        "redis-cli", "-n", "4", "HGET",
                        "QUEUE|{0}|{1}".format(port, queue), "scheduler"
                    ]
                )[0])
        schedWeight = six.text_type(dut_asic.run_redis_cmd(
            argv=["redis-cli", "-n", "4", "HGET", schedProfile, "weight"]
        )[0])

        return {"schedProfile": schedProfile, "schedWeight": schedWeight}

    def __assignTestPortIps(self, mgFacts, topo, lower_tor_host):  # noqa: F811
        """
            Assign IPs to test ports of DUT host

            Args:
                mgFacts (dict): Map of DUT minigraph facts

            Returns:
                dutPortIps (dict): Map of port index to IPs
        """
        dutPortIps = {}
        if len(mgFacts["minigraph_vlans"]) > 0:
            # TODO: handle the case when there are multiple vlans
            vlans = iter(mgFacts["minigraph_vlans"])
            testVlan = next(vlans)
            testVlanMembers = mgFacts["minigraph_vlans"][testVlan]["members"]
            # To support t0-56-po2vlan topo, choose the Vlan with physical ports and remove the lag in Vlan members
            if topo == 't0-56-po2vlan':
                if len(testVlanMembers) == 1:
                    testVlan = next(vlans)
                    testVlanMembers = mgFacts["minigraph_vlans"][testVlan]["members"]
                for member in testVlanMembers:
                    if 'PortChannel' in member:
                        testVlanMembers.remove(member)
                        break

            testVlanIp = None
            for vlan in mgFacts["minigraph_vlan_interfaces"]:
                if mgFacts["minigraph_vlans"][testVlan]["name"] in vlan["attachto"]:
                    testVlanIp = ipaddress.ip_address(vlan["addr"])  # noqa: F821
                    break
            pytest_assert(testVlanIp, "Failed to obtain vlan IP")

            vlan_id = None
            if 'type' in mgFacts["minigraph_vlans"][testVlan]:
                vlan_type = mgFacts["minigraph_vlans"][testVlan]['type']
                if vlan_type is not None and "Tagged" in vlan_type:
                    vlan_id = mgFacts["minigraph_vlans"][testVlan]['vlanid']

            config_facts = lower_tor_host.config_facts(host=lower_tor_host.hostname, source="running")['ansible_facts']

            for i in range(len(testVlanMembers)):
                portIndex = mgFacts["minigraph_ptf_indices"][testVlanMembers[i]]
                peer_addr = config_facts['MUX_CABLE'][testVlanMembers[i]]['server_ipv4'].split('/')[0] \
                    if 'dualtor' in topo else testVlanIp + portIndex + 1
                portIpMap = {'peer_addr': str(peer_addr)}
                if vlan_id is not None:
                    portIpMap['vlan_id'] = vlan_id
                dutPortIps.update({portIndex: portIpMap})

        return dutPortIps

    def replaceNonExistentPortId(self, availablePortIds, portIds, mapDuplicatesToSameAvailable=False):
        '''
        if port id of availablePortIds/dst_port_ids is not existing in availablePortIds
        replace it with correct one, make sure all port id is valid
        e.g.
            Given below parameter:
                availablePortIds: [0, 2, 4, 6, 8, 10, 16, 18, 20, 22, 24, 26,
                                   28, 30, 32, 34, 36, 38, 44, 46, 48, 50, 52, 54]
                portIds: [1, 2, 2, 3, 3, 4, 5, 6, 6, 7, 7, 8, 9]
            get result:
                portIds: [0, 2, 10, 16, 18, 4, 20, 6, 22, 24, 26, 8, 28]
        if mapDuplicatesToSameAvailable is True then the resulting portIds is allowed
        to have duplicate entries and they will be mapped to the same available ports
        e.g.
            Given below parameter:
                availablePortIds: [0, 2, 4, 6, 8, 10, 16, 18, 20, 22, 24, 26,
                                   28, 30, 32, 34, 36, 38, 44, 46, 48, 50, 52, 54]
                portIds: [1, 2, 2, 3, 3, 4, 5, 6, 6, 7, 7, 8, 9]
            get result, the valid duplicates are kept and invalid are mapped to the same value:
                portIds: [0, 2, 2, 10, 10, 4, 16, 6, 6, 18, 18, 8, 20]
        '''
        numNeeded = len(set(portIds)) if mapDuplicatesToSameAvailable else len(portIds)
        numAvailable = len(availablePortIds)
        if numNeeded > numAvailable:
            logger.info(f'not enough ports for test, {numNeeded} ports needed > {numAvailable} ports available')
            return False
        if numAvailable != len(set(availablePortIds)):
            logger.warning(f"duplicate ports found in availablePortIds: {availablePortIds}")
            return False

        # cache available as free port pool
        freePorts = [pid for pid in availablePortIds]
        removedPorts = set()

        # record invalid port
        # otherwise remove valid port from free port pool
        invalid = {}
        for idx, pid in enumerate(portIds):
            # if we removed the port from freeports then it's still valid
            if mapDuplicatesToSameAvailable and pid in removedPorts:
                continue
            if pid not in freePorts:
                invalid.setdefault(pid, [])
                invalid[pid].append(idx)
            else:
                freePorts.remove(pid)
                removedPorts.add(pid)

        # replace invalid port from free port pool
        for pid, idxs in invalid.items():
            # either map invalid duplicates to the same port or get a fresh one for all
            if mapDuplicatesToSameAvailable:
                newPid = freePorts.pop(0)
            for idx in idxs:
                if not mapDuplicatesToSameAvailable:
                    newPid = freePorts.pop(0)
                portIds[idx] = newPid

        return True

    def updateTestPortIdIp(self, dutConfig, get_src_dst_asic_and_duts, portSpeedCableLength=None, qosParams=None):
        src_dut_index = get_src_dst_asic_and_duts['src_dut_index']
        dst_dut_index = get_src_dst_asic_and_duts['dst_dut_index']
        src_asic_index = get_src_dst_asic_and_duts['src_asic_index']
        dst_asic_index = get_src_dst_asic_and_duts['dst_asic_index']
        src_testPortIds = dutConfig["testPortIds"][src_dut_index][src_asic_index]
        dst_testPortIds = dutConfig["testPortIds"][dst_dut_index][dst_asic_index]
        # Keep src and dest ports separate so we can pick a valid replacement from the correct asic
        src_portIdNames = []
        src_portIds = []
        dst_portIdNames = []
        dst_portIds = []

        for idName in dutConfig["testPorts"]:
            if re.match(r'src_port\S+id', idName):
                src_portIdNames.append(idName)
                ipName = idName.replace('id', 'ip')
                pytest_assert(
                    ipName in dutConfig["testPorts"], 'Not find {} for {} in dutConfig'.format(ipName, idName))
                src_portIds.append(dutConfig["testPorts"][idName])
            elif re.match(r'dst_port\S+id', idName):
                dst_portIdNames.append(idName)
                ipName = idName.replace('id', 'ip')
                pytest_assert(
                    ipName in dutConfig["testPorts"], 'Not find {} for {} in dutConfig'.format(ipName, idName))
                dst_portIds.append(dutConfig["testPorts"][idName])

        # replace src and dst ports with valid choices from the appropriate asic
        # filter the source ports to those with the correct profile if provided
        if portSpeedCableLength:
            dut_asic = get_src_dst_asic_and_duts['src_asic']
            duthost = get_src_dst_asic_and_duts['src_dut']
            pgs = None
            if qosParams and "pgs" in qosParams:
                pgs = qosParams["pgs"]
                maxPg = max(pgs)
                minPg = min(pgs)
                if minPg == maxPg:
                    pgs = str(minPg)
                else:
                    # valid PG pattern "[0-7]((-)[0-7])?"
                    expectedRange = set(range(minPg, maxPg + 1))
                    actualPgs = set(pgs)
                    pytest_assert(actualPgs == expectedRange,
                                  f"Invalid PGs {pgs}, should be a continuous range."
                                  f"Expected {sorted(expectedRange)}, got {sorted(actualPgs)}")
                    pgs = f"{minPg}-{maxPg}"
            elif dutConfig.get("dualTor"):
                pgs = "2-4"
            else:
                pgs = "3-4"

            logger.debug(f"src_testPortIds before portSpeedCableLength filtering: {src_testPortIds}")
            src_testPortIds = [id for id in src_testPortIds
                               if portSpeedCableLength == self.getPortSpeedCableLength(
                                    dut_asic,
                                    duthost,
                                    dutConfig["dutInterfaces"][id],
                                    pgs
                                )]
            logger.debug(f"src_testPortIds after portSpeedCableLength filtering: {src_testPortIds}")

            pytest_assert(len(src_testPortIds) > 0,
                          f"No source ports found matching portSpeedCableLength={portSpeedCableLength}")

        has_enough_src_ports = self.replaceNonExistentPortId(src_testPortIds, src_portIds)

        # remove src ports from dst ports to avoid src and dst ports are the same on single asic
        # if the dut or the asic is different then don't remove the src port ids
        sameSrcDestDutAndAsic = src_dut_index == dst_dut_index and src_asic_index == dst_asic_index
        if sameSrcDestDutAndAsic:
            dst_testPortIds = list(set(dst_testPortIds) - set(src_portIds))
        has_enough_dst_ports = self.replaceNonExistentPortId(dst_testPortIds, dst_portIds,
                                                             mapDuplicatesToSameAvailable=True)

        has_enough_ports = has_enough_src_ports and has_enough_dst_ports
        if not has_enough_ports:
            message = "Not enough test ports, "
            if not has_enough_src_ports:
                message += f"(need {len(src_portIds)} src ports, got {len(src_testPortIds)}) "
            if not has_enough_dst_ports:
                message += f"(need {len(dst_portIds)} dst ports, got {len(dst_testPortIds)})"
            src_dut = get_src_dst_asic_and_duts['src_dut']
            is_vs = dutConfig.get('dstDutAsic') == 'vs'
            is_t2 = src_dut.facts.get('switch_type') == 'voq'
            if is_vs and is_t2:
                pytest.skip("For T2 VS platform: " + message)
            pytest_assert(False, message)

        # update dutConfig with corrected src ports and their IPs
        for idx, idName in enumerate(src_portIdNames):
            dutConfig["testPorts"][idName] = src_portIds[idx]
            ipName = idName.replace('id', 'ip')
            testPortIps = dutConfig["testPortIps"][src_dut_index][src_asic_index]
            dutConfig["testPorts"][ipName] = testPortIps[src_portIds[idx]]['peer_addr']

        # update dutConfig with corrected dst ports and their IPs
        for idx, idName in enumerate(dst_portIdNames):
            dutConfig["testPorts"][idName] = dst_portIds[idx]
            ipName = idName.replace('id', 'ip')
            testPortIps = dutConfig["testPortIps"][dst_dut_index][dst_asic_index]
            dutConfig["testPorts"][ipName] = testPortIps[dst_portIds[idx]]['peer_addr']
        logger.debug('updateTestPortIdIp dutConfig["testPorts"]: {}'.format(dutConfig["testPorts"]))

        if qosParams is not None:
            for idName in list(qosParams.keys()):
                if re.match(r'src_port\S+ids?', idName):
                    port_list = qosParams[idName]
                    isList = True
                    if not isinstance(port_list, list):
                        port_list = [port_list]
                        isList = False
                    pytest_assert(self.replaceNonExistentPortId(src_testPortIds, port_list),
                                  f"Not enough src test ports in qosParams for {idName}")

                    # update qosParams for this param and remove from available src ports
                    qosParams[idName] = port_list if isList else port_list[0]
                    src_testPortIds = list(set(src_testPortIds) - set(port_list))
                    # if same dut and same asic, then also remove from the dest ports
                    if sameSrcDestDutAndAsic:
                        dst_testPortIds = list(set(dst_testPortIds) - set(port_list))
                elif re.match(r'dst_port\S+ids?', idName):
                    port_list = qosParams[idName]
                    isList = True
                    if not isinstance(port_list, list):
                        port_list = [port_list]
                        isList = False
                    pytest_assert(self.replaceNonExistentPortId(dst_testPortIds, port_list),
                                  f"Not enough dst test ports in qosParams for {idName}")

                    # update qosParams for this param and remove from available dest ports
                    qosParams[idName] = port_list if isList else port_list[0]
                    dst_testPortIds = list(set(dst_testPortIds) - set(port_list))
                    # if same dut and same asic, then also remove from the src ports
                    if sameSrcDestDutAndAsic:
                        src_testPortIds = list(set(src_testPortIds) - set(port_list))

            logger.debug(f'updateTestPortIdIp qosParams: {qosParams}')

    @pytest.fixture(scope='module')
    def swapSyncd_on_selected_duts(self, request, duthosts, creds, tbinfo, lower_tor_host,  # noqa: F811
                                   core_dump_and_config_check):  # noqa: F811
        """
            Swap syncd on DUT host

            Args:
                request (Fixture): pytest request object
                duthost (AnsibleHost): Device Under Test (DUT)

            Returns:
                None
        """
        asic_type = duthosts[0].facts["asic_type"]
        if 'dualtor' in tbinfo['topo']['name']:
            dut_list = [lower_tor_host]
        else:
            dut_list = duthosts.frontend_nodes
        swapSyncd = request.config.getoption("--qos_swap_syncd")
        if asic_type == "vs":
            logger.info("Swap syncd is not supported on VS platform")
            swapSyncd = False
        public_docker_reg = request.config.getoption("--public_docker_registry")
        try:
            if swapSyncd:
                if public_docker_reg:
                    new_creds = copy.deepcopy(creds)
                    new_creds['docker_registry_host'] = new_creds['public_docker_registry_host']
                    new_creds['docker_registry_username'] = ''
                    new_creds['docker_registry_password'] = ''
                else:
                    new_creds = creds

                with SafeThreadPoolExecutor(max_workers=8) as executor:
                    for duthost in dut_list:
                        executor.submit(docker.swap_syncd, duthost, new_creds)

            yield

        finally:
            if swapSyncd:
                with SafeThreadPoolExecutor(max_workers=8) as executor:
                    for duthost in dut_list:
                        executor.submit(docker.restore_default_syncd, duthost, new_creds)

    @pytest.fixture(scope='class', name="select_src_dst_dut_and_asic",
                    params=["single_asic", "single_dut_multi_asic",
                            "multi_dut_longlink_to_shortlink",
                            "multi_dut_shortlink_to_shortlink",
                            "multi_dut_shortlink_to_longlink"])
    def select_src_dst_dut_and_asic(self, duthosts, request, tbinfo, lower_tor_host):  # noqa: F811
        test_port_selection_criteria = request.param
        logger.info("test_port_selection_criteria is {}".format(test_port_selection_criteria))
        src_dut_index = 0
        dst_dut_index = 0
        src_asic_index = 0
        dst_asic_index = 0
        src_long_link = False
        dst_long_link = False
        topo = tbinfo["topo"]["name"]
        if 'dualtor' in tbinfo['topo']['name']:
            # index of lower_tor_host
            for a_dut_index in range(len(duthosts)):
                if duthosts[a_dut_index] == lower_tor_host:
                    lower_tor_dut_index = a_dut_index
                    break

        number_of_duts = len(duthosts.frontend_nodes)
        is_longlink_list = [False] * number_of_duts
        for i in range(number_of_duts):
            if self.isLonglink(duthosts.frontend_nodes[i]):
                is_longlink_list[i] = True
        shortlink_indices = [i for i, longlink in enumerate(is_longlink_list) if not longlink]

        duthost = duthosts.frontend_nodes[0]
        if test_port_selection_criteria == 'single_asic':
            # We should randomly pick a dut from duthosts.frontend_nodes and a random asic in that selected DUT
            # for now hard code the first DUT and the first asic
            if 'dualtor' in tbinfo['topo']['name']:
                src_dut_index = lower_tor_dut_index
            elif topo not in (self.SUPPORTED_T0_TOPOS + self.SUPPORTED_T1_TOPOS) and shortlink_indices:
                src_dut_index = random.choice(shortlink_indices)
            else:
                src_dut_index = 0
            dst_dut_index = src_dut_index
            src_asic_index = 0
            dst_asic_index = 0

        elif test_port_selection_criteria == "single_dut_multi_asic":
            found_multi_asic_dut = False
            if topo in self.SUPPORTED_T0_TOPOS or isMellanoxDevice(duthost):
                pytest.skip("single_dut_multi_asic is not supported on T0 topologies")
            if topo not in self.SUPPORTED_T1_TOPOS and shortlink_indices:
                random.shuffle(shortlink_indices)
                for idx in shortlink_indices:
                    a_dut = duthosts.frontend_nodes[idx]
                    if a_dut.sonichost.is_multi_asic:
                        src_dut_index = idx
                        found_multi_asic_dut = True
                        break
            else:
                for a_dut_index in range(len(duthosts.frontend_nodes)):
                    a_dut = duthosts.frontend_nodes[a_dut_index]
                    if a_dut.sonichost.is_multi_asic:
                        src_dut_index = a_dut_index
                        found_multi_asic_dut = True
                        logger.info("Using dut {} for single_dut_multi_asic testing".format(a_dut.hostname))
                        break
            if not found_multi_asic_dut:
                pytest.skip(
                    "Did not find any frontend node that is multi-asic - so can't run single_dut_multi_asic tests")
            dst_dut_index = src_dut_index
            # Randomize ASIC selection
            selected_dut = duthosts.frontend_nodes[src_dut_index]
            num_frontend_asics = len(selected_dut.frontend_asics)
            asic_indices = list(range(num_frontend_asics))
            src_asic_index, dst_asic_index = random.sample(asic_indices, 2)
            logger.info(f"Selected src asic index: {src_asic_index} and dest asic index: {dst_asic_index}")

        else:
            # Dealing with multi-dut
            if topo in self.SUPPORTED_T0_TOPOS or isMellanoxDevice(duthost):
                pytest.skip("multi-dut is not supported on T0 topologies")
            elif topo in self.SUPPORTED_T1_TOPOS:
                pytest.skip("multi-dut is not supported on T1 topologies")

            if (len(duthosts.frontend_nodes)) < 2:
                pytest.skip("Don't have 2 frontend nodes - so can't run multi_dut tests")

            if test_port_selection_criteria == 'multi_dut_shortlink_to_shortlink':
                if is_longlink_list.count(False) < 2:
                    pytest.skip("Don't have 2 shortlink frontend nodes - so can't run {}"
                                "tests".format(test_port_selection_criteria))
                src_dut_index = is_longlink_list.index(False)
                dst_dut_index = is_longlink_list.index(False, src_dut_index + 1)
            else:
                if is_longlink_list.count(False) == 0 or is_longlink_list.count(True) == 0:
                    pytest.skip("Don't have longlink or shortlink frontend nodes - so can't"
                                "run {} tests".format(test_port_selection_criteria))
                if test_port_selection_criteria == 'multi_dut_longlink_to_shortlink':
                    src_dut_index = is_longlink_list.index(True)
                    dst_dut_index = is_longlink_list.index(False)
                    src_long_link = True
                else:
                    src_dut_index = is_longlink_list.index(False)
                    dst_dut_index = is_longlink_list.index(True)
                    dst_long_link = True

            src_asic_index = 0
            dst_asic_index = 0

        yield {
            "src_dut_index": src_dut_index,
            "dst_dut_index": dst_dut_index,
            "src_asic_index": src_asic_index,
            "dst_asic_index": dst_asic_index,
            "src_long_link": src_long_link,
            "dst_long_link": dst_long_link
        }

    @pytest.fixture(scope='class')
    def get_src_dst_asic_and_duts(self, duthosts, tbinfo, select_src_dst_dut_and_asic, lower_tor_host):  # noqa: F811
        if 'dualtor' in tbinfo['topo']['name']:
            src_dut = lower_tor_host
            dst_dut = lower_tor_host
        else:
            src_dut = duthosts.frontend_nodes[select_src_dst_dut_and_asic["src_dut_index"]]
            dst_dut = duthosts.frontend_nodes[select_src_dst_dut_and_asic["dst_dut_index"]]

        src_asic = src_dut.asics[select_src_dst_dut_and_asic["src_asic_index"]]
        dst_asic = dst_dut.asics[select_src_dst_dut_and_asic["dst_asic_index"]]

        all_asics = [src_asic]
        if src_asic != dst_asic:
            all_asics.append(dst_asic)

        all_duts = [src_dut]
        if src_dut != dst_dut:
            all_duts.append(dst_dut)

        rtn_dict = {
            "src_asic": src_asic,
            "dst_asic": dst_asic,
            "src_dut": src_dut,
            "dst_dut": dst_dut,
            "single_asic_test": (src_dut == dst_dut and src_asic == dst_asic),
            "all_asics": all_asics,
            "all_duts": all_duts
        }
        rtn_dict.update(select_src_dst_dut_and_asic)
        yield rtn_dict

    def __buildTestPorts(self, request, testPortIds, testPortIps, src_port_ids, dst_port_ids,
                         get_src_dst_asic_and_duts, uplinkPortIds, sysPortMap=None,
                         downlinkPortIds=None, is_supported_per_dir=False, lossy_queue_traffic_direction=''):
        """
            Build map of test ports index and IPs

            Args:
                request (Fixture): pytest request object
                testPortIds (list): List of QoS SAI test port IDs
                testPortIps (list): List of QoS SAI test port IPs
            Returns:
                testPorts (dict): Map of test ports index and IPs
                sysPortMap (dict): Map of system port IDs and Qos SAI test port IDs
        """
        dstPorts = request.config.getoption("--qos_dst_ports")
        srcPorts = request.config.getoption("--qos_src_ports")

        logging.debug("__buildTestPorts testPortIds: {}, testPortIps: {}, src_port_ids: {}, \
                      dst_port_ids: {}, get_src_dst_asic_and_duts: {}, uplinkPortIds: {}".format(
                      testPortIds, testPortIps, src_port_ids, dst_port_ids, get_src_dst_asic_and_duts, uplinkPortIds))

        # Use dynamic key fallback: some platforms (e.g., SPC2 SN3800 t1) may not have
        # dut_index=0 as a key in testPortIds/testPortIps dicts
        src_dut_idx = get_src_dst_asic_and_duts['src_dut_index']
        dst_dut_idx = get_src_dst_asic_and_duts['dst_dut_index']
        src_asic_idx = get_src_dst_asic_and_duts['src_asic_index']
        dst_asic_idx = get_src_dst_asic_and_duts['dst_asic_index']

        if src_dut_idx not in testPortIds:
            src_dut_idx = next(iter(testPortIds))
            dst_dut_idx = src_dut_idx
        if src_asic_idx not in testPortIds[src_dut_idx]:
            src_asic_idx = next(iter(testPortIds[src_dut_idx]))
            dst_asic_idx = src_asic_idx

        src_dut_port_ids = testPortIds[src_dut_idx]
        src_test_port_ids = src_dut_port_ids[src_asic_idx]
        dst_dut_port_ids = testPortIds[dst_dut_idx]
        dst_test_port_ids = dst_dut_port_ids[dst_asic_idx]

        src_dut_port_ips = testPortIps[src_dut_idx]
        src_test_port_ips = src_dut_port_ips[src_asic_idx]
        dst_dut_port_ips = testPortIps[dst_dut_idx]
        dst_test_port_ips = dst_dut_port_ips[dst_asic_idx]

        # Determine if source and destination are on the same ASIC
        sameSrcDestDutAndAsic = src_dut_idx == dst_dut_idx and src_asic_idx == dst_asic_idx

        if dstPorts is None:
            if dst_port_ids:
                pytest_assert(
                    len(set(dst_test_port_ids).intersection(
                        set(dst_port_ids))) == len(set(dst_port_ids)),
                    "Dest port id passed in qos.yml not valid"
                )
                dstPorts = dst_port_ids
            # When src and dst are on same ASIC, they share the same port list.
            elif sameSrcDestDutAndAsic:
                if len(dst_test_port_ids) >= 4:
                    dstPorts = [0, 2, 3]
                    if (get_src_dst_asic_and_duts["src_asic"].sonichost.facts["asic_type"]
                            in ['cisco-8000']):
                        dstPorts = [2, 3, 4]
                elif len(dst_test_port_ids) == 3:
                    dstPorts = [0, 2, 2]
                else:
                    dstPorts = [0, 0, 0]
            else:
                if len(dst_test_port_ids) >= 3:
                    dstPorts = [0, 1, 2]
                elif len(dst_test_port_ids) == 2:
                    dstPorts = [0, 1, 1]
                else:
                    dstPorts = [0, 0, 0]

        if srcPorts is None:
            if src_port_ids:
                pytest_assert(
                    len(set(src_test_port_ids).intersection(
                        set(src_port_ids))) == len(set(src_port_ids)),
                    "Source port id passed in qos.yml not valid"
                )
                # To verify ingress lossless speed/cable-length randomize the source port.
                srcPorts = [random.choice(src_port_ids)]
            else:
                srcPorts = [1]
                for dstPortIndex in dstPorts:
                    if dst_test_port_ips[dst_test_port_ids[dstPortIndex]]['peer_addr'] == \
                            src_test_port_ips[src_test_port_ids[srcPorts[0]]]['peer_addr']:
                        # this means the src port and the dst port are the members of the same portchannel
                        # we try to avoid this as much as possible
                        srcPorts = [len(src_test_port_ids) - 1]
                        break

        if (get_src_dst_asic_and_duts["src_asic"].sonichost.facts["hwsku"]
                in ["Cisco-8101-O8C48", "Cisco-8101-O8V48", "Cisco-8102-28FH-DPU-O-T1", "Cisco-8102-28FH-DPU-O"]):
            srcPorts = [testPortIds[0][0].index(uplinkPortIds[0])]
            dstPorts = [testPortIds[0][0].index(x) for x in uplinkPortIds[1:4]]
            logging.debug("Test Port dst:{}, src:{}".format(dstPorts, srcPorts))

        if is_supported_per_dir:
            srcPorts, dstPorts, src_port_ids, dst_port_ids = self.get_src_and_dst_ports_when_support_per_dir(
                uplinkPortIds, downlinkPortIds, lossy_queue_traffic_direction)

        pytest_assert(len(dst_test_port_ids) >= 1 and len(src_test_port_ids) >= 1, "Provide at least 2 test ports")
        logging.debug(
            "Test Port IDs:{} IPs:{}".format(testPortIds, testPortIps)
        )
        logging.debug("Test Port dst:{}, src:{}".format(dstPorts, srcPorts))

        # Only check for port index overlap when source and destination are on the same ASIC.
        # When on different ASICs, they use separate port lists, so index overlap doesn't
        # imply physical port overlap.
        if sameSrcDestDutAndAsic:
            overlap = set(dstPorts).intersection(set(srcPorts))
            pytest_assert(
                len(overlap) == 0,
                "Port index overlap detected on DUT[{0}] ASIC[{1}]: "
                "source indices {2}, destination indices {3}, overlap {4}. "
                "Since source and destination are on the same ASIC, this means the same "
                "physical port(s) would be used for both source and destination, which is invalid.".format(
                    src_dut_idx,
                    src_asic_idx,
                    set(srcPorts),
                    set(dstPorts),
                    overlap
                )
            )

        random.shuffle(dstPorts)
        random.shuffle(srcPorts)

        dstPort = dstPorts[0] if dst_port_ids else dst_test_port_ids[dstPorts[0]]
        dstVlan = dst_test_port_ips[dstPort]['vlan_id'] if 'vlan_id' in dst_test_port_ips[dstPort] else None
        dstPort2 = dstPorts[1] if dst_port_ids else dst_test_port_ids[dstPorts[1]]
        dstVlan2 = dst_test_port_ips[dstPort2]['vlan_id'] if 'vlan_id' in dst_test_port_ips[dstPort2] else None
        dstPort3 = dstPorts[2] if dst_port_ids else dst_test_port_ids[dstPorts[2]]
        dstVlan3 = dst_test_port_ips[dstPort3]['vlan_id'] if 'vlan_id' in dst_test_port_ips[dstPort3] else None
        srcPort = srcPorts[0] if src_port_ids else src_test_port_ids[srcPorts[0]]
        srcVlan = src_test_port_ips[srcPort]['vlan_id'] if 'vlan_id' in src_test_port_ips[srcPort] else None

        # collecting the system ports associated with dst ports
        # In case of PortChannel as dst port, all lag ports will be added to the list
        # ex. {dstPort: system_port, dstPort1:system_port1 ...}
        dst_all_sys_port = {}
        if 'platform_asic' in get_src_dst_asic_and_duts["src_dut"].facts and \
                get_src_dst_asic_and_duts["src_dut"].facts['platform_asic'] == 'broadcom-dnx':
            sysPorts = sysPortMap[get_src_dst_asic_and_duts['dst_dut_index']][
                get_src_dst_asic_and_duts['dst_asic_index']]
            for port_id in [dstPort, dstPort2, dstPort3]:
                if port_id in sysPorts and port_id not in dst_all_sys_port:
                    dst_all_sys_port.update({port_id: sysPorts[port_id]['system_port']})
                    if 'PortChannel' in sysPorts[port_id]['port_type']:
                        for sport, sysMap in sysPorts.items():
                            if sysMap['port_type'] == sysPorts[port_id]['port_type'] and sport != port_id:
                                dst_all_sys_port.update({sport: sysMap['system_port']})

        return {
         "dst_port_id": dstPort,
         "dst_port_ip": dst_test_port_ips[dstPort]['peer_addr'],
         "dst_port_vlan": dstVlan,
         "dst_port_2_id": dstPort2,
         "dst_port_2_ip": dst_test_port_ips[dstPort2]['peer_addr'],
         "dst_port_2_vlan": dstVlan2,
         'dst_port_3_id': dstPort3,
         "dst_port_3_ip": dst_test_port_ips[dstPort3]['peer_addr'],
         "dst_port_3_vlan": dstVlan3,
         "src_port_id": srcPort,
         "src_port_ip": src_test_port_ips[srcPorts[0] if src_port_ids else src_test_port_ids[srcPorts[0]]]["peer_addr"],
         "src_port_vlan": srcVlan,
         "dst_sys_ports": dst_all_sys_port
        }

    def __buildPortSpeeds(self, config_facts):
        port_speeds = collections.defaultdict(list)
        for etp, attr in config_facts['PORT'].items():
            port_speeds[attr['speed']].append(etp)
        return port_speeds

    @pytest.fixture(scope='class', autouse=False)
    def configure_ip_on_ptf_intfs(self, ptfhost, get_src_dst_asic_and_duts, tbinfo):
        src_dut = get_src_dst_asic_and_duts['src_dut']
        src_mgFacts = src_dut.get_extended_minigraph_facts(tbinfo)
        topo = tbinfo["topo"]["name"]

        # if PTF64 and is Cisco, set ip IP address on eth interfaces of the ptf"
        if topo == 'ptf64' and is_cisco_device(src_dut):
            minigraph_ip_interfaces = src_mgFacts['minigraph_interfaces']
            for entry in minigraph_ip_interfaces:
                ptfhost.shell("ip addr add {}/31 dev eth{}".format(
                      entry['peer_addr'], src_mgFacts["minigraph_ptf_indices"][entry['attachto']])
                    )
            yield
            for entry in minigraph_ip_interfaces:
                ptfhost.shell("ip addr del {}/31 dev eth{}".format(
                      entry['peer_addr'], src_mgFacts["minigraph_ptf_indices"][entry['attachto']])
                    )
            return
        else:
            yield
            return

    @pytest.fixture(scope='class', autouse=True)
    def dutConfig(
            self, request, duthosts, configure_ip_on_ptf_intfs, get_src_dst_asic_and_duts,
            lower_tor_host, tbinfo, dualtor_ports_for_duts, dut_qos_maps,  # noqa: F811
            is_supported_per_dir, lossy_queue_traffic_direction, ip_type
    ):
        """
            Build DUT host config pertaining to QoS SAI tests

            Args:
                request (Fixture): pytest request object
                duthost (AnsibleHost): Device Under Test (DUT)

            Returns:
                dutConfig (dict): Map of DUT config containing dut interfaces,
                test port IDs, test port IPs, and test ports
        """

        """
        Below are dictionaries with key being dut_index and value a dictionary with key asic_index
        Example for 2 DUTs with 2 asics each
            { 0: { 0: <asic0_value>, 1: <asic1_value>}, 1: { 0: <asic0_value>, 1: <asic1_value> }}
        """
        dutPortIps = {}
        testPortIps = {}
        testPortIds = {}
        dualTorPortIndexes = {}
        uplinkPortIds = []
        uplinkPortIps = []
        uplinkPortNames = []
        downlinkPortIds = []
        downlinkPortIps = []
        downlinkPortNames = []
        sysPortMap = {}
        src_dut_index = get_src_dst_asic_and_duts['src_dut_index']
        src_asic_index = get_src_dst_asic_and_duts['src_asic_index']
        src_dut = get_src_dst_asic_and_duts['src_dut']
        dst_dut = get_src_dst_asic_and_duts['dst_dut']
        src_mgFacts = src_dut.get_extended_minigraph_facts(tbinfo)
        topo = tbinfo["topo"]["name"]

        # Build a set of Ethernet ports to exclude (with 18.x.202.0/31 IPs)
        excluded_ports = set()
        excluded_ports.update(duthosts[0].get_backplane_ports())
        # Filter minigraph_ptf_indices to exclude dynamic ports
        src_mgFacts["minigraph_ptf_indices"] = {
            key: value
            for key, value in src_mgFacts["minigraph_ptf_indices"].items()
            if key not in excluded_ports
        }

        # Filter minigraph_ports to exclude dynamic ports
        src_mgFacts["minigraph_ports"] = {
            key: value
            for key, value in src_mgFacts["minigraph_ports"].items()
            if key not in excluded_ports
        }
        bgp_peer_ip_key = "peer_ipv6" if ip_type == "ipv6" else "peer_ipv4"
        ip_version = 6 if ip_type == "ipv6" else 4
        vlan_info = {}

        dualTor = request.config.getoption("--qos_dual_tor")

        # LAG ports in T1 TOPO need to be removed in Mellanox devices
        if topo in self.SUPPORTED_T0_TOPOS or (topo in self.SUPPORTED_PTF_TOPOS and isMellanoxDevice(src_dut)):
            # Only single asic is supported for this scenario, so use src_dut and src_asic - which will be the same
            # as dst_dut and dst_asic
            pytest_assert(
                not src_dut.sonichost.is_multi_asic, "Fixture not supported on T0 multi ASIC"
            )
            # TH6 lt2 selects test ports from PortChannel members; detect via hwsku hostvars like dutAsic.
            _vendor = src_dut.facts["asic_type"]
            _hostvars = src_dut.host.options['variable_manager']._hostvars[src_dut.hostname]
            _th6_hwskus = "{0}_th6_hwskus".format(_vendor)
            isBroadcomTH6Device = _th6_hwskus in _hostvars and src_mgFacts["minigraph_hwsku"] in _hostvars[_th6_hwskus]
            dutLagInterfaces = []
            testPortIds[src_dut_index] = {}
            for _, lag in src_mgFacts["minigraph_portchannels"].items():
                for intf in lag["members"]:
                    dutLagInterfaces.append(src_mgFacts["minigraph_ptf_indices"][intf])

            config_facts = duthosts.config_facts(host=src_dut.hostname, source="running")
            vlan_info = config_facts[src_dut.hostname].get('VLAN', {})
            port_speeds = self.__buildPortSpeeds(config_facts[src_dut.hostname])
            low_speed_portIds = []
            if src_dut.facts['hwsku'] in self.BREAKOUT_SKUS + self.LOW_SPEED_PORT_SKUS and 'backend' not in topo:
                for speed, portlist in port_speeds.items():
                    if int(speed) < 40000:
                        for portname in portlist:
                            if portname in src_mgFacts["minigraph_ptf_indices"]:
                                low_speed_portIds.append(src_mgFacts["minigraph_ptf_indices"][portname])

            testPortIds[src_dut_index][src_asic_index] = set(src_mgFacts["minigraph_ptf_indices"][port]
                                                             for port in src_mgFacts["minigraph_ports"].keys())
            testPortIds[src_dut_index][src_asic_index] -= set(dutLagInterfaces)
            testPortIds[src_dut_index][src_asic_index] -= set(low_speed_portIds)

            if isMellanoxDevice(src_dut):
                if dualTor:
                    # We need the uplink lag ports for dualtor scenario
                    testPortIds[src_dut_index][src_asic_index] = \
                        testPortIds[src_dut_index][src_asic_index].union(set(dutLagInterfaces))
                # The last port is used for up link from DUT switch
                testPortIds[src_dut_index][src_asic_index] -= {len(src_mgFacts["minigraph_ptf_indices"]) - 1}
            if isBroadcomTH6Device:
                testPortIds[src_dut_index][src_asic_index] = set(dutLagInterfaces)
            testPortIds[src_dut_index][src_asic_index] = sorted(testPortIds[src_dut_index][src_asic_index])
            pytest_require(len(testPortIds[src_dut_index][src_asic_index]) != 0,
                           "Skip test since no ports are available for testing")

            # get current DUT port IPs
            dutPortIps[src_dut_index] = {}
            dutPortIps[src_dut_index][src_asic_index] = {}
            dualTorPortIndexes[src_dut_index] = {}
            dualTorPortIndexes[src_dut_index][src_asic_index] = []
            if 'backend' in topo:
                intf_map = src_mgFacts["minigraph_vlan_sub_interfaces"]
            elif isBroadcomTH6Device:
                intf_map = src_mgFacts["minigraph_portchannel_interfaces"]
            else:
                intf_map = src_mgFacts["minigraph_interfaces"]

            use_separated_upkink_dscp_tc_map = separated_dscp_to_tc_map_on_uplink(dut_qos_maps)
            for portConfig in intf_map:
                intf = portConfig["attachto"].split(".")[0]
                portIndex = src_mgFacts["minigraph_ptf_indices"][intf]
                if ipaddress.ip_interface(portConfig['peer_addr']).ip.version == ip_version:
                    if isBroadcomTH6Device:
                        if intf in src_mgFacts["minigraph_portchannels"]:
                            intf = src_mgFacts["minigraph_portchannels"][intf]['members'][0]
                    if portIndex in testPortIds[src_dut_index][src_asic_index]:
                        portIpMap = {'peer_addr': portConfig["peer_addr"]}
                        if 'vlan' in portConfig:
                            portIpMap['vlan_id'] = portConfig['vlan']
                        dutPortIps[src_dut_index][src_asic_index].update({portIndex: portIpMap})
                        if intf in dualtor_ports_for_duts:
                            dualTorPortIndexes[src_dut_index][src_asic_index].append(portIndex)
                    if is_supported_per_dir:
                        neighName = src_mgFacts["minigraph_neighbors"].get(intf, {}).get("name", "").lower()
                        if 't1' in neighName:
                            uplinkPortIds.append(portIndex)
                            uplinkPortIps.append(portConfig["peer_addr"])
                            uplinkPortNames.append(intf)

            # We need the IPs for portchannels in the dualtor scenario
            src_asic = get_src_dst_asic_and_duts['src_asic']
            if isMellanoxDevice(src_dut) and dualTor:
                for iface, addr in src_asic.get_active_ip_interfaces(tbinfo, ip_type=ip_type).items():
                    if iface.startswith("PortChannel"):
                        for member in src_mgFacts["minigraph_portchannels"][iface]["members"]:
                            portIndex = src_mgFacts["minigraph_ptf_indices"][member]
                            portIpMap = {'peer_addr': addr[bgp_peer_ip_key]}
                            dutPortIps[src_dut_index][src_asic_index].update({portIndex: portIpMap})

            if isMellanoxDevice(src_dut) and not is_supported_per_dir:
                # We always select the dualtor ports as source ports for dualtor scenario
                dualtor_dut_ports = dualtor_ports_for_duts if dualTor else None
                testPortIds[src_dut_index][src_asic_index] = self.select_port_ids_for_mellnaox_device(
                    src_dut, src_mgFacts, testPortIds[src_dut_index][src_asic_index], dualtor_dut_ports)
                dualTorPortIndexes = testPortIds

            testPortIps[src_dut_index] = {}
            testPortIps[src_dut_index][src_asic_index] = self.__assignTestPortIps(src_mgFacts, topo, lower_tor_host)

            # restore currently assigned IPs
            if len(dutPortIps[src_dut_index][src_asic_index]) != 0:
                testPortIps[src_dut_index][src_asic_index].update(dutPortIps[src_dut_index][src_asic_index])

            if is_supported_per_dir:
                for portIndex, _ in testPortIps[src_dut_index][src_asic_index].items():
                    if portIndex not in uplinkPortIds:
                        downlinkPortIds.append(portIndex)

            if 'backend' in topo:
                # since backend T0 utilize dot1q encap pkts, testPortIds need to be repopulated with the
                # associated sub-interfaces stored in testPortIps
                testPortIds[src_dut_index][src_asic_index] = sorted(
                    list(testPortIps[src_dut_index][src_asic_index].keys()))

        elif topo in self.SUPPORTED_T1_TOPOS or (topo in self.SUPPORTED_PTF_TOPOS and is_cisco_device(src_dut)):
            # T1 is supported only for 'single_asic' or 'single_dut_multi_asic'.
            # So use src_dut as the dut
            use_separated_upkink_dscp_tc_map = separated_dscp_to_tc_map_on_uplink(dut_qos_maps)
            dutPortIps[src_dut_index] = {}
            testPortIds[src_dut_index] = {}
            for dut_asic in get_src_dst_asic_and_duts['all_asics']:
                dutPortIps[src_dut_index][dut_asic.asic_index] = {}
                for iface, addr in dut_asic.get_active_ip_interfaces(tbinfo, ip_type=ip_type).items():
                    vlan_id = None
                    if iface.startswith("Ethernet"):
                        portName = iface
                        if "." in iface:
                            portName, vlan_id = iface.split(".")
                        portIndex = src_mgFacts["minigraph_ptf_indices"][portName]
                        portIpMap = {'peer_addr': addr[bgp_peer_ip_key]}
                        if vlan_id is not None:
                            portIpMap['vlan_id'] = vlan_id
                        dutPortIps[src_dut_index][dut_asic.asic_index].update({portIndex: portIpMap})
                    elif iface.startswith("PortChannel"):
                        portName = next(
                            iter(src_mgFacts["minigraph_portchannels"][iface]["members"])
                        )
                        portIndex = src_mgFacts["minigraph_ptf_indices"][portName]
                        portIpMap = {'peer_addr': addr[bgp_peer_ip_key]}
                        dutPortIps[src_dut_index][dut_asic.asic_index].update({portIndex: portIpMap})
                    # If the leaf router is using separated DSCP_TO_TC_MAP on uplink/downlink ports.
                    # we also need to test them separately
                    if (use_separated_upkink_dscp_tc_map or
                        (get_src_dst_asic_and_duts["src_asic"]
                         .sonichost.facts["hwsku"]
                         in ["Cisco-8101-O8C48", "Cisco-8101-O8V48",
                             "Cisco-8102-28FH-DPU-O-T1", "Cisco-8102-28FH-DPU-O"]) or is_supported_per_dir):
                        neighName = src_mgFacts["minigraph_neighbors"].get(portName, {}).get("name", "").lower()
                        if 't0' in neighName:
                            downlinkPortIds.append(portIndex)
                            downlinkPortIps.append(addr[bgp_peer_ip_key])
                            downlinkPortNames.append(portName)
                        elif 't2' in neighName:
                            uplinkPortIds.append(portIndex)
                            uplinkPortIps.append(addr[bgp_peer_ip_key])
                            uplinkPortNames.append(portName)

                testPortIds[src_dut_index][dut_asic.asic_index] = sorted(
                    dutPortIps[src_dut_index][dut_asic.asic_index].keys())

                if isMellanoxDevice(src_dut) and not is_supported_per_dir:
                    # We always select the dualtor ports as source ports for mock dualtor t1
                    dualtor_dut_ports = dualtor_ports_for_duts if dualTor else None
                    testPortIds[src_dut_index][dut_asic.asic_index] = self.select_port_ids_for_mellnaox_device(
                        src_dut, src_mgFacts, testPortIds[src_dut_index][dut_asic.asic_index], dualtor_dut_ports)
                    dualTorPortIndexes = testPortIds

            # Need to fix this
            testPortIps[src_dut_index] = {}
            testPortIps[src_dut_index][src_asic_index] = self.__assignTestPortIps(src_mgFacts, topo, lower_tor_host)

            # restore currently assigned IPs
            if len(dutPortIps[src_dut_index][src_asic_index]) != 0:
                testPortIps.update(dutPortIps)

        elif "t2" in tbinfo["topo"]["type"]:
            src_asic = get_src_dst_asic_and_duts['src_asic']
            dst_dut_index = get_src_dst_asic_and_duts['dst_dut_index']
            dst_asic = get_src_dst_asic_and_duts['dst_asic']
            src_system_port = {}
            if 'platform_asic' in get_src_dst_asic_and_duts["src_dut"].facts and \
                    get_src_dst_asic_and_duts["src_dut"].facts['platform_asic'] == 'broadcom-dnx':
                src_system_port = src_dut.config_facts(host=src_dut.hostname, source='running')['ansible_facts'][
                    'SYSTEM_PORT'][src_dut.hostname]

            # Lets get data for the src dut and src asic
            dutPortIps[src_dut_index] = {}
            sysPortMap[src_dut_index] = {}
            testPortIds[src_dut_index] = {}
            dutPortIps[src_dut_index][src_asic_index] = {}
            sysPortMap[src_dut_index][src_asic_index] = {}
            active_ips = src_asic.get_active_ip_interfaces(tbinfo)
            src_namespace_prefix = src_asic.namespace + '|' if src_asic.namespace else f'Asic{src_asic.asic_index}|'
            for iface, addr in active_ips.items():
                if iface.startswith("Ethernet") and ("Ethernet-Rec" not in iface):
                    # Skip ports that are not mapped to a PTF port on this DUT
                    if iface not in src_mgFacts["minigraph_ptf_indices"]:
                        continue
                    portIndex = src_mgFacts["minigraph_ptf_indices"][iface]
                    portIpMap = {'peer_addr': addr["peer_ipv4"], 'port': iface}
                    dutPortIps[src_dut_index][src_asic_index].update({portIndex: portIpMap})
                    # Map port IDs to system port for dnx chassis
                    if 'platform_asic' in get_src_dst_asic_and_duts["src_dut"].facts and \
                            get_src_dst_asic_and_duts["src_dut"].facts['platform_asic'] == 'broadcom-dnx':
                        sys_key = src_namespace_prefix + iface
                        if sys_key in src_system_port:
                            system_port = src_system_port[sys_key]['system_port_id']
                            sysPort = {'port': iface, 'system_port': system_port, 'port_type': iface}
                            sysPortMap[src_dut_index][src_asic_index].update({portIndex: sysPort})

                elif iface.startswith("PortChannel"):
                    portName = next(
                        iter(src_mgFacts["minigraph_portchannels"][iface]["members"])
                    )
                    # Skip portchannels whose members are not mapped to PTF ports on this DUT
                    if portName not in src_mgFacts["minigraph_ptf_indices"]:
                        continue
                    portIndex = src_mgFacts["minigraph_ptf_indices"][portName]
                    portIpMap = {'peer_addr': addr["peer_ipv4"], 'port': portName}
                    dutPortIps[src_dut_index][src_asic_index].update({portIndex: portIpMap})
                    # Map lag port IDs to system port IDs for dnx chassis
                    if 'platform_asic' in get_src_dst_asic_and_duts["src_dut"].facts and \
                            get_src_dst_asic_and_duts["src_dut"].facts['platform_asic'] == 'broadcom-dnx':
                        for portName in src_mgFacts["minigraph_portchannels"][iface]["members"]:
                            sys_key = src_namespace_prefix + portName
                            port_Index = src_mgFacts["minigraph_ptf_indices"][portName]
                            if sys_key in src_system_port:
                                system_port = src_system_port[sys_key]['system_port_id']
                                sysPort = {'port': portName, 'system_port': system_port, 'port_type': iface}
                                sysPortMap[src_dut_index][src_asic_index].update({port_Index: sysPort})

            testPortIds[src_dut_index][src_asic_index] = sorted(dutPortIps[src_dut_index][src_asic_index].keys())

            if dst_asic != src_asic:
                # Dealing with different asic
                dst_dut = get_src_dst_asic_and_duts['dst_dut']
                dst_asic_index = get_src_dst_asic_and_duts['dst_asic_index']
                if dst_dut_index != src_dut_index:
                    dst_mgFacts = dst_dut.get_extended_minigraph_facts(tbinfo)
                    dutPortIps[dst_dut_index] = {}
                    testPortIds[dst_dut_index] = {}
                    sysPortMap[dst_dut_index] = {}
                    dst_system_port = {}
                    if 'platform_asic' in get_src_dst_asic_and_duts["src_dut"].facts and \
                            get_src_dst_asic_and_duts["src_dut"].facts['platform_asic'] == 'broadcom-dnx':
                        dst_system_port = dst_dut.config_facts(host=dst_dut.hostname, source='running')[
                            'ansible_facts']['SYSTEM_PORT'][dst_dut.hostname]
                else:
                    dst_mgFacts = src_mgFacts
                    dst_system_port = src_system_port
                dutPortIps[dst_dut_index][dst_asic_index] = {}
                sysPortMap[dst_dut_index][dst_asic_index] = {}
                dst_namespace_prefix = dst_asic.namespace + '|' if dst_asic.namespace else f'Asic{dst_asic.asic_index}|'
                active_ips = dst_asic.get_active_ip_interfaces(tbinfo)
                for iface, addr in active_ips.items():
                    if iface.startswith("Ethernet") and ("Ethernet-Rec" not in iface):
                        # Skip ports that are not mapped to a PTF port on this DUT
                        if iface not in dst_mgFacts["minigraph_ptf_indices"]:
                            continue
                        portIndex = dst_mgFacts["minigraph_ptf_indices"][iface]
                        portIpMap = {'peer_addr': addr["peer_ipv4"], 'port': iface}
                        dutPortIps[dst_dut_index][dst_asic_index].update({portIndex: portIpMap})
                        # Map port IDs to system port IDs
                        if 'platform_asic' in get_src_dst_asic_and_duts["src_dut"].facts and \
                                get_src_dst_asic_and_duts["src_dut"].facts['platform_asic'] == 'broadcom-dnx':
                            sys_key = dst_namespace_prefix + iface
                            if sys_key in dst_system_port:
                                system_port = dst_system_port[sys_key]['system_port_id']
                                sysPort = {'port': iface, 'system_port': system_port, 'port_type': iface}
                                sysPortMap[dst_dut_index][dst_asic_index].update({portIndex: sysPort})

                    elif iface.startswith("PortChannel"):
                        portName = next(
                            iter(dst_mgFacts["minigraph_portchannels"][iface]["members"])
                        )
                        # Skip portchannels whose members are not mapped to PTF ports on this DUT
                        if portName not in dst_mgFacts["minigraph_ptf_indices"]:
                            continue
                        portIndex = dst_mgFacts["minigraph_ptf_indices"][portName]
                        portIpMap = {'peer_addr': addr["peer_ipv4"], 'port': portName}
                        dutPortIps[dst_dut_index][dst_asic_index].update({portIndex: portIpMap})
                        # Map lag port IDs to system port IDs
                        if 'platform_asic' in get_src_dst_asic_and_duts["src_dut"].facts and \
                                get_src_dst_asic_and_duts["src_dut"].facts['platform_asic'] == 'broadcom-dnx':
                            for portName in dst_mgFacts["minigraph_portchannels"][iface]["members"]:
                                sys_key = dst_namespace_prefix + portName
                                port_Index = dst_mgFacts["minigraph_ptf_indices"][portName]
                                if sys_key in dst_system_port:
                                    system_port = dst_system_port[sys_key]['system_port_id']
                                    sysPort = {'port': portName, 'system_port': system_port, 'port_type': iface}
                                    sysPortMap[dst_dut_index][dst_asic_index].update({port_Index: sysPort})

                testPortIds[dst_dut_index][dst_asic_index] = sorted(dutPortIps[dst_dut_index][dst_asic_index].keys())

            # restore currently assigned IPs
            testPortIps.update(dutPortIps)

        vendor = src_dut.facts["asic_type"]
        qosConfigs = {}
        if vendor == "vs":
            with open(r"qos/files/vs/dutConfig.json") as file:
                dutConfig = json.load(file)
                qosConfigs = dutConfig["qosConfigs"]
                dutAsic = "vs"
                dstDutAsic = "vs"
        else:
            with open(r"qos/files/qos.yml") as file:
                qosConfigs = yaml.load(file, Loader=yaml.FullLoader)
            # Assuming the same chipset for all DUTs so can use src_dut to get asic type
            hostvars = src_dut.host.options['variable_manager']._hostvars[src_dut.hostname]
            dutAsic = None
            for asic in self.SUPPORTED_ASIC_LIST:
                vendorAsic = "{0}_{1}_hwskus".format(vendor, asic)
                if vendorAsic in hostvars.keys() and src_mgFacts["minigraph_hwsku"] in hostvars[vendorAsic]:
                    dutAsic = asic
                    break

            pytest_assert(dutAsic, "Cannot identify DUT ASIC type")

            # Get dst_dut asic type
            if dst_dut != src_dut:
                vendor = dst_dut.facts["asic_type"]
                hostvars = dst_dut.host.options['variable_manager']._hostvars[dst_dut.hostname]
                dstDutAsic = None
                for asic in self.SUPPORTED_ASIC_LIST:
                    vendorAsic = "{0}_{1}_hwskus".format(vendor, asic)
                    if vendorAsic in hostvars.keys() and dst_mgFacts["minigraph_hwsku"] in hostvars[vendorAsic]:
                        dstDutAsic = asic
                        break

                pytest_assert(dstDutAsic, "Cannot identify dst DUT ASIC type")
            else:
                dstDutAsic = dutAsic

        dutTopo = "topo-"

        if dutAsic == "gb" and "t2" in topo:
            if get_src_dst_asic_and_duts['src_asic'] == \
                    get_src_dst_asic_and_duts['dst_asic']:
                dutTopo = dutTopo + "any"
            else:
                # Any t2 variant for gb asic has to use the gb/t2 qos params only.
                dutTopo = dutTopo + "t2"
        elif dutTopo + topo in qosConfigs['qos_params'].get(dutAsic, {}):
            dutTopo = dutTopo + topo
        else:
            # Default topo is any
            dutTopo = dutTopo + "any"

        # Support of passing source and dest ptf port id from qos.yml
        # This is needed when on some asic port are distributed across
        # multiple buffer pipes.
        src_port_ids = None
        dst_port_ids = None
        try:
            if "src_port_ids" in qosConfigs['qos_params'][dutAsic][dutTopo]:
                src_port_ids = qosConfigs['qos_params'][dutAsic][dutTopo]["src_port_ids"]

            if "dst_port_ids" in qosConfigs['qos_params'][dutAsic][dutTopo]:
                dst_port_ids = qosConfigs['qos_params'][dutAsic][dutTopo]["dst_port_ids"]
        except KeyError:
            pass

        if dualTor:
            testPortIds = dualTorPortIndexes
        testPorts = self.__buildTestPorts(request, testPortIds, testPortIps, src_port_ids, dst_port_ids,
                                          get_src_dst_asic_and_duts, uplinkPortIds, sysPortMap,
                                          downlinkPortIds, is_supported_per_dir, lossy_queue_traffic_direction)
        # Update the uplink/downlink ports to testPorts
        testPorts.update({
            "uplink_port_ids": uplinkPortIds,
            "uplink_port_ips": uplinkPortIps,
            "uplink_port_names": uplinkPortNames,
            "downlink_port_ids": downlinkPortIds,
            "downlink_port_ips": downlinkPortIps,
            "downlink_port_names": downlinkPortNames
        })
        logging.debug("testPorts: {}".format(testPorts))

        dutinterfaces = {}
        uplinkPortIds = testPorts.get('uplink_port_ids', [])

        if tbinfo["topo"]["type"] == "t2":
            # dutportIps={0: {0: {0: {'peer_addr': u'10.0.0.1', 'port': u'Ethernet8'},
            # 2: {'peer_addr': u'10.0.0.5', 'port': u'Ethernet17'}}}}
            # { 0: 'Ethernet8', 2: 'Ethernet17' }
            for dut_index, dut_val in dutPortIps.items():
                for asic_index, asic_val in dut_val.items():
                    for ptf_port, ptf_val in asic_val.items():
                        dutinterfaces[ptf_port] = ptf_val['port']
        else:
            dutinterfaces = {
                index: port for port, index in src_mgFacts["minigraph_ptf_indices"].items()
            }

        yield {
            "dutInterfaces": dutinterfaces,
            "uplinkPortIds": uplinkPortIds,
            "testPortIds": testPortIds,
            "testPortIps": testPortIps,
            "testPorts": testPorts,
            "qosConfigs": qosConfigs,
            "dutAsic": dutAsic,
            "dstDutAsic": dstDutAsic,
            "dutTopo": dutTopo,
            "srcDutInstance": src_dut,
            "dstDutInstance": dst_dut,
            "dualTor": dualTor,
            "dualTorScenario": len(dualtor_ports_for_duts) != 0 and "dualtor" not in tbinfo["topo"]["name"],
            "ip_type": ip_type,
            "vlan_info": vlan_info
        }

    @pytest.fixture(scope='class')
    def ssh_tunnel_to_syncd_rpc(
        self,
        duthosts,
        get_src_dst_asic_and_duts, swapSyncd_on_selected_duts,
        tbinfo, lower_tor_host  # noqa: F811
    ):

        all_asics = get_src_dst_asic_and_duts['all_asics']

        for a_asic in all_asics:
            a_asic.create_ssh_tunnel_sai_rpc()

        yield

        for a_asic in all_asics:
            a_asic.remove_ssh_tunnel_sai_rpc()

    @pytest.fixture(scope='class')
    def updateIptables(self,
                       duthosts, get_src_dst_asic_and_duts,
                       swapSyncd_on_selected_duts, tbinfo, lower_tor_host  # noqa: F811
                       ):
        """
            Update iptables on DUT host with drop rule for BGP SYNC packets

            Args:
                duthost (AnsibleHost): Device Under Test (DUT)
                swapSyncd (Fixture): swapSyncd fixture is required to run prior to updating iptables

            Returns:
                None
        """
        if get_src_dst_asic_and_duts['src_dut'].facts['asic_type'] == "cisco-8000":
            yield
            return
        all_asics = get_src_dst_asic_and_duts['all_asics']

        ipVersions = [{"ip_version": "ipv4"}, {"ip_version": "ipv6"}]

        logger.info(
            "Add ip[6]tables rule to drop BGP SYN Packet from peer so that we do not ACK back")
        for ipVersion in ipVersions:
            for a_asic in all_asics:
                a_asic.bgp_drop_rule(state="present", **ipVersion)

        yield

        logger.info("Remove ip[6]tables rule to drop BGP SYN Packet from Peer")
        for ipVersion in ipVersions:
            for a_asic in all_asics:
                a_asic.bgp_drop_rule(state="absent", **ipVersion)

    @pytest.fixture(scope='module')
    def freeze_mux_for_qos(
        self, duthosts, ptfhost, get_mux_status, tbinfo, upper_tor_host, lower_tor_host,  # noqa: F811
        swapSyncd_on_selected_duts, toggle_all_simulator_ports, active_active_ports,  # noqa: F811
        active_standby_ports, mux_status_from_nic_simulator, nic_simulator_info  # noqa: F811
    ):
        """Keep dual-ToR mux ports stable during QoS tests.

        Keep server traffic on the lower ToR and stop mux heartbeats while QoS
        counters are measured. Restore automatic mux control after the tests.
        """
        is_dualtor = 'dualtor' in tbinfo['topo']['name']
        if not is_dualtor:
            yield
            return

        tor_hosts = (lower_tor_host, upper_tor_host)
        mux_ports = set(active_standby_ports) | set(active_active_ports)
        removed_session_ports = {tor_host.hostname: set() for tor_host in tor_hosts}
        has_nic_simulator = nic_simulator_info[0] is not None
        if active_active_ports and not has_nic_simulator:
            logger.info('No NIC simulator on %s; verify active-active mux state on both ToRs',
                        tbinfo['topo']['name'])

        def linkmgrd_running(tor_host):
            status = tor_host.shell(
                'docker exec mux supervisorctl status linkmgrd',
                module_ignore_errors=True)['stdout']
            return 'RUNNING' in status

        def icmp_responder_running():
            if not ptfhost:
                return False
            status = ptfhost.shell(
                'supervisorctl status icmp_responder',
                module_ignore_errors=True)['stdout']
            return 'RUNNING' in status

        def all_mux_ports_healthy():
            for tor_host in tor_hosts:
                status = json.loads(tor_host.shell('show muxcable status --json')['stdout'])['MUX_CABLE']
                if not mux_ports.issubset(status) or any(
                        status[port]['HEALTH'] != 'healthy'
                        for port in mux_ports):
                    return False
            return True

        expect_healthy_mux = bool(active_active_ports) or icmp_responder_running()

        def start_linkmgrd(tor_host):
            if not linkmgrd_running(tor_host):
                tor_host.shell('docker exec mux supervisorctl start linkmgrd')
            if not wait_until(30, 5, 0, linkmgrd_running, tor_host):
                raise RuntimeError('linkmgrd did not start on {}'.format(tor_host.hostname))

        def icmp_session_keys(tor_host, db):
            keys = tor_host.shell(
                "sonic-db-cli {} KEYS 'ICMP_ECHO_SESSION_TABLE:*'".format(db)
            )['stdout_lines']
            return [key.strip() for key in keys if key.strip()]

        def mux_icmp_session_keys(tor_host, db):
            # The ICMP offload key is table:vrf:interface:guid:type. Remove
            # only sessions belonging to this testbed's mux interfaces.
            return [key for key in icmp_session_keys(tor_host, db)
                    if len(key.split(':')) == 5 and key.split(':')[2] in mux_ports]

        def remove_mux_icmp_sessions(tor_host):
            session_keys = mux_icmp_session_keys(tor_host, 'APPL_DB')
            removed_session_ports[tor_host.hostname] = {
                key.split(':')[2] for key in session_keys}
            for key in session_keys:
                # ProducerStateTable publishes a delete to icmporch. A plain
                # Redis DEL would not reliably remove the ASIC session.
                session_key = key.split(':', 1)[1]
                script = ("import sys; "
                          "from swsscommon.swsscommon import APPL_DB, DBConnector, ProducerStateTable; "
                          "ProducerStateTable(DBConnector(APPL_DB, '/var/run/redis/redis.sock', True), "
                          "'ICMP_ECHO_SESSION_TABLE')._del(sys.argv[1])")
                tor_host.shell('docker exec swss python3 -c {} {}'.format(
                    shlex.quote(script), shlex.quote(session_key)))
            pytest_assert(
                wait_until(30, 2, 0,
                           lambda: not mux_icmp_session_keys(tor_host, 'APPL_DB')
                           and not mux_icmp_session_keys(tor_host, 'STATE_DB')),
                'ICMP offload sessions remain on {}'.format(tor_host.hostname))

        def active_active_tor_status(tor_host, expected):
            status = json.loads(tor_host.shell('show muxcable status --json')['stdout'])['MUX_CABLE']
            return all(status.get(port, {}).get('STATUS') == expected
                       and status[port].get('SERVER_STATUS') == expected
                       for port in active_active_ports)

        def active_active_ports_forward_only_on_lower():
            if not has_nic_simulator:
                # Some beds have active-active cables under a plain
                # dualtor topology. The NIC simulator fixture returns no
                # client there, so verify the state reported by both ToRs.
                return (active_active_tor_status(lower_tor_host, 'active')
                        and active_active_tor_status(upper_tor_host, 'standby'))
            mux_status = mux_status_from_nic_simulator()
            return len(mux_status) == len(active_active_ports) and all(
                port_status.get(ActiveActivePortID.LOWER_TOR, False)
                and not port_status.get(ActiveActivePortID.UPPER_TOR, True)
                for port_status in mux_status.values())

        def mux_status_recovered():
            if active_standby_ports and expect_healthy_mux and not check_mux_status(duthosts, LOWER_TOR):
                return False
            if active_active_ports:
                if has_nic_simulator:
                    mux_status = mux_status_from_nic_simulator()
                    if len(mux_status) != len(active_active_ports) or not all(
                            port_status.get(ActiveActivePortID.UPPER_TOR, False)
                            and port_status.get(ActiveActivePortID.LOWER_TOR, False)
                            for port_status in mux_status.values()):
                        return False
                elif not (active_active_tor_status(lower_tor_host, 'active')
                          and active_active_tor_status(upper_tor_host, 'active')):
                    return False
            tor_statuses = {}
            for tor_host in tor_hosts:
                status = json.loads(tor_host.shell('show muxcable status --json')['stdout'])['MUX_CABLE']
                tor_statuses[tor_host.hostname] = status
                if not mux_ports.issubset(status) or any(
                        status[port]['HWSTATUS'] != 'consistent'
                        or (expect_healthy_mux and status[port]['HEALTH'] != 'healthy')
                        for port in mux_ports):
                    return False
                recovered_session_ports = {
                    key.split(':')[2] for key in mux_icmp_session_keys(tor_host, 'APPL_DB')}
                if not removed_session_ports[tor_host.hostname].issubset(recovered_session_ports):
                    return False
            if active_standby_ports and not expect_healthy_mux:
                lower_status = tor_statuses[lower_tor_host.hostname]
                upper_status = tor_statuses[upper_tor_host.hostname]
                for port in active_standby_ports:
                    lower_state = lower_status[port].get('STATUS')
                    upper_state = upper_status[port].get('STATUS')
                    if (lower_state not in ('active', 'standby')
                            or upper_state not in ('active', 'standby')
                            or lower_state == upper_state):
                        return False
            return True

        try:
            # Recover from an interrupted run that left manual mode or a
            # stopped linkmgrd behind.
            for tor_host in tor_hosts:
                tor_host.shell('sudo config muxcable mode auto all')
            for tor_host in tor_hosts:
                start_linkmgrd(tor_host)

            if active_standby_ports:
                toggle_all_simulator_ports(LOWER_TOR, retries=3)
                check_result = wait_until(
                    120, 10, 10, check_mux_status, duthosts, LOWER_TOR)
                validate_check_result(check_result, duthosts, get_mux_status)
                if not expect_healthy_mux:
                    expect_healthy_mux = all_mux_ports_healthy()
                    if not expect_healthy_mux:
                        logger.info(
                            'icmp_responder is not running and mux ports are not healthy on %s; '
                            'teardown will verify complementary active/standby status and HWSTATUS consistency',
                            tbinfo['topo']['name'])

            if active_active_ports:
                active_commands = [
                    'sudo config muxcable mode active {}'.format(port)
                    for port in active_active_ports
                ]
                standby_commands = [
                    'sudo config muxcable mode standby {}'.format(port)
                    for port in active_active_ports
                ]
                lower_tor_host.shell_cmds(cmds=active_commands)
                upper_tor_host.shell_cmds(cmds=standby_commands)

                pytest_assert(
                    wait_until(60, 5, 0, active_active_ports_forward_only_on_lower),
                    'Active-active mux ports did not reach lower active / upper standby')

            for tor_host in tor_hosts:
                tor_host.shell('sudo config muxcable mode manual all')
            if active_active_ports:
                pytest_assert(active_active_ports_forward_only_on_lower(),
                              'Active-active mux state changed after setting manual mode')
            for tor_host in tor_hosts:
                tor_host.shell('docker exec mux supervisorctl stop linkmgrd')
                pytest_assert(not linkmgrd_running(tor_host),
                              'linkmgrd is still running on {}'.format(tor_host.hostname))
                remove_mux_icmp_sessions(tor_host)
            logger.info('Frozen mux forwarding and stopped mux heartbeats for dual-ToR QoS tests')

            yield
        finally:
            cleanup_errors = []
            for tor_host in tor_hosts:
                try:
                    tor_host.shell('sudo config muxcable mode auto all')
                    # stopServices calls enable/disable_container_autorestart which runs
                    # "config save -y" while mux ports are in manual mode; re-save auto mode
                    # so subsequent config_reload (e.g. restore_default_syncd) does not revert
                    # MUX_CABLE back to manual.
                    tor_host.shell('sudo config save -y')
                except Exception as e:
                    cleanup_errors.append(
                        "failed to restore and save mux auto mode on {}: {}".format(
                            tor_host.hostname, e))
            for tor_host in tor_hosts:
                try:
                    start_linkmgrd(tor_host)
                except Exception as e:
                    cleanup_errors.append(
                        "failed to start linkmgrd on {}: {}".format(
                            tor_host.hostname, e))

            if not cleanup_errors:
                try:
                    if not wait_until(120, 10, 10, mux_status_recovered):
                        raise RuntimeError('mux status did not recover after QoS tests')
                except Exception as e:
                    cleanup_errors.append(str(e))

            if cleanup_errors:
                raise RuntimeError("Dual-ToR QoS cleanup failed: {}".format(
                    "; ".join(cleanup_errors)))

            logger.info('Restored automatic mux control after dual-ToR QoS tests')

    @pytest.fixture(scope='class')
    def stopServices(
        self, duthosts, get_src_dst_asic_and_duts, dut_disable_ipv6,
        swapSyncd_on_selected_duts, freeze_mux_for_qos,
        enable_container_autorestart, disable_container_autorestart,
        tbinfo, upper_tor_host  # noqa: F811
    ):
        """
            Stop services and dockers(lldp, bgpd, etc.) on DUT host prior to test start

            Args:
                duthost (AnsibleHost): Device Under Test (DUT)
                swapSyncd (Fxiture): swapSyncd fixture is required to run prior to stopping services

            Returns:
                None
        """
        src_asic = get_src_dst_asic_and_duts['src_asic']
        src_dut = get_src_dst_asic_and_duts['src_dut']
        dst_asic = get_src_dst_asic_and_duts['dst_asic']
        dst_dut = get_src_dst_asic_and_duts['dst_dut']

        def updateDockerService(host, docker="", action="", service=""):  # noqa: F811
            """
                Helper function to update docker services

                Args:
                    host (AnsibleHost): Ansible host that is running docker
                    docker (str): docker container name
                    action (str): action to apply to service running within docker
                    service (str): service name running within docker

                Returns:
                    None
            """
            host.command(
                "docker exec {docker} supervisorctl {action} {service}".format(
                    docker=docker,
                    action=action,
                    service=service
                ),
                module_ignore_errors=True
            )
            logger.info("{}ed {}".format(action, service))

        def updateFeatureState(host, feature="", state=""):  # noqa: F811
            """
                Helper function to update feature state

                Args:
                    host (AnsibleHost): Ansible host that is running the feature
                    feature (str): feature name
                    state (str): state to set the feature running on the host

                Returns:
                    None
            """
            host.command(
                "sudo config feature state {feature} {state}".format(
                    feature=feature,
                    state=state,
                ),
                module_ignore_errors=True
            )
            logger.info("Changed feature {} state to {}".format(feature, state))

        is_dualtor = 'dualtor' in tbinfo['topo']['name']

        src_services = [
            {"docker": src_asic.get_docker_name("radv"), "service": "radvd"},
            {"docker": src_asic.get_docker_name("swss"), "service": "arp_update"}
        ]
        dst_services = []
        if src_asic != dst_asic:
            dst_services = [
                {"docker": dst_asic.get_docker_name("radv"), "service": "radvd"},
                {"docker": dst_asic.get_docker_name("swss"), "service": "arp_update"}
            ]

        feature_list = ['lldp', 'bgp', 'syncd', 'swss']
        if is_dualtor:
            disable_container_autorestart(
                upper_tor_host, testcase="test_qos_sai", feature_list=feature_list)

        disable_container_autorestart(src_dut, testcase="test_qos_sai", feature_list=feature_list)
        updateFeatureState(src_dut, "lldp", "disabled")

        with SafeThreadPoolExecutor(max_workers=8) as executor:
            for service in src_services:
                executor.submit(updateDockerService, src_dut, action="stop", **service)

        src_dut.shell("sudo config bgp shutdown all")
        if src_asic != dst_asic:
            disable_container_autorestart(dst_dut, testcase="test_qos_sai", feature_list=feature_list)
            updateFeatureState(dst_dut, "lldp", "disabled")
            with SafeThreadPoolExecutor(max_workers=8) as executor:
                for service in dst_services:
                    executor.submit(updateDockerService, dst_dut, action="stop", **service)

            dst_dut.shell("sudo config bgp shutdown all")

        yield

        updateFeatureState(src_dut, "lldp", "enabled")
        with SafeThreadPoolExecutor(max_workers=8) as executor:
            for service in src_services:
                executor.submit(updateDockerService, src_dut, action="start", **service)

        src_dut.shell("sudo config bgp start all")
        if src_asic != dst_asic:
            updateFeatureState(dst_dut, "lldp", "enabled")
            with SafeThreadPoolExecutor(max_workers=8) as executor:
                for service in dst_services:
                    executor.submit(updateDockerService, dst_dut, action="start", **service)

            dst_dut.shell("sudo config bgp start all")

        enable_container_autorestart(src_dut, testcase="test_qos_sai", feature_list=feature_list)
        if src_asic != dst_asic:
            enable_container_autorestart(dst_dut, testcase="test_qos_sai", feature_list=feature_list)
        if is_dualtor:
            enable_container_autorestart(
                upper_tor_host, testcase="test_qos_sai", feature_list=feature_list)

    @pytest.fixture(autouse=True)
    def updateLoganalyzerExceptions(self, get_src_dst_asic_and_duts, loganalyzer):
        """
            Update loganalyzer ignore regex list

            Args:
                duthost (AnsibleHost): Device Under Test (DUT)
                loganalyzer (Fixture): log analyzer fixture

            Returns:
                None
        """
        if loganalyzer:
            ignoreRegex = [
                ".*ERR monit.*'lldpd_monitor' process is not running.*",
                ".*ERR monit.* 'lldp\\|lldpd_monitor' status failed.*-- 'lldpd:' is not running.*",

                ".*ERR monit.*'lldp_syncd' process is not running.*",
                ".*ERR monit.*'lldp\\|lldp_syncd' status failed.*-- 'python.* -m lldp_syncd' is not running.*",

                ".*ERR monit.*'bgpd' process is not running.*",
                ".*ERR monit.*'bgp\\|bgpd' status failed.*-- '/usr/lib/frr/bgpd' is not running.*",

                ".*ERR monit.*'bgpcfgd' process is not running.*",
                ".*ERR monit.*'bgp\\|bgpcfgd' status failed.*-- "
                "'/usr/bin/python.* /usr/local/bin/bgpcfgd' is not running.*",

                ".*ERR syncd#syncd:.*brcm_sai_set_switch_attribute:.*updating switch mac addr failed.*",

                ".*ERR monit.*'bgp\\|bgpmon' status failed.*'/usr/bin/python.* /usr/local/bin/bgpmon' is not running.*",
                ".*ERR monit.*bgp\\|fpmsyncd.*status failed.*NoSuchProcess process no longer exists.*",
                ".*WARNING syncd#SDK:.*check_attribs_metadata: Not implemented attribute.*",
                ".*WARNING syncd#SDK:.*sai_set_attribute: Failed attribs check, key:Switch ID.*",
                ".*WARNING syncd#SDK:.*check_rate: Set max rate to 0.*"
            ]
            for a_dut in get_src_dst_asic_and_duts['all_duts']:
                loganalyzer[a_dut.hostname].ignore_regex.extend(ignoreRegex)

        yield

    @pytest.fixture(scope='class', autouse=True)
    def disablePacketAging(
        self, duthosts, get_src_dst_asic_and_duts, stopServices
    ):
        """
            disable packet aging on DUT host

            Args:
                duthost (AnsibleHost): Device Under Test (DUT)
                stopServices (Fxiture): stopServices fixture is required to run prior to disabling packet aging

            Returns:
                None
        """
        for duthost in get_src_dst_asic_and_duts['all_duts']:
            if isMellanoxDevice(duthost):
                logger.info("Disable Mellanox packet aging")
                duthost.copy(src="qos/files/mellanox/packets_aging.py", dest="/tmp")
                duthost.command("docker cp /tmp/packets_aging.py syncd:/")
                duthost.command("docker exec syncd python /packets_aging.py disable")

            yield

            if isMellanoxDevice(duthost):
                logger.info("Enable Mellanox packet aging")
                duthost.command("docker exec syncd python /packets_aging.py enable")
                duthost.command("docker exec syncd rm -rf /packets_aging.py")

    def dutArpProxyConfig(self, duthost):
        # so far, only record ARP proxy config to logging for debug purpose
        for a_asic in duthost.asics:
            vlanInterface = {}
            try:
                sonic_cfgen_cmd = 'sonic-cfggen {} -d --var-json "VLAN_INTERFACE"'.format(a_asic.cli_ns_option)
                vlanInterface = json.loads(duthost.shell(sonic_cfgen_cmd)['stdout'])
            except Exception as e:
                logger.info('Failed to read vlan interface config. Excpetion {}'.format(str(e)))
            if not vlanInterface:
                return
            for key, value in vlanInterface.items():
                if 'proxy_arp' in value:
                    logger.info('ARP proxy is {} on {}'.format(value['proxy_arp'], key))

    def getPortSpeedCableLength(self, dut_asic, duthost, srcport, pgs):
        profileName = self.__getBufferProfile(
                    dut_asic,
                    duthost.os_version,
                    "BUFFER_PG_TABLE" if self.isBufferInApplDb(
                        dut_asic) else "BUFFER_PG",
                    srcport,
                    pgs
                )["profileName"]

        if self.isBufferInApplDb(dut_asic):
            profile_pattern = "^BUFFER_PROFILE_TABLE\\:pg_lossless_(.*)_profile$"
        else:
            profile_pattern = "^BUFFER_PROFILE\\|pg_lossless_(.*)_profile"
        m = re.search(profile_pattern, profileName)
        pytest_assert(m and m.group(1), f"Cannot find port speed/cable length for srcport {srcport} and pgs {pgs}")

        portSpeedCableLength = m.group(1)
        logger.debug(f"portSpeedCableLength of src port {srcport} is {portSpeedCableLength}")
        return portSpeedCableLength

    @pytest.fixture(scope='class', autouse=True)
    def dutQosConfig(
        self, request, duthosts, get_src_dst_asic_and_duts,
        dutConfig, ingressLosslessProfile, ingressLossyProfile,
        egressLosslessProfile, egressLossyProfile, sharedHeadroomPoolSize,
        tbinfo, lower_tor_host, ecnLosslessProfile  # noqa: F811
    ):
        """
            Prepares DUT host QoS configuration

            Args:
                duthost (AnsibleHost): Device Under Test (DUT)
                ingressLosslessProfile (Fxiture): ingressLosslessProfile fixture is required to run prior to collecting
                    QoS configuration

            Returns:
                QoSConfig (dict): Map containing DUT host QoS configuration
        """
        duthost = get_src_dst_asic_and_duts['src_dut']
        dut_asic = get_src_dst_asic_and_duts['src_asic']

        mgFacts = duthost.get_extended_minigraph_facts(tbinfo)
        pytest_assert("minigraph_hwsku" in mgFacts, "Could not find DUT SKU")

        profileName = ingressLosslessProfile["profileName"]
        logger.info(
            "Lossless Buffer profile selected is {}".format(profileName))

        srcport = dutConfig["dutInterfaces"][dutConfig["testPorts"]["src_port_id"]]
        portSpeedCableLength = self.getPortSpeedCableLength(dut_asic, duthost,
                                                            srcport, "3-4")

        qosConfigs = dutConfig["qosConfigs"]
        dutAsic = dutConfig["dutAsic"]
        dutTopo = dutConfig["dutTopo"]

        self.dutArpProxyConfig(duthost)

        if isMellanoxDevice(duthost):
            current_file_dir = os.path.dirname(os.path.realpath(__file__))
            sub_folder_dir = os.path.join(current_file_dir, "files/mellanox/")
            if sub_folder_dir not in sys.path:
                sys.path.append(sub_folder_dir)

            dualTor = request.config.getoption("--qos_dual_tor")

            import qos_param_generator
            dut_top = dutTopo if dutTopo in qosConfigs['qos_params']['mellanox'] else "topo-any"
            qpm = qos_param_generator.QosParamMellanox(qosConfigs['qos_params']['mellanox'][dut_top], dutAsic,
                                                       portSpeedCableLength,
                                                       dutConfig,
                                                       ingressLosslessProfile,
                                                       ingressLossyProfile,
                                                       egressLosslessProfile,
                                                       egressLossyProfile,
                                                       sharedHeadroomPoolSize,
                                                       dualTor,
                                                       get_src_dst_asic_and_duts['src_dut_index'],
                                                       get_src_dst_asic_and_duts['src_asic_index'],
                                                       get_src_dst_asic_and_duts['dst_dut_index'],
                                                       get_src_dst_asic_and_duts['dst_asic_index']
                                                       )
            qosParams = qpm.run()

        elif 'broadcom' in duthost.facts['asic_type'].lower():
            if 'platform_asic' in duthost.facts and duthost.facts['platform_asic'] == 'broadcom-dnx':
                logger.info("THDI_BUFFER_CELL_LIMIT_SP is not valid for broadcom DNX - ignore dynamic buffer config")
                qosParams = qosConfigs['qos_params'][dutAsic][dutTopo]
            elif dutAsic in ['th5', 'th6']:
                logger.info("Generator script not implemented for TH5/6")
                qosParams = qosConfigs['qos_params'][dutAsic][dutTopo]
            else:
                bufferConfig = dutBufferConfig(duthost, dut_asic)
                pytest_assert(len(bufferConfig) == 4,
                              "buffer config is incompleted")
                pytest_assert('BUFFER_POOL' in bufferConfig,
                              'BUFFER_POOL is not exist in bufferConfig')
                pytest_assert('BUFFER_PROFILE' in bufferConfig,
                              'BUFFER_PROFILE is not exist in bufferConfig')
                pytest_assert('BUFFER_QUEUE' in bufferConfig,
                              'BUFFER_QUEUE is not exist in bufferConfig')
                pytest_assert('BUFFER_PG' in bufferConfig,
                              'BUFFER_PG is not exist in bufferConfig')

                current_file_dir = os.path.dirname(os.path.realpath(__file__))
                sub_folder_dir = os.path.join(current_file_dir, "files/brcm/")
                if sub_folder_dir not in sys.path:
                    sys.path.append(sub_folder_dir)
                import qos_param_generator
                qpm = qos_param_generator.QosParamBroadcom({'qos_params': qosConfigs['qos_params'][dutAsic][dutTopo],
                                                            'asic_type': dutAsic,
                                                            'speed_cable_len': portSpeedCableLength,
                                                            'dutConfig': dutConfig,
                                                            'ingressLosslessProfile': ingressLosslessProfile,
                                                            'ingressLossyProfile': ingressLossyProfile,
                                                            'egressLosslessProfile': egressLosslessProfile,
                                                            'egressLossyProfile': egressLossyProfile,
                                                            'sharedHeadroomPoolSize': sharedHeadroomPoolSize,
                                                            'dualTor': dutConfig["dualTor"],
                                                            'dutTopo': dutTopo,
                                                            'bufferConfig': bufferConfig,
                                                            'dutHost': duthost,
                                                            'testbedTopologyName': tbinfo["topo"]["name"],
                                                            'selected_profile': profileName})
                qosParams = qpm.run()
        elif is_cisco_device(duthost):
            bufferConfig = dutBufferConfig(duthost, dut_asic)
            pytest_assert('BUFFER_POOL' in bufferConfig,
                          'BUFFER_POOL does not exist in bufferConfig')
            pytest_assert('BUFFER_PROFILE' in bufferConfig,
                          'BUFFER_PROFILE does not exist in bufferConfig')
            pytest_assert('BUFFER_QUEUE' in bufferConfig,
                          'BUFFER_QUEUE does not exist in bufferConfig')
            pytest_assert('BUFFER_PG' in bufferConfig,
                          'BUFFER_PG does not exist in bufferConfig')
            current_file_dir = os.path.dirname(os.path.realpath(__file__))
            sub_folder_dir = os.path.join(current_file_dir, "files/cisco/")
            if sub_folder_dir not in sys.path:
                sys.path.append(sub_folder_dir)
            import qos_param_generator
            if (get_src_dst_asic_and_duts['src_dut_index'] ==
                    get_src_dst_asic_and_duts['dst_dut_index'] and
                get_src_dst_asic_and_duts['src_asic_index'] ==
                    get_src_dst_asic_and_duts['dst_asic_index']):
                dutTopo = "topo-any"
            # Initialize parameter dicts if no info exists yet, typically if no yaml file
            # is provided for this asic.
            if dutAsic not in qosConfigs['qos_params']:
                qosConfigs['qos_params'][dutAsic] = {}
            if dutTopo not in qosConfigs['qos_params'][dutAsic]:
                qosConfigs['qos_params'][dutAsic][dutTopo] = {}

            # On cross-asic (topo-t2) paths the 200G/1m backplane profile used to size egress
            # memory lives on the egress ASIC (dst_asic) and the fabric/RP asic0, not src_asic.
            # Only gb autogenerates egress memory on topo-t2; other asics use qos yaml values.
            egr_mem_buffer_configs = None
            if dutTopo == "topo-t2" and dutAsic == "gb":
                dst_dut = get_src_dst_asic_and_duts['dst_dut']
                dst_asic = get_src_dst_asic_and_duts['dst_asic']
                pytest_assert(duthosts.supervisor_nodes,
                              "No accessible supervisor node to read the fabric (RP asic0) "
                              "backplane buffer config required to generate pkts_num_egr_mem")
                rp_dut = duthosts.supervisor_nodes[0]
                rp_asic = rp_dut.asics[0]

                def _lossless_use_hbm(dut, asic):
                    # When an ASIC offloads lossless to HBM, its backplane lossless PG lives in
                    # HBM rather than SMS, so its PFC pause is not bounded by the SMS queue depth.
                    asic_index = asic.asic_index if asic.get_asic_namespace() else None
                    return get_device_property(dut, "lossless_use_hbm", asic_index) == "True"

                egr_mem_buffer_configs = {
                    "egress": {
                        "bufferConfig": dutBufferConfig(dst_dut, dst_asic),
                        "lossless_use_hbm": _lossless_use_hbm(dst_dut, dst_asic),
                    },
                    "fabric": {
                        "bufferConfig": dutBufferConfig(rp_dut, rp_asic),
                        "lossless_use_hbm": _lossless_use_hbm(rp_dut, rp_asic),
                    },
                }

            qpm = qos_param_generator.QosParamCisco(
                      qosConfigs['qos_params'][dutAsic][dutTopo],
                      duthost,
                      dutAsic,
                      dutTopo,
                      bufferConfig,
                      portSpeedCableLength,
                      egr_mem_buffer_configs)

            qosParams = qpm.run()
        elif dutAsic == 'vs':
            with open(r"qos/files/vs/dutQosConfig.json") as file:
                dutQosConfig = json.load(file)
                qosParams = dutQosConfig["param"]
                portSpeedCableLength = dutQosConfig["portSpeedCableLength"]
        else:
            qosParams = qosConfigs['qos_params'][dutAsic][dutTopo]

        # Get buffer config for all devices (not just cisco/broadcom)
        bufferConfig = dutBufferConfig(duthost, dut_asic)

        yield {
            "param": qosParams,
            "portSpeedCableLength": portSpeedCableLength,
            "bufferConfig": bufferConfig,
        }

    @pytest.fixture(scope='class')
    def releaseAllPorts(
        self, duthosts, ptfhost, dutTestParams, updateIptables, ssh_tunnel_to_syncd_rpc
    ):
        """
            Release all paused ports prior to running QoS SAI test cases

            Args:
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                updateIptables (Fixture, dict): updateIptables to run prior to releasing paused ports

            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        if isMellanoxDevice(duthosts[0]):
            logger.info("skip reaseAllports fixture for mellanox device")
        else:
            self.runPtfTest(
                ptfhost, testCase="sai_qos_tests.ReleaseAllPorts",
                testParams=dutTestParams["basicParams"]
            )

    def __loadSwssConfig(self, duthost):
        """
            Load SWSS configuration on DUT

            Args:
                duthost (AnsibleHost): Device Under Test (DUT)

            Raises:
                asserts if the load SWSS config failed

            Returns:
                None
        """
        duthost.docker_cmds_on_all_asics(
            "swssconfig /etc/swss/config.d/switch.json", "swss")

    def __deleteTmpSwitchConfig(self, duthost):
        """
            Delete temporary switch.json cofiguration files

            Args:
                duthost (AnsibleHost): Device Under Test (DUT)

            Returns:
                None
        """
        result = duthost.find(path=["/tmp"], patterns=["switch.json*"])
        for file in result["files"]:
            duthost.file(path=file["path"], state="absent")

    @pytest.fixture(scope='class', autouse=True)
    def handleFdbAging(self, duthosts, get_src_dst_asic_and_duts):
        """
            Disable FDB aging and reenable at the end of tests

            Set fdb_aging_time to 0, update the swss configuration, and restore SWSS configuration afer
            test completes

            Args:
                duthost (AnsibleHost): Device Under Test (DUT)

            Returns:
                None
        """
        fdbAgingTime = 0
        for duthost in get_src_dst_asic_and_duts['all_duts']:
            self.__deleteTmpSwitchConfig(duthost)
            duthost.docker_copy_from_asic("swss", "/etc/swss/config.d/switch.json", "/tmp")
            duthost.replace(
                dest='/tmp/switch.json',
                regexp='"fdb_aging_time": ".*"',
                replace='"fdb_aging_time": "{0}"'.format(fdbAgingTime),
                backup=True
            )
            duthost.docker_copy_to_all_asics("swss", "/tmp/switch.json", "/etc/swss/config.d/switch.json")
            self.__loadSwssConfig(duthost)

        yield
        for duthost in get_src_dst_asic_and_duts['all_duts']:
            result = duthost.find(path=["/tmp"], patterns=["switch.json.*"])
            if result["matched"] > 0:
                src = result["files"][0]["path"]
                duthost.docker_copy_to_all_asics("swss", src, "/etc/swss/config.d/switch.json")
                self.__loadSwssConfig(duthost)
            self.__deleteTmpSwitchConfig(duthost)

    @pytest.fixture(scope='class', autouse=True)
    def update_delay_first_probe_time_for_v6_top(self, get_src_dst_asic_and_duts, tbinfo, dutConfig):
        """
        Update delay first probe time for v6 t0 topology.
        Because when generating arp by sending NS packet, the default delay first probe time is 5 seconds,
        which is too short to let the ip neighbor status changed from delay to probe, then to fail.
        Therefore, we need to update the delay first probe time to a very large value
        so that the arp entries can work during executing the qos sai case.
        """
        ip_type = dutConfig.get('ip_type', 'ipv4')
        if ip_type != 'ipv6' or 't0' not in tbinfo["topo"]["type"]:
            yield
            return

        Vlan_name = list(dutConfig['vlan_info'].keys())[0]
        dut_asic = get_src_dst_asic_and_duts['src_asic']
        file_path_v6_delay_first_probe_time = f"/proc/sys/net/ipv6/neigh/{Vlan_name}/delay_first_probe_time"
        cmd_get_v6_delay_first_probe_time = f"cat {file_path_v6_delay_first_probe_time}"

        # a very large value 100000 seconds which far exceeds the qos sai case execution time
        # so that the status of tested ip v6 neighbor item not be changed from delay to probe, then to fail.
        new_v6_delay_first_probe_time = 100000

        original_v6_delay_first_probe_time = dut_asic.shell(cmd_get_v6_delay_first_probe_time)['stdout']

        cmd_update_v6_delay_first_probe_time = \
            f"echo {new_v6_delay_first_probe_time} | sudo tee {file_path_v6_delay_first_probe_time}"
        dut_asic.shell(cmd_update_v6_delay_first_probe_time)

        yield

        cmd_restore_v6_delay_first_probe_time = \
            f"echo {original_v6_delay_first_probe_time} | sudo tee {file_path_v6_delay_first_probe_time}"
        dut_asic.shell(cmd_restore_v6_delay_first_probe_time)
        return

    @pytest.fixture(scope='function', autouse=True)
    def populateArpEntries_T2(
            self, duthosts, get_src_dst_asic_and_duts, ptfhost, dutTestParams, dutConfig):
        """
            Update ARP entries for neighbors for selected test ports for each test for T2 topology
            with broadcom-dnx asic. As Broadcom dnx asic has larger queue buffer size which takes longer time interval
            compared to other topology to fill up which leads to arp aging out intermittently as lag goes down due to
            voq credits getting exhausted during test runs.

            Args:
                duthost (AnsibleHost): Device Under Test (DUT)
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
        src_is_multi_asic = False
        dst_is_multi_asic = False
        if ('platform_asic' in dutTestParams["basicParams"] and
                dutTestParams["basicParams"]["platform_asic"] == "broadcom-dnx"):
            if get_src_dst_asic_and_duts['src_dut'].sonichost.is_multi_asic:
                src_is_multi_asic = True
            if get_src_dst_asic_and_duts['dst_dut'].sonichost.is_multi_asic:
                dst_is_multi_asic = True
            testParams.update(dutTestParams["basicParams"])
            testParams.update(dutConfig["testPorts"])
            testParams.update({
                "testPortIds": dutConfig["testPortIds"],
                "testPortIps": dutConfig["testPortIps"],
                "testbed_type": dutTestParams["topo"],
                "src_is_multi_asic": src_is_multi_asic,
                "dst_is_multi_asic": dst_is_multi_asic
            })
            self.runPtfTest(
                ptfhost, testCase="sai_qos_tests.ARPpopulate", testParams=testParams
            )

    @pytest.fixture(scope='class', autouse=True)
    def populateArpEntries(
        self, duthosts, get_src_dst_asic_and_duts, lossy_queue_traffic_direction,
        ptfhost, dutTestParams, dutConfig, releaseAllPorts, handleFdbAging, tbinfo, lower_tor_host,  # noqa: F811
        ip_type, update_delay_first_probe_time_for_v6_top  # noqa: F811
    ):
        """
            Update ARP entries of QoS SAI test ports

            Args:
                duthost (AnsibleHost): Device Under Test (DUT)
                ptfhost (AnsibleHost): Packet Test Framework (PTF)
                dutTestParams (Fixture, dict): DUT host test params
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports
                releaseAllPorts (Fixture, dict): releaseAllPorts to run prior to updating ARP entries

            Returns:
                None

            Raises:
                RunAnsibleModuleFail if ptf test fails
        """
        # This is not needed in T2.
        if "t2" in dutTestParams["topo"]:
            yield
            return

        if "t0" in dutTestParams["topo"] and lossy_queue_traffic_direction == "src_uplink_dst_downlink":
            dutTestParams["basicParams"]["t0_src_uplink_dst_downlink"] = True

        self.populate_arp_entries(
            get_src_dst_asic_and_duts, ptfhost, dutTestParams,
            dutConfig, releaseAllPorts, handleFdbAging, tbinfo, lower_tor_host, ip_type)

        yield
        return

    @pytest.fixture(scope='module', autouse=True)
    def dut_disable_ipv6(
        self, duthosts, tbinfo, lower_tor_host, swapSyncd_on_selected_duts,  # noqa: F811
        freeze_mux_for_qos, ip_type
    ):

        if ip_type == "ipv6":
            logger.info("skip dut_disable_ipv6 fixture for ipv6")
            yield
            return

        if 'dualtor' in tbinfo['topo']['name']:
            dut_list = [lower_tor_host]
        else:
            dut_list = duthosts.frontend_nodes

        all_docker0_ipv6_addrs = {}
        for duthost in dut_list:
            try:
                all_docker0_ipv6_addrs[duthost.hostname] = \
                    duthost.shell("sudo ip -6  addr show dev docker0 | grep global" + " | awk '{print $2}'")[
                        "stdout_lines"][0]
            except IndexError:
                logger.info(
                    "Couldnot get the ipv6 address for docker0 for the"
                    " host:{}".format(duthost.hostname))
                all_docker0_ipv6_addrs[duthost.hostname] = None

            duthost.shell("sysctl -w net.ipv6.conf.all.disable_ipv6=1")

        yield

        for duthost in dut_list:
            duthost.shell("sysctl -w net.ipv6.conf.all.disable_ipv6=0")
            if all_docker0_ipv6_addrs[duthost.hostname] is not None:
                logger.info("Adding docker0's IPv6 address since it was removed when disabing IPv6")
                duthost.shell("ip -6 addr add {} dev docker0".format(all_docker0_ipv6_addrs[duthost.hostname]))

        # TODO: Do we really need this ?
        with SafeThreadPoolExecutor(max_workers=8) as executor:
            for duthost in dut_list:
                executor.submit(
                    config_reload,
                    duthost, config_source='config_db', safe_reload=True, check_intf_up_ports=True,
                    wait_for_bgp=True,
                )

    @pytest.fixture(scope='module', autouse=True)
    def dut_disable_pfcwd(self, duthosts):
        switch_type = duthosts[0].facts.get('switch_type')
        if switch_type != 'chassis-packet':
            yield
            return

        # for packet chassis, the packet may go through backplane
        # once tx is disabled on egress port, the continuous PFC PAUSE frame will trigger PFCWD on backplane ports
        # to avoid the impact, we will disable it first before running the test
        pfcwd_value = {}
        for duthost in duthosts:
            pfcwd_value[duthost.hostname] = get_pfcwd_config(duthost)
            stop_pfcwd(duthost)
            disable_packet_aging(duthost)
        yield
        for duthost in duthosts:
            reapply_pfcwd(duthost, pfcwd_value[duthost.hostname])
            enable_packet_aging(duthost)

    @pytest.fixture(scope='class', autouse=True)
    def sharedHeadroomPoolSize(
        self, request, duthosts, get_src_dst_asic_and_duts, tbinfo, lower_tor_host  # noqa: F811
    ):
        """
            Retreives shared headroom pool size

            Args:
                request (Fixture): pytest request object
                duthost (AnsibleHost): Device Under Test (DUT)

            Returns:
                size: shared headroom pool size
                      none if it is not defined
        """
        yield self.__getSharedHeadroomPoolSize(
            request,
            get_src_dst_asic_and_duts['src_asic']
        )

    @pytest.fixture(scope='class', autouse=True)
    def ingressLosslessProfile(
        self, request,
        get_src_dst_asic_and_duts, dutConfig, tbinfo, lower_tor_host, dualtor_ports_for_duts  # noqa: F811
    ):
        """
            Retreives ingress lossless profile

            Args:
                request (Fixture): pytest request object
                duthost (AnsibleHost): Device Under Test (DUT)
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports

            Returns:
                ingressLosslessProfile (dict): Map of ingress lossless buffer profile attributes
        """

        dut_asic = get_src_dst_asic_and_duts['src_asic']
        duthost = get_src_dst_asic_and_duts['src_dut']
        srcport = dutConfig["dutInterfaces"][dutConfig["testPorts"]["src_port_id"]]

        if srcport in dualtor_ports_for_duts:
            pgs = "2-4"
        else:
            pgs = "3-4"

        yield self.__getBufferProfile(
            dut_asic,
            duthost.os_version,
            "BUFFER_PG_TABLE" if self.isBufferInApplDb(
                dut_asic) else "BUFFER_PG",
            srcport,
            pgs
        )

    @pytest.fixture(scope='class', autouse=True)
    def ingressLossyProfile(
        self, request, duthosts, get_src_dst_asic_and_duts, dutConfig, tbinfo, lower_tor_host  # noqa: F811
    ):
        """
            Retreives ingress lossy profile

            Args:
                request (Fixture): pytest request object
                duthost (AnsibleHost): Device Under Test (DUT)
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports

            Returns:
                ingressLossyProfile (dict): Map of ingress lossy buffer profile attributes
        """
        duthost = get_src_dst_asic_and_duts['src_dut']
        dut_asic = get_src_dst_asic_and_duts['src_asic']
        yield self.__getBufferProfile(
            dut_asic,
            duthost.os_version,
            "BUFFER_PG_TABLE" if self.isBufferInApplDb(
                dut_asic) else "BUFFER_PG",
            dutConfig["dutInterfaces"][dutConfig["testPorts"]["src_port_id"]],
            "0"
        )

    @pytest.fixture(scope='class', autouse=True)
    def egressLosslessProfile(
        self, request, duthosts,
        get_src_dst_asic_and_duts, dutConfig, tbinfo, lower_tor_host, dualtor_ports_for_duts  # noqa: F811
    ):
        """
            Retreives egress lossless profile

            Args:
                request (Fixture): pytest request object
                duthost (AnsibleHost): Device Under Test (DUT)
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces, test port IDs, test port IPs,
                    and test ports

            Returns:
                egressLosslessProfile (dict): Map of egress lossless buffer profile attributes
        """
        duthost = get_src_dst_asic_and_duts['src_dut']
        dut_asic = get_src_dst_asic_and_duts['src_asic']

        srcport = dutConfig["dutInterfaces"][dutConfig["testPorts"]["src_port_id"]]

        if srcport in dualtor_ports_for_duts:
            queues = "2-4"
        else:
            queues = "3-4"

        yield self.__getBufferProfile(
            dut_asic,
            duthost.os_version,
            "BUFFER_QUEUE_TABLE" if self.isBufferInApplDb(
                dut_asic) else "BUFFER_QUEUE",
            srcport,
            queues
        )

    @pytest.fixture(scope='class', autouse=True)
    def egressLossyProfile(
        self, request,
        duthosts, get_src_dst_asic_and_duts, dutConfig, tbinfo, lower_tor_host, dualtor_ports_for_duts  # noqa: F811
    ):
        """
            Retreives egress lossy profile

            Args:
                request (Fixture): pytest request object
                duthost (AnsibleHost): Device Under Test (DUT)
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces,
                test port IDs, test port IPs, and test ports

            Returns:
                egressLossyProfile (dict): Map of egress lossy buffer profile attributes
        """
        duthost = get_src_dst_asic_and_duts['src_dut']
        dut_asic = get_src_dst_asic_and_duts['src_asic']

        srcport = dutConfig["dutInterfaces"][dutConfig["testPorts"]["src_port_id"]]

        is_lossy_queue_only = False

        if srcport in dualtor_ports_for_duts:
            queues = "0-1"
        else:
            if isMellanoxDevice(duthost):
                cable_len = dut_asic.shell(f"redis-cli -n 4 hget 'CABLE_LENGTH|AZURE' {srcport}")['stdout']
                if cable_len == '0m':
                    is_lossy_queue_only = True
                    logger.info(f"{srcport} has only lossy queue")
            if is_lossy_queue_only:
                is_lossy_queue_only = True
                queue_table_postfix_list = ['0', '1', '2', '3', '4', '5']
                queue_to_dscp_map = self.get_queue_to_dscp_map(duthost)
                queue_weights_list = self.get_queue_weights_based_dynamic_th(duthost, queue_table_postfix_list)
                queues = random.choices(queue_table_postfix_list, weights=queue_weights_list, k=1)[0]
            else:
                queues = "0-2"

        egress_lossy_profile = self.__getBufferProfile(
            dut_asic,
            duthost.os_version,
            "BUFFER_QUEUE_TABLE" if self.isBufferInApplDb(
                dut_asic) else "BUFFER_QUEUE",
            srcport,
            queues
        )
        if is_lossy_queue_only:
            egress_lossy_profile['lossy_dscp'] = random.choice(queue_to_dscp_map[queues])
            egress_lossy_profile['lossy_queue'] = queues
        logger.info(f"queues: {queues}, egressLossyProfile: {egress_lossy_profile}")

        yield egress_lossy_profile

    @pytest.fixture(scope='class')
    def losslessSchedProfile(
            self, duthosts, get_src_dst_asic_and_duts, dutConfig, tbinfo, lower_tor_host  # noqa: F811
    ):
        """
            Retreives lossless scheduler profile

            Args:
                duthost (AnsibleHost): Device Under Test (DUT)
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces,
                test port IDs, test port IPs, and test ports

            Returns:
                losslessSchedProfile (dict): Map of scheduler parameters
        """
        dut_asic = get_src_dst_asic_and_duts['src_asic']

        yield self.__getSchedulerParam(
            dut_asic,
            dutConfig["dutInterfaces"][dutConfig["testPorts"]["src_port_id"]],
            self.TARGET_LOSSLESS_QUEUE_SCHED
        )

    @pytest.fixture(scope='class')
    def lossySchedProfile(
        self, duthosts, get_src_dst_asic_and_duts, dutConfig, tbinfo, lower_tor_host  # noqa: F811
    ):
        """
            Retreives lossy scheduler profile

            Args:
                duthost (AnsibleHost): Device Under Test (DUT)
                dutConfig (Fixture, dict): Map of DUT config containing dut interfaces,
                test port IDs, test port IPs, and test ports

            Returns:
                lossySchedProfile (dict): Map of scheduler parameters
        """
        dut_asic = get_src_dst_asic_and_duts['src_asic']

        yield self.__getSchedulerParam(
            dut_asic,
            dutConfig["dutInterfaces"][dutConfig["testPorts"]["src_port_id"]],
            self.TARGET_LOSSY_QUEUE_SCHED
        )

    @pytest.fixture
    def updateSchedProfile(
        self, duthosts, get_src_dst_asic_and_duts,
        dutQosConfig, losslessSchedProfile, lossySchedProfile, tbinfo, lower_tor_host  # noqa: F811
    ):
        """
            Updates lossless/lossy scheduler profiles

            Args:
                duthost (AnsibleHost): Device Under Test (DUT)
                dutQosConfig (Fixture, dict): Map containing DUT host QoS configuration
                losslessSchedProfile (Fixture, dict): Map of lossless scheduler parameters
                lossySchedProfile (Fixture, dict): Map of lossy scheduler parameters

            Returns:
                None
        """
        def updateRedisSchedParam(schedParam):
            """
                Helper function to updates lossless/lossy scheduler profiles

                Args:
                    schedParam (dict): Scheduler params to be set

                Returns:
                    None
            """
            for a_asic in get_src_dst_asic_and_duts['all_asics']:
                a_asic.run_redis_cmd(
                    argv=[
                        "redis-cli",
                        "-n",
                        "4",
                        "HSET",
                        schedParam["profile"],
                        "weight",
                        schedParam["qosConfig"]
                    ]
                )

        portSpeedCableLength = dutQosConfig["portSpeedCableLength"]
        qosConfig = dutQosConfig["param"]
        if "wrr_chg" in qosConfig[portSpeedCableLength]:
            qosConfigWrrChg = qosConfig[portSpeedCableLength]["wrr_chg"]
        else:
            qosConfigWrrChg = qosConfig["wrr_chg"]

        wrrSchedParams = [
            {
                "profile": lossySchedProfile["schedProfile"],
                "qosConfig": qosConfigWrrChg["lossy_weight"]
            },
            {
                "profile": losslessSchedProfile["schedProfile"],
                "qosConfig": qosConfigWrrChg["lossless_weight"]
            },
        ]

        for schedParam in wrrSchedParams:
            updateRedisSchedParam(schedParam)

        yield

        schedProfileParams = [
            {
                "profile": lossySchedProfile["schedProfile"],
                "qosConfig": lossySchedProfile["schedWeight"]
            },
            {
                "profile": losslessSchedProfile["schedProfile"],
                "qosConfig": losslessSchedProfile["schedWeight"]
            },
        ]

        for schedParam in schedProfileParams:
            updateRedisSchedParam(schedParam)

    @pytest.fixture
    def resetWatermark(
        self, duthosts, get_src_dst_asic_and_duts, tbinfo, lower_tor_host   # noqa: F811
    ):
        """
            Reset queue watermark

            Args:
                duthost (AnsibleHost): Device Under Test (DUT)

            Returns:
                None
        """
        for duthost in get_src_dst_asic_and_duts['all_duts']:
            for asic in duthost.asics:
                ConterpollHelper.enable_counterpoll(asic, ['watermark', 'queue'])

        time.sleep(70)

        for duthost in get_src_dst_asic_and_duts['all_duts']:
            for asic in duthost.asics:
                ConterpollHelper.disable_counterpoll(asic, ['watermark', 'queue'])

        yield

        for duthost in get_src_dst_asic_and_duts['all_duts']:
            for asic in duthost.asics:
                ConterpollHelper.enable_counterpoll(asic, ['watermark', 'queue'])

    @pytest.fixture
    def blockGrpcTraffic(self, tbinfo, lower_tor_host, nic_simulator_info):   # noqa F811

        """
            Block all gRPC traffic on active-active dualtor

            Args:
                tbinfo: Testbed info
                lower_tor_host: DUT in t0 / dualtor topologies

            Returns:
                None
        """

        _, port, _ = nic_simulator_info
        if port is None:
            yield

        else:

            lower_tor_host.shell(f"sudo iptables -A OUTPUT -p tcp --dport {port} -j DROP")
            lower_tor_host.shell(f"sudo iptables -A INPUT -p tcp --sport {port} -j DROP")

            yield

            lower_tor_host.shell(f"sudo iptables -D OUTPUT -p tcp --dport {port} -j DROP")
            lower_tor_host.shell(f"sudo iptables -D INPUT -p tcp --sport {port} -j DROP")

    @pytest.fixture(scope='class')
    def dualtor_ports_for_duts(request, get_src_dst_asic_and_duts):
        # Fetch dual ToR ports
        logger.info("Starting fetching dual ToR info")

        fetch_dual_tor_ports_script = "\
            local remap_enabled = redis.call('HGET', 'SYSTEM_DEFAULTS|tunnel_qos_remap', 'status')\
            if remap_enabled ~= 'enabled' then\
                return {}\
            end\
            local type = redis.call('HGET', 'DEVICE_METADATA|localhost', 'type')\
            local expected_neighbor_type\
            local expected_neighbor_suffix\
            if type == 'LeafRouter' then\
                expected_neighbor_type = 'ToRRouter'\
                expected_neighbor_suffix = 'T0'\
            else\
                if type == 'ToRRouter' then\
                    local subtype = redis.call('HGET', 'DEVICE_METADATA|localhost', 'subtype')\
                    if subtype == 'DualToR' then\
                        expected_neighbor_type = 'LeafRouter'\
                        expected_neighbor_suffix = 'T1'\
                    end\
                end\
            end\
            if expected_neighbor_type == nil then\
                return {}\
            end\
            local result = {}\
            local all_ports_with_neighbor = redis.call('KEYS', 'DEVICE_NEIGHBOR|*')\
            for i = 1, #all_ports_with_neighbor, 1 do\
                local neighbor = redis.call('HGET', all_ports_with_neighbor[i], 'name')\
                if neighbor ~= nil and string.sub(neighbor, -2, -1) == expected_neighbor_suffix then\
                    local peer_type = redis.call('HGET', 'DEVICE_NEIGHBOR_METADATA|' .. neighbor, 'type')\
                    if peer_type == expected_neighbor_type then\
                        table.insert(result, string.sub(all_ports_with_neighbor[i], 17, -1))\
                    end\
                end\
            end\
            return result\
        "

        duthost = get_src_dst_asic_and_duts['src_dut']  # noqa: F841

        dualtor_ports_str = get_src_dst_asic_and_duts['src_asic'].run_redis_cmd(
            argv=["sonic-db-cli", "CONFIG_DB", "eval", fetch_dual_tor_ports_script, "0"])
        if dualtor_ports_str:
            dualtor_ports_set = set(dualtor_ports_str)
        else:
            dualtor_ports_set = set({})

        logger.info("Finish fetching dual ToR info {}".format(dualtor_ports_set))

        return dualtor_ports_set

    @pytest.fixture(scope='class', autouse=True)
    def set_static_route(
            self, get_src_dst_asic_and_duts, dutTestParams, dutConfig):
        # Get portchannels.
        # find the one that is backplane based.
        # set a static route through that portchannel.
        # remove when done.
        src_asic = get_src_dst_asic_and_duts['src_asic']
        dst_asic = get_src_dst_asic_and_duts['dst_asic']

        try:
            if not (
                src_asic.sonichost.facts['switch_type'] == "chassis-packet"
                    and dutTestParams['topo'] == 't2'):
                yield
                return
        except KeyError:
            yield
            return

        dst_keys = []
        for k in dutConfig["testPorts"].keys():
            if re.search("dst_port.*ip", k):
                dst_keys.append(k)

        for k in dst_keys:
            dst_asic.shell("ip netns exec asic{} ping -c 3 {}".format(
                dst_asic.asic_index,
                dutConfig["testPorts"][k]), module_ignore_errors=True)

        ip_address_mapping = self.get_interface_ip(dst_asic)
        for intf in ip_address_mapping.keys():
            if ip_address_mapping[intf]['peer_addr'] != '':
                dst_asic.shell("ip netns exec asic{} ping -c 3 {}".format(
                    dst_asic.asic_index,
                    ip_address_mapping[intf]['peer_addr']), module_ignore_errors=True)

        if src_asic == dst_asic:
            yield
            return

        portchannels = dst_asic.command(
            "show interface portchannel -n asic{} -d all".format(
                dst_asic.asic_index))['stdout']
        regx = re.compile("(PortChannel[0-9]+)")
        bp_portchannels = []
        for pc in portchannels.split("\n"):
            if "-BP" in pc:
                match = regx.search(pc)
                if match:
                    bp_portchannels.append(match.group(1))
        if not bp_portchannels:
            raise RuntimeError(
                "Couldn't find the backplane porchannels from {}".format(
                    bp_portchannels))

        non_bp_intfs = set(list(ip_address_mapping.keys())) \
            - set(bp_portchannels)
        addresses_to_ping = []
        for dst_key in dst_keys:
            addresses_to_ping.append(dutConfig["testPorts"][dst_key])

        for dst_intf in non_bp_intfs:
            if ip_address_mapping[dst_intf]['peer_addr'] != '':
                addresses_to_ping.append(
                    ip_address_mapping[dst_intf]['peer_addr'])

        addresses_to_ping = list(set(addresses_to_ping))
        no_of_bp_pcs = len(bp_portchannels)

        for dst_index in range(len(addresses_to_ping)):
            gw = ip_address_mapping[
                bp_portchannels[dst_index % no_of_bp_pcs]]['addr']
            src_asic.shell("ip netns exec asic{} ping -c 1 {}".format(
                src_asic.asic_index, gw))
            src_asic.shell("ip netns exec asic{} route add {} gw {}".format(
                src_asic.asic_index,
                addresses_to_ping[dst_index],
                gw))
        yield
        for dst_index in range(len(addresses_to_ping)):
            gw = ip_address_mapping[
                bp_portchannels[dst_index % no_of_bp_pcs]]['addr']
            src_asic.shell("ip netns exec asic{} route del {} gw {}".format(
                src_asic.asic_index,
                addresses_to_ping[dst_index],
                gw))

    def get_interface_ip(self, dut_asic):
        """
            Parse the output of "show ip int -n asic0 -d all" into a dict:
            interface => ip address.
        """
        mapping = {}
        ip_address_out = dut_asic.command(
            "show ip interface -n asic{} -d all".format(
                dut_asic.asic_index))['stdout']
        re_pattern = re.compile(
            r"^([^ ]*) [ ]*([0-9\.]*)\/[0-9]*  *[^ ]*  *[^ ]*  *([0-9\.]*)")
        for line in ip_address_out.split("\n"):
            match = re_pattern.search(line)
            if match:
                mapping[match.group(1)] = {
                    'addr': match.group(2),
                    'peer_addr': match.group(3),
                }

        return mapping

    def select_port_ids_for_mellnaox_device(self, duthost, mgFacts, testPortIds, dualtor_dut_ports=None):
        """
        For Nvidia devices, the tested ports must have the same cable length and speed.
        Firstly, categorize the ports by the same cable length and speed.
        Secondly, select the port group with the largest number of ports as test ports from the above results.
        """
        ptf_port_dut_port_dict = dict(zip(mgFacts["minigraph_ptf_indices"].values(),
                                          mgFacts["minigraph_ptf_indices"].keys()))
        get_interface_cable_length_info = 'redis-cli -n 4 hgetall "CABLE_LENGTH|AZURE"'
        interface_cable_length_list = duthost.shell(get_interface_cable_length_info)['stdout_lines']
        interface_status = duthost.show_interface(command="status")["ansible_facts"]['int_status']

        cable_length_speed_interface_dict = {}
        for ptf_port in testPortIds:
            dut_port = ptf_port_dut_port_dict[ptf_port]
            # Always select dualtor ports if not None
            if dualtor_dut_ports and dut_port not in dualtor_dut_ports:
                continue
            if dut_port in interface_cable_length_list:
                cable_length = interface_cable_length_list[interface_cable_length_list.index(dut_port) + 1]
                speed = interface_status[dut_port]['speed']
                cable_length_speed = f"{cable_length}_{speed}"
                if cable_length_speed in cable_length_speed_interface_dict:
                    cable_length_speed_interface_dict[cable_length_speed].append(ptf_port)
                else:
                    cable_length_speed_interface_dict[cable_length_speed] = [ptf_port]
        max_port_num = 0
        test_port_ids = []
        # Find the port group with the largest number of ports as test ports
        for _, port_list in cable_length_speed_interface_dict.items():
            if max_port_num < len(port_list):
                test_port_ids = port_list
                max_port_num = len(port_list)
        logger.info(f"Test ports ids is{test_port_ids}")
        return test_port_ids

    @pytest.fixture(scope="function", autouse=False)
    def _skip_watermark_multi_DUT(
            self,
            get_src_dst_asic_and_duts,
            dutQosConfig):
        if not is_cisco_device(get_src_dst_asic_and_duts['src_dut']):
            yield
            return
        if (get_src_dst_asic_and_duts['src_dut'] !=
                get_src_dst_asic_and_duts['dst_dut']):
            pytest.skip(
                "All WM Tests are skipped for multiDUT for cisco platforms.")

        yield
        return

    @pytest.fixture(scope="function", autouse=False)
    def skip_src_dst_different_asic(self, dutConfig):
        if dutConfig['dutAsic'] != dutConfig['dstDutAsic']:
            pytest.skip(
                "This test is skipped since asic types of ingress and egress are different.")
        yield
        return

    @pytest.fixture(scope="function", autouse=False)
    def skip_pacific_dst_asic(self, dutConfig):
        if dutConfig.get('dstDutAsic', 'UnknownDstDutAsic') == "pac":
            pytest.skip(
                "This test is skipped since egress asic is cisco-8000 Q100.")
        yield
        return

    def populate_arp_entries(
        self, get_src_dst_asic_and_duts,
        ptfhost, dutTestParams, dutConfig, releaseAllPorts, handleFdbAging, tbinfo, lower_tor_host,  # noqa: F811
        ip_type='ipv4'
    ):
        """
        Update ARP entries of QoS SAI test ports
        """
        dut_asic = get_src_dst_asic_and_duts['src_asic']

        dut_asic.command('sonic-clear fdb all')
        dut_asic.command('sonic-clear arp')

        saiQosTest = None
        if ip_type == "ipv6":
            saiQosTest = "sai_qos_tests.ARPpopulateIPv6"
        else:
            if dutTestParams["topo"] in self.SUPPORTED_T0_TOPOS:
                saiQosTest = "sai_qos_tests.ARPpopulate"
            elif dutTestParams["topo"] in self.SUPPORTED_PTF_TOPOS:
                saiQosTest = "sai_qos_tests.ARPpopulatePTF"
            else:
                for dut_asic in get_src_dst_asic_and_duts['all_asics']:
                    result = dut_asic.command("arp -n")
                    pytest_assert(result["rc"] == 0, "failed to run arp command on {0}".format(
                        dut_asic.sonichost.hostname))
                    if result["stdout"].find("incomplete") == -1:
                        saiQosTest = "sai_qos_tests.ARPpopulate"

        if saiQosTest:
            testParams = dict(dutTestParams["basicParams"])
            testParams.update(dutConfig["testPorts"])
            testParams.update({
                "testPortIds": dutConfig["testPortIds"],
                "testPortIps": dutConfig["testPortIps"],
                "testbed_type": dutTestParams["topo"],
                "ip_type": ip_type,
                # On t2-family topologies ARPpopulate pings from the DUT and needs to know
                # whether either side is multi-asic to pick the right network namespace.
                "src_is_multi_asic": get_src_dst_asic_and_duts['src_dut'].sonichost.is_multi_asic,
                "dst_is_multi_asic": get_src_dst_asic_and_duts['dst_dut'].sonichost.is_multi_asic
            })
            self.runPtfTest(
                ptfhost, testCase=saiQosTest, testParams=testParams
            )

    @pytest.fixture(scope="class", autouse=False)
    def set_static_route_ptf64(self, dutConfig, get_src_dst_asic_and_duts, dutTestParams, enum_frontend_asic_index):
        def generate_ip_address(base_ip, new_first_octet):
            octets = base_ip.split('.')
            if len(octets) != 4:
                raise ValueError("Invalid IP address format")
            octets[0] = str(new_first_octet)
            octets[2] = octets[3]
            octets[3] = '1'
            return '.'.join(octets)

        def combine_ips(src_ips, dst_ips, new_first_octet):
            combined_ips_map = {}

            for key, src_info in src_ips.items():
                src_ip = src_info['peer_addr']
                new_ip = generate_ip_address(src_ip, new_first_octet)
                combined_ips_map[key] = {'original_ip': src_ip, 'generated_ip': new_ip}

            for key, dst_info in dst_ips.items():
                dst_ip = dst_info['peer_addr']
                new_ip = generate_ip_address(dst_ip, new_first_octet)
                combined_ips_map[key] = {'original_ip': dst_ip, 'generated_ip': new_ip}

            return combined_ips_map

        def configRoutePrefix(add_route):
            action = "add" if add_route else "del"
            for port, entry in combined_ips_map.items():
                if enum_frontend_asic_index is None:
                    src_asic.shell("config route {} prefix {}.0/24 nexthop {}".format(
                        action, '.'.join(entry['generated_ip'].split('.')[:3]), entry['original_ip']))
                else:
                    src_asic.shell("ip netns exec asic{} config route {} prefix {}.0/24 nexthop {}".format(
                        enum_frontend_asic_index,
                        action, '.'.join(entry['generated_ip'].split('.')[:3]),
                        entry['original_ip'])
                      )

        if dutTestParams["basicParams"]["sonic_asic_type"] != "cisco-8000":
            pytest.skip("Traffic sanity test is not supported")

        if dutTestParams["topo"] != "ptf64":
            pytest.skip("Test not supported in {} topology. Use ptf64 topo".format(dutTestParams["topo"]))

        src_dut_index = get_src_dst_asic_and_duts['src_dut_index']
        dst_dut_index = get_src_dst_asic_and_duts['dst_dut_index']
        src_asic_index = get_src_dst_asic_and_duts['src_asic_index']
        dst_asic_index = get_src_dst_asic_and_duts['dst_asic_index']
        src_asic = get_src_dst_asic_and_duts['src_asic']

        src_testPortIps = dutConfig["testPortIps"][src_dut_index][src_asic_index]
        dst_testPortIps = dutConfig["testPortIps"][dst_dut_index][dst_asic_index]

        new_first_octet = 100
        combined_ips_map = combine_ips(src_testPortIps, dst_testPortIps, new_first_octet)

        configRoutePrefix(True)
        yield combined_ips_map
        configRoutePrefix(False)

    @pytest.fixture(scope="class", autouse=False)
    def tc_to_dscp_count(self, get_src_dst_asic_and_duts):
        duthost = get_src_dst_asic_and_duts['src_dut']
        tc_to_dscp_count_map = {}
        config_facts = duthost.asic_instance().config_facts(source="running")["ansible_facts"]
        dscp_to_tc_map = config_facts['DSCP_TO_TC_MAP']['AZURE']
        for dscp, tc in dscp_to_tc_map.items():
            tc_to_dscp_count_map.setdefault(int(tc), 0)
            tc_to_dscp_count_map[int(tc)] += 1
        yield tc_to_dscp_count_map

    def isLonglink(self, dut_host):
        config_facts = dut_host.asics[0].config_facts(source="running")["ansible_facts"]
        buffer_pg = config_facts["BUFFER_PG"]
        for intf, value_of_intf in buffer_pg.items():
            for _, v in value_of_intf.items():
                if "pg_lossless" in v['profile']:
                    profileName = v['profile']
                    logger.info("Lossless Buffer profile is {}".format(profileName))
                    m = re.search("^pg_lossless_[0-9]+_([0-9]+)m_profile", profileName)
                    pytest_assert(m.group(1), "Cannot find cable length")
                    cable_length = int(m.group(1))
                    if cable_length >= 120000:
                        return True
        return False

    @pytest.fixture(scope="function", autouse=False)
    def disable_lldp_transmit_on_src_vm(self, duthosts, get_src_dst_asic_and_duts, tbinfo, nbrhosts, dutConfig,
                                        dutTestParams, request):
        if request.config.getoption("--neighbor_type") == "sonic":
            yield
            return

        src_vm_host = None
        if ('platform_asic' in dutTestParams["basicParams"] and
                dutTestParams["basicParams"]["platform_asic"] in ["broadcom-dnx", "broadcom", "broadcom-legacy-th"]):
            src_dut = get_src_dst_asic_and_duts['src_dut']
            src_mgfacts = src_dut.get_extended_minigraph_facts(tbinfo)
            src_intf = dutConfig['dutInterfaces'][dutConfig['testPorts']['src_port_id']]
            src_vm_neighbor = src_mgfacts['minigraph_neighbors'][src_intf]
            if src_vm_neighbor['name'] not in nbrhosts:
                logger.info("Source peer %s is not a neighbor VM; no VM LLDP change", src_vm_neighbor['name'])
                yield
                return
            src_vm_host = nbrhosts[src_vm_neighbor['name']]['host']
            if isinstance(src_vm_host, EosHost):
                logger.info("Disabling LLDP Transmit for %s's peer on %s" % (src_intf, src_vm_neighbor['name']))
                src_vm_host.disable_lldp_transmit(src_vm_neighbor['port'])

        yield

        if ('platform_asic' in dutTestParams["basicParams"] and
                dutTestParams["basicParams"]["platform_asic"] in ["broadcom-dnx", "broadcom", "broadcom-legacy-th"]):
            if isinstance(src_vm_host, EosHost):
                logger.info("Re-enabling LLDP Transmit for %s's peer on %s" % (src_intf, src_vm_neighbor['name']))
                src_vm_host.enable_lldp_transmit(src_vm_neighbor['port'])

    @pytest.fixture(scope="function", autouse=False)
    def change_lag_lacp_timer(self, duthosts, get_src_dst_asic_and_duts, tbinfo, nbrhosts, dutConfig, dutTestParams,
                              request):
        if request.config.getoption("--neighbor_type") == "sonic":
            yield
            return

        if ('platform_asic' in dutTestParams["basicParams"] and
                dutTestParams["basicParams"]["platform_asic"] in ["broadcom-dnx", "broadcom"]):
            dst_dut = get_src_dst_asic_and_duts['dst_dut']
            dst_mgfacts = dst_dut.get_extended_minigraph_facts(tbinfo)
            dst_interfaces = []
            dst_interfaces.append(dutConfig['dutInterfaces'][dutConfig['testPorts']['dst_port_id']])
            dst_interfaces.append(dutConfig['dutInterfaces'][dutConfig['testPorts']['dst_port_2_id']])
            dst_interfaces.append(dutConfig['dutInterfaces'][dutConfig['testPorts']['dst_port_3_id']])
            lag_names = []
            for port_ch, port_intf in dst_mgfacts['minigraph_portchannels'].items():
                for member in port_intf['members']:
                    if member in dst_interfaces:
                        lag_names.append(port_ch)
                        break
            if len(lag_names) == 0:
                yield
                return
            lag_facts = dst_dut.lag_facts(host=dst_dut.hostname)['ansible_facts']['lag_facts']
            vm_host_neighbor_lag_members = {}
            for lag_name in lag_names:
                po_interfaces = lag_facts['lags'][lag_name]['po_config']['ports']
                vm_neighbors = dst_mgfacts['minigraph_neighbors']
                neighbor_lag_intfs = [vm_neighbors[po_intf]['port'] for po_intf in po_interfaces]
                neigh_intf = next(iter(po_interfaces.keys()))
                peer_device = vm_neighbors[neigh_intf]['name']
                peer_info = nbrhosts[peer_device]
                vm_host = peer_info['host']
                if peer_info['is_multi_vrf_peer']:
                    multi_vrf_data = nbrhosts[peer_device]['multi_vrf_data']
                    orig_port = multi_vrf_data['orig_intf_map'][neighbor_lag_intfs[0]]
                    logger.info("original port: {}".format(orig_port))
                    neighbor_lag_intfs = []
                    neighbor_lag_intfs.append(orig_port)
                vm_host_neighbor_lag_members[vm_host] = []
                num = 600
                for neighbor_lag_member in neighbor_lag_intfs:
                    logger.info(
                        "Changing lacp timer multiplier to 600 for %s in %s" % (neighbor_lag_member, peer_device))
                    if isinstance(vm_host, EosHost):
                        vm_host_neighbor_lag_members[vm_host].append(neighbor_lag_member)
                        vm_host.set_interface_lacp_time_multiplier(neighbor_lag_member, num)

        yield
        if ('platform_asic' in dutTestParams["basicParams"] and
                dutTestParams["basicParams"]["platform_asic"] in ["broadcom-dnx", "broadcom"]):
            for vm_host, neighbor_lag_intfs in vm_host_neighbor_lag_members.items():
                for neighbor_lag_member in neighbor_lag_intfs:
                    logger.info(
                        "Changing lacp timer multiplier to default for %s in %s" % (neighbor_lag_member, vm_host))
                    vm_host.no_lacp_time_multiplier(neighbor_lag_member)

    @pytest.fixture(scope="function", autouse=False)
    def permit_only_test_traffic_on_fanout(
            self, get_src_dst_asic_and_duts, tbinfo,
            nbrhosts, dutConfig, dutQosConfig,
            conn_graph_facts, request):
        """
        Block non-test L2 traffic from reaching DUT ingress ports during QoS
        headroom pool tests to prevent false InDiscard counter increments.

        Configures the fanout switch to suppress noise reaching the DUT:
        - on EOS via an egress MAC ACL whitelist (permit IP/IPv6/ARP, deny
          all other ethertypes incl. LLDP 0x88CC, LACP 0x8809) plus
          ``no lldp transmit/receive`` per interface;
        - on SONiC via stopping the LLDP container only (partial coverage —
          full L2 ACL filtering is tracked in #24236, see
          ``_apply_sonic_filter`` for limitations).

        Steps:
        1. Stop DUT teamd lacpd (prevents LACP timeout detection)
        2. Set EOS neighbor LACP timer multiplier to 600 (prevents EOS-side timeout)
        3. Per-fanout: dispatch by fanout OS to apply the appropriate filter

        Fanout dispatch:
        - EOS fanout: egress MAC ACL + ``no lldp transmit/receive`` per interface
        - SONiC fanout: stop LLDP container only (LLDP-stop-only, partial
          coverage — see ``_apply_sonic_filter`` for limitations and
          tracked issue #24236)

        Note on change_lag_lacp_timer interaction: that fixture only activates
        for broadcom-dnx platforms and operates on dst_port LAGs. This fixture
        operates on src_port LAGs for Broadcom TH (7060CX), so there is no
        overlap on the affected platform.

        Only configured source ports are filtered. Destination ports are never
        filtered because they do not contribute to the checked ingress-drop
        counters. If LACP cannot be paused safely, source LAG members are left
        unfiltered rather than risking a forwarding outage.
        """
        # Skip when neighbors are SONiC: this fixture's LACP-multiplier path is
        # EOS-only, and physical fanout config does not apply to KVM/virtual
        # topologies which are the typical --neighbor_type=sonic scenario.
        if request.config.getoption("--neighbor_type") == "sonic":
            yield
            return

        src_dut = get_src_dst_asic_and_duts['src_dut']
        src_asic = get_src_dst_asic_and_duts['src_asic']
        src_mgfacts = src_dut.get_extended_minigraph_facts(tbinfo)

        # Only source ingress counters are checked for environmental drops.
        # Filtering the destination is unnecessary and can break a
        # single-member destination LAG by suppressing its LACP packets.
        protected_port_ids = set()
        try:
            qos_param = dutQosConfig['param'].get(dutQosConfig['portSpeedCableLength'], {})
            hdrm = qos_param.get('hdrm_pool_size', {}) or {}
            for pid in hdrm.get('src_port_ids', []) or []:
                protected_port_ids.add(int(pid))
        except (KeyError, TypeError, AttributeError, ValueError) as e:
            logger.warning("permit_only_test_traffic_on_fanout: "
                           "failed to read hdrm_pool_size from dutQosConfig: %s", str(e))

        if not protected_port_ids:
            logger.info("permit_only_test_traffic_on_fanout: no source ports to protect")
            yield
            return

        fanouthosts = request.getfixturevalue("fanouthosts")
        src_interfaces = [dutConfig['dutInterfaces'][idx]
                          for idx in sorted(protected_port_ids)
                          if idx in dutConfig.get('dutInterfaces', {})]

        logger.info(
            "permit_only_test_traffic_on_fanout: protecting %d ports: %s",
            len(src_interfaces), src_interfaces)

        # Find LAG names containing any of the protected interfaces
        portchannels = src_mgfacts.get('minigraph_portchannels', {})
        lag_names = []
        for port_ch, port_intf in portchannels.items():
            for member in port_intf.get('members', []):
                if member in src_interfaces:
                    if port_ch not in lag_names:
                        lag_names.append(port_ch)
                        logger.debug("permit_only_test_traffic_on_fanout: "
                                     "%s is member of %s", member, port_ch)
                    break

        # State tracking for teardown
        eos_restore_list = []
        fanout_restore_list = []
        acl_created_fanouts = {}  # fanout_name -> fanout_os (for cleanup dispatch)
        sonic_lldp_stopped = set()  # fanout names where we stopped lldp container
        lacpd_stopped = False
        acl_name = "QOS_TEST_WHITELIST"
        teamd_docker = src_asic.get_docker_name("teamd")

        try:
            # --- Step 1 & 2: LACP-specific (only when ports are in LAG) ---
            if lag_names:
                logger.info(
                    "permit_only_test_traffic_on_fanout: found %d LAGs, "
                    "stopping lacpd and setting timer", len(lag_names))

                # Step 1: Stop DUT teamd lacpd
                result = src_dut.command(
                    "docker exec {} supervisorctl stop lacpd".format(teamd_docker),
                    module_ignore_errors=True)
                if result.get('failed', False) or result.get('rc', 0) != 0:
                    lag_members = {
                        member
                        for lag_name in lag_names
                        for member in portchannels[lag_name].get('members', [])
                    }
                    src_interfaces = [
                        interface for interface in src_interfaces
                        if interface not in lag_members
                    ]
                    logger.warning(
                        "permit_only_test_traffic_on_fanout: failed to stop lacpd "
                        "(rc=%s); leaving LAG source ports unfiltered: %s",
                        result.get('rc', '?'), sorted(lag_members))
                    lag_names = []
                else:
                    lacpd_stopped = True
                # Brief wait for any in-flight LACP PDU to drain
                time.sleep(2)

                # Step 2: Set EOS neighbor LACP timer multiplier to 600
                lag_facts = src_dut.lag_facts(
                    host=src_dut.hostname)['ansible_facts']['lag_facts']
                vm_neighbors = src_mgfacts.get('minigraph_neighbors', {})

                for lag_name in lag_names:
                    if lag_name not in lag_facts.get('lags', {}):
                        continue
                    po_interfaces = lag_facts['lags'][lag_name]['po_config']['ports']
                    for po_intf in po_interfaces:
                        if po_intf not in vm_neighbors:
                            continue
                        peer_device = vm_neighbors[po_intf]['name']
                        neighbor_port = vm_neighbors[po_intf]['port']
                        if peer_device not in nbrhosts:
                            continue
                        vm_host = nbrhosts[peer_device]['host']
                        if isinstance(vm_host, EosHost):
                            logger.info(
                                "permit_only_test_traffic_on_fanout: "
                                "setting LACP multiplier 600 on %s %s",
                                peer_device, neighbor_port)
                            vm_host.set_interface_lacp_time_multiplier(
                                neighbor_port, 600)
                            eos_restore_list.append((vm_host, neighbor_port))
            else:
                logger.info("permit_only_test_traffic_on_fanout: "
                            "no LAGs found, skipping LACP steps")

            # --- Step 3: Per-fanout dispatch (LLDP suppression + ACL) ---
            # EOS path: egress MAC ACL whitelist (permit IP 0x0800 / IPv6 0x86DD /
            # ARP 0x0806; deny all others including LLDP 0x88CC, LACP 0x8809) plus
            # `no lldp transmit/receive` per interface.
            # SONiC path: stop LLDP container + ingress ETHER_TYPE ACL on
            # VM-facing ports (deny LLDP/LACP, permit all else).
            # PFC (0x8808) is DUT-originated and travels DUT→fanout; the EOS
            # egress ACL does not affect it. SONiC ingress ACL is on
            # VM-facing ports (opposite direction), so PFC is unaffected.
            dev_conn = conn_graph_facts.get('device_conn', {})
            # Restrict to only the source DUT's connections to avoid touching
            # fanout ports of unrelated DUTs in multi-DUT topologies.
            src_dut_conn = dev_conn.get(src_dut.hostname, {})

            for dut_port, fanout_rec in src_dut_conn.items():
                if dut_port not in src_interfaces:
                    continue
                fanout_name = str(fanout_rec['peerdevice'])
                fanout_port = str(fanout_rec['peerport'])

                if fanout_name not in fanouthosts:
                    continue

                fanout = fanouthosts[fanout_name]
                fanout_os = fanout.get_fanout_os()

                if fanout_os == 'eos':
                    self._apply_eos_filter(
                        fanout, fanout_name, fanout_port, acl_name,
                        fanout_restore_list, acl_created_fanouts)
                elif fanout_os == 'sonic':
                    self._apply_sonic_filter(
                        fanout, fanout_name, fanout_port, acl_name,
                        fanout_restore_list, acl_created_fanouts,
                        sonic_lldp_stopped, src_dut_conn)
                else:
                    logger.warning(
                        "permit_only_test_traffic_on_fanout: "
                        "fanout OS '%s' not supported, skipping %s",
                        fanout_os, fanout_name)

        except Exception as e:
            # Setup failed partway — run teardown for anything already configured
            logger.error(
                "permit_only_test_traffic_on_fanout: setup failed: %s. "
                "Running partial teardown.", str(e))
            self._teardown_test_traffic_filter(
                src_dut, teamd_docker, lacpd_stopped,
                eos_restore_list, fanout_restore_list,
                acl_created_fanouts, sonic_lldp_stopped, acl_name, fanouthosts)
            raise

        eos_count = sum(1 for e in fanout_restore_list if e[0] == 'eos')
        sonic_count = sum(1 for e in fanout_restore_list if e[0] == 'sonic')
        sonic_acl_count = sum(1 for v in acl_created_fanouts.values()
                              if v == 'sonic')
        logger.info(
            "permit_only_test_traffic_on_fanout: setup complete — "
            "EOS=%d ports (egress MAC ACL), SONiC=%d ports "
            "(LLDP-stop + ingress ACL on %d fanouts), %d LACP timers set",
            eos_count, sonic_count, sonic_acl_count,
            len(eos_restore_list))

        yield

        self._teardown_test_traffic_filter(
            src_dut, teamd_docker, lacpd_stopped,
            eos_restore_list, fanout_restore_list,
            acl_created_fanouts, sonic_lldp_stopped, acl_name, fanouthosts)

    def _apply_eos_filter(self, fanout, fanout_name, fanout_port, acl_name,
                          fanout_restore_list, acl_created_fanouts):
        """Apply LLDP disable + egress MAC ACL on an EOS fanout port."""
        try:
            # Disable LLDP first; record immediately for restore
            fanout.host.eos_config(
                lines=['no lldp transmit', 'no lldp receive'],
                parents=['interface %s' % fanout_port])
            fanout_restore_list.append(
                ('eos', fanout, fanout_name, fanout_port))
        except Exception as e:
            logger.warning(
                "permit_only_test_traffic_on_fanout: "
                "LLDP disable failed on EOS %s %s: %s",
                fanout_name, fanout_port, str(e))
            return

        try:
            # Create MAC ACL once per fanout
            if fanout_name not in acl_created_fanouts:
                fanout.host.eos_config(
                    lines=[
                        'permit any any ip',
                        'permit any any ipv6',
                        'permit any any arp',
                        'deny any any',
                    ],
                    parents=['mac access-list %s' % acl_name])
                acl_created_fanouts[fanout_name] = 'eos'
            # Bind egress MAC ACL (out = fanout→DUT direction)
            fanout.host.eos_config(
                lines=['mac access-group %s out' % acl_name],
                parents=['interface %s' % fanout_port])
            logger.info(
                "permit_only_test_traffic_on_fanout: protected EOS %s %s",
                fanout_name, fanout_port)
        except Exception as e:
            logger.warning(
                "permit_only_test_traffic_on_fanout: "
                "ACL config failed on EOS %s %s: %s",
                fanout_name, fanout_port, str(e))

    def _apply_sonic_filter(self, fanout, fanout_name, fanout_port,
                            acl_name, fanout_restore_list,
                            acl_created_fanouts, sonic_lldp_stopped,
                            src_dut_conn):
        """Apply ingress ETHER_TYPE ACL + LLDP stop on SONiC fanout.

        Extends #24317 (LLDP-stop only) with hardware-level ACL filtering
        on VM-facing ports, bringing SONiC fanout to feature parity with
        the EOS egress MAC ACL path (#24212).

        ACL strategy: blacklist (deny LLDP 0x88CC + LACP 0x8809, permit
        everything else). Whitelist is not possible because Broadcom SAI
        rejects a catch-all DENY rule when ACL_TABLE_TYPE declares
        MATCHES=[ETHER_TYPE] — a rule without ETHER_TYPE is invalid.

        Direction: ingress on VM-facing ports. Egress ACL is unsupported
        on most SONiC ASIC platforms, and ingress on DUT-facing ports
        would block DUT-originated PFC (0x8808).
        """
        # Stop LLDP container once per fanout (covers fanout-self LLDP).
        if fanout_name not in sonic_lldp_stopped:
            try:
                result = fanout.host.command(
                    "docker stop lldp", module_ignore_errors=True)
                if result.get('failed', False) or result.get('rc', 0) != 0:
                    logger.warning(
                        "permit_only_test_traffic_on_fanout: "
                        "docker stop lldp on SONiC %s returned rc=%s, "
                        "output=%s", fanout_name, result.get('rc', '?'),
                        result.get('stdout', result.get('stderr', '')))
                else:
                    logger.info(
                        "permit_only_test_traffic_on_fanout: stopped lldp "
                        "container on SONiC %s", fanout_name)
            except Exception as e:
                logger.warning(
                    "permit_only_test_traffic_on_fanout: "
                    "failed to stop lldp on SONiC %s: %s",
                    fanout_name, str(e))
            # Mark as handled regardless of outcome so we don't retry
            # and so teardown will attempt restart
            sonic_lldp_stopped.add(fanout_name)

        # Create ACL once per fanout (idempotent guard, same as EOS path)
        if fanout_name not in acl_created_fanouts:
            try:
                # Discover VM-facing ports = all fanout ports MINUS
                # DUT-facing ports (from conn_graph_facts)
                all_ports = self._sonic_fanout_list_ports(
                    fanout, fanout_name)
                dut_facing = {str(rec['peerport'])
                              for rec in src_dut_conn.values()
                              if str(rec['peerdevice']) == fanout_name}
                vm_facing = [p for p in all_ports if p not in dut_facing]
                if not vm_facing:
                    logger.warning(
                        "permit_only_test_traffic_on_fanout: "
                        "no VM-facing ports on SONiC %s (all=%d, "
                        "dut_facing=%d); skipping ACL",
                        fanout_name, len(all_ports), len(dut_facing))
                else:
                    self._create_sonic_ethertype_acl(
                        fanout, fanout_name, vm_facing, acl_name)
                    acl_created_fanouts[fanout_name] = 'sonic'
                    logger.info(
                        "permit_only_test_traffic_on_fanout: "
                        "ingress ACL applied to %d VM-facing ports on "
                        "SONiC %s", len(vm_facing), fanout_name)
            except Exception as e:
                logger.warning(
                    "permit_only_test_traffic_on_fanout: "
                    "ACL config failed on SONiC %s: %s",
                    fanout_name, str(e))

        fanout_restore_list.append(
            ('sonic', fanout, fanout_name, fanout_port))

    def _sonic_fanout_list_ports(self, fanout, fanout_name):
        """Return list of port names (e.g. ['Ethernet0', ...]) on a SONiC
        fanout by querying CONFIG_DB PORT table keys."""
        try:
            result = fanout.host.command(
                "sonic-db-cli CONFIG_DB keys 'PORT|*'",
                module_ignore_errors=True)
            stdout = result.get('stdout', '') or ''
            ports = []
            for line in stdout.strip().split('\n'):
                line = line.strip()
                if line.startswith('PORT|'):
                    ports.append(line.split('|', 1)[1])
            return ports
        except Exception as e:
            logger.warning(
                "permit_only_test_traffic_on_fanout: "
                "failed to list ports on SONiC %s: %s",
                fanout_name, str(e))
            return []

    def _create_sonic_ethertype_acl(self, fanout, fanout_name, ports,
                                    acl_name):
        """Push ACL_TABLE_TYPE + ACL_TABLE + ACL_RULEs to a SONiC fanout
        via sonic-cfggen --write-to-db.

        ACL_TABLE_TYPE must include COUNTER in ACTIONS, otherwise
        orchagent's automatic counter attach makes SAI reject all rules.
        """
        table_type = self._SONIC_ACL_TABLE_TYPE
        config = {
            "ACL_TABLE_TYPE": {
                table_type: {
                    "MATCHES": ["ETHER_TYPE"],
                    "ACTIONS": ["PACKET_ACTION", "COUNTER"],
                    "BIND_POINTS": ["PORT"],
                }
            },
            "ACL_TABLE": {
                acl_name: {
                    "type": table_type,
                    "stage": "ingress",
                    "ports@": ",".join(ports),
                    "policy_desc": "QoS test noise filter",
                }
            },
            "ACL_RULE": {
                "{}|DENY_LLDP".format(acl_name): {
                    "ETHER_TYPE": "35020",   # 0x88CC
                    "PACKET_ACTION": "DROP",
                    "PRIORITY": "100",
                },
                "{}|DENY_LACP".format(acl_name): {
                    "ETHER_TYPE": "34825",   # 0x8809
                    "PACKET_ACTION": "DROP",
                    "PRIORITY": "99",
                },
            },
        }
        json_str = json.dumps(config)
        remote_path = "/tmp/{}.json".format(acl_name)
        fanout.host.copy(content=json_str, dest=remote_path)
        result = fanout.host.command(
            "sonic-cfggen -j {} --write-to-db".format(remote_path),
            module_ignore_errors=True)
        if result.get('failed', False) or result.get('rc', 0) != 0:
            # Clean up temp file on failure
            fanout.host.command(
                'rm -f {}'.format(remote_path),
                module_ignore_errors=True)
            raise RuntimeError(
                "sonic-cfggen --write-to-db on {} failed: rc={} stderr={}".format(
                    fanout_name, result.get('rc', '?'),
                    result.get('stderr', '')))

        # Wait for orchagent to process the ACL config.  Poll CONFIG_DB
        # key existence until the table appears, up to ~10s.
        self._wait_sonic_acl_ready(fanout, fanout_name, acl_name,
                                   present=True)

    def _wait_sonic_acl_ready(self, fanout, fanout_name, acl_name,
                              present=True, timeout=10, poll_interval=1):
        """Poll until SONiC ACL table key is present (or absent) in
        CONFIG_DB.  Returns True on convergence, False on timeout
        (no raise).

        Uses ``sonic-db-cli CONFIG_DB exists`` instead of
        ``show acl table | grep`` because the Click-based SONiC CLI
        does not support shell pipe operators.
        """
        # Readiness polling checks CONFIG_DB (not ASIC_DB); a present key
        # here reflects intended config, which is sufficient for this fixture.
        deadline = time.time() + timeout
        check_cmd = (
            "sonic-db-cli CONFIG_DB exists 'ACL_TABLE|{}'".format(acl_name))
        while time.time() < deadline:
            try:
                result = fanout.host.command(
                    check_cmd, module_ignore_errors=True)
                stdout = (result.get('stdout', '') or '').strip()
                # sonic-db-cli exists returns 1 when key exists, 0 otherwise
                key_exists = stdout == '1'
                if key_exists == present:
                    return True
            except Exception as e:
                # Transient errors (e.g. fanout SSH hiccup) are non-fatal here:
                # we retry until timeout, then fall through to the warning
                # below. Log at debug so real issues remain diagnosable.
                logger.debug(
                    "permit_only_test_traffic_on_fanout: ACL readiness check "
                    "for %s on %s failed transiently, will retry: %s",
                    acl_name, fanout_name, e)
            time.sleep(poll_interval)
        logger.warning(
            "permit_only_test_traffic_on_fanout: ACL %s on SONiC %s did "
            "not converge to %s state within %ds; proceeding",
            acl_name, fanout_name,
            "present" if present else "absent", timeout)
        return False

    def _log_sonic_acl_counters(self, fanout, fanout_name, acl_name):
        """Log ACL packet/byte counters on a SONiC fanout.

        Called before teardown so the test report shows whether the
        ACL actually dropped noise traffic (non-zero counters prove
        the DENY rules are programmed into the ASIC and blocking).
        """
        try:
            result = fanout.host.command(
                "aclshow -a", module_ignore_errors=True)
            stdout = (result.get('stdout', '') or '').strip()
            if not stdout:
                logger.warning(
                    "permit_only_test_traffic_on_fanout: aclshow returned "
                    "empty output on SONiC %s", fanout_name)
                return
            # Extract header + lines matching our ACL name
            lines = []
            for line in stdout.split('\n'):
                if line.startswith('RULE') or acl_name in line:
                    lines.append(line)
            if len(lines) <= 1:
                # Only header or no matching lines
                logger.warning(
                    "permit_only_test_traffic_on_fanout: ACL %s has no "
                    "counter entries on SONiC %s — ACL may not have "
                    "been programmed to ASIC", acl_name, fanout_name)
            else:
                logger.info(
                    "permit_only_test_traffic_on_fanout: ACL drop "
                    "counters on SONiC %s:\n%s",
                    fanout_name, '\n'.join(lines))
        except Exception as e:
            logger.warning(
                "permit_only_test_traffic_on_fanout: failed to read ACL "
                "counters on SONiC %s: %s", fanout_name, str(e))

    def _teardown_test_traffic_filter(
            self, src_dut, teamd_docker, lacpd_stopped,
            eos_restore_list, fanout_restore_list,
            acl_created_fanouts, sonic_lldp_stopped, acl_name, fanouthosts):
        """Reverse all changes made by permit_only_test_traffic_on_fanout."""
        # Step 1 reverse: restart DUT lacpd FIRST (before timer restore)
        if lacpd_stopped:
            logger.info("permit_only_test_traffic_on_fanout: "
                        "restarting lacpd in %s", teamd_docker)
            result = src_dut.command(
                "docker exec {} supervisorctl start lacpd".format(teamd_docker),
                module_ignore_errors=True)
            if result.get('failed', False) or result.get('rc', 0) != 0:
                logger.error(
                    "permit_only_test_traffic_on_fanout: lacpd restart "
                    "FAILED — DUT may be left without LACP. Output: %s",
                    result.get('stdout', result.get('stderr', 'unknown')))

        # Step 2 reverse: restore EOS LACP timer
        for vm_host, neighbor_port in eos_restore_list:
            try:
                vm_host.no_lacp_time_multiplier(neighbor_port)
            except Exception as e:
                logger.warning(
                    "permit_only_test_traffic_on_fanout: "
                    "failed to restore LACP timer: %s", str(e))

        # Step 3 reverse: per-port LLDP/ACL teardown (dispatch by fanout_os)
        for entry in fanout_restore_list:
            fanout_os, fanout, fanout_name, fanout_port = entry
            try:
                if fanout_os == 'eos':
                    fanout.host.eos_config(
                        lines=['lldp transmit', 'lldp receive',
                               'no mac access-group %s out' % acl_name],
                        parents=['interface %s' % fanout_port])
                elif fanout_os == 'sonic':
                    # No per-port action: SONiC path only stops LLDP container
                    # (see _apply_sonic_filter); LLDP container restart is
                    # handled below per fanout, not per port.
                    pass
            except Exception as e:
                logger.warning(
                    "permit_only_test_traffic_on_fanout: "
                    "failed to restore %s %s: %s",
                    fanout_name, fanout_port, str(e))

        # Log ACL drop counters on SONiC fanouts before deletion so the
        # test report shows whether the ACL actually blocked noise.
        for fanout_name, fanout_os in acl_created_fanouts.items():
            if fanout_os == 'sonic':
                self._log_sonic_acl_counters(
                    fanouthosts[fanout_name], fanout_name, acl_name)

        # Delete ACL definition once per fanout (dispatch by recorded os)
        for fanout_name, fanout_os in acl_created_fanouts.items():
            try:
                fanout = fanouthosts[fanout_name]
                if fanout_os == 'eos':
                    fanout.host.eos_config(
                        lines=['no mac access-list %s' % acl_name])
                elif fanout_os == 'sonic':
                    # Sequential delete: rules first, then table, then
                    # type. Sequencing helps SONiC orchagent process
                    # state transitions cleanly.
                    table_type = self._SONIC_ACL_TABLE_TYPE
                    for suffix in self._SONIC_ACL_RULE_SUFFIXES:
                        rule_key = "ACL_RULE|{0}|{1}".format(
                            acl_name, suffix)
                        fanout.host.command(
                            'sonic-db-cli CONFIG_DB del "{}"'.format(rule_key),
                            module_ignore_errors=True)
                    fanout.host.command(
                        'sonic-db-cli CONFIG_DB del "ACL_TABLE|{}"'.format(
                            acl_name),
                        module_ignore_errors=True)
                    self._wait_sonic_acl_ready(
                        fanout, fanout_name, acl_name, present=False)
                    fanout.host.command(
                        'sonic-db-cli CONFIG_DB del "ACL_TABLE_TYPE|{}"'.format(
                            table_type),
                        module_ignore_errors=True)
                    # Clean up temp JSON file
                    fanout.host.command(
                        'rm -f /tmp/{}.json'.format(acl_name),
                        module_ignore_errors=True)
            except Exception as e:
                logger.warning(
                    "permit_only_test_traffic_on_fanout: "
                    "failed to delete ACL on %s: %s", fanout_name, str(e))

        # Restart LLDP container on SONiC fanouts where we stopped it
        for fanout_name in sonic_lldp_stopped:
            try:
                fanout = fanouthosts[fanout_name]
                fanout.host.command(
                    "docker start lldp", module_ignore_errors=True)
            except Exception as e:
                logger.warning(
                    "permit_only_test_traffic_on_fanout: "
                    "failed to restart lldp on SONiC %s: %s",
                    fanout_name, str(e))

        logger.info("permit_only_test_traffic_on_fanout: teardown complete")

    def copy_set_cir_script_cisco_8000(self, dut, ports, asic="", speed="10000000"):
        dshell_script = '''
from common import *
from sai_utils import *

def set_port_cir(interface, rate):
    mp = get_mac_port(interface)
    sch = mp.get_scheduler()
    sch.set_credit_cir(rate)
    sch.set_credit_eir_or_pir(rate, False)

def get_sysport_macport(interface):
  sai_lane = port_to_sai_lane_map[interface]
  slice_id, ifg_id, serdes_id = sai_lane_to_slice_ifg_serdes(sai_lane)
  mac_port = d0.get_mac_port(slice_id, ifg_id, serdes_id)
  sys_port = find_system_port(slice_id, ifg_id, serdes_id)
  return sys_port, mac_port


def set_shaper_rate(interface, pir=5_000_000_000, ifpir=5_000_000_000):
    sp, mp = get_sysport_macport(interface)
    spsch = sp.get_scheduler()
    sch = mp.get_scheduler()
    for oq in range(8):
        spsch.set_credit_pir(oq, pir)
    sch.set_credit_cir(ifpir)
    sch.set_credit_eir_or_pir(ifpir, False)

'''

        for intf in ports:
            dshell_script += f'\nset_shaper_rate("{intf}", {speed}, {speed})'

        copy_dshell_script_cisco_8000(dut, asic, dshell_script, script_name="set_scheduler.py")

    def get_port_channel_members(self, dut, port_name):
        """
        Get the members of portchannel on the given port.
        Args:
            dut (AnsibleHost): Device Under Test (DUT)
            port_name (str): Name of the port to check
        Returns:
            list: List of port names that are members of the same portchannel.
        """
        interfaces = [port_name]
        mgfacts = dut.get_extended_minigraph_facts()
        for portchan in mgfacts['minigraph_portchannels']:
            members = mgfacts['minigraph_portchannels'][portchan]['members']
            if port_name in members:
                logger.info("Interface {} is a member of portchannel {}, setting interface list to members {}".format(
                    port_name, portchan, members))
                interfaces = members
                break
        return interfaces

    @pytest.fixture(scope="function", autouse=False)
    def set_cir_change(self, get_src_dst_asic_and_duts, dutConfig):
        dst_port = dutConfig['dutInterfaces'][dutConfig["testPorts"]["dst_port_id"]]
        dst_dut = get_src_dst_asic_and_duts['dst_dut']
        dst_asic = get_src_dst_asic_and_duts['dst_asic']
        dst_index = dst_asic.asic_index

        if dst_dut.facts['asic_type'] != "cisco-8000":
            yield
            return

        interfaces = self.get_port_channel_members(dst_dut, dst_port)

        # Set scheduler to 5 Gbps.
        self.copy_set_cir_script_cisco_8000(
            dut=dst_dut,
            ports=interfaces,
            asic=dst_index,
            speed=5 * 1000 * 1000 * 1000)

        yield
        return

    @pytest.fixture(scope='function')
    def disable_voq_watchdog_function_scope(self, duthosts, get_src_dst_asic_and_duts):
        with disable_voq_watchdog(duthosts, get_src_dst_asic_and_duts) as result:
            yield result

    @pytest.fixture(scope='class')
    def disable_voq_watchdog_class_scope(self, duthosts, get_src_dst_asic_and_duts):
        with disable_voq_watchdog(duthosts, get_src_dst_asic_and_duts) as result:
            yield result

    def oq_watchdog_enabled(self, get_src_dst_asic_and_duts):
        dst_dut = get_src_dst_asic_and_duts['dst_dut']
        if not is_cisco_device(dst_dut):
            return False
        namespace_option = "-n asic0" if dst_dut.facts.get("modular_chassis") else ""
        show_command = "show platform npu global {}".format(namespace_option)
        result = run_dshell_command(dst_dut, show_command)
        pattern = r"gb_watchdog_oq_enabled +: +True"
        match = re.search(pattern, result["stdout"])
        return match

    def copy_set_queue_pir_script_cisco_8000(self, dut, ports, queue, speed, schduler_type, asic=""):
        dshell_script = '''
from common import *
def set_queue_pir(interface, queue, rate):
    sai_lane = port_to_sai_lane_map[interface]
    slice_id, ifg_id, serdes_id = sai_lane_to_slice_ifg_serdes(sai_lane)
    sys_port = find_system_port(slice_id, ifg_id, serdes_id)
    scheduler = sys_port.get_scheduler()
    original_pir = scheduler.get_{}_pir(queue)
    print(original_pir)
    scheduler.set_{}_pir(queue, rate)
'''.format(schduler_type, schduler_type)

        for intf in ports:
            dshell_script += 'set_queue_pir("{}", {}, {})\n'.format(intf, queue, speed)

        copy_dshell_script_cisco_8000(dut, asic, dshell_script, script_name="set_queue_pir.py")

    def block_queue(self, dut, port, queue, queue_type, asic_index=""):
        interfaces = self.get_port_channel_members(dut, port)
        scheduler_type = "credit" if queue_type == "voq" else "transmit"
        self.copy_set_queue_pir_script_cisco_8000(
            dut=dut,
            ports=interfaces,
            queue=queue,
            asic=asic_index,
            speed=0,
            schduler_type=scheduler_type)
        cmd_opt = "-n asic{}".format(asic_index)
        if not dut.sonichost.is_multi_asic:
            cmd_opt = ""
        result = dut.shell("sudo show platform npu script {} -s set_queue_pir.py".format(cmd_opt))
        original_pir = result["stdout_lines"][0]
        return int(original_pir)

    def unblock_queue(self, dut, port, queue, queue_type, speed, asic_index=""):
        interfaces = self.get_port_channel_members(dut, port)
        scheduler_type = "credit" if queue_type == "voq" else "transmit"
        self.copy_set_queue_pir_script_cisco_8000(
            dut=dut,
            ports=interfaces,
            queue=queue,
            asic=asic_index,
            speed=speed,
            schduler_type=scheduler_type)
        cmd_opt = "-n asic{}".format(asic_index)
        if not dut.sonichost.is_multi_asic:
            cmd_opt = ""
        dut.shell("sudo show platform npu script {} -s set_queue_pir.py".format(cmd_opt))

    @pytest.fixture(scope='class', autouse=True)
    def is_supported_per_dir(self, get_src_dst_asic_and_duts, tbinfo):  # noqa F811
        supported_per_dir_platform = ["Mellanox-SN5640-C448O16", "Mellanox-SN5640-C512S2",
                                      "Mellanox-SN5640-C508O1X2", "Mellanox-SN5640-C512X2",
                                      "Mellanox-SN5600-C224O8", "Mellanox-SN5600-C256S1",
                                      "Arista-7060X6-16PE-384C-B-O128S2"]
        is_supported_per_dir = \
            get_src_dst_asic_and_duts["src_asic"].sonichost.facts["hwsku"] in supported_per_dir_platform
        logging.info(f"is_supported_per_dir: {is_supported_per_dir}")
        yield is_supported_per_dir

    @pytest.fixture(scope='class', autouse=True)
    def lossy_queue_traffic_direction(self, is_supported_per_dir):
        if is_supported_per_dir:
            lossy_queue_dir_test_list = [
                'src_uplink_dst_downlink', 'src_downlink_dst_uplink', 'src_downlink_dst_downlink']
            lossy_queue_dir_test = random.choice(lossy_queue_dir_test_list)
            logging.info(f"lossy_queue_dir_test: {lossy_queue_dir_test}")
        else:
            lossy_queue_dir_test = 'not care the traffic direction'
            logging.info(f"Device not support per dir: {lossy_queue_dir_test}")
        yield lossy_queue_dir_test

    @pytest.fixture(scope='module', autouse=True)
    def ip_type(self, tbinfo):
        ip_type = "ipv6" if is_ipv6_only_topology(tbinfo) else "ipv4"
        yield ip_type

    def get_src_and_dst_ports_when_support_per_dir(self, uplinkPortIds, downlinkPortIds, lossy_queue_traffic_direction):
        if 'src_uplink_dst_downlink' == lossy_queue_traffic_direction:
            src_port_ids = uplinkPortIds
            dst_port_ids = downlinkPortIds
        elif 'src_downlink_dst_uplink' == lossy_queue_traffic_direction:
            src_port_ids = downlinkPortIds
            dst_port_ids = uplinkPortIds
        elif 'src_downlink_dst_downlink' == lossy_queue_traffic_direction:
            src_port_ids = downlinkPortIds
            dst_port_ids = downlinkPortIds
            if len(downlinkPortIds) == 1:
                pytest.skip('Not enough ports for downlink_downlink test')
            else:
                dst_port_ids = [downlinkPortIds[0]] * 3
                src_port_ids = [downlinkPortIds[1]]

        srcPorts = src_port_ids

        if len(dst_port_ids) == 1:
            dst_port_ids.append(dst_port_ids[0])
            dst_port_ids.append(dst_port_ids[0])
        elif len(dst_port_ids) == 2:
            dst_port_ids.append(dst_port_ids[0])
        dstPorts = dst_port_ids
        logging.info(f"lossy_queue_dir_test: {lossy_queue_traffic_direction}. srcPorts: {srcPorts}, \
                     dstPorts: {dstPorts}, src_port_ids: {src_port_ids}, dst_port_ids: {dst_port_ids}")
        return srcPorts, dstPorts, src_port_ids, dst_port_ids

    def get_queue_to_dscp_map(self, duthost):
        """
        Get queue to DSCP mapping from DUT host
        """
        config_facts = duthost.asic_instance().config_facts(source="running")["ansible_facts"]
        dscp_to_tc_map = config_facts['DSCP_TO_TC_MAP']['AZURE']
        queue_to_dscp_map = {}
        for dscp, tc in dscp_to_tc_map.items():
            queue_to_dscp_map.setdefault(tc, [])
            queue_to_dscp_map[tc].append(dscp)
        logging.info(f"queue_to_dscp_map: {queue_to_dscp_map}")
        return queue_to_dscp_map

    def get_queue_weights_based_dynamic_th(self, duthost, queue_table_postfix_list):
        """
        Get queue weights based on queue's dynamic th
        e.g.  when queue_table_postfix_list = ['0', '1', '2', '3', '4', '5']
        # for queue 1-3 has the same dynamic th -7,
        # for queue 4 and 0 has the same dynamic th 0
        # for queue 5 has the dynamic th -3
        # so, for queue 1-3, the weight is 1/3, for queue 4 and 0, the weight is 1/2,
        # for queue 5, the weight is 1/1
        # so the weights_list is [1/2, 1/3, 1/3, 1/3, 1/2, 1/1]
        # Based on the weights_list, every dynamic th has the same chance to be tested
        """
        queue_dynamic_th_map = {}
        weights_list = []
        for queue in queue_table_postfix_list:
            key_str = f"BUFFER_PROFILE_TABLE:queue{queue}_downlink_lossy_profile"  # noqa: E231
            dynamic_th_res = duthost.run_redis_cmd(argv=["redis-cli", "-n", 0, "HGET", key_str, "dynamic_th"])
            if dynamic_th_res:
                queue_dynamic_th_map[queue] = dynamic_th_res[0]
        logging.info(f"queue_dynamic_th_map: {queue_dynamic_th_map}")

        dynamic_th_list = list(queue_dynamic_th_map.values())
        if len(queue_table_postfix_list) == len(dynamic_th_list):
            weights_list.extend(
                1/dynamic_th_list.count(queue_dynamic_th_map[queue]) for queue in queue_table_postfix_list)
        else:
            weights_list = [1] * len(queue_table_postfix_list)
        logging.info(f"weights_list: {weights_list}")

        return weights_list

    def is_port_alpha_enabled(self, duthost):
        # only spc4 and above support enable or disable port alpha function
        get_sai_profile_cmd = "sudo docker exec syncd  cat /usr/share/sonic/hwsku/sai.profile"
        sai_profile_content = duthost.shell(get_sai_profile_cmd)['stdout']
        logging.info(f"sai_profile_content: {sai_profile_content}")
        return "SAI_KEY_DISABLE_PORT_ALPHA=1" not in sai_profile_content

    def copy_clear_pg_wm_script_cisco_8000(self, dut, ports, asic=""):
        dshell_script = '''
from common import *
from sai_utils import *
def clear_pg_watermark(interface):
  port_oid = get_port_oid(interface)
  port_api = sai_api_query(SAI_API_PORT)
  num_ipgs_attr = sai_attribute_t(SAI_PORT_ATTR_NUMBER_OF_INGRESS_PRIORITY_GROUPS, 0)
  port_api.get_port_attribute(port_oid, 1, num_ipgs_attr)
  ipg_list = sai_object_list_t([0] * num_ipgs_attr.value.u32)
  attr = sai_attribute_t(SAI_PORT_ATTR_INGRESS_PRIORITY_GROUP_LIST, ipg_list)
  port_api.get_port_attribute(port_oid, 1, attr)
  ipg_pylist  = ipg_list.to_pylist()
  ipg_attr_ids = ingressPriorityGroupStatVec(1)
  ipg_attr_ids[0] = SAI_INGRESS_PRIORITY_GROUP_STAT_SHARED_WATERMARK_BYTES
  for ipg_oid in ipg_pylist:
    getIngressPriorityGroupCountersExt(ipg_oid, ipg_attr_ids, SAI_STATS_MODE_READ_AND_CLEAR)
'''

        for intf in ports:
            dshell_script += f'\nclear_pg_watermark("{intf}")'

        copy_dshell_script_cisco_8000(dut, asic, dshell_script, script_name="clear_pg_wm.py")

    @pytest.fixture(scope="function", autouse=False)
    def clear_pg_wm(self, get_src_dst_asic_and_duts, dutConfig):
        src_port = dutConfig['dutInterfaces'][dutConfig["testPorts"]["src_port_id"]]
        src_dut = get_src_dst_asic_and_duts['src_dut']
        src_asic = get_src_dst_asic_and_duts['src_asic']
        src_index = src_asic.asic_index

        if src_dut.facts['asic_type'] != "cisco-8000" or dutConfig["dutAsic"] not in ["gr2", "gr2x"]:
            yield
            return

        interfaces = self.get_port_channel_members(src_dut, src_port)

        self.copy_clear_pg_wm_script_cisco_8000(
            dut=src_dut,
            ports=interfaces,
            asic=src_index)

        src_dut.shell('sudo show platform npu script -s clear_pg_wm.py')

        yield
        return

    @pytest.fixture(scope='class', autouse=True)
    def ecnLosslessProfile(
            self, request, duthosts, get_src_dst_asic_and_duts, dutConfig, tbinfo, lower_tor_host  # noqa F811
    ):
        """
                   Retreives ecn lossless profile

                   Args:
                       request (Fixture): pytest request object
                       duthost (AnsibleHost): Device Under Test (DUT)
                       dutConfig (Fixture, dict): Map of DUT config containing dut interfaces,
                       test port IDs, test port IPs,
                       and test ports

                   Returns:
                       ecnLosslessProfile (dict): Map of ecn marking for lossless queue
               """

        dut_asic = get_src_dst_asic_and_duts['dst_asic']
        dstport = dutConfig["dutInterfaces"][dutConfig["testPorts"]["dst_port_id"]]

        yield self.__getEcnWredParam(
            dut_asic,
            "QUEUE",
            dstport
        )

    @pytest.fixture(scope='class', autouse=True)
    def enableECN(self, duthosts, get_src_dst_asic_and_duts):
        """
        By default WRED_ECN_QUEUE and WRED_ECN_PORT are disabled for polling.
        Enable flexcounter groups WRED_ECN_QUEUE and WRED_ECN_PORT using counterpoll CLI
        """
        if get_src_dst_asic_and_duts['all_duts'][0].facts["asic_type"] == 'cisco-8000':
            yield
            return
        counterpoll_configs = []
        for duthost in get_src_dst_asic_and_duts['all_duts']:
            for dut_asic in duthost.asics:
                for group in ('WRED_ECN_QUEUE', 'WRED_ECN_PORT'):
                    key = 'FLEX_COUNTER_TABLE|{}'.format(group)
                    fields = dut_asic.run_redis_cmd(argv=['redis-cli', '-n', '4', 'hgetall', key])
                    counterpoll_configs.append((dut_asic, key, fields))

        try:
            for duthost in get_src_dst_asic_and_duts['all_duts']:
                for dut_asic in duthost.asics:
                    try:
                        ConterpollHelper.enable_counterpoll(dut_asic, ['wredqueue', 'wredport'])
                    except Exception as e:  # VS/KVM counterpoll may not support -n namespace
                        logging.error(f"Failed to enable counterpoll for {dut_asic.hostname} with error: {e}")
                duthost.command("sudo config save -y")

            yield
        finally:
            for duthost in get_src_dst_asic_and_duts['all_duts']:
                for dut_asic in duthost.asics:
                    try:
                        ConterpollHelper.disable_counterpoll(dut_asic, ['wredqueue', 'wredport'])
                    except Exception as e:  # VS/KVM counterpoll may not support -n namespace
                        logging.error(f"Failed to disable counterpoll for {dut_asic.hostname} with error: {e}")
            for dut_asic, key, fields in counterpoll_configs:
                dut_asic.run_redis_cmd(argv=['redis-cli', '-n', '4', 'del', key])
                if fields:
                    dut_asic.run_redis_cmd(argv=['redis-cli', '-n', '4', 'hset', key] + fields)
            for duthost in get_src_dst_asic_and_duts['all_duts']:
                duthost.command("sudo config save -y")
