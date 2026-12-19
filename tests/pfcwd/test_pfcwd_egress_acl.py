import logging
import pytest

from tests.common import config_reload
from tests.common.fixtures.conn_graph_facts import enum_fanout_graph_facts      # noqa: F401
from tests.common.helpers.assertions import pytest_assert, pytest_require
from tests.common.helpers.pfcwd_helper import manage_lag_config        # noqa: F401
from tests.common.helpers.pfcwd_helper import has_neighbor_device, start_wd_on_ports, send_background_traffic, \
    verify_pfc_storm_in_expected_state, is_pfcwd_hw_recovery_enabled, is_acl_table_active, get_process_cores, \
    get_acl_bind_port, _pfcwd_state_db_host
from tests.common.dualtor.mux_simulator_control import toggle_all_simulator_ports_to_enum_rand_one_per_hwsku_frontend_host_m  # noqa: F401, E501
from tests.common.helpers.sonic_db import redis_hget
from tests.common.utilities import wait_until
from tests.pfcwd.test_pfcwd_function import SetupPfcwdFunc, PfcCmd

pytestmark = [
    pytest.mark.disable_loganalyzer,
    pytest.mark.topology('any')
]

logger = logging.getLogger(__name__)


@pytest.fixture(scope="module", autouse=True)
def fresh_pfcwd_acl_state(duthosts, enum_rand_one_per_hwsku_frontend_hostname, ip_version,
                          pfcwd_recovery_mode):
    """
    orchagent caches the shared PFCWD egress ACL table across handlers and 'pfcwd stop', so a
    storm from an earlier module, ip_version or recovery phase would be reused instead of
    re-created against full banks. Autouse makes this reload run before
    setup_pfc_test/manage_lag_config; the staged recovery mode survives the reload.
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    pytest_require(not is_pfcwd_hw_recovery_enabled(duthost),
                   "PFCWD hardware recovery creates no egress ACL table - nothing to exercise")
    config_reload(duthost, safe_reload=True, check_intf_up_ports=True, wait_for_bgp=True)


class TestPfcwdEgressAcl(SetupPfcwdFunc):

    def test_pfcwd_config_fail_with_egress_acl(
            self,
            request,
            setup_pfc_test,
            manage_lag_config,  # noqa: F811
            setup_dut_test_params,
            enum_fanout_graph_facts,  # noqa: F811
            ptfhost,
            duthosts,
            enum_rand_one_per_hwsku_frontend_hostname,
            fanouthosts,
            setup_standby_ports_on_non_enum_rand_one_per_hwsku_frontend_host_m_unconditionally,  # noqa: F811
            toggle_all_simulator_ports_to_enum_rand_one_per_hwsku_frontend_host_m,  # noqa: F811
            set_pfc_time_cisco_8000  # noqa: F811
            ):
        """
        Fill the egress ACL banks, then storm a queue so PFCWD tries to create its egress
        ACL table against full banks. orchagent must log the failure and stay up, not abort
        swss. Software recovery only; on hardware/DLR recovery no ACL table is
        created (no-op skip).
        """
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        setup_info = setup_pfc_test
        setup_dut_info = setup_dut_test_params
        ip_version = setup_info["ip_version"]
        self.fanout_info = enum_fanout_graph_facts
        self.ptf = ptfhost
        self.dut = duthost
        self.fanout = fanouthosts
        self.timers = setup_info['pfc_timers']
        self.ports = setup_info['selected_test_ports']
        self.test_ports_info = setup_info['test_ports']
        if self.dut.topo_type == 't2':
            key, value = list(self.ports.items())[0]
            self.ports = {key: value}
        self.neighbors = setup_info['neighbors']
        self.peer_dev_list = dict()
        self.storm_hndle = None
        self.is_dualtor = setup_dut_info['basicParams']['is_dualtor']
        # Real PFC storm - the fake DEBUG_STORM cannot exercise the egress-ACL contention.
        self.fake_storm = False

        # Crash detection relies on a new /var/core file; if cores aren't piped to a handler we
        # can't detect a crash, so skip rather than risk a false pass.
        pytest_require(duthost.shell("cat /proc/sys/kernel/core_pattern",
                                     module_ignore_errors=True)["stdout"].strip().startswith("|"),
                       "core dumps not piped/enabled - cannot reliably detect an orchagent crash")
        pytest_require(has_neighbor_device(setup_pfc_test),
                       "No neighbors detected ('rx_port' is None) - required for PFC storm setup")
        pytest_require(self.ports, "No pfcwd test ports selected")

        port = list(self.ports)[0]
        # The storm targets the physical port; the fill tables bind to its LAG if any
        # (a LAG member port is not a valid ACL bind point).
        # On multi-ASIC the ACL tables, their STATE_DB status and the PFCWD status live in the
        # port's ASIC namespace.
        asic = duthost.get_port_asic_instance(port)
        acl_bind_port = get_acl_bind_port(asic, port)
        # init builds the real-storm (PFCStorm) handle.
        self.setup_test_params(port, setup_info['vlan'], init=(not self.fake_storm), ip_version=ip_version)
        queue = self.pfc_wd['queue_index']
        fill_tables = []
        # Drop fill tables a hard-killed earlier run left behind, so a dirty DUT doesn't
        # fail the first create and masquerade as an unsupported platform.
        stale = duthost.shell("{} CONFIG_DB keys 'ACL_TABLE|PFCWD_ACL_FILL_*'".format(asic.sonic_db_cli),
                              module_ignore_errors=True)["stdout_lines"]
        for key in stale:
            duthost.shell("config acl remove table {} {}".format(key.split("|", 1)[1], asic.cli_ns_option),
                          module_ignore_errors=True)
        try:
            # Add egress L3 ACL tables until one fails to go Active (banks full) - that per-table
            # STATE_DB failure is the exhaustion signal. fill_safety_cap only prevents a hung test
            # on a platform with no egress-ACL/PFCWD contention (skip if hit); it is not a per-chip
            # table count.
            exhausted = False
            fill_safety_cap = 256
            for idx in range(fill_safety_cap):
                table = "PFCWD_ACL_FILL_{}".format(idx)
                res = duthost.shell("config acl add table {} L3 -s egress -p {} {}".format(
                                        table, acl_bind_port, asic.cli_ns_option),
                                    module_ignore_errors=True)
                pytest_require(res["rc"] == 0,
                               "egress ACL table create not supported here ({}): {}".format(
                                   duthost.facts.get("asic_type"), (res["stderr"] or res["stdout"]).strip()))
                fill_tables.append(table)
                if not wait_until(45, 5, 0, is_acl_table_active, asic, table):
                    exhausted = True
                    logger.info("Egress ACL banks exhausted after %d L3 ACL table(s)", idx + 1)
                    break
            pytest_require(exhausted,
                           "Egress ACL banks not exhausted after {} L3 ACL tables on {} - "
                           "no PFCWD/egress-ACL bank contention on this platform".format(
                               fill_safety_cap, duthost.facts.get("hwsku")))

            # Storm inline, not run_test()/storm_detect_path(): those verify_wd_func() the drop
            # action, which this test intentionally fails (egress-ACL create fails, ingress rolls back).
            restore_time = self.timers['pfc_wd_restore_time_large']
            detect_time = self.timers['pfc_wd_detect_time']
            queues = [self.pfc_wd['queue_index']]
            selected_test_ports = [self.pfc_wd['rx_port'][0]]
            test_ports_info = {self.pfc_wd['rx_port'][0]: self.pfc_wd}
            cores_before = get_process_cores(duthost, "orchagent")
            with send_background_traffic(duthost, self.ptf, queues, selected_test_ports, test_ports_info):
                start_wd_on_ports(duthost, port, restore_time, detect_time, "drop")
                if not self.pfc_wd['fake_storm']:
                    self.storm_hndle.start_storm()
                else:
                    PfcCmd.set_storm_status(duthost, self.queue_oid, "enabled")
                # Give pfcwd time to detect the storm and attempt the ACL create.
                storm_armed = wait_until(60, 5, 0, verify_pfc_storm_in_expected_state,
                                         duthost, port, queue, "storm")
                if not storm_armed:
                    logger.warning("%s:%s never reached 'storm' - storm setup problem, not bank contention",
                                   port, queue)

            # The failed create must not abort orchagent (a crash leaves a core).
            new_cores = get_process_cores(duthost, "orchagent") - cores_before
            pytest_assert(not new_cores,
                          "orchagent crashed during the PFCWD egress-ACL storm; "
                          "new core(s): {}".format(sorted(new_cores)))

            # PFC_WD_SW_STATE_TABLE=='failed' proves the egress-ACL create failed AND the ingress
            # rule rolled back (handler isValid()==false); anything else => not exercised, skip.
            def get_sw_status():
                return redis_hget(_pfcwd_state_db_host(duthost, port), 'STATE_DB',
                                  'PFC_WD_SW_STATE_TABLE|{}:{}'.format(port, queue), 'status')

            # The 'failed' publish can lag the storm detection.
            wait_until(30, 2, 0, lambda: get_sw_status() == "failed")
            sw_status = get_sw_status()
            pytest_require(sw_status == "failed",
                           "PFCWD egress-ACL create did not fail (status='{}', storm armed: {}) - no "
                           "egress-ACL/PFCWD bank contention or HW/DLR recovery on this platform".format(
                               sw_status or "<absent>", storm_armed))
        finally:
            if self.storm_hndle:
                self.storm_hndle.stop_storm()
            else:
                PfcCmd.set_storm_status(duthost, self.queue_oid, "disabled")
            for table in fill_tables:
                duthost.shell("config acl remove table {} {}".format(table, asic.cli_ns_option),
                              module_ignore_errors=True)
            duthost.command("pfcwd stop")
