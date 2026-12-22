import pytest

import json
import time
import logging

from tests.common.fixtures.ptfhost_utils import copy_acstests_directory     # noqa: F401
from tests.common.fixtures.ptfhost_utils import copy_ptftests_directory     # noqa: F401
from tests.common.helpers.multi_thread_utils import SafeThreadPoolExecutor
from tests.ptf_runner import ptf_runner
from tests.common.fixtures.conn_graph_facts import conn_graph_facts         # noqa: F401
from tests.common.utilities import wait_until
from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.assertions import pytest_require
from tests.common.helpers.dut_ports import decode_dut_port_name
from tests.common.helpers.dut_ports import get_duthost_with_name
from tests.common.config_reload import config_reload
from tests.common.helpers.constants import DEFAULT_ASIC_ID

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology('any'),
]

def config_and_delete_multip_process(host, config_mode):
    if config_mode == True:
        host.shell('sonic-db-cli CONFIG_DB hset "TEAMD|GLOBAL" "mode" "multi-process"', module_ignore_errors=True)
    else :
        host.shell('sonic-db-cli CONFIG_DB hdel "TEAMD|GLOBAL" "mode"', module_ignore_errors=True)
    try:
        host.restart_service("swss")
    except TypeError:
        host.shell("sudo systemctl restart swss", module_ignore_errors=True)
    logger.info("Waiting 120 seconds for config reload to take effect...")
    wait_until(60, 5, 0, host.critical_services_fully_started)
    wait_until(60, 5, 0, host.critical_processes_running, "teamd")
    time.sleep(10)


@pytest.fixture(scope="module")
def common_setup_teardown(copy_acstests_directory, copy_ptftests_directory, ptfhost, duthosts):  # noqa: F811
    logger.info("########### Setup for lag testing ###########")

    yield ptfhost

    # NOTE: As test_lag always causes the route_check to fail and route_check
    # takes more than 3 cycles(15mins) to alert, the testcase in the nightly after
    # the test_lag will suffer from the monit alert, so let's config reload the
    # device here to reduce any potential impact.

    with SafeThreadPoolExecutor(max_workers=8) as executor:
        for duthost in duthosts:
            executor.submit(config_reload, duthost, config_source="running_golden_config", safe_reload=True)


def is_vtestbed(duthost):
    return duthost.facts['asic_type'].lower() in ["vs", "vpp"]


class LagTest:
    def __init__(self, duthost, tbinfo, ptfhost, nbrhosts, fanouthosts, conn_graph_facts):      # noqa: F811
        self.duthost = duthost
        self.tbinfo = tbinfo
        self.ptfhost = ptfhost
        self.nbrhosts = nbrhosts
        self.fanouthosts = fanouthosts
        self.mg_facts = duthost.get_extended_minigraph_facts(tbinfo)
        self.conn_graph_facts = conn_graph_facts
        self.vm_neighbors = self.mg_facts['minigraph_neighbors']
        if is_vtestbed(duthost):
            self.fanout_neighbors = None
        else:
            self.fanout_neighbors = self.conn_graph_facts['device_conn'][duthost.hostname]\
                if 'device_conn' in self.conn_graph_facts else {}

    def __get_lag_facts(self):
        return self.duthost.lag_facts(host=self.duthost.hostname)['ansible_facts']['lag_facts']

    def __get_lag_intf_info(self, lag_facts, lag_name):
        # Figure out interface informations
        po_interfaces = lag_facts['lags'][lag_name]['po_config']['ports']
        # In Python2, dict.keys() returns list object, but in Python3 returns an iterable but not indexable object.
        # So that convert to list explicitly.
        intf = list(lag_facts['lags'][lag_name]['po_config']['ports'].keys())[0]
        return intf, po_interfaces

    def __get_lag_intf_namespace_id(self, lag_facts, lag_name):
        return (lag_facts['lags'][lag_name]['po_namespace_id'])

    def __check_flap(self, lag_facts, lag_name):
        po_intf_num = len(lag_facts['lags'][lag_name]['po_config']['ports'])
        po_min_links = lag_facts['lags'][lag_name]['po_config']['runner']['min_ports']
        return ((po_intf_num - 1) * 100 / po_min_links) < 75

    def __check_shell_output(self, host, command):
        out = host.shell(command)
        return out['stdout'] == 'True'

    def __check_intf_state(self, vm_host, intf, expect):
        return vm_host.check_intf_link_state(vm_host, intf) == expect

    def __resolve_vm_neighbor_intf(self, peer_device, neighbor_intf):
        """Map minigraph neighbor port to the interface name on converged cEOS."""
        peer_info = self.nbrhosts.get(peer_device) or {}
        if peer_info.get('is_multi_vrf_peer') and peer_info.get('multi_vrf_data'):
            return peer_info['multi_vrf_data']['orig_intf_map'][neighbor_intf]

        props = self.tbinfo.get('topo', {}).get('properties', {})
        convergence_data = props.get('convergence_data', {})
        if props.get('topo_is_multi_vrf') and convergence_data.get('convergence_mapping'):
            for primary, logical_names in convergence_data['convergence_mapping'].items():
                if peer_device in logical_names:
                    intf_mapping = convergence_data['converged_peers'][primary]['intf_mapping']
                    return intf_mapping[peer_device]['orig_intf_map'][neighbor_intf]

        return neighbor_intf

    def __get_vm_peer_for_dut_intf(self, dut_intf):
        """Return (vm_host, neighbor_intf_on_ceos, logical_peer_name) for a DUT interface."""
        peer_device = self.vm_neighbors[dut_intf]['name']
        neighbor_intf = self.vm_neighbors[dut_intf]['port']
        vm_host = self.nbrhosts[peer_device]['host']
        neighbor_intf = self.__resolve_vm_neighbor_intf(peer_device, neighbor_intf)
        return vm_host, neighbor_intf, peer_device

    def __verify_lag_lacp_timing(self, lacp_timer, exp_iface, tolerance=0.1):
        if exp_iface is None:
            return

        # Check LACP timing
        params = {
            'exp_iface': exp_iface,
            'timeout': 35,
            'packet_timing': lacp_timer,
            'ether_type': 0x8809,
            'interval_count': 3,
            'kvm_support': True,
            'tolerance': tolerance
        }
        ptf_runner(self.ptfhost, 'acstests', "lag_test.LacpTimingTest",
                   '/root/ptftests', params=params, is_python3=True)

    def __check_portchannel_up(self, lag_name):
        lag_facts = self.__get_lag_facts()
        return lag_facts['lags'].get(lag_name, {}).get('po_intf_stat') == 'Up'

    def run_single_lag_lacp_rate_dut_test(self, lag_name, lag_facts):
        logger.info("Start checking DUT-side lacp fast rate config for: %s" % lag_name)

        intf, po_interfaces = self.__get_lag_intf_info(lag_facts, lag_name)
        peer_device = self.vm_neighbors[intf]['name']
        namespace_id = self.__get_lag_intf_namespace_id(lag_facts, lag_name)
        raw_namespace_id = namespace_id  # preserve numeric id for teamdctl
        if namespace_id is not None and str(namespace_id).isdigit():
            namespace_id = 'asic{}'.format(namespace_id)
        ns_opt = '-n {}'.format(namespace_id) if namespace_id else ''
        teamd_ns_opt = ('-n ' + str(raw_namespace_id)) if str(raw_namespace_id).isdigit() else ''

        # Collect PTF interfaces and neighbor LAG interfaces for this LAG
        iface_behind_lag_member = []
        for neighbor_intf in list(self.vm_neighbors.keys()):
            if peer_device == self.vm_neighbors[neighbor_intf]['name']:
                iface_behind_lag_member.append(self.mg_facts['minigraph_ptf_indices'][neighbor_intf])

        neighbor_lag_intfs = [
            self.__resolve_vm_neighbor_intf(peer_device, self.vm_neighbors[po_intf]['port'])
            for po_intf in po_interfaces
        ]
        vm_host = self.nbrhosts[peer_device]['host']

        # Snapshot the PortChannel attributes this test mutates (min_links, fallback,
        # fast_rate) and the member IPs (pc_ips, below), so they can be restored in
        # the finally block. This does not capture every possible PortChannel
        # attribute (e.g. MTU, description) -- only what this test itself changes.
        runner_cfg = lag_facts['lags'][lag_name]['po_config']['runner']
        min_links = runner_cfg.get('min_ports', 1)
        fallback = runner_cfg.get('fallback', False)
        original_fast_rate = runner_cfg.get('fast_rate', False)
        # Use the interface's actual host address (addr/prefixlen), not the network
        # address (subnet). For IPv6 /126 links these differ (subnet is the network
        # address, e.g. fc00::18/126, while addr is the DUT's real host IP, e.g.
        # fc00::19); re-adding the subnet value creates a duplicate/overlapping
        # address alongside the pre-existing one and stalls LAG reconvergence.
        pc_ips = ['{}/{}'.format(n['addr'], n['prefixlen'])
                  for n in self.mg_facts['minigraph_portchannel_interfaces']
                  if n['attachto'] == lag_name]

        portchannel_mutated = False
        neighbor_rate_mutated = False
        try:
            # Remove members before deleting PortChannel
            for po_intf in list(po_interfaces.keys()):
                self.duthost.shell("sudo config portchannel {} member del {} {}"
                                   .format(ns_opt, lag_name, po_intf))
            self.duthost.shell("sudo config portchannel {} del {}".format(ns_opt, lag_name))
            portchannel_mutated = True

            # Recreate with --fast-rate=true, preserving min-links and fallback
            self.duthost.shell(
                "sudo config portchannel {} add {} --fast-rate=true --min-links={} {}"
                .format(ns_opt, lag_name, min_links, '--fallback=true' if fallback else ''))
            for po_intf in list(po_interfaces.keys()):
                self.duthost.shell("sudo config portchannel {} member add {} {}"
                                   .format(ns_opt, lag_name, po_intf))
            for ip in pc_ips:
                self.duthost.shell("sudo config interface {} ip add {} {}".format(ns_opt, lag_name, ip))

            # Wait for LAG to re-establish before verifying timing. Physical DUTs can take
            # longer than KVM to reconverge after delete/recreate + member re-add, so use
            # the same 60s window as the neighbor-side reconvergence wait below.
            pytest_assert(wait_until(60, 1, 3, self.__check_portchannel_up, lag_name),
                          "PortChannel {} did not come up after fast-rate reconfiguration".format(lag_name))

            # Verify DUT-side fast_rate is actually applied before invoking neighbor
            teamdctl_out = self.duthost.shell(
                'sudo teamdctl {} {} state dump'.format(teamd_ns_opt, lag_name))['stdout']
            teamd_state = json.loads(teamdctl_out)
            pytest_assert(
                teamd_state.get('runner', {}).get('fast_rate') is True,
                "DUT fast_rate not applied to {} — teamd runner.fast_rate={}".format(
                    lag_name, teamd_state.get('runner', {}).get('fast_rate')))

            # Also set neighbor to fast mode so both sides operate at 1s intervals.
            # DUT already advertises Short_Timeout=1 via LACP PDUs; this confirms
            # end-to-end fast-rate session at 1s.
            for neighbor_lag_intf in neighbor_lag_intfs:
                logger.info("Changing lacp rate to fast for %s in %s" % (neighbor_lag_intf, peer_device))
                vm_host.set_interface_lacp_rate_mode(neighbor_lag_intf, 'fast')
            neighbor_rate_mutated = True

            # Setting neighbor to fast mode causes a brief LACP renegotiation on physical DUTs,
            # during which the PortChannel may go down for up to ~30 seconds before reconverging.
            # Wait up to 60s to allow LACP state machine to complete reconvergence.
            pytest_assert(wait_until(60, 1, 3, self.__check_portchannel_up, lag_name),
                          "PortChannel {} did not recover after setting neighbor to fast rate".format(lag_name))

            # Verify LACP PDUs at 1-second intervals (0.5s tolerance for post-reconvergence transient)
            for iface_behind_lag in iface_behind_lag_member:
                self.__verify_lag_lacp_timing(1, iface_behind_lag, tolerance=0.5)

        finally:
            # Restore neighbor rate first, then DUT portchannel config
            if neighbor_rate_mutated:
                for neighbor_lag_intf in neighbor_lag_intfs:
                    logger.info("Changing lacp rate to normal for %s in %s" % (neighbor_lag_intf, peer_device))
                    vm_host.set_interface_lacp_rate_mode(neighbor_lag_intf, 'normal')
            if portchannel_mutated:
                for po_intf in list(po_interfaces.keys()):
                    self.duthost.shell("sudo config portchannel {} member del {} {}"
                                       .format(ns_opt, lag_name, po_intf),
                                       module_ignore_errors=True)
                self.duthost.shell("sudo config portchannel {} del {}"
                                   .format(ns_opt, lag_name), module_ignore_errors=True)
                # module_ignore_errors=True on every re-add step so a single transient
                # failure doesn't abort the finally block and leave later re-adds (and
                # thus the PortChannel) partially restored for downstream tests.
                self.duthost.shell(
                    "sudo config portchannel {} add {} --min-links={} {} {}"
                    .format(ns_opt, lag_name, min_links,
                            '--fallback=true' if fallback else '',
                            '--fast-rate=true' if original_fast_rate else ''),
                    module_ignore_errors=True)
                for po_intf in list(po_interfaces.keys()):
                    self.duthost.shell("sudo config portchannel {} member add {} {}"
                                       .format(ns_opt, lag_name, po_intf),
                                       module_ignore_errors=True)
                for ip in pc_ips:
                    self.duthost.shell("sudo config interface {} ip add {} {}".format(ns_opt, lag_name, ip),
                                       module_ignore_errors=True)
                # Explicit post-condition check: confirm the PortChannel actually came
                # back up after restoration instead of assuming the re-add steps worked.
                if not wait_until(30, 1, 3, self.__check_portchannel_up, lag_name):
                    logger.error("PortChannel %s did not come back up after restore", lag_name)

    def __verify_lag_minlink(self, host, lag_name, lag_facts,
                             neighbor_intf, deselect_time, wait_timeout=30):
        delay = 5

        try:
            host.shutdown(neighbor_intf)

            # Let PortChannel react to neighbor interface shutdown
            time.sleep(deselect_time)
            intf, po_interfaces = self.__get_lag_intf_info(lag_facts, lag_name)
            po_flap = self.__check_flap(lag_facts, lag_name)
            namespace_id = self.__get_lag_intf_namespace_id(lag_facts, lag_name)
            namespace_prefix = '-n ' + str(namespace_id) if namespace_id else ''

            # Verify PortChannel interfaces are up correctly
            for po_intf in list(po_interfaces.keys()):
                if po_intf != intf:
                    command = ('bash -c "teamdctl %s %s state dump" | python -c "import sys, json; '
                               'print(json.load(sys.stdin)[\'ports\'][\'%s\'][\'runner\'][\'selected\'])"'
                               % (namespace_prefix, lag_name, po_intf))
                    wait_until(wait_timeout, delay, 0, self.__check_shell_output, self.duthost, command)

            # Refresh lag facts
            lag_facts = self.__get_lag_facts()

            # Verify lag member is marked deselected for the shutdown port
            # and all other lag member interfaces are marked selected
            for po_intf in list(po_interfaces.keys()):
                pytest_assert((po_intf != intf) ==
                              (lag_facts['lags'][lag_name]['po_stats']['ports'][po_intf]['runner']['selected']),
                              "Unexpected port channel {} member {} selected state: {}"
                              .format(lag_name, po_intf, (po_intf != intf)))

            # Verify PortChannel's interface are marked down/up correctly if it should down/up
            exp_state = 'Down' if po_flap else 'Up'
            found_state = lag_facts['lags'][lag_name]['po_intf_stat']
            pytest_assert(found_state == exp_state, "Expected lag {} state {} found {}."
                          .format(lag_name, exp_state, found_state))
        finally:
            # Bring back port in case test error and left testbed in unknow stage
            # Bring up neighbor interface
            host.no_shutdown(neighbor_intf)

            # Verify PortChannel interfaces are up correctly
            for po_intf in list(po_interfaces.keys()):
                if po_intf != intf:
                    command = ('bash -c "teamdctl %s %s state dump" | python -c "import sys, json; '
                               'print(json.load(sys.stdin)[\'ports\'][\'%s\'][\'link\'][\'up\'])"'
                               % (namespace_prefix, lag_name, po_intf))
                    wait_until(wait_timeout, delay, 0, self.__check_shell_output, self.duthost, command)

    def run_single_lag_lacp_rate_test(self, lag_name, lag_facts):
        logger.info("Start checking single lag lacp rate for: %s" % lag_name)

        intf, po_interfaces = self.__get_lag_intf_info(lag_facts, lag_name)
        peer_device = self.vm_neighbors[intf]['name']

        # Prepare for the remote VM interfaces that using PTF docker to check if the LACP DU packet rate is correct
        iface_behind_lag_member = []
        for neighbor_intf in list(self.vm_neighbors.keys()):
            if peer_device == self.vm_neighbors[neighbor_intf]['name']:
                iface_behind_lag_member.append(self.mg_facts['minigraph_ptf_indices'][neighbor_intf])

        neighbor_lag_intfs = []
        for po_intf in po_interfaces:
            port = self.vm_neighbors[po_intf]['port']
            neighbor_lag_intfs.append(self.__resolve_vm_neighbor_intf(peer_device, port))

        # Get the vm host(veos) by its host name
        vm_host = self.nbrhosts[peer_device]['host']

        # Save the initial LACP rate for each interface so it can be restored afterwards,
        # regardless of whether the testbed was pre-configured to fast or slow.
        initial_lacp_rates = {}
        for neighbor_lag_member in neighbor_lag_intfs:
            initial_lacp_rates[neighbor_lag_member] = vm_host.get_interface_lacp_rate_mode(neighbor_lag_member)
            logger.info("Initial lacp rate for %s in %s: %s"
                        % (neighbor_lag_member, peer_device, initial_lacp_rates[neighbor_lag_member]))

        try:
            # Make sure all lag members on VM are set to fast
            for neighbor_lag_member in neighbor_lag_intfs:
                logger.info("Changing lacp rate to fast for %s in %s" % (neighbor_lag_member, peer_device))
                vm_host.set_interface_lacp_rate_mode(neighbor_lag_member, 'fast')
            time.sleep(5)
            for iface_behind_lag in iface_behind_lag_member:
                self.__verify_lag_lacp_timing(1, iface_behind_lag)
            for neighbor_lag_member in neighbor_lag_intfs:
                logger.info("Changing lacp rate to slow for %s in %s" % (neighbor_lag_member, peer_device))
                vm_host.set_interface_lacp_rate_mode(neighbor_lag_member, 'normal')
            time.sleep(5)
            for iface_behind_lag in iface_behind_lag_member:
                self.__verify_lag_lacp_timing(30, iface_behind_lag)
        finally:
            # Restore each interface to its original LACP rate
            for neighbor_lag_member in neighbor_lag_intfs:
                original_rate = initial_lacp_rates.get(neighbor_lag_member, 'normal')
                logger.info("Restoring lacp rate to %s for %s in %s"
                            % (original_rate, neighbor_lag_member, peer_device))
                vm_host.set_interface_lacp_rate_mode(neighbor_lag_member, original_rate)

    def run_single_lag_test(self, lag_name, lag_facts):
        logger.info("Start checking single lag for: %s" % lag_name)

        intf, _ = self.__get_lag_intf_info(lag_facts, lag_name)

        # Figure out fanout switches info if exists for the lag member and run minlink test
        if intf in list(self.fanout_neighbors.keys()):
            peer_device = self.fanout_neighbors[intf]['peerdevice']
            neighbor_intf = self.fanout_neighbors[intf]['peerport']
            self.__verify_lag_minlink(self.fanouthosts[peer_device], lag_name,
                                      lag_facts, neighbor_intf, deselect_time=5)

        # Figure out remote VM and interface info for the lag member and run minlink test
        vm_host, neighbor_intf, _ = self.__get_vm_peer_for_dut_intf(intf)
        self.__verify_lag_minlink(vm_host, lag_name, lag_facts, neighbor_intf, deselect_time=95)

    def run_lag_fallback_test(self, lag_name, lag_facts):
        logger.info("Start checking lag fall back for: %s" % lag_name)

        intf, po_interfaces = self.__get_lag_intf_info(lag_facts, lag_name)
        po_fallback = lag_facts['lags'][lag_name]['po_config']['runner']['fallback']

        # Figure out remote VM and interface info for the lag member and run lag fallback test
        vm_host, neighbor_intf, _ = self.__get_vm_peer_for_dut_intf(intf)

        wait_timeout = 120
        delay = 5
        try:
            # Shut down neighbor interface
            vm_host.shutdown(neighbor_intf)
            wait_until(wait_timeout, delay, 0, self.__check_intf_state, vm_host, neighbor_intf, False)

            # Refresh lag facts
            lag_facts = self.__get_lag_facts()

            # Get show interface portchannel result
            show_intf_pc_result = self.duthost.command('show interface portchannel')
            logger.debug("Portchannel status: %s" % show_intf_pc_result)

            # Verify lag members
            # 1. All other lag should keep selected state
            # 2. Shutdown port should keep selected state if fallback enabled
            # 3. Shutdown port should marded as deselected if fallback disabled
            #  is marked deselected for the shutdown port and all other lag member interfaces are marked selected
            for po_intf in list(po_interfaces.keys()):
                pytest_assert((po_intf != intf or po_fallback) ==
                              (lag_facts['lags'][lag_name]['po_stats']['ports'][po_intf]['runner']['selected']),
                              "Unexpected port channel {} member {} selected state: {}"
                              .format(lag_name, po_intf, (po_intf != intf)))

            # The portchannel should marked Up/Down correctly according to po fallback setting
            exp_state = 'Up' if po_fallback else 'Down'
            found_state = lag_facts['lags'][lag_name]['po_intf_stat']
            pytest_assert(found_state == exp_state, "Expected lag {} state {} found {}."
                          .format(lag_name, exp_state, found_state))

        finally:
            # Bring up neighbor interface
            vm_host.no_shutdown(neighbor_intf)
            wait_until(wait_timeout, delay, 0, self.__check_intf_state, vm_host, neighbor_intf, True)


@pytest.fixture(autouse=True, scope='module')
def skip_if_no_lags(duthosts):
    def has_lags(dut):
        lag_facts = dut.lag_facts(host=dut.hostname)['ansible_facts']['lag_facts']
        return len(lag_facts['names']) > 0
    some_dut_has_lags = any(has_lags(dut) for dut in duthosts)
    pytest_require(some_dut_has_lags, 'No LAGs found in any DUT')


@pytest.mark.parametrize("testcase_mode", ["unified", "multi_process"])
@pytest.mark.parametrize("testcase", ["single_lag",
                                      "lacp_rate",
                                      "lacp_rate_dut",
                                      "fallback"])
def test_lag(common_setup_teardown, duthosts, tbinfo, nbrhosts, fanouthosts,
             conn_graph_facts, enum_dut_portchannel_with_completeness_level, testcase, request,     # noqa: F811
             testcase_mode, ignore_expected_loganalyzer_exceptions_lag):
    dut_name, dut_lag = decode_dut_port_name(enum_dut_portchannel_with_completeness_level)
    # We can't run single_lag test on vtestbed since there is no leaffanout
    duthost = get_duthost_with_name(duthosts, dut_name)
    if duthost is None:
        pytest.fail("Failed with duthost is not found for dut name {}.".format(dut_name))
    if testcase_mode == "multi_process":
        config_and_delete_multip_process(duthost, True)

    if testcase == "single_lag" and is_vtestbed(duthosts[0]):
        pytest.skip("Skip single_lag test on vtestbed")
    if 'PortChannel201' in enum_dut_portchannel_with_completeness_level:
        pytest.skip("PortChannel201 is a specific configuration of t0-56-po2vlan topo, which is not supported by test")

    # Skip lacp_rate testcases on KVM since setting lacp rate it is not supported on KVM
    if testcase == "lacp_rate":
        if request.config.getoption("--neighbor_type") == 'sonic':
            pytest.skip("lacp_rate is not supported in vsonic")

    # Skip lacp_rate_dut on vsonic neighbors — PTF timing verification requires EOS
    if testcase == "lacp_rate_dut":
        if request.config.getoption("--neighbor_type") == 'sonic':
            pytest.skip("lacp_rate_dut requires EOS neighbor for set_interface_lacp_rate_mode; vsonic not supported")

    ptfhost = common_setup_teardown

    some_test_ran = False
    for duthost in duthosts:
        if dut_name in ['unknown', duthost.hostname]:
            lag_facts = duthost.lag_facts(host=duthost.hostname)['ansible_facts']['lag_facts']

            test_instance = LagTest(duthost, tbinfo, ptfhost, nbrhosts, fanouthosts, conn_graph_facts)

            # Test for each lag
            if dut_lag == "unknown":
                test_lags = lag_facts['names']
            else:
                pytest_require(dut_lag in lag_facts['names'],
                               "No lag {} configuration found in {}".format(dut_lag, duthost.hostname))
                test_lags = [dut_lag]

            for lag_name in test_lags:
                # specific LAG interface from t0-56-po2vlan topo, which can't be tested
                if lag_name == 'PortChannel201':
                    continue
                if testcase in ["single_lag", "lacp_rate", "lacp_rate_dut"]:
                    try:
                        lag_facts['lags'][lag_name]['po_config']['runner']['min_ports']
                    except KeyError:
                        msg = "Skip {} for lag {} due to min_ports not exists".format(testcase, lag_name)
                        pytest_require(lag_name == "unknown", msg)
                        logger.info(msg)
                        continue
                    else:
                        some_test_ran = True
                        if testcase == "single_lag":
                            test_instance.run_single_lag_test(lag_name, lag_facts)
                        elif testcase == "lacp_rate_dut":
                            test_instance.run_single_lag_lacp_rate_dut_test(lag_name, lag_facts)
                        else:
                            test_instance.run_single_lag_lacp_rate_test(lag_name, lag_facts)
                else:   # fallback testcase
                    try:
                        lag_facts['lags'][lag_name]['po_config']['runner']['fallback']
                    except KeyError:
                        msg = "Skip {} for lag {} due to fallback was not set for it".format(testcase, lag_name)
                        pytest_require(lag_name == "unknown", msg)
                        continue
                    else:
                        some_test_ran = True
                        test_instance.run_lag_fallback_test(lag_name, lag_facts)

    pytest_assert(some_test_ran, "Didn't run any test.")
    if testcase_mode == "multi_process":
        config_and_delete_multip_process(duthost, False)


@pytest.fixture(scope='function')
def ignore_expected_loganalyzer_exceptions_lag(duthosts, rand_one_dut_hostname, loganalyzer):
    """
        Ignore expected failures logs during test execution.

        LAG tests are triggering following orchagent complaints but the don't cause
        harm to DUT.
       Args:
            duthosts: list of DUTs.
            rand_one_dut_hostname: Hostname of a random chosen dut
            loganalyzer: Loganalyzer utility fixture
    """
    ignoreRegex = [
        r".*ERR swss[0-9]*#orchagent: :- getPortOperSpeed.*",
        r".* ERR monit\[\d+\]: 'routeCheck' status failed \(255\) -- Failure results:.*",
    ]

    for duthost in duthosts.frontend_nodes:
        if duthost.loganalyzer:
            duthost.loganalyzer.ignore_regex.extend(ignoreRegex)


@pytest.fixture(scope='function')
def teardown(duthost):
    """Recover testbed if case of test_lag_db_status_with_po_update failed"""
    original_lag_facts = {}

    original_lag_facts[duthost.hostname] = duthost.lag_facts(host=duthost.hostname)['ansible_facts']['lag_facts']
    yield
    # After test, compare lag_facts to check if port status is unchanged,
    # otherwise recover DUT by reloading minigraph
    try:
        original_data = original_lag_facts[duthost.hostname]
        lag_facts = duthost.lag_facts(host=duthost.hostname)['ansible_facts']['lag_facts']
        for lag_name in list(original_data['lags'].keys()):
            for po_intf, port_info in list(original_data['lags'][lag_name]['po_stats']['ports'].items()):
                if port_info['link']['up'] == lag_facts['lags'][lag_name]['po_stats']['ports'][po_intf]['link']['up']:
                    logger.info("{} of {} is up, ignore it.".format(po_intf, lag_name))
                    continue
                else:
                    logger.info("{}'s lag_facts is changed, original_data {}\n, lag_facts {}"
                                .format(duthost.hostname, original_data, lag_facts))
                    raise Exception("Raise exception for config_reload in next step.")
    except Exception as e:
        # If port was removed from portchannel, it will throw KeyError exception, or catch exception in previous steps,
        # reload DUT to recover it
        logger.info("{}'s lag_facts is changed, comparison failed with exception: {}"
                    .format(duthost.hostname, repr(e)))
        config_reload(duthost, config_source="minigraph")
    return


def get_oper_status_from_db(asichost, port_name):
    """Get netdev_oper_status from state_db for interface"""
    cmd = asichost.get_docker_cmd("redis-cli -n 6 hget \"PORT_TABLE|{}\" netdev_oper_status"
                                  .format(port_name), "database")
    status = asichost.sonichost.shell(cmd, module_ignore_errors=False)['stdout']
    # If PORT_TABLE in STATE_DB doesn't have key netdev_oper_status,
    # check oper_status in APPL_DB instead. This scenario happens on 202012.
    if not status:
        cmd = asichost.get_docker_cmd("redis-cli -n 0 hget \"PORT_TABLE:{}\" oper_status"
                                      .format(port_name), "database")
        status = asichost.sonichost.shell(cmd, module_ignore_errors=False)['stdout']
    return status


def get_admin_status_from_db(asichost, port_name):
    """Get netdev_oper_status from state_db for interface"""
    cmd = asichost.get_docker_cmd("redis-cli -n 6 hget \"PORT_TABLE|{}\" admin_status"
                                  .format(port_name), "database")
    status = asichost.sonichost.shell(cmd, module_ignore_errors=False)['stdout']
    # If PORT_TABLE in STATE_DB doesn't have key admin_status,
    # check admin_status in APPL_DB instead. This scenario happens on 202012.
    if not status:
        cmd = asichost.get_docker_cmd("redis-cli -n 0 hget \"PORT_TABLE:{}\" admin_status"
                                      .format(port_name), "database")
        status = asichost.sonichost.shell(cmd, module_ignore_errors=False)['stdout']
    return status


def check_status_is_syncd(asichost, po_intf, port_info, lag_name):
    """Check if interface's status is synced with the netdev_oper_status in state_db"""
    port_status = port_info['link']['up'] if port_info['link'] else False
    status_from_db = True if str(get_oper_status_from_db(asichost, po_intf)) == 'up' else False
    return status_from_db == port_status


def check_link_is_up(duthost, asichost, po_intf, port_info, lag_name):
    """Check if interface's status and the netdev_oper_status in state_db are both up"""
    new_lag_facts = duthost.lag_facts(host=duthost.hostname)['ansible_facts']['lag_facts']
    port_info = new_lag_facts['lags'][lag_name]['po_stats']['ports'][po_intf]
    port_status = port_info['link']['up'] if port_info['link'] else False
    oper_status_from_db = True if str(get_oper_status_from_db(asichost, po_intf)) == 'up' else False
    admin_status_from_db = True if str(get_admin_status_from_db(asichost, po_intf)) == 'up' else False
    return port_status and oper_status_from_db and admin_status_from_db


def check_link_is_down(asichost, po_intf):
    """Check if interface's status and the netdev_oper_status in state_db are both up"""
    oper_status = get_oper_status_from_db(asichost, po_intf)
    admin_status = get_admin_status_from_db(asichost, po_intf)

    return str(oper_status) == 'down' and str(admin_status) == 'down'


@pytest.mark.parametrize("testcase", ["unified", "multi_process"])
def test_lag_db_status(duthosts, enum_dut_portchannel_with_completeness_level,
                       ignore_expected_loganalyzer_exceptions_lag, testcase):
    # Test state_db status for lag interfaces
    dut_name, dut_lag = decode_dut_port_name(enum_dut_portchannel_with_completeness_level)
    logger.info("Start test_lag_db_status test on dut {} for lag {}".format(dut_name, dut_lag))
    duthost = get_duthost_with_name(duthosts, dut_name)
    if duthost is None:
        pytest.fail("Failed with duthost is not found for dut name {}.".format(dut_name))

    if testcase == "multi_process":
        config_and_delete_multip_process(duthost, True)

    test_lags = []
    try:
        lag_facts = duthost.lag_facts(host=duthost.hostname)['ansible_facts']['lag_facts']
        # Test for each lag
        if dut_lag == "unknown":
            test_lags = lag_facts['names']
        else:
            pytest_require(dut_lag in lag_facts['names'], "No lag {} configuration found in {}"
                           .format(dut_lag, duthost.hostname))
            test_lags = [dut_lag]
        # 1. Check if status of interface is in sync with state_db after bootup.
        for lag_name in test_lags:
            namespace_id = lag_facts['lags'][lag_name]['po_namespace_id']
            if namespace_id:
                asic_index = int(lag_facts['lags'][lag_name]['po_namespace_id'])
            else:
                asic_index = DEFAULT_ASIC_ID
            asichost = duthost.asic_instance(asic_index)
            for po_intf, port_info in list(lag_facts['lags'][lag_name]['po_stats']['ports'].items()):
                if not check_status_is_syncd(asichost, po_intf, port_info, lag_name):
                    pytest.fail("{} member {}'s status is not synced with oper_status in state_db."
                                .format(lag_name, po_intf))

        # 2. Check if status of interface is in sync with state_db after shutdown/no shutdown.
        for lag_name in test_lags:
            namespace_id = lag_facts['lags'][lag_name]['po_namespace_id']
            if namespace_id:
                asic_index = int(lag_facts['lags'][lag_name]['po_namespace_id'])
            else:
                asic_index = DEFAULT_ASIC_ID
            asichost = duthost.asic_instance(asic_index)
            for po_intf, port_info in list(lag_facts['lags'][lag_name]['po_stats']['ports'].items()):
                asichost.shutdown_interface(po_intf)
                # Retrieve lag_facts after shutdown interface
                new_lag_facts = duthost.lag_facts(host=duthost.hostname)['ansible_facts']['lag_facts']
                port_info = new_lag_facts['lags'][lag_name]['po_stats']['ports'][po_intf]
                pytest_assert(wait_until(15, 1, 0, check_link_is_down, asichost, po_intf),
                              "{} member {}'s admin_status or oper_status in state_db is not down."
                              .format(lag_name, po_intf))

                # Retrieve lag_facts after no shutdown interface
                asichost.startup_interface(po_intf)
                # Sometimes, it has to wait seconds for booting up interface
                pytest_assert(wait_until(180, 1, 0, check_link_is_up, duthost, asichost, po_intf, port_info, lag_name),
                              "{} member {}'s status or netdev_oper_status in state_db is not up."
                              .format(lag_name, po_intf))
    finally:
        # Recover interfaces in case of failure
        lag_facts = duthost.lag_facts(host=duthost.hostname)['ansible_facts']['lag_facts']
        for lag_name in test_lags:
            namespace_id = lag_facts['lags'][lag_name]['po_namespace_id']
            if namespace_id:
                asic_index = int(lag_facts['lags'][lag_name]['po_namespace_id'])
            else:
                asic_index = DEFAULT_ASIC_ID
            asichost = duthost.asic_instance(asic_index)
            for po_intf, port_info in list(lag_facts['lags'][lag_name]['po_stats']['ports'].items()):
                if port_info['link']['up']:
                    logger.info("{} of {} is up, ignore it.".format(po_intf, lag_name))
                    continue
                else:
                    logger.info("Interface {} of {} is down, no shutdown to recover it.".format(po_intf, lag_name))
                    asichost.startup_interface(po_intf)

    if testcase == "multi_process":
        config_and_delete_multip_process(duthost, False)

@pytest.mark.parametrize("testcase", ["unified", "multi_process"])
def test_lag_db_status_with_po_update(duthosts, teardown, enum_dut_portchannel_with_completeness_level,
                                      ignore_expected_loganalyzer_exceptions_lag, testcase):
    """
    test port channel add/deletion and check interface status in state_db
    """
    dut_name, dut_lag = decode_dut_port_name(enum_dut_portchannel_with_completeness_level)
    logger.info("Start test_lag_db_status test on dut {} for lag {}".format(dut_name, dut_lag))
    duthost = get_duthost_with_name(duthosts, dut_name)
    if duthost is None:
        pytest.fail("Failed with duthost is not found for dut name {}.".format(dut_name))
    if testcase == "multi_process":
        config_and_delete_multip_process(duthost, True)

    lag_facts = duthost.lag_facts(host=duthost.hostname)['ansible_facts']['lag_facts']
    # Test for each lag
    if dut_lag == "unknown":
        test_lags = lag_facts['names']
    else:
        pytest_require(dut_lag in lag_facts['names'], "No lag {} configuration found in {}"
                       .format(dut_lag, duthost.hostname))
        test_lags = [dut_lag]

    # Check if status of interface is in sync with state_db after removing/adding member.
    for lag_name in test_lags:
        namespace_id = lag_facts['lags'][lag_name]['po_namespace_id']
        if namespace_id:
            asic_index = int(lag_facts['lags'][lag_name]['po_namespace_id'])
        else:
            asic_index = DEFAULT_ASIC_ID
        asichost = duthost.asic_instance(asic_index)
        for po_intf, port_info in list(lag_facts['lags'][lag_name]['po_stats']['ports'].items()):
            # 1 Remove port member from portchannel
            asichost.config_portchannel_member(lag_name, po_intf, "del")

            # 2 Shutdown this port to check if status is down
            asichost.shutdown_interface(po_intf)
            pytest_assert(wait_until(15, 1, 0, check_link_is_down, asichost, po_intf),
                          "{} member {}'s admin_status or oper_status in state_db is not down."
                          .format(lag_name, po_intf))

            # 3 Add this port back into portchannel and check if status is synced
            asichost.config_portchannel_member(lag_name, po_intf, "add")

            # 4 Retrieve lag_facts after shutdown interface and check if status is synced
            new_lag_facts = duthost.lag_facts(host=duthost.hostname)['ansible_facts']['lag_facts']
            port_info = new_lag_facts['lags'][lag_name]['po_stats']['ports'][po_intf]
            pytest_assert(wait_until(15, 1, 0, check_status_is_syncd, asichost, po_intf, port_info, lag_name),
                          "{} member {}'s status is not synced with oper_status in state_db."
                          .format(lag_name, po_intf))

            # 5 No shutdown this port to check if status is up
            asichost.startup_interface(po_intf)
            # Sometimes, it has to wait seconds for booting up interface
            pytest_assert(wait_until(60, 1, 0, check_link_is_up, duthost, asichost, po_intf, port_info, lag_name),
                          "{} member {}'s admin_status or oper_status in state_db is not up."
                          .format(lag_name, po_intf))
    if testcase == "multi_process":
        config_and_delete_multip_process(duthost, False)

