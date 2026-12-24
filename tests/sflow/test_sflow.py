"""
    Tests the sFlow feature in SONiC.

    Parameters:
        --enable_sflow_feature: Enable sFlow feature on DUT. Default is disabled
"""

import ast
import pytest
import logging
import time
import json
import re

from tests.common.fixtures.ptfhost_utils import copy_ptftests_directory     # noqa F401
from tests.common.fixtures.ptfhost_utils import copy_arp_responder_py       # noqa F401
from tests.ptf_runner import ptf_runner
from tests.common import reboot
from tests.common import config_reload
from tests.common.utilities import wait_until
from tests.common.utilities import get_upstream_neigh_type
from tests.common.utilities import get_neighbor_port_list
from tests.common.helpers.assertions import pytest_assert
from tests.common.dualtor import mux_simulator_control

SFLOW_RATE_DEFAULT = 512
# Seconds to wait for hsflowd to quiesce counter polling after it is disabled.
# See TestSflowPolling.testDisablePolling for the rationale.
SFLOW_DISABLE_POLL_SETTLE_TIME = 40

pytestmark = [
    pytest.mark.topology('t0', 'm0', 'mx')
]

logger = logging.getLogger(__name__)


@pytest.fixture(autouse=True)
def ignore_vs_sflow_e1000_reset(duthosts, rand_one_dut_hostname, loganalyzer):
    """Ignore transient VS e1000 eth4 resets during sFlow tests."""
    duthost = duthosts[rand_one_dut_hostname]
    if loganalyzer and duthost.facts.get('asic_type') == 'vs':
        loganalyzer[duthost.hostname].ignore_regex.append(
            r".*ERR kernel:.* e1000 [0-9a-fA-F]{4}:[0-9a-fA-F]{2}:"
            r"[0-9a-fA-F]{2}\.[0-7] eth4: Reset adapter\s*$"
        )


@pytest.fixture(scope='module', autouse=True)
def setup(rand_selected_dut, ptfhost, tbinfo, config_sflow_feature):
    duthost = rand_selected_dut
    global var
    var = {}

    def _sflow_feature_enabled():
        feature_status, _ = duthost.get_feature_status()
        return 'sflow' in feature_status and feature_status['sflow'] in ('enabled', 'always_enabled')

    if not wait_until(30, 5, 0, _sflow_feature_enabled):
        pytest.skip("sflow feature is not enabled")

    mg_facts = duthost.get_extended_minigraph_facts(tbinfo)
    var['router_mac'] = duthost.facts['router_mac']
    vlan_dict = mg_facts['minigraph_vlans']
    var['test_ports'] = []
    var['ptf_test_indices'] = []
    var['sflow_ports'] = {}

    for i in range(0, 3, 1):
        var['test_ports'].append(vlan_dict['Vlan1000']['members'][i])
        var['ptf_test_indices'].append(
            mg_facts['minigraph_ptf_indices'][vlan_dict['Vlan1000']['members'][i]])

    collector_ips = ['20.1.1.2', '30.1.1.2']
    var['dut_intf_ips'] = ['20.1.1.1', '30.1.1.1']
    var['mgmt_ip'] = mg_facts['minigraph_mgmt_interface']['addr']
    var['lo_ip'] = mg_facts['minigraph_lo_interfaces'][0]['addr']

    config_dut_ports(duthost, var['test_ports'][0:2], vlan=1000)

    upstream_ports = []
    if len(mg_facts["minigraph_portchannels"]) == 0:
        upstream_neigh_type = get_upstream_neigh_type(tbinfo)
        upstream_ports = get_neighbor_port_list(duthost, upstream_neigh_type)
    else:
        for port_channel, interfaces in list(mg_facts['minigraph_portchannels'].items()):
            upstream_ports.extend(interfaces['members'])
    pytest_assert(len(upstream_ports) > 0, 'No upstream ports found, please, please double confirm the logic of '
                                           'preparing setup')
    for port in upstream_ports:
        var['sflow_ports'][port] = {}
        var['sflow_ports'][port]['ifindex'] = get_ifindex(duthost, port)
        var['sflow_ports'][port]['port_index'] = get_port_index(duthost, port)
        var['sflow_ports'][port]['ptf_indices'] = mg_facts['minigraph_ptf_indices'][port]
        var['sflow_ports'][port]['sample_rate'] = SFLOW_RATE_DEFAULT

    var['portmap'] = json.dumps(var['sflow_ports'])
    logger.info(f'var = {var}')

    udp_port = 6343
    for i in range(0, 2, 1):
        var['collector%s' % i] = {}
        var['collector%s' % i]['name'] = 'collector%s' % i
        var['collector%s' % i]['ip_addr'] = collector_ips[i]
        var['collector%s' % i]['port'] = udp_port
        udp_port += 1
    collector_ports = var['ptf_test_indices'][0:2]
    try:
        setup_ptf(ptfhost, collector_ports)

        # -------- Testing ----------
        yield
    finally:
        # -------- Teardown ----------
        try:
            teardown_ptf(ptfhost, collector_ports)
        finally:
            config_reload(
                duthost,
                config_source='running_golden_config',
                wait=120,
                safe_reload=True
            )
            duthost.command('sudo config save -y')

# ----------------------------------------------------------------------------------


def setup_ptf(ptfhost, collector_ports):
    extra_vars = {'arp_responder_args': '--conf /tmp/sflow_arpresponder.conf'}
    ptfhost.host.options['variable_manager'].extra_vars.update(extra_vars)
    ptfhost.template(src="../ansible/roles/test/templates/arp_responder.conf.j2",
                     dest="/etc/supervisor/conf.d/arp_responder.conf")
    ptfhost.shell('supervisorctl reread')
    ptfhost.shell('supervisorctl update')
    for i in range(len(collector_ports)):
        ptfhost.shell('ifconfig eth%s %s/24' %
                      (collector_ports[i], var['collector%s' % i]['ip_addr']))
    ptfhost.copy(content=var['portmap'], dest="/tmp/sflow_ports.json")

# ----------------------------------------------------------------------------------


def teardown_ptf(ptfhost, collector_ports):
    # Undo setup_ptf: stale collector IPs on the PTF ports break later modules (e.g. bgp/test_bgp_dual_asn.py)
    for i in range(len(collector_ports)):
        ptfhost.shell('ip addr del %s/24 dev eth%s' %
                      (var['collector%s' % i]['ip_addr'], collector_ports[i]), module_ignore_errors=True)
    ptfhost.file(path="/etc/supervisor/conf.d/arp_responder.conf", state="absent")
    ptfhost.shell('supervisorctl reread && supervisorctl update', module_ignore_errors=True)

# ----------------------------------------------------------------------------------


def config_dut_ports(duthost, ports, vlan):
    for i in range(len(ports)):
        duthost.command('config vlan member del %s %s' % (vlan, ports[i]), module_ignore_errors=True)
        duthost.command('config interface ip add %s %s/24' %
                        (ports[i], var['dut_intf_ips'][i]))
    # Wait for interface IPs to be applied
    wait_until(30, 5, 0, lambda: all(
        duthost.command(
            'ip addr show %s' % ports[i],
            module_ignore_errors=True)['stdout'].find(var['dut_intf_ips'][i]) >= 0
        for i in range(len(ports))))

# ----------------------------------------------------------------------------------$


def get_default_agent(duthost):
    # get_default_agent function is used to get the agent ip selected by the hsflowd daemon.
    # hsflowd.auto is the auto generated file by hsflowd daemon
    hsflowd_autogen_file = '/etc/hsflowd.auto'
    result = duthost.shell(
        r"docker exec -i sflow sh -c 'test -f {} && echo exist'".format(hsflowd_autogen_file),
        module_ignore_errors=True)['stdout'].strip()
    if result != 'exist':
        pytest.fail("{} file does not exist.".format(hsflowd_autogen_file))

    selected_agent = duthost.shell(
        "docker exec sflow grep -w 'agentIP' {} | cut -d '=' -f 2".format(hsflowd_autogen_file))['stdout'].strip()
    if not selected_agent:
        pytest.fail('agent variable not found in the hsflowd.auto file')
    else:
        logger.info('Selected hsflowd agent is : {}'.format(selected_agent))

    return selected_agent

# ----------------------------------------------------------------------------------


def wait_until_hsflowd_applied_agent(duthost, expected_agent_ip):
    # hsflowd (host-sflow >= 2.1.26, pulled in by sonic-buildimage PR #27806) applies a
    # runtime "config sflow agent-id" change asynchronously: it rewrites /etc/hsflowd.auto
    # through its tick-driven reconfig state machine. verify_show_sflow only confirms that
    # CONFIG_DB was updated, so a trailing counter-poll round can still emit the previously
    # auto-selected agent right after the change. Wait until hsflowd.auto advertises the
    # expected agentIP before running the PTF check so any in-flight sample drains first.
    read_agent_cmd = "docker exec sflow grep -w 'agentIP' /etc/hsflowd.auto 2>/dev/null | cut -d '=' -f 2"
    pytest_assert(
        wait_until(60, 2, 0, lambda: duthost.shell(
            read_agent_cmd, module_ignore_errors=True)['stdout'].strip() == expected_agent_ip),
        "hsflowd did not apply agentIP {} in /etc/hsflowd.auto".format(expected_agent_ip))

# ----------------------------------------------------------------------------------


def get_ifindex(duthost, port):
    ifindex = duthost.shell('cat /sys/class/net/%s/ifindex' % port)['stdout']
    return ifindex


def sflow_intfs_exist(duthost, interfaces):
    for intf in interfaces:
        res = duthost.shell(f"test -e /sys/class/net/{intf}", module_ignore_errors=True)
        if res['rc'] != 0:
            return False
    return True

# ----------------------------------------------------------------------------------


def get_port_index(duthost, port):
    py_version = 'python' if '201911' in duthost.os_version else 'python3'

    # if sonic_py_common.port_util exist, use port_util from sonic_py_common.
    util_lib = "swsssdk"
    cmd = "{} -c \"import pkgutil; print(pkgutil.find_loader(\'sonic_py_common.port_util\'))\"".format(
        py_version)
    class_exist = duthost.shell(cmd)['stdout']
    if class_exist != "None":
        util_lib = "sonic_py_common"

    cmd = "{} -c \"from {} import port_util; print(port_util.get_index_from_str(\'{}\'))\""
    index = duthost.shell(cmd.format(py_version, util_lib, port))['stdout']
    return index

# ----------------------------------------------------------------------------------


@pytest.fixture
def config_sflow_agent(duthosts, rand_one_dut_hostname):
    # NOTE: When no agent-id is set, hsflowd chooses the agent-id based on simple heuristics
    # Hence, this fixture to keep the test stable
    duthost = duthosts[rand_one_dut_hostname]
    duthost.shell("config sflow agent-id del")  # Remove any existing agent-id
    duthost.shell("config sflow agent-id add Loopback0")
    yield
    duthost.shell("config sflow agent-id del")

# ----------------------------------------------------------------------------------


def config_sflow(duthost, sflow_status='enable'):
    duthost.shell('config sflow %s' % sflow_status)
    if sflow_status == 'enable':
        wait_for_hsflowd(duthost)
    else:
        wait_until(30, 5, 0, lambda: re.search(
            r"sFlow Admin State:\s+down",
            duthost.shell('show sflow')['stdout']))
# ----------------------------------------------------------------------------------


@pytest.fixture(scope='module')
def config_sflow_feature(request, duthosts, rand_one_dut_hostname):
    duthost = duthosts[rand_one_dut_hostname]
    feature_status, _ = duthost.get_feature_status()

    if 'sflow' not in feature_status:
        pytest.skip("sflow feature is not supported")

    sflow_disabled_by_default = feature_status['sflow'] == 'disabled'
    if sflow_disabled_by_default:
        logger.info("sflow feature is disabled by default, enabling it for this test run")
        duthost.shell("sudo config feature state sflow enabled")
        duthost.shell("sudo config feature autorestart sflow enabled")
        if not wait_until(60, 5, 0, duthost.is_service_fully_started, 'sflow'):
            pytest.fail("sflow container did not start within 60 seconds")
        logger.info("sflow container is up and running")

    yield

    if sflow_disabled_by_default:
        logger.info("Disabling sflow feature")
        duthost.shell("sudo config feature state sflow disabled")
        duthost.shell("sudo config feature autorestart sflow disabled")
# ----------------------------------------------------------------------------------


def config_sflow_interfaces(duthost, intf, **kwargs):

    if 'status' in kwargs:
        duthost.shell('config sflow interface %s %s' %
                      (kwargs['status'], intf))
    if 'sample_rate' in kwargs:
        duthost.shell('config sflow interface sample-rate %s %s' %
                      (intf, str(kwargs['sample_rate'])))

    def _intf_config_applied():
        show_intf = duthost.shell('show sflow interface')['stdout']
        if 'status' in kwargs:
            state = 'up' if kwargs['status'] == 'enable' else 'down'
            if not re.search(r"%s\s+\|\s+%s\s+\|" % (intf, state), show_intf):
                return False
        if 'sample_rate' in kwargs:
            if not re.search(r"%s\s+\|\s+\w+\s+\|\s+%s\b" % (intf, kwargs['sample_rate']), show_intf):
                return False
        return True

    wait_until(30, 2, 0, _intf_config_applied)

# ----------------------------------------------------------------------------------


def is_hsflowd_running(duthost):
    """Check if hsflowd process is running inside the sflow container."""
    result = duthost.shell('docker exec sflow ps aux | grep -v grep | grep hsflowd',
                           module_ignore_errors=True)
    return result['rc'] == 0


def wait_for_hsflowd(duthost, timeout=120):
    """Wait for hsflowd to be spawned by sflowmgrd after sflow is enabled."""
    logger.info("Waiting up to %d seconds for hsflowd to start...", timeout)
    if not wait_until(timeout, 5, 0, is_hsflowd_running, duthost):
        pytest.fail("hsflowd did not start within %d seconds" % timeout)
    logger.info("hsflowd is running")


def wait_for_sflow_emission(duthost, ports, timeout=120, min_datagrams=1):
    """Wait until hsflowd emits at least `min_datagrams` sFlow datagrams on each given UDP port."""
    window = 20
    for port in ports:
        deadline = time.time() + timeout
        confirmed = False
        while not confirmed and time.time() < deadline:
            wnd = min(window, max(1, int(deadline - time.time())))
            cmd = ("sudo timeout {t} tcpdump -i any -c {c} -nn 'udp dst port {p}' 2>&1"
                   .format(t=wnd, c=min_datagrams, p=port))
            result = duthost.shell(cmd, module_ignore_errors=True)
            out = "{}\n{}".format(result.get('stdout', ''), result.get('stderr', ''))
            match = re.search(r'(\d+)\s+packets?\s+captured', out)
            captured = int(match.group(1)) if match else 0
            if captured >= min_datagrams:
                logger.info("sFlow emission confirmed on UDP port %s (%d datagrams captured)",
                            port, captured)
                confirmed = True
        if not confirmed:
            logger.warning("No sFlow datagrams (need %d) on UDP port %s within %ss",
                           min_datagrams, port, timeout)
            return False
    return True


def verify_hsflowd_ready(duthost, collector_ips):
    """Check that hsflowd has applied exactly the expected collectors."""
    result = duthost.shell("docker exec sflow cat /etc/hsflowd.auto", module_ignore_errors=True)
    if result['rc'] != 0:
        return False
    applied_collectors = set(re.findall(r"^collector=(\S+)", result['stdout'], re.MULTILINE))
    return applied_collectors == set(collector_ips)


def wait_until_hsflowd_ready(duthost, collector_ips):
    """
    Wait until hsflowd has applied exactly the specified collector configurations.

    Retries every 10 seconds for up to 240 seconds (4 minutes). This timeout accounts for
    cases where hsflowd takes over 3 minutes to initialize (e.g., first-time sflow config
    enable or device reboot).

    Args:
        duthost: DUT host object
        collector_ips: Expected collector IP addresses in hsflowd.auto

    Raises:
        AssertionError: If the expected collectors are not applied within 240 seconds
    """
    logger.info(f"Waiting for hsflowd to apply collector(s): {collector_ips}")
    start_time = time.time()
    pytest_assert(
        wait_until(
            240, 10, 0,  # 4 minutes max, check every 10 seconds
            verify_hsflowd_ready,
            duthost,
            collector_ips,
        ),
        f"hsflowd failed to apply collector(s) {collector_ips} within 240 seconds. "
        f"Check /etc/hsflowd.auto in sflow container."
    )
    elapsed = time.time() - start_time
    logger.info("hsflowd initialized with all collector(s) after {:.1f} seconds".format(elapsed))

# ----------------------------------------------------------------------------------


def config_sflow_collector(duthost, collector, config):
    collector = var[collector]
    if config == 'add':
        duthost.shell('config sflow collector add %s %s --port %s ' %
                      (collector['name'], collector['ip_addr'], collector['port']))
    elif config == 'del':
        duthost.shell('config sflow collector  del %s' % collector['name'])
# ----------------------------------------------------------------------------------


def verify_show_sflow(duthost, status, **kwargs):
    result = {}

    def _show_sflow_ready():
        try:
            result['stdout'] = duthost.shell('show sflow')['stdout']
            return True
        except Exception as e:
            logger.warning("show sflow failed: %s, retrying...", e)
            return False

    pytest_assert(wait_until(30, 5, 0, _show_sflow_ready), "show sflow command did not succeed within 30s")
    show_sflow = result['stdout']
    assert re.search(r"sFlow Admin State:\s+%s" %
                     status, show_sflow), "Sflow Admin State is not %s" % status
    if 'polling_int' in kwargs:
        assert re.search(r"sFlow Polling Interval:\s+%s" %
                         kwargs['polling_int'], show_sflow), "Sflow Polling Interval is not %s" % kwargs['polling_int']
    if 'agent_id' in kwargs:
        assert re.search(r"sFlow AgentID:\s+%s" %
                         kwargs['agent_id'], show_sflow), "Sflow Agent Id is not %s" % kwargs['agent_id']
    if 'collector' in kwargs:
        collector = kwargs['collector']
        if len(collector) is None:
            assert re.search("0 Collectors configured",
                             show_sflow), " Expected 0 collectors , but collectors are present"
        else:
            assert re.search("%s Collectors configured:" % len(
                collector), show_sflow), "Number of Sflow collectors should be %s" % len(collector)
            for col in collector:
                assert re.search(r"Name:\s+%s\s+IP addr:\s%s\s+UDP port:\s%s" % (
                    var[col]['name'], var[col]['ip_addr'], var[col]['port']), show_sflow), \
                    "col %s is not properly Configured" % col

# ----------------------------------------------------------------------------------


def verify_sflow_config_apply(duthost):
    sflow_sai_config_list = duthost.shell('sonic-db-cli -s ASIC_DB keys *SAI_OBJECT_TYPE_SAMPLEPACKET*')['stdout_lines']
    for sflow_sai_config in sflow_sai_config_list:
        if 'SAI_OBJECT_TYPE_SAMPLEPACKET' in sflow_sai_config:
            return True
    return False


def are_mux_ports_initialized(duthost, interfaces):
    """Check that linkmgrd has populated APPL_DB state for the required MUX ports."""
    for intf in interfaces:
        result = duthost.shell(
            'sonic-db-cli -s APPL_DB HGET "MUX_CABLE_TABLE:{}" "state"'.format(intf),
            module_ignore_errors=True
        )
        if result['rc'] != 0 or result['stdout'].strip() not in ('active', 'standby'):
            return False
    return True


def are_mux_ports_active(duthost, interfaces):
    """Check that all required MUX ports are fully active and consistent."""
    result = duthost.shell('show muxcable status --json', module_ignore_errors=True)
    if result['rc'] != 0:
        return False

    try:
        mux_status = json.loads(result['stdout'])['MUX_CABLE']
        return all(
            mux_status[intf]['STATUS'] == 'active'
            and mux_status[intf]['SERVER_STATUS'] == 'active'
            and mux_status[intf]['HWSTATUS'] == 'consistent'
            for intf in interfaces
        )
    except (KeyError, TypeError, ValueError):
        return False


def are_mux_ports_forwarding(duthost, interfaces):
    """Check that the required ports are forwarding on an active-active ToR."""
    result = duthost.shell('show muxcable status --json', module_ignore_errors=True)
    if result['rc'] != 0:
        return False

    try:
        mux_status = json.loads(result['stdout'])['MUX_CABLE']
        return all(mux_status[intf]['STATUS'] == 'active' for intf in interfaces)
    except (KeyError, TypeError, ValueError):
        return False


def restore_mux_ports_after_reboot(duthost, duthosts, target_dut_hostname,
                                   tbinfo, mux_server_url, interfaces,
                                   force_active_tor):
    """Restore and verify the dual-ToR MUX path to the rebooted DUT."""
    if 'dualtor' not in tbinfo['topo']['name']:
        return

    pytest_assert(
        wait_until(120, 5, 0, are_mux_ports_initialized, duthost, interfaces),
        "Required MUX ports were not initialized after reboot: {}".format(interfaces)
    )

    if 'dualtor-aa' in tbinfo['topo']['name']:
        force_active_tor(duthost, interfaces)
        pytest_assert(
            wait_until(120, 5, 0, are_mux_ports_forwarding, duthost, interfaces),
            "Required MUX ports did not become active after reboot: {}".format(interfaces)
        )
        return

    mux_simulator_control._toggle_all_simulator_ports_to_target_dut(
        target_dut_hostname, duthosts, mux_server_url, tbinfo
    )
    pytest_assert(
        wait_until(120, 5, 0, are_mux_ports_active, duthost, interfaces),
        "Required MUX ports did not become active after reboot: {}".format(interfaces)
    )


def verify_sflow_interfaces(duthost, intf, status, sampling_rate):
    show_sflow_intf = duthost.shell('show sflow interface')['stdout']
    assert re.search(r"%s\s+\|\s+%s\s+\|\s+%s" % (intf, status, sampling_rate),
                     show_sflow_intf), "Interface %s is not properly configured" % intf

# ----------------------------------------------------------------------------------


@pytest.fixture
def partial_ptf_runner(request, duthosts, rand_one_dut_hostname, ptfhost, tbinfo):
    duthost = duthosts[rand_one_dut_hostname]

    def _partial_ptf_runner(**kwargs):
        logger.info(f'The enabled sflow interface is: {kwargs}')
        params = {'testbed_type': tbinfo['topo']['name'],
                  'router_mac': var['router_mac'],
                  'dst_port': var['ptf_test_indices'][2],
                  'agent_id': var['lo_ip'],
                  'sflow_ports_file': "/tmp/sflow_ports.json",
                  'kvm_support': True}
        params.update(kwargs)

        # Wait for the applied collector set before checking traffic.
        collectors = kwargs.get('active_collectors', '[]')
        collector_list = ast.literal_eval(collectors or '[]') if isinstance(collectors, str) else collectors
        collector_ips = [var[collector]['ip_addr'] for collector in collector_list]
        if collector_ips:
            wait_until_hsflowd_ready(duthost, collector_ips)

        ptf_runner(host=ptfhost,
                   testdir="ptftests",
                   platform_dir="ptftests",
                   testname="sflow_test",
                   params=params,
                   socket_recv_size=16384,
                   log_file="/tmp/{}.{}.log".format(
                       request.cls.__name__, request.function.__name__),
                   is_python3=True)

    return _partial_ptf_runner

# ----------------------------------------------------------------------------------


@pytest.fixture(scope='class')
def sflowbase_config(duthosts, rand_one_dut_hostname):
    duthost = duthosts[rand_one_dut_hostname]
    config_sflow(duthost, 'enable')
    config_sflow_collector(duthost, 'collector0', 'add')
    config_sflow_collector(duthost, 'collector1', 'add')
    duthost.shell("config sflow polling-interval 20")
    for port in var['sflow_ports']:
        config_sflow_interfaces(
            duthost, port, status='enable', sample_rate=SFLOW_RATE_DEFAULT)
    wait_until(30, 5, 0, verify_sflow_config_apply, duthost)
    verify_show_sflow(duthost, status='up', collector=[
                      'collector0', 'collector1'])
    for intf in var['sflow_ports']:
        verify_sflow_interfaces(duthost, intf, 'up', SFLOW_RATE_DEFAULT)


# ----------------------------------------------------------------------------------

@pytest.fixture
def selected_portchannel_members(duthosts, rand_one_dut_hostname, tbinfo):
    duthost = duthosts[rand_one_dut_hostname]
    """
    Get the sflow interface

    Example:
        {
            'PortChannel101': {'name': 'PortChannel101', 'members': ['Ethernet224', 'Ethernet228'], 'namespace': ''},
            'PortChannel102': {'name': 'PortChannel102', 'members': ['Ethernet232', 'Ethernet236'], 'namespace': ''},
            'PortChannel103': {'name': 'PortChannel103', 'members': ['Ethernet240', 'Ethernet244'], 'namespace': ''},
            'PortChannel104': {'name': 'PortChannel104', 'members': ['Ethernet248', 'Ethernet252'], 'namespace': ''}
        }

    Returns:
        [['Ethernet224', 'Ethernet228'],
         ['Ethernet232', 'Ethernet236'],
         ['Ethernet240', 'Ethernet244'],
         ['Ethernet248', 'Ethernet252']]
    """
    mg_facts = duthost.get_extended_minigraph_facts(tbinfo)
    portchannel_interfaces_list = [details['members'] for details in mg_facts["minigraph_portchannels"].values()]
    if len(portchannel_interfaces_list) < 2:
        pytest.skip("The test requires at least two portchannels with multiple members")
    logger.info(f'The portchannel interface is: {portchannel_interfaces_list}')

    return portchannel_interfaces_list


@pytest.fixture
def restore_sflow_interface_status_and_rate(duthosts, rand_one_dut_hostname, selected_portchannel_members):
    duthost = duthosts[rand_one_dut_hostname]

    yield

    logger.info(f'The restored sflow interface is: {selected_portchannel_members}')
    for sflow_intf_list in selected_portchannel_members:
        for intf in sflow_intf_list:
            config_sflow_interfaces(duthost, intf, status='enable', sample_rate=SFLOW_RATE_DEFAULT)
            var['sflow_ports'][intf]['sample_rate'] = SFLOW_RATE_DEFAULT

    var['portmap'] = json.dumps(var['sflow_ports'])

# ----------------------------------------------------------------------------------


class TestSflowCollector():
    """
    Test Sflow with 2 collectors , adding or removing collector and verify collector samples
    """

    def test_sflow_config(self, duthosts, rand_one_dut_hostname, partial_ptf_runner):
        duthost = duthosts[rand_one_dut_hostname]
        # Enable sflow globally and enable sflow on 4 test interfaces
        # add single collector , send traffic and check samples are received in collector
        config_sflow(duthost, 'enable')
        config_sflow_collector(duthost, 'collector0', 'add')
        duthost.command("config sflow interface disable all")
        for port in var['sflow_ports']:
            config_sflow_interfaces(
                duthost, port, status='enable', sample_rate=SFLOW_RATE_DEFAULT)
        wait_until(30, 5, 0, verify_sflow_config_apply, duthost)
        verify_show_sflow(duthost, status='up', collector=['collector0'])
        for intf in var['sflow_ports']:
            verify_sflow_interfaces(duthost, intf, 'up', SFLOW_RATE_DEFAULT)
        duthost.shell("config sflow polling-interval 20")
        # One datagram seen is enough to show hsflowd is fully initialized
        assert wait_for_sflow_emission(
            duthost, [var['collector0']['port']], timeout=300, min_datagrams=1), (
            "hsflowd did not emit any sFlow datagram on collector0 within 300s of cold start")
        partial_ptf_runner(
            enabled_sflow_interfaces=list(var['sflow_ports'].keys()),
            active_collectors="['collector0']")

    def test_collector_del_add(self, duthosts, rand_one_dut_hostname, partial_ptf_runner):
        duthost = duthosts[rand_one_dut_hostname]
        # Delete a collector and check samples are not received in collectors
        config_sflow_collector(duthost, 'collector0', 'del')
        wait_until(30, 5, 0, lambda: "0 Collectors configured" in
                   duthost.shell('show sflow')['stdout']
                   or len(re.findall(r"Name:", duthost.shell(
                       'show sflow')['stdout'])) == 0)
        verify_show_sflow(duthost, status='up', collector=[])
        wait_until(30, 5, 0, verify_sflow_config_apply, duthost)
        wait_until_hsflowd_ready(duthost, [])
        partial_ptf_runner(
            enabled_sflow_interfaces=list(var['sflow_ports'].keys()),
            active_collectors="[]")
        # re-add collector
        config_sflow_collector(duthost, 'collector0', 'add')
        verify_show_sflow(duthost, status='up', collector=['collector0'])
        wait_until(30, 5, 0, verify_sflow_config_apply, duthost)
        partial_ptf_runner(
            enabled_sflow_interfaces=list(var['sflow_ports'].keys()),
            active_collectors="['collector0']")

    def test_two_collectors(self, sflowbase_config, duthosts, rand_one_dut_hostname, partial_ptf_runner):
        duthost = duthosts[rand_one_dut_hostname]
        # add 2 collectors with 2 different udp ports and check samples are received in both collectors
        verify_show_sflow(duthost, status='up', collector=[
                          'collector0', 'collector1'])
        wait_until(30, 5, 0, verify_sflow_config_apply, duthost)
        partial_ptf_runner(
            enabled_sflow_interfaces=list(var['sflow_ports'].keys()),
            active_collectors="['collector0','collector1']")

        # Remove second collector anc check samples are received in only 1st collector
        config_sflow_collector(duthost, 'collector1', 'del')
        verify_show_sflow(duthost, status='up', collector=['collector0'])
        wait_until(30, 5, 0, verify_sflow_config_apply, duthost)
        partial_ptf_runner(
            enabled_sflow_interfaces=list(var['sflow_ports'].keys()),
            active_collectors="['collector0']")

        # Re-add second collector and check if samples are received in both collectors again
        config_sflow_collector(duthost, 'collector1', 'add')
        verify_show_sflow(duthost, status='up', collector=[
                          'collector0', 'collector1'])
        wait_until(30, 5, 0, verify_sflow_config_apply, duthost)
        partial_ptf_runner(
            enabled_sflow_interfaces=list(var['sflow_ports'].keys()),
            active_collectors="['collector0','collector1']")

        # Add third collector and check only 2 collectors can be configured
        out = duthost.command(
            "config sflow collector add collector2 192.168.0.5 ", module_ignore_errors=True)
        assert "Only 2 collectors can be configured, please delete one" in out['stdout']

        # remove first collector and check DUT sends samples to collector 2 with non default port number (6344)
        config_sflow_collector(duthost, 'collector0', 'del')
        verify_show_sflow(duthost, status='up', collector=['collector1'])
        wait_until(30, 5, 0, verify_sflow_config_apply, duthost)
        partial_ptf_runner(
            enabled_sflow_interfaces=list(var['sflow_ports'].keys()),
            active_collectors="['collector1']")


# ------------------------------------------------------------------------------
@pytest.mark.usefixtures("sflowbase_config")
@pytest.mark.usefixtures("config_sflow_agent")
class TestSflowPolling():
    """
    Test Sflow polling with different polling interval and
    check whether the test interface sends one counter sample for every polling interval
    Disable polling and check the dut doesn't send counter samples .
    """

    def testPolling(self, duthosts, rand_one_dut_hostname, partial_ptf_runner):
        duthost = duthosts[rand_one_dut_hostname]
        duthost.shell("config sflow polling-interval 20")
        verify_show_sflow(duthost, status='up', polling_int=20)
        partial_ptf_runner(
            polling_int=20,
            active_collectors="['collector0','collector1']")

    def testDisablePolling(self, duthosts, rand_one_dut_hostname, partial_ptf_runner):
        duthost = duthosts[rand_one_dut_hostname]
        duthost.shell("config sflow polling-interval 0")

        verify_show_sflow(duthost, status='up', polling_int=0)
        # verify_show_sflow only confirms CONFIG_DB was updated. hsflowd (host-sflow
        # >= 2.1.26, sonic-buildimage PR #27806) applies a runtime polling-interval
        # change asynchronously via its tick-driven reconfig state machine, so counter
        # polling is not torn down instantly. The preceding testPolling leaves 20s
        # counter pollers active, so wait for at least the previous polling interval
        # plus hsflowd settling time to let any trailing counter-poll round drain
        # before verifying that the DUT sends no counter samples.
        time.sleep(SFLOW_DISABLE_POLL_SETTLE_TIME)
        partial_ptf_runner(
            polling_int=0,
            active_collectors="['collector0','collector1']")

    def testDifferentPollingInt(self, duthosts, rand_one_dut_hostname, partial_ptf_runner):
        duthost = duthosts[rand_one_dut_hostname]
        duthost.shell("config sflow polling-interval 60")

        verify_show_sflow(duthost, status='up', polling_int=60)
        partial_ptf_runner(
            polling_int=60,
            active_collectors="['collector0','collector1']")

# ------------------------------------------------------------------------------


class TestSflowInterface():
    """
    Enable / Disable Sflow interfaces and check the samples are received only from  the intended interface
    Test interfaces with different sampling rates
    """

    def testIntfRemoval(self, sflowbase_config, duthosts, rand_one_dut_hostname,
                        partial_ptf_runner, selected_portchannel_members,
                        restore_sflow_interface_status_and_rate):
        duthost = duthosts[rand_one_dut_hostname]
        disabled_sflow_intf_list = selected_portchannel_members[0]
        enabled_sflow_intf_list = [intf for intf_list in selected_portchannel_members[1:] for intf in intf_list]

        # Disable sflow for the interface in first portchannel
        for intf in disabled_sflow_intf_list:
            config_sflow_interfaces(duthost, intf, status='disable')
            verify_sflow_interfaces(duthost, intf, 'down', SFLOW_RATE_DEFAULT)

        # Enable sflow for the interface in other portchannel
        for intf in enabled_sflow_intf_list:
            verify_sflow_interfaces(duthost, intf, 'up', SFLOW_RATE_DEFAULT)

        # Traffic test for the enabled sflow interfaces
        partial_ptf_runner(
            enabled_sflow_interfaces=enabled_sflow_intf_list,
            active_collectors="['collector0','collector1']")

    def testIntfSamplingRate(self, sflowbase_config, duthosts, rand_one_dut_hostname,
                             ptfhost, partial_ptf_runner, selected_portchannel_members,
                             restore_sflow_interface_status_and_rate):
        duthost = duthosts[rand_one_dut_hostname]
        first_portchannel_members = selected_portchannel_members[0]
        second_portchannel_members = selected_portchannel_members[1]

        # Set sflow rate for interface in first portchannel
        for intf in first_portchannel_members:
            config_sflow_interfaces(duthost, intf, status='enable', sample_rate=256)
            var['sflow_ports'][intf]['sample_rate'] = 256

        # Set sflow rate for interface in second portchannel
        for intf in second_portchannel_members:
            config_sflow_interfaces(duthost, intf, status='enable', sample_rate=1024)
            var['sflow_ports'][intf]['sample_rate'] = 1024

        var['portmap'] = json.dumps(var['sflow_ports'])
        enabled_sflow_intf_list = [intf for intf_list in selected_portchannel_members for intf in intf_list]
        for intf in enabled_sflow_intf_list:
            verify_sflow_interfaces(duthost, intf, 'up', var['sflow_ports'][intf]['sample_rate'])

        # Traffic test for the enabled sflow interfaces
        ptfhost.copy(content=var['portmap'], dest="/tmp/sflow_ports.json")
        wait_until(30, 5, 0, verify_sflow_config_apply, duthost)
        partial_ptf_runner(
            enabled_sflow_interfaces=enabled_sflow_intf_list,
            active_collectors="['collector0','collector1']")

        # Revert sflow rate for interface in first portchannel
        for intf in first_portchannel_members:
            config_sflow_interfaces(duthost, intf, status='enable', sample_rate=SFLOW_RATE_DEFAULT)
            var['sflow_ports'][intf]['sample_rate'] = SFLOW_RATE_DEFAULT

        # Revert sflow rate for interface in second portchannel
        for intf in second_portchannel_members:
            config_sflow_interfaces(duthost, intf, status='enable', sample_rate=SFLOW_RATE_DEFAULT)
            var['sflow_ports'][intf]['sample_rate'] = SFLOW_RATE_DEFAULT

        # Traffic test for the enabled sflow interfaces
        var['portmap'] = json.dumps(var['sflow_ports'])
        ptfhost.copy(content=var['portmap'], dest="/tmp/sflow_ports.json")
        partial_ptf_runner(
            enabled_sflow_interfaces=enabled_sflow_intf_list,
            active_collectors="['collector0','collector1']")

# ------------------------------------------------------------------------------


@pytest.mark.usefixtures("sflowbase_config")
class TestAgentId():
    """
    Add loopback0 ip as the agent id and check the samples are received with intended agent-id.
    Remove agent-ip and check whether samples are received with previously configured agent ip.
    Add eth0 ip as the agent ip and check the samples are received with intended agent-id.
    """

    def testNonDefaultAgent(self, duthosts, rand_one_dut_hostname, partial_ptf_runner):
        duthost = duthosts[rand_one_dut_hostname]
        agent_ip = var['lo_ip']
        duthost.shell(" config sflow agent-id del")
        duthost.shell(" config sflow agent-id  add Loopback0")
        verify_show_sflow(duthost, status='up', agent_id='Loopback0')
        wait_until_hsflowd_applied_agent(duthost, agent_ip)
        partial_ptf_runner(
            polling_int=20,
            agent_id=agent_ip,
            active_collectors="['collector0','collector1']")

    def testDelAgent(self, duthosts, rand_one_dut_hostname, partial_ptf_runner):
        duthost = duthosts[rand_one_dut_hostname]
        read_agent_cmd = "docker exec sflow grep -w 'agentIP' /etc/hsflowd.auto 2>/dev/null | cut -d '=' -f 2"
        previous_agent_ip = duthost.shell(read_agent_cmd, module_ignore_errors=True)['stdout'].strip()
        duthost.shell(" config sflow agent-id del")
        verify_show_sflow(duthost, status='up', agent_id='default')
        wait_until(30, 5, 0, verify_sflow_config_apply, duthost)
        # Wait for hsflowd to rewrite /etc/hsflowd.auto with the new agentIP,
        # otherwise get_default_agent below reads the stale previous value.
        wait_until(60, 2, 0, lambda: duthost.shell(
            read_agent_cmd, module_ignore_errors=True)['stdout'].strip() not in ('', previous_agent_ip))
        agent_ip = get_default_agent(duthost)
        # Verify  whether the samples are received with previously configured agent ip
        partial_ptf_runner(
            polling_int=20,
            agent_id=agent_ip,
            active_collectors="['collector0','collector1']")

    def testAddAgent(self, duthosts, rand_one_dut_hostname, partial_ptf_runner):
        duthost = duthosts[rand_one_dut_hostname]
        agent_ip = var['mgmt_ip']
        duthost.shell(" config sflow agent-id  add  eth0")
        verify_show_sflow(duthost, status='up', agent_id='eth0')
        wait_until_hsflowd_applied_agent(duthost, agent_ip)
        partial_ptf_runner(
            polling_int=20,
            agent_id=agent_ip,
            active_collectors="['collector0','collector1']")

# ------------------------------------------------------------------------------


@pytest.mark.disable_loganalyzer
class TestReboot():

    def testRebootSflowEnable(self, sflowbase_config, config_sflow_agent,
                              duthosts, rand_one_dut_hostname, localhost,
                              partial_ptf_runner, ptfhost, tbinfo, mux_server_url,
                              force_active_tor):
        duthost = duthosts[rand_one_dut_hostname]
        duthost.command("config sflow polling-interval 80")
        verify_show_sflow(duthost, status='up', polling_int=80)
        duthost.command('sudo config save -y')
        reboot(duthost, localhost)
        assert wait_until(
            300, 20, 0, duthost.critical_services_fully_started), "Not all critical services are fully started"
        restore_mux_ports_after_reboot(
            duthost, duthosts, rand_one_dut_hostname,
            tbinfo, mux_server_url, var['test_ports'], force_active_tor
        )
        assert wait_until(60, 5, 0, verify_sflow_config_apply, duthost)
        verify_show_sflow(duthost, status='up', collector=[
                          'collector0', 'collector1'], polling_int=80)
        for intf in var['sflow_ports']:
            var['sflow_ports'][intf]['ifindex'] = get_ifindex(duthost, intf)
            var['sflow_ports'][intf]['port_index'] = get_port_index(
                duthost, intf)
            verify_sflow_interfaces(duthost, intf, 'up', SFLOW_RATE_DEFAULT)
        var['portmap'] = json.dumps(var['sflow_ports'])
        ptfhost.copy(content=var['portmap'], dest="/tmp/sflow_ports.json")
        partial_ptf_runner(
            enabled_sflow_interfaces=list(var['sflow_ports'].keys()),
            active_collectors="['collector0','collector1']")
        # Test Polling
        partial_ptf_runner(
            polling_int=80,
            active_collectors="['collector0','collector1']")

    def testRebootSflowDisable(self, sflowbase_config, duthosts, rand_one_dut_hostname,
                               localhost, partial_ptf_runner, ptfhost, tbinfo, mux_server_url,
                               force_active_tor):
        duthost = duthosts[rand_one_dut_hostname]
        config_sflow(duthost, sflow_status='disable')
        verify_show_sflow(duthost, status='down')
        partial_ptf_runner(
            enabled_sflow_interfaces=list(var['sflow_ports'].keys()),
            active_collectors="[]")
        duthost.command('sudo config save -y')
        reboot(duthost, localhost)
        assert wait_until(
            300, 20, 0, duthost.critical_services_fully_started), "Not all critical services are fully started"
        restore_mux_ports_after_reboot(
            duthost, duthosts, rand_one_dut_hostname,
            tbinfo, mux_server_url, var['test_ports'], force_active_tor
        )
        verify_show_sflow(duthost, status='down')
        for intf in var['sflow_ports']:
            var['sflow_ports'][intf]['ifindex'] = get_ifindex(duthost, intf)
            var['sflow_ports'][intf]['port_index'] = get_port_index(
                duthost, intf)
        var['portmap'] = json.dumps(var['sflow_ports'])
        ptfhost.copy(content=var['portmap'], dest="/tmp/sflow_ports.json")
        partial_ptf_runner(
            enabled_sflow_interfaces=list(var['sflow_ports'].keys()),
            active_collectors="[]")

    def testFastreboot(self, sflowbase_config, config_sflow_agent, duthosts,
                       rand_one_dut_hostname, localhost, partial_ptf_runner, ptfhost):
        duthost = duthosts[rand_one_dut_hostname]

        config_sflow(duthost, sflow_status='enable')
        verify_show_sflow(duthost, status='up', collector=[
                          'collector0', 'collector1'])
        duthost.command('sudo config save -y')
        reboot(duthost, localhost, reboot_type='fast')
        assert wait_until(
            300, 20, 0, duthost.critical_services_fully_started), "Not all critical services are fully started"
        verify_show_sflow(duthost, status='up', collector=[
                          'collector0', 'collector1'])
        all_intfs_present = wait_until(120, 10, 0, sflow_intfs_exist, duthost, list(var['sflow_ports'].keys()))
        assert all_intfs_present, "Not all sflow interfaces present in sysfs after fast reboot"
        for intf in var['sflow_ports']:
            var['sflow_ports'][intf]['ifindex'] = get_ifindex(duthost, intf)
            var['sflow_ports'][intf]['port_index'] = get_port_index(
                duthost, intf)
            verify_sflow_interfaces(duthost, intf, 'up', SFLOW_RATE_DEFAULT)
        var['portmap'] = json.dumps(var['sflow_ports'])
        ptfhost.copy(content=var['portmap'], dest="/tmp/sflow_ports.json")
        wait_for_hsflowd(duthost, timeout=180)
        # One datagram seen is enough to show hsflowd is fully initialized
        assert wait_for_sflow_emission(
            duthost,
            [var['collector0']['port'], var['collector1']['port']],
            timeout=300, min_datagrams=1), \
            "hsflowd did not emit any sFlow datagram on both collectors after fast reboot within 300s"
        partial_ptf_runner(
            enabled_sflow_interfaces=list(var['sflow_ports'].keys()),
            active_collectors="['collector0','collector1']")

    def testWarmreboot(self, sflowbase_config, duthosts, rand_one_dut_hostname,
                       localhost, partial_ptf_runner, ptfhost):
        duthost = duthosts[rand_one_dut_hostname]

        config_sflow(duthost, sflow_status='enable')
        verify_show_sflow(duthost, status='up', collector=[
                          'collector0', 'collector1'])
        duthost.command('sudo config save -y')
        reboot(duthost, localhost, reboot_type='warm')
        assert wait_until(
            300, 20, 0, duthost.critical_services_fully_started), "Not all critical services are fully started"
        verify_show_sflow(duthost, status='up', collector=[
                          'collector0', 'collector1'])
        all_intfs_present = wait_until(120, 10, 0, sflow_intfs_exist, duthost, list(var['sflow_ports'].keys()))
        assert all_intfs_present, "Not all sflow interfaces present in sysfs after warm reboot"
        for intf in var['sflow_ports']:
            var['sflow_ports'][intf]['ifindex'] = get_ifindex(duthost, intf)
            var['sflow_ports'][intf]['port_index'] = get_port_index(
                duthost, intf)
            verify_sflow_interfaces(duthost, intf, 'up', SFLOW_RATE_DEFAULT)
        var['portmap'] = json.dumps(var['sflow_ports'])
        ptfhost.copy(content=var['portmap'], dest="/tmp/sflow_ports.json")
        partial_ptf_runner(
            enabled_sflow_interfaces=list(var['sflow_ports'].keys()),
            active_collectors="['collector0','collector1']")
