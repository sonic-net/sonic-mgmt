import json
import logging
import os
from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import get_ptf_eth_ports_from_minigraph_interfaces
from tests.ptf_runner import ptf_runner

# Globals
PTFRUNNER_QLEN = 1000
VXLAN_CONFIG_FILE = '/tmp/vxlan_decap.json'
DEFAULT_TEST_DURATION = 370

logger = logging.getLogger(__name__)


def __prepareVxlanConfigData(duthost, ptfhost, tbinfo):
    '''
        Prepares Vxlan Configuration data for Ferret service running on PTF host

        Args:
            duthost (AnsibleHost): Device Under Test (DUT)
            ptfhost (AnsibleHost): Packet Test Framework (PTF)

        Returns:
            None
    '''
    mgFacts = duthost.get_extended_minigraph_facts(tbinfo)
    vlan_facts = duthost.vlan_facts()['ansible_facts']['ansible_vlan_facts']
    vxlanConfigData = {
        'minigraph_port_indices': mgFacts['minigraph_ptf_indices'],
        'minigraph_portchannel_interfaces': mgFacts['minigraph_portchannel_interfaces'],
        'minigraph_portchannels': mgFacts['minigraph_portchannels'],
        'minigraph_interfaces': mgFacts['minigraph_interfaces'],
        'minigraph_lo_interfaces': mgFacts['minigraph_lo_interfaces'],
        'vlan_facts': vlan_facts,
        'dut_mac': duthost.facts['router_mac']
    }
    if not vxlanConfigData.get('minigraph_portchannels'):
        vxlanConfigData['net_ports'] = get_ptf_eth_ports_from_minigraph_interfaces(
            vxlanConfigData['minigraph_interfaces'],
            vxlanConfigData['minigraph_port_indices'])
    with open(VXLAN_CONFIG_FILE, 'w') as file:
        file.write(json.dumps(vxlanConfigData, indent=4))

    logger.info('Copying ferret config file to {0}'.format(ptfhost.hostname))
    ptfhost.copy(src=VXLAN_CONFIG_FILE, dest='/tmp/')


def setupFerret(duthost, ptfhost, tbinfo):
    '''
        Sets Ferret service on PTF host. This class-scope fixture runs once before test start

        Args:
            duthost (AnsibleHost): Device Under Test (DUT)
            ptfhost (AnsibleHost): Packet Test Framework (PTF)

        Returns:
            str: Ferret data-plane endpoint IP
    '''
    ptfhost.copy(src="arp/files/ferret.py", dest="/opt")

    '''
        Get the IP which will be used by ferret script from the "ip route show type unicast"
        command output. The output looks as follows:

        default proto 186 src 10.1.0.32 metric 20
            nexthop via 10.0.0.57  dev PortChannel0001 weight 1
            nexthop via 10.0.0.59  dev PortChannel0002 weight 1
            nexthop via 10.0.0.61  dev PortChannel0003 weight 1
            nexthop via 10.0.0.63  dev PortChannel0004 weight 1
        10.0.0.56/31 dev PortChannel0001 proto kernel scope link src 10.0.0.56
        10.232.24.0/23 dev eth0 proto kernel scope link src 10.232.24.122
        100.1.0.29 via 10.0.0.57 dev PortChannel0001 proto 186 src 10.1.0.32 metric 20
        192.168.0.0/21 dev Vlan1000 proto kernel scope link src 192.168.0.1
        192.168.8.0/25 proto 186 src 10.1.0.32 metric 20
            nexthop via 10.0.0.57  dev PortChannel0001 weight 1
            nexthop via 10.0.0.59  dev PortChannel0002 weight 1
            nexthop via 10.0.0.61  dev PortChannel0003 weight 1
            nexthop via 10.0.0.63  dev PortChannel0004 weight 1
        192.168.16.0/25 proto 186 src 10.1.0.32 metric 20
        ...

        We'll use the first subnet IP taken from zebra protocol as the base for the host IP.
        As in the new SONiC image the proto will look as '186'(201911) or bgp (master)
        instead of 'zebra' (like it looks in 201811)the filtering output command below will pick
        the first line containing either 'proto zebra' (or 'proto 186' or 'proto bgp')
        (except the one for the deafult route) and take host IP from the subnet IP. For the output
        above 192.168.8.0/25 subnet will be taken and host IP given to ferret script will be 192.168.8.1
    '''
    result = duthost.shell(
        cmd=r'''ip route show type unicast |
        sed -e '/proto 186\|proto zebra\|proto bgp/!d' -e '/default/d' -ne '/0\//p' |
        head -n 1 |
        sed -ne 's/0\/.*$/1/p'
        '''
    )

    pytest_assert(len(result['stdout'].strip()) > 0, 'Empty DIP returned')

    dip = result['stdout'].strip()
    logger.info('VxLan Sender {0}'.format(dip))

    vxlan_port_out = duthost.shell('redis-cli -n 0 hget "SWITCH_TABLE:switch" "vxlan_port"')
    if 'stdout' in vxlan_port_out and vxlan_port_out['stdout'].isdigit():
        vxlan_port = int(vxlan_port_out['stdout'])
        ferret_args = '-f /tmp/vxlan_decap.json -s {0} -a {1} -p {2}'.format(
            dip, duthost.facts["asic_type"], vxlan_port)
    else:
        ferret_args = '-f /tmp/vxlan_decap.json -s {0} -a {1}'.format(dip, duthost.facts["asic_type"])

    ptfhost.host.options['variable_manager'].extra_vars.update({'ferret_args': ferret_args})

    logger.info('Copying ferret config file to {0}'.format(ptfhost.hostname))
    ptfhost.template(src='arp/files/ferret.conf.j2', dest='/etc/supervisor/conf.d/ferret.conf')

    logger.info('Generate pem and key files for ssl')
    ptfhost.command(
        cmd='''openssl req -new -x509 -keyout test.key -out test.pem -days 365 -nodes
        -subj "/C=10/ST=Test/L=Test/O=Test/OU=Test/CN=test.com"''',
        chdir='/opt'
    )

    __prepareVxlanConfigData(duthost, ptfhost, tbinfo)

    logger.info('Refreshing supervisor control with ferret configuration')
    ptfhost.shell('supervisorctl reread && supervisorctl update && supervisorctl start ferret')
    return dip


def setupRouteToPtfhost(duthost, ptfhost):
    '''
        Sets routes up on DUT to PTF host. This class-scope fixture runs once before test start

        Args:
            duthost (AnsibleHost): Device Under Test (DUT)
            ptfhost (AnsibleHost): Packet Test Framework (PTF)

        Returns:
            None
    '''
    result = duthost.shell(cmd="ip route show table default | sed -n 's/default //p'")
    assert len(result['stderr_lines']) == 0, 'Could not find the gateway for management port'

    gwIp = result['stdout']
    ptfIp = ptfhost.host.options['inventory_manager'].get_host(ptfhost.hostname).vars['ansible_host']

    route = duthost.shell(cmd='ip route get {0}'.format(ptfIp))['stdout']
    if 'PortChannel' in route:
        logger.info(
            "Add explicit route for PTF host ({0}) through eth0 (mgmt) interface ({1})".format(ptfIp, gwIp)
        )
        duthost.shell(cmd='ip route add {0}/32 {1}'.format(ptfIp, gwIp))

    return route, ptfIp, gwIp


def teardownRouteToPtfhost(duthost, route, ptfIp, gwIp):
    """
    Teardown the routes added by setupRouteToPtfhost
    """
    if 'PortChannel' in route:
        logger.info(
            "Delete explicit route for PTF host ({0}) through eth0 (mgmt) interface ({1})".format(ptfIp, gwIp)
        )
        result = duthost.shell(cmd='ip route delete {0}/32 {1}'.format(ptfIp, gwIp), module_ignore_errors=True)
        assert result["rc"] == 0 or "No such process" in result["stderr"], \
            "Failed to delete route with error '{0}'".format(result["stderr"])


def set_up(duthost, ptfhost, tbinfo):
    """
    A setup function that do the exactly same thing as the autoused fixtures do
    Will be called in vnet_vxlan test
    """
    setupFerret(duthost, ptfhost, tbinfo)
    route, ptfIp, gwIp = setupRouteToPtfhost(duthost, ptfhost)
    return route, ptfIp, gwIp


def tear_down(duthost, route, ptfIp, gwIp):
    """
    A teardown function that do some cleanup after test
    Will be called in vnet_vxlan test
    """
    logger.info("Clear ARP cache on DUT")
    duthost.command('sonic-clear arp')
    teardownRouteToPtfhost(duthost, route, ptfIp, gwIp)


def fetch_wr_arp_logs(test_name, duthost):
    '''
    Collect DUT logs after a warm-reboot attempt so that wr_arp test failures can
    be diagnosed. This is called once, after the warm-reboot has been attempted,
    regardless of whether it succeeded, failed, or the DUT never rebooted.

    Two complementary sets of logs are collected:
        1. The pre-reboot backup that the warm-/fast-reboot script itself takes to
            /host/logs_before_reboot right before kexec. The reboot script is
            responsible for this backup, so it captures the shutdown sequence that
            would otherwise be lost when the tmpfs /var/log is wiped on reboot.
        2. The current /var/log/syslog (and sairedis.rec / swss.rec). The whole
            file is taken with no truncation - it is NOT sliced to the last boot (as
            extract_log would do). If the DUT rebooted this holds the post-reboot
            logs; if it never rebooted this holds the full failed-attempt logs.

    Args:
        test_name (str): name of the test case, used to name the destination directory
        duthost (AnsibleHost): Device Under Test (DUT)

    Returns:
        str: local directory the logs were fetched to
    '''
    report_file_dir = os.path.realpath(os.path.join(os.path.dirname(__file__), "../logs/arp/"))
    log_dir = os.path.join(report_file_dir, test_name)
    if not os.path.exists(log_dir):
        os.makedirs(log_dir)

    # 1. Fetch the pre-reboot backup taken by the reboot script (whatever it saved).
    log_dir_before_reboot = os.path.join(log_dir, "logs_before_reboot")
    if not os.path.exists(log_dir_before_reboot):
        os.makedirs(log_dir_before_reboot)

    logger.info('Fetching pre-reboot logs from /host/logs_before_reboot on {}'.format(duthost.hostname))
    try:
        listing = duthost.shell('ls -1 /host/logs_before_reboot/ 2>/dev/null || true',
                                module_ignore_errors=True)
        for fname in listing.get('stdout_lines', []):
            if not fname:
                continue
            try:
                duthost.fetch(src='/host/logs_before_reboot/{}'.format(fname),
                              dest=os.path.join(log_dir_before_reboot, fname), flat=True, fail_on_missing=False)
            except Exception as e:
                logger.warning("Failed to fetch pre-reboot log {}: {}".format(fname, repr(e)))
    except Exception as e:
        logger.warning("Failed to list /host/logs_before_reboot: {}".format(repr(e)))

    # 2. Fetch the current logs
    remote_logs = [
        '/var/log/syslog',
        '/var/log/swss/sairedis.rec',
        '/var/log/swss/swss.rec',
    ]

    logger.info('Fetching full current logs from dut host {}'.format(duthost.hostname))
    for remote_path in remote_logs:
        try:
            duthost.fetch(src=remote_path, dest=os.path.join(log_dir, os.path.basename(remote_path)),
                          flat=True, fail_on_missing=False)
        except Exception as e:
            logger.warning("Failed to fetch log {}: {}".format(remote_path, repr(e)))

    return log_dir


def run_wr_arp_test(request, duthost, ptfhost, creds, advance=False, ferret_endpoint_ip=None):
    '''
        Run the Control Plane Assistant warm-reboot ARP PTF test and always collect
        the DUT logs after the warm-reboot attempt - even on failure - to allow
        diagnosis. Both the reboot script's /host/logs_before_reboot backup and the
        current /var/log are captured.

        Args:
            request: pytest request object
            duthost (AnsibleHost): Device Under Test (DUT)
            ptfhost (AnsibleHost): Packet Test Framework (PTF)
            creds (dict): credentials fixture
            advance (bool): run the advance (ferret/non-broadcast/vxlan) variant
            ferret_endpoint_ip (str): endpoint IP from the Ferret fixture for advanced mode

        Returns:
            None
    '''
    testDuration = request.config.getoption('--test_duration', default=DEFAULT_TEST_DURATION)
    ptfIp = ptfhost.host.options['inventory_manager'].get_host(ptfhost.hostname).vars['ansible_host']
    dutIp = duthost.host.options['inventory_manager'].get_host(duthost.hostname).vars['ansible_host']

    logger.info('Warm-Reboot Control-Plane assist feature')
    sonicadmin_alt_password = duthost.host.options['variable_manager']. \
        _hostvars[duthost.hostname]['sonic_default_passwords']

    log_file = '/tmp/wr_arp.ArpTest.Advance.log' if advance else '/tmp/wr_arp.ArpTest.log'
    params = {
        'ferret_ip': ptfIp,
        'dut_ssh': dutIp,
        'dut_username': creds['sonicadmin_user'],
        'dut_password': creds['sonicadmin_password'],
        'alt_password': sonicadmin_alt_password,
        'config_file': VXLAN_CONFIG_FILE,
        'how_long': testDuration,
        'advance': advance,
    }
    if advance:
        params.update(
            ferret_endpoint_ip=ferret_endpoint_ip,
            asic_type=duthost.facts['asic_type'],
            asic_name=duthost.get_asic_name(),
        )

    try:
        ptf_runner(
            ptfhost,
            'ptftests',
            'wr_arp.ArpTest',
            qlen=PTFRUNNER_QLEN,
            platform_dir='ptftests',
            platform='remote',
            params=params,
            log_file=log_file,
            is_python3=True
        )
    finally:
        # Always capture logs after the warm-reboot attempt, regardless of whether
        # it succeeded, failed, or the DUT never rebooted.
        try:
            fetch_wr_arp_logs(request.node.name, duthost)
        except OSError as error:
            logger.warning("Failed to collect warm-reboot ARP logs for %s: %s", request.node.name, error)
