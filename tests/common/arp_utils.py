import json
import logging
import os
from tests.common.errors import RunAnsibleModuleFail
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

    vxlan_port_out = duthost.shell('sonic-db-cli -s APPL_DB hget "SWITCH_TABLE:switch" "vxlan_port"')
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


def fetch_wr_arp_logs(test_name, duthost, test_started_at):
    """Fetch current DUT logs and shutdown copies refreshed during this PTF run."""
    report_file_dir = os.path.realpath(os.path.join(os.path.dirname(__file__), "../logs/arp/"))
    log_dir = os.path.join(report_file_dir, test_name)
    if not os.path.exists(log_dir):
        os.makedirs(log_dir)

    bgp_log_dir = '/var/log/quagga' if '201811' in duthost.os_version else '/var/log/frr'
    remote_logs = [
        '/var/log/syslog',
        '/var/log/swss/sairedis.rec',
        '/var/log/swss/swss.rec',
        f'{bgp_log_dir}/bgpd.log',
    ]

    if test_started_at is not None:
        # Like advanced reboot, keep only the active logs and their first rotation.
        # The persistent shutdown directory can retain files from earlier runs.
        log_names = [os.path.basename(path) for path in remote_logs]
        log_dir_before_reboot = os.path.join(log_dir, 'logs_before_reboot')
        try:
            backup = duthost.find(paths='/host/logs_before_reboot',
                                  patterns=log_names + [name + '.1' for name in log_names])
        except RunAnsibleModuleFail as error:
            logger.warning('Failed to find pre-reboot logs: %s', error)
        else:
            for entry in backup['files']:
                if entry['mtime'] < test_started_at:
                    continue
                remote_path = entry['path']
                try:
                    os.makedirs(log_dir_before_reboot, exist_ok=True)
                    destination = os.path.join(log_dir_before_reboot, os.path.basename(remote_path))
                    duthost.fetch(src=remote_path, dest=destination, flat=True)
                except (OSError, RunAnsibleModuleFail) as error:
                    logger.warning('Failed to fetch pre-reboot log %s: %s', remote_path, error)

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
        diagnosis. Fresh shutdown backups and the current /var/log are captured.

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

    test_started_at = None
    try:
        test_started_at = float(duthost.command('date +%s.%N')['stdout'])
    except (RunAnsibleModuleFail, ValueError) as error:
        logger.warning('Could not read DUT time; skipping pre-reboot backups: %s', error)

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
            fetch_wr_arp_logs(request.node.name, duthost, test_started_at)
        except OSError as error:
            logger.warning("Failed to collect warm-reboot ARP logs for %s: %s", request.node.name, error)
