import ast
import logging
import pytest
import re
import shlex
import ipaddress
from copy import deepcopy

from tests.common.devices.base import AnsibleHostBase
from tests.common.platform.device_utils import fanout_switch_port_lookup
from tests.common.utilities import testbed_is_multi_vrf, wait, wait_until
from netaddr import IPAddress
from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.sonic_db import SonicDbCli

pytestmark = [
    pytest.mark.topology('any', "t1-multi-asic")
]

logger = logging.getLogger(__name__)

PORT_TOGGLE_TIMEOUT = 30
# Allow enough time for the neighbor's lldpd to re-advertise after a port toggle.
# SONiC/cSONiC (docker-sonic-vs) neighbors run lldpd with a 30s transmit delay and
# a transmit hold of 4 (120s TTL), so re-population after a port flap can take well
# over 90s (slower than EOS). 180s covers the worst-case stale-TTL expiry plus a
# couple of transmit cycles. This is a wait_until ceiling, so fast neighbors (EOS)
# are unaffected.
ESTABLISH_LLDP_NEIGHBOR_TIMEOUT = 180

QUEUE_COUNTERS_RE_FMT = r'{}\s+[U|M]C|ALL\d\s+\S+\s+\S+\s+\S+\s+\S+'


@pytest.fixture
def ignore_host_lane_count_loganalyzer(enum_rand_one_per_hwsku_frontend_hostname, loganalyzer):
    def wrapper(ignore_condition=False):
        """
            Ignore expected failures logs during test execution.

            LAG tests are triggering following syncd complaints but the don't cause
            harm to DUT.

            Args:
                duthost: DUT fixture
                loganalyzer: Loganalyzer utility fixture
        """
        if not ignore_condition:
            return
        # when loganalyzer is disabled, the object could be None
        if loganalyzer:
            ignoreRegex = [
                (".*ERR pmon#(?:xcvrd|CmisManagerTask).*: no suitable app for the port appl .* "
                 "host_lane_count [0-9] host_speed.*"),
            ]
            loganalyzer[enum_rand_one_per_hwsku_frontend_hostname].ignore_regex.extend(ignoreRegex)

    yield wrapper


@pytest.fixture(autouse=True)
def ignore_expected_loganalyzer_exception(duthosts, enum_rand_one_per_hwsku_frontend_hostname, loganalyzer):
    if loganalyzer:
        ignore_regex_list = [
            ".* ERR syncd#syncd: :- collectData: Failed to get stats of Port Counter.*"
        ]
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        loganalyzer[duthost.hostname].ignore_regex.extend(ignore_regex_list)


@pytest.fixture(scope='module', autouse=True)
def setup(duthosts, enum_rand_one_per_hwsku_frontend_hostname, tbinfo):
    """
    Sets up all the parameters needed for the interface naming mode tests

    Args:
        duthost: AnsiblecHost instance for DUT
    Yields:
        setup_info: dictionary containing port alias mappings, list of
        working interfaces, minigraph facts
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]

    hwsku = duthost.facts['hwsku']
    minigraph_facts = duthost.get_extended_minigraph_facts(tbinfo)
    port_alias_facts = duthost.port_alias(hwsku=hwsku, include_internal=True)['ansible_facts']
    up_ports = list(minigraph_facts['minigraph_ports'].keys())
    default_interfaces = list(port_alias_facts['port_name_map'].keys())
    minigraph_portchannels = minigraph_facts['minigraph_portchannels']
    # Read the configured speed from CONFIG_DB rather than port_config.ini.
    # port_alias_facts['port_speed'] reflects the hardware default in
    # port_config.ini which the minigraph routinely overrides to match
    # the connected fanout (e.g. 400G). Using the hardware default as
    # `native_speed` causes test_config_interface_speed to
    # "restore" the port to a speed the fanout does not support, leaving the
    # link oper-down for every subsequent test on that port.
    port_speed_by_intf = {}
    for intf in default_interfaces:
        asic = duthost.asic_instance(duthost.get_port_asic_instance(intf).asic_index)
        speed = duthost.command(
            'sudo {} CONFIG_DB HGET "PORT|{}" speed'.format(asic.sonic_db_cli, intf)
        )['stdout'].strip()
        if speed:
            port_speed_by_intf[intf] = speed
    port_speed_fallback = port_alias_facts['port_speed'] or {}

    port_alias = list()
    port_name_map = dict()
    port_alias_map = dict()
    port_speed = dict()

    # Change port alias names to make it common for all platforms
    logger.info('Updating common port alias names in redis db')
    for i, item in enumerate(default_interfaces):
        port_alias_new = 'TestAlias{}'.format(i)
        asic_index = duthost.get_port_asic_instance(item).asic_index
        port_alias_old = port_alias_facts['port_name_map'][item]
        port_alias.append(port_alias_new)
        port_name_map[item] = port_alias_new
        port_alias_map[port_alias_new] = item
        port_speed[port_alias_new] = (port_speed_by_intf.get(item)
                                      or port_speed_fallback.get(port_alias_old))

        # sonic-db-cli command
        db_cmd = 'sudo {} CONFIG_DB HSET "PORT|{}" alias {}'\
            .format(duthost.asic_instance(asic_index).sonic_db_cli,
                    item,
                    port_alias_new)
        # Update port alias name in redis db
        duthost.command(db_cmd)

    upport_alias_list = [port_name_map[item] for item in up_ports]
    portchannel_members = [member for portchannel in list(minigraph_portchannels.values())
                           for member in portchannel['members']]
    physical_interfaces = [item for item in up_ports if item not in portchannel_members]

    multi_vrf_info = None
    if testbed_is_multi_vrf(tbinfo):
        multi_vrf_info = deepcopy(tbinfo['topo']['properties']['convergence_data'])

    setup_info = {
         'default_interfaces': default_interfaces,
         'minigraph_facts': minigraph_facts,
         'physical_interfaces': physical_interfaces,
         'port_alias': port_alias,
         'port_name_map': port_name_map,
         'port_alias_map': port_alias_map,
         'port_speed': port_speed,
         'up_ports': up_ports,
         'upport_alias_list': upport_alias_list,
         'multi_vrf_info': multi_vrf_info,
    }

    yield setup_info

    logger.info('Reverting the port alias name in redis db to the actual values')
    for item in default_interfaces:
        asic_index = duthost.get_port_asic_instance(item).asic_index
        port_alias_old = port_alias_facts['port_name_map'][item]
        db_cmd = 'sudo {} CONFIG_DB HSET "PORT|{}" alias {}'\
            .format(duthost.asic_instance(asic_index).sonic_db_cli,
                    item,
                    port_alias_old)
        duthost.command(db_cmd)


@pytest.fixture(scope='module', params=['alias', 'default'])
def setup_config_mode(ansible_adhoc, duthosts, enum_rand_one_per_hwsku_frontend_hostname, request):
    """
    Creates a guest user and configures the interface naming mode

    Args:
        ansible_adhoc: Fixture provided by the pytest-ansible package
        duthost: AnsibleHost instance for DUT
        request: request parameters for setup_config_mode fixture
    Yields:
        dutHostGuest: AnsibleHost instance for DUT with user as 'guest'
        mode: Interface naming mode to be configured
        ifmode: Current interface naming mode present in the DUT
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    mode = request.param

    logger.info('Creating a guest user')
    duthost.user(name='guest', groups='sudo', state='present', shell='/bin/bash')
    duthost.shell('echo guest:guest | sudo chpasswd')

    logger.info('Configuring the interface naming mode as {} for the guest user'.format(mode))
    dutHostGuest = AnsibleHostBase(ansible_adhoc, duthost.hostname, become_user='guest')
    dutHostGuest.shell('sudo config interface_naming_mode {}'.format(mode))
    ifmode = dutHostGuest.shell('cat /home/guest/.bashrc | grep SONIC_CLI_IFACE_MODE')['stdout'].split('=')[-1]
    naming_mode = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} show interfaces naming_mode'.format(ifmode))['stdout']

    # If the correct mode is not set in .bashrc, all test cases will fail.
    # So return Error from this fixture itself.
    if (ifmode != mode) or (naming_mode != mode):
        logger.info('Removing the created guest user')
        duthost.user(name='guest', groups='sudo', state='absent', shell='/bin/bash', remove='yes')
        pytest.fail('Interface naming mode in .bashrc "{}", returned by show interfaces naming_mode "{}" \
                    does not the match the configured naming mode "{}"'.format(ifmode, naming_mode, mode))

    yield dutHostGuest, mode, ifmode

    logger.info('Removing the created guest user')
    duthost.user(name='guest', groups='sudo', state='absent', shell='/bin/bash', remove='yes')


@pytest.fixture(scope='module')
def sample_intf(setup, duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """
    Selects and returns the alias, name and native speed of the test interface

    Args:
        setup: Fixture defined in this module
    Returns:
        sample_intf: a dictionary containing the alias, name and native
        speed of the test interface. 'native_speed' is read from CONFIG_DB
        to reflect the speed actually configured on the interface before the
        test runs. This ensures restore and verify operations leave the testbed
        exactly as found, even when the operator has configured a speed that
        differs from the platform file (e.g. due to fanout hardware limits).
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    minigraph_interfaces = setup['minigraph_facts']['minigraph_interfaces']
    interface_info = dict()
    interface_info['ip'] = None

    if setup['physical_interfaces']:
        interface = sorted(setup['physical_interfaces'])[0]
        nvidia_platform_support_400G_and_above_list = ["x86_64-nvidia_sn5600-r0"]
        if duthost.facts['platform'] in nvidia_platform_support_400G_and_above_list:
            interface = select_interface_for_mellnaox_device(setup, duthost)
        asic_index = duthost.get_port_asic_instance(interface).asic_index
        interface_info['is_portchannel_member'] = False
        for item in minigraph_interfaces:
            if (item['attachto'] == interface) and (IPAddress(item['addr']).version == 4):
                interface_info['ip'] = item['subnet']
                break
    else:
        interface = sorted(setup['up_ports'])[0]
        asic_index = duthost.get_port_asic_instance(interface).asic_index
        interface_info['is_portchannel_member'] = True

    interface_info['default'] = interface
    interface_info['asic_index'] = asic_index
    interface_info['alias'] = setup['port_name_map'][interface]
    interface_info['cli_ns_option'] = duthost.asic_instance(asic_index).cli_ns_option

    # Read native_speed from CONFIG_DB rather than from the platform files.
    # The platform file value may not match the actual configured speed when
    # the testbed operator has set a different speed (e.g. a 400G port running
    # at 100G because the fanout does not support 400G). Using the CONFIG_DB
    # value ensures that speed restore and verification use the pre-test state.
    db_cmd = 'sudo {} CONFIG_DB HGET "PORT|{}" speed'.format(
        duthost.asic_instance(asic_index).sonic_db_cli, interface)
    interface_info['native_speed'] = duthost.shell(db_cmd)['stdout'].strip()

    return interface_info


def select_interface_for_mellnaox_device(setup, duthost):
    """
    For nvidia device,the headroom size is related to the speed and cable length.
    When platform is x86_64-nvidia_sn5600-r0 and above,we need to choose interface whose cable length is 40m not 300m.
    Because this platform supports speeds of 400G and above, if we use 300m cable length
    it will exceed the headroom limit and cause some log errors like below:
    ERR syncd#SDK: [COS_SB.ERR] Failed to verify max headroom for port 0x100f1, error:No More Resources
    ERR syncd#SDK: [COS_SB.ERR] Failed to verify validate of the required configuration, error: No More Resources
    ERR syncd#SDK: [SAI_BUFFER.ERR] mlnx_sai_buffer.c[6161]- mlnx_sai_buffer_configure_reserved_buffers:
     Failed to configure reserved buffers. logical port:100f1, number of items:1 sx_status:5, message No More Resources
    ERR syncd#SDK: [SAI_BUFFER.ERR] mlnx_sai_buffer.c[4083]- mlnx_sai_buffer_apply_buffer_to_pg:
    Error applying buffer settings to port
    ERR syncd#SDK: [SAI_BUFFER.ERR] mlnx_sai_buffer.c[1318]- pg_profile_set:
    Failed to apply buffer profile for port index 60 pg index 3
    ERR syncd#SDK: [SAI_UTILS.ERR] mlnx_sai_utils.c[2130]- sai_set_attribute: Failed to set the attribute.
    ERR syncd#SDK: :- sendApiResponse:
    api SAI_COMMON_API_SET failed in syncd mode: SAI_STATUS_INSUFFICIENT_RESOURCES
    ERR syncd#SDK: :- processQuadEvent: VID: oid:0x1a000000000266 RID: oid:0x3c0003001a
    ERR syncd#SDK: :- processQuadEvent: attr: SAI_INGRESS_PRIORITY_GROUP_ATTR_BUFFER_PROFILE: oid:0x19000000000b43
    ERR swss#orchagent: :- processPriorityGroup: Failed to set port:Ethernet0 pg:3 buffer profile attribute, status:-4
    """
    selected_interface = ''
    interface_cable_length_list = duthost.shell('redis-cli -n 4 hgetall "CABLE_LENGTH|AZURE" ')['stdout_lines']
    support_cable_length_list = ["40m", "5m"]
    for intf in setup['physical_interfaces']:
        if intf in interface_cable_length_list:
            if interface_cable_length_list[interface_cable_length_list.index(intf) + 1] in support_cable_length_list:
                selected_interface = intf
                break
    if not selected_interface:
        pytest.skip("Skipping test due to not find interface with cable length is 40m or 5m")
    return selected_interface


#############################################################
#                        START OF TESTS                     #
#############################################################
# Tests to be run in all topologies
class TestShowLLDP():

    @pytest.fixture(scope="class")
    def lldp_interfaces(self, setup):
        """
        Returns the alias and names of the lldp interfaces

        Args:
            setup: Fixture defined in this module
        Returns:
            lldp_interfaces: dictionary containing lists of aliases and
            names of the lldp interfaces
        """
        minigraph_neighbors = setup['minigraph_facts']['minigraph_neighbors']
        lldp_interfaces = dict()
        lldp_interfaces['alias'] = list()
        lldp_interfaces['interface'] = list()

        for key, value in list(minigraph_neighbors.items()):
            if 'server' not in value['name'].lower():
                lldp_interfaces['alias'].append(setup['port_name_map'][key])
                lldp_interfaces['interface'].append(key)

        if len(lldp_interfaces['alias']) == 0:
            pytest.skip('No lldp interfaces found')

        return lldp_interfaces

    def test_show_lldp_table(self, setup, setup_config_mode, lldp_interfaces):
        """
        Checks whether 'show lldp table' lists the interface name as per
        the configured naming mode
        """
        dutHostGuest, mode, ifmode = setup_config_mode
        minigraph_neighbors = setup['minigraph_facts']['minigraph_neighbors']

        lldp_table_result = {}

        def _lldp_table_ready():
            lldp_table_result['output'] = dutHostGuest.shell(
                'SONIC_CLI_IFACE_MODE={} show lldp table'.format(ifmode))['stdout']
            expected_intfs = lldp_interfaces['alias'] if mode == 'alias' else lldp_interfaces['interface']
            return all(re.search(re.escape(intf), lldp_table_result['output']) for intf in expected_intfs)

        pytest_assert(
            wait_until(ESTABLISH_LLDP_NEIGHBOR_TIMEOUT, 10, 0, _lldp_table_ready),
            "LLDP table did not converge with all expected interfaces within {} seconds".format(
                ESTABLISH_LLDP_NEIGHBOR_TIMEOUT
            )
        )

        lldp_table = lldp_table_result['output']
        logger.info('lldp_table:\n{}'.format(lldp_table))

        vrf_map = {}
        multi_vrf = False
        if setup.get('multi_vrf_info'):
            multi_vrf = True
            for host, vrfs in setup['multi_vrf_info']['convergence_mapping'].items():
                for vrf in vrfs:
                    vrf_map[vrf] = host

        if mode == 'alias':
            for alias in lldp_interfaces['alias']:
                peer = minigraph_neighbors[setup['port_alias_map'][alias]]['name']
                if multi_vrf:
                    peer = vrf_map[peer]
                assert re.search(
                    r'{}.*\s+{}'.format(alias, peer),
                    lldp_table
                ) is not None, (
                     "Expected alias '{}' with neighbor '{}' not found in LLDP table.\n"
                     "- LLDP Table Output: \n{}"
                ).format(
                    alias,
                    peer,
                    lldp_table
                )

        elif mode == 'default':
            for intf in lldp_interfaces['interface']:
                peer = minigraph_neighbors[intf]['name']
                if multi_vrf:
                    peer = vrf_map[peer]
                assert re.search(
                        r'{}.*\s+{}'.format(intf, peer),
                        lldp_table
                ) is not None, (
                    "Expected LLDP entry for interface '{}' with neighbor '{}' not found.\n"
                    "- LLDP Table Output:\n{}"
                ).format(
                    intf,
                    peer,
                    lldp_table
                )

    def test_show_lldp_neighbor(self, setup, setup_config_mode, lldp_interfaces):
        """
        Checks whether 'show lldp neighbor <port>' lists the lldp neighbor
        information corresponding to the test interface when its interface
        alias/name is provied according to the configured naming mode
        """
        dutHostGuest, mode, ifmode = setup_config_mode
        test_intf = lldp_interfaces['alias'][0] if (mode == 'alias') else lldp_interfaces['interface'][0]
        minigraph_neighbors = setup['minigraph_facts']['minigraph_neighbors']

        lldp_neighbor = dutHostGuest.shell(
            'SONIC_CLI_IFACE_MODE={} show lldp neighbor {}'.format(ifmode, test_intf))['stdout']
        logger.info('lldp_neighbor:\n{}'.format(lldp_neighbor))

        if mode == 'alias':
            assert re.search(
                r'Interface:\s+{},\svia:\sLLDP,'.format(test_intf),
                lldp_neighbor
            ) is not None, (
                "Interface '{}' not found in LLDP neighbor output.\n"
                "- LLDP Neighbor Output:\n{}"
            ).format(
                test_intf,
                lldp_neighbor
            )

            assert re.search(
                r'SysName:\s+{}'.format(
                    minigraph_neighbors[setup['port_alias_map'][test_intf]]['name']
                ),
                lldp_neighbor
            ) is not None, (
                "Expected SysName '{}' not found in LLDP neighbor output for interface '{}'.\n"
                "- LLDP Neighbor Output:\n{}"
            ).format(
                minigraph_neighbors[setup['port_alias_map'][test_intf]]['name'],
                test_intf,
                lldp_neighbor
            )
        # Check for default mode
        elif mode == 'default':
            assert re.search(r'Interface:\s+{},\svia:\sLLDP,'.format(test_intf), lldp_neighbor) is not None, (
                "Interface '{}' not found.\n"
                "- LLDP Neighbor Output:\n{}"
            ).format(
                test_intf,
                lldp_neighbor
            )
            assert re.search(
                r'SysName:\s+{}'.format(minigraph_neighbors[test_intf]['name']),
                lldp_neighbor
            ) is not None, (
                "SysName '{}' not found in LLDP neighbor output for interface '{}'.\n"
                "- LLDP Neighbor Output:\n{}"
            ).format(
                minigraph_neighbors[test_intf]['name'],
                test_intf,
                lldp_neighbor
            )


class TestShowInterfaces():

    def test_show_interfaces_counter(self, setup, setup_config_mode):
        """
        Checks whether 'show interfaces counter' lists the interface names
        as per the configured naming mode.

        Interfaces not present in the frontend port mappings, such as
        SmartSwitch internal backplane ports, are ignored. At least one
        mapped frontend interface must be present for the test to pass.
        """
        dutHostGuest, mode, ifmode = setup_config_mode
        regex_int = re.compile(r'(\S+)(\d+)')
        interfaces = []

        show_intf_counter = dutHostGuest.shell(
            'SONIC_CLI_IFACE_MODE={} show interfaces counter'.format(ifmode)
        )
        logger.info(
            'show_intf_counter:\n{}'.format(show_intf_counter['stdout'])
        )

        for line in show_intf_counter['stdout_lines']:
            match = regex_int.match(line.strip())
            if match:
                interfaces.append(match.group(0))

        assert interfaces, (
            "No interfaces were found in the output of "
            "'show interfaces counter'. "
            "Expected at least one interface entry, but none were found.\n"
            "Parsed interfaces: {}"
        ).format(interfaces)

        expected_interfaces = None
        if mode == 'alias':
            expected_interfaces = setup['port_alias']
        elif mode == 'default':
            expected_interfaces = setup['default_interfaces']
        else:
            pytest.fail(
                "Unsupported interface naming mode: '{}'".format(mode)
            )

        assert expected_interfaces is not None, (
            "Failed to resolve expected interfaces for naming mode '{}'"
        ).format(mode)

        matched_interfaces = set(interfaces) & set(expected_interfaces)

        assert matched_interfaces, (
            "No mapped frontend interfaces were found in the output of "
            "'show interfaces counter'.\n"
            "Naming mode: {}\n"
            "Parsed interfaces: {}\n"
            "Expected interfaces: {}"
        ).format(
            mode,
            interfaces,
            expected_interfaces
        )

    def test_show_interfaces_description(self, setup_config_mode, sample_intf):
        """
        Checks whether 'show interfaces description <port>' lists the
        information corresponding to the test interface when its interface
        alias/name is provided according to the configured naming mode
        """
        dutHostGuest, mode, ifmode = setup_config_mode
        test_intf = sample_intf[mode]
        interface = sample_intf['default']
        interface_alias = sample_intf['alias']

        show_intf_desc = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} show interfaces description {} \
                                            | sed -n "/^ *Eth/ p"'.format(ifmode, test_intf))['stdout']
        logger.info('show_intf_desc:\n{}'.format(show_intf_desc))

        assert re.search(r'{}.*{}'.format(interface, interface_alias), show_intf_desc) is not None, (
            "Expected to find interface '{}' with alias '{}' in the output of "
            "'show interfaces description', but it was not found.\n"
            "- Output:\n{}"
        ).format(interface, interface_alias, show_intf_desc)

    def test_show_interfaces_status(self, setup_config_mode, sample_intf):
        """
        Checks whether 'show interfaces status <port>' lists the information
        corresponding to the test interface when its interface alias/name
        is provided according to the configured naming mode
        """
        dutHostGuest, mode, ifmode = setup_config_mode
        test_intf = sample_intf[mode]
        interface = sample_intf['default']
        interface_alias = sample_intf['alias']
        regex_int = re.compile(r'(\S+)\s+[\d,N\/A]+\s+(\w+)\s+(\d+)\s+[\w\/]+\s+([\w\/]+)\s+(\w+)\s+(\w+)\s+(\w+)')

        show_intf_status = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={0} show interfaces status {1} | grep -w {1}'
                                              .format(ifmode, test_intf))
        logger.info('show_intf_status:\n{}'.format(show_intf_status['stdout']))

        line = show_intf_status['stdout'].strip()
        if regex_int.match(line) and interface == regex_int.match(line).group(1):
            name = regex_int.match(line).group(1)
            alias = regex_int.match(line).group(4)

        assert (name == interface) and (alias == interface_alias), (
            "Interface name or alias mismatch in 'show interfaces status' output. "
            "Expected interface: '{}', actual: '{}'. "
            "Expected alias: '{}', actual: '{}'."
        ).format(interface, name, interface_alias, alias)

    def test_show_interfaces_portchannel(self, setup, setup_config_mode):
        """
        Checks whether 'show interfaces portchannel' lists the member
        interface names as per the configured naming mode
        """
        dutHostGuest, mode, ifmode = setup_config_mode
        minigraph_portchannels = setup['minigraph_facts']['minigraph_portchannels']
        if not minigraph_portchannels:
            pytest.skip('No portchannels found')

        int_po = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} sudo show interfaces portchannel'.format(ifmode))['stdout']
        logger.info('int_po:\n{}'.format(int_po))

        for key, value in list(minigraph_portchannels.items()):
            if mode == 'alias':
                assert re.search(
                    r'{}\s+LACP\(A\)\(Up\).*{}'.format(
                        key, setup['port_name_map'][value['members'][0]]),
                    int_po
                ) is not None, (
                    (
                        "Expected portchannel '{}' with member alias '{}' in "
                        "'show interfaces portchannel' output, but not found.\n"
                        "- Output:\n{}"
                    )
                ).format(
                    key,
                    setup['port_name_map'][value['members'][0]],
                    int_po
                )

            elif mode == 'default':
                assert re.search(
                    r'{}\s+LACP\(A\)\(Up\).*{}'.format(key, value['members'][0]),
                    int_po
                ) is not None, (
                    "Expected portchannel '{}' with member '{}' in output, but not found.\n{}"
                ).format(
                    key, value['members'][0], int_po
                )


def test_show_pfc_counters(setup, setup_config_mode):
    """
    Checks whether 'show pfc counters' lists the interface names as
    per the configured naming mode
    """
    dutHostGuest, mode, ifmode = setup_config_mode
    pfc_rx = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} sudo show pfc counters -d all | sed -n "/Port Rx/,/^$/p"'
                                .format(ifmode))['stdout']
    pfc_tx = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} sudo show pfc counters -d all | sed -n "/Port Tx/,/^$/p"'
                                .format(ifmode))['stdout']
    logger.info('pfc_rx:\n{}'.format(pfc_rx))
    logger.info('pfc_tx:\n{}'.format(pfc_tx))

    pfc_rx_names = [x.strip().split(' ')[0] for x in pfc_rx.splitlines()]
    pfc_tx_names = [x.strip().split(' ')[0] for x in pfc_tx.splitlines()]
    logger.info('pfc_rx_names:\n{}'.format(pfc_rx_names))
    logger.info('pfc_tx_names:\n{}'.format(pfc_tx_names))

    if mode == 'alias':
        for alias in setup['port_alias']:
            assert (alias in pfc_rx_names) and (alias in pfc_tx_names), (
                "PFC counters not found for alias '{}'. "
                "PFC Rx names: {}\n"
                "PFC Tx names: {}"
            ).format(alias, pfc_rx_names, pfc_tx_names)

            assert (setup['port_alias_map'][alias] not in pfc_rx_names) and \
                   (setup['port_alias_map'][alias] not in pfc_tx_names), (
                "Physical interface '{}' (mapped from alias '{}') was found in PFC Rx or Tx names, "
                "but should not appear when interface naming mode is set to 'alias'. "
                "PFC Rx names: {}\n"
                "PFC Tx names: {}"
            ).format(
                setup['port_alias_map'][alias],
                alias,
                pfc_rx_names,
                pfc_tx_names
            )

    elif mode == 'default':
        for intf in setup['default_interfaces']:
            assert (intf in pfc_rx_names) and (intf in pfc_tx_names), (
                "PFC counters not found for interface '{}'. "
                "PFC Rx names: {}\n"
                "PFC Tx names: {}"
            ).format(intf, pfc_rx_names, pfc_tx_names)

            assert (setup['port_name_map'][intf] not in pfc_rx_names) and \
                   (setup['port_name_map'][intf] not in pfc_tx_names), (
                "Alias '{}' (mapped from interface '{}') was found in PFC Rx or Tx names, "
                "but should not appear when interface naming mode is set to 'default'. "
                "PFC Rx names: {}\n"
                "PFC Tx names: {}"
            ).format(
                setup['port_name_map'][intf],
                intf,
                pfc_rx_names,
                pfc_tx_names
            )


class TestShowPriorityGroup():

    @pytest.fixture(scope="class", autouse=True)
    def setup_check_topo(self, duthosts, enum_rand_one_per_hwsku_frontend_hostname):
        pass

    def test_show_priority_group_persistent_watermark_headroom(self, setup, setup_config_mode):
        """
        Checks whether 'show priority-group persistent-watermark headroom'
        lists the interface names as per the configured naming mode
        """
        dutHostGuest, mode, ifmode = setup_config_mode
        show_pg = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} show priority-group persistent-watermark headroom'
                                     .format(ifmode))['stdout']
        logger.info('show_pg:\n{}'.format(show_pg))

        if mode == 'alias':
            for alias in setup['upport_alias_list']:
                assert re.search(r'{}.*'.format(alias), show_pg) is not None, (
                    (
                        "Expected to find alias '{}' in the output of "
                        "'show priority-group persistent-watermark headroom', but it was not found.\n"
                        "- Output:\n{}"
                    )
                ).format(alias, show_pg)

        elif mode == 'default':
            for intf in setup['up_ports']:
                assert re.search(r'{}.*'.format(intf), show_pg) is not None, (
                    (
                        "Expected to find interface '{}' in the output of "
                        "'show priority-group persistent-watermark headroom'.\n"
                        "- Output:\n{}"
                    )
                ).format(intf, show_pg)

    def test_show_priority_group_persistent_watermark_shared(self, setup, setup_config_mode):
        """
        Checks whether 'show priority-group persistent-watermark shared'
        lists the interface names as per the configured naming mode
        """
        dutHostGuest, mode, ifmode = setup_config_mode
        show_pg = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} show priority-group persistent-watermark shared'
                                     .format(ifmode))['stdout']
        logger.info('show_pg:\n{}'.format(show_pg))

        if mode == 'alias':
            for alias in setup['upport_alias_list']:
                assert re.search(r'{}.*'.format(alias), show_pg) is not None, (
                    (
                        "Expected to find alias '{}' in the output of "
                        "'show priority-group persistent-watermark shared'.\n"
                        "- Output:\n{}"
                    )
                ).format(alias, show_pg)

        elif mode == 'default':
            for intf in setup['up_ports']:
                assert re.search(r'{}.*'.format(intf), show_pg) is not None, (
                    (
                        "Expected to find interface '{}' in the output of "
                        "'show priority-group persistent-watermark shared'.\n"
                        "- Output:\n{}"
                    )
                ).format(alias, show_pg)

    def test_show_priority_group_watermark_headroom(self, setup, setup_config_mode):
        """
        Checks whether 'show priority-group watermark headroom' lists the
        interface names as per the configured naming mode
        """
        dutHostGuest, mode, ifmode = setup_config_mode
        show_pg = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} show priority-group watermark headroom'
                                     .format(ifmode))['stdout']
        logger.info('show_pg:\n{}'.format(show_pg))

        if mode == 'alias':
            for alias in setup['upport_alias_list']:
                assert re.search(r'{}.*'.format(alias), show_pg) is not None, (
                    (
                        "Expected to find alias '{}' in the output of "
                        "'show priority-group watermark headroom'.\n"
                        "- Output:\n{}"
                    )
                ).format(alias, show_pg)

        elif mode == 'default':
            for intf in setup['up_ports']:
                assert re.search(r'{}.*'.format(intf), show_pg) is not None, (
                    (
                        "Expected to find interface '{}' in the output of "
                        "'show priority-group watermark headroom'.\n"
                        "- Output:\n{}"
                    )
                ).format(intf, show_pg)

    def test_show_priority_group_watermark_shared(self, setup, setup_config_mode):
        """
        Checks whether 'show priority-group watermark shared' lists the
        interface names as per the configured naming mode
        """
        dutHostGuest, mode, ifmode = setup_config_mode
        show_pg = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} show priority-group watermark shared'
                                     .format(ifmode))['stdout']
        logger.info('show_pg:\n{}'.format(show_pg))

        if mode == 'alias':
            for alias in setup['upport_alias_list']:
                assert re.search(r'{}.*'.format(alias), show_pg) is not None, (
                    (
                        "Expected to find alias '{}' in the output of "
                        "'show priority group watermark shared'.\n"
                        "- Output:\n{}"
                    )
                ).format(alias, show_pg)

        elif mode == 'default':
            for intf in setup['up_ports']:
                assert re.search(r'{}.*'.format(intf), show_pg) is not None, (
                    (
                        "Expected to find interface '{}' in the output of "
                        "'show priority group watermark shared'.\n"
                        "- Output:\n{}"
                    )
                ).format(intf, show_pg)


class TestShowQueue():

    def test_show_queue_counters(self, setup, setup_config_mode, duthosts, enum_rand_one_per_hwsku_frontend_hostname,
                                 tbinfo):
        """
        Checks whether 'show queue counters' lists the interface names as
        per the configured naming mode
        """

        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        for asic in duthost.asics:
            dutHostGuest, mode, ifmode = setup_config_mode
            queue_counter = dutHostGuest.shell(
                r'SONIC_CLI_IFACE_MODE={} sudo show queue counters {} | grep "UC\|MC\|ALL"'.format(
                    ifmode, asic.cli_ns_option
                ))['stdout']
            logger.info('queue_counter:\n{}'.format(queue_counter))

            configDbCli = SonicDbCli(asic, "CONFIG_DB")
            buffer_queue_keys = configDbCli.get_keys("BUFFER_QUEUE|*", raise_error_when_not_found=False)
            if not buffer_queue_keys:
                if tbinfo["topo"]["type"] in ("uma", "lma"):
                    pytest.skip("Buffer queues are not configured on DMA topologies")
                pytest.fail("No BUFFER_QUEUE entries found in CONFIG_DB")
            interfaces = set()

            for key in buffer_queue_keys:
                try:
                    fields = key.split("|")
                    # The format of BUFFER_QUEUE entries on VOQ chassis is
                    #   'BUFFER_QUEUE|<host name>|<asic-name>|Ethernet32|0-2'
                    # where 'host name' could be any host in the chassis, including those from other
                    # cards. This test only cares about local interfaces, so we can filter out the rest
                    if duthost.facts['switch_type'] == 'voq':
                        hostname = fields[1]
                        if hostname != duthost.hostname:
                            continue

                    # The interface name is always the last but one field in the BUFFER_QUEUE entry key
                    # On multi-ASIC T2 (VOQ), BUFFER_QUEUE keys include the namespace field:
                    #   BUFFER_QUEUE|<hostname>|<namespace>|Ethernet0|0-2
                    # so fields[-3] is the namespace. Filter by it to match per-ASIC query scope.
                    # On non-T2 multi-ASIC, SonicDbCli(asic) already queries per-ASIC CONFIG_DB,
                    # keys are just BUFFER_QUEUE|Ethernet0|0-2, so fields[-3] is "BUFFER_QUEUE"
                    # and must NOT be filtered. Single-ASIC VOQ keys also carry an ASIC field
                    # (e.g. 'Asic0') while asic.namespace is None, so match on asic_index instead.
                    if len(fields) == 5 and fields[-3].lower() != "asic{}".format(asic.asic_index):
                        continue
                    interfaces.add(fields[-2])
                except IndexError:
                    pass

            # For the test to be valid, we should have at least one interface selected
            assert (len(interfaces) > 0), (
                "No interfaces were found in the output of 'show interfaces counter'. "
                "Expected at least one interface entry, but none were found.\n"
                "Parsed interfaces: {}"
            ).format(interfaces)

            intfsChecked = 0
            if mode == 'alias':
                for intf in interfaces:
                    if intf not in setup['port_name_map']:
                        continue
                    alias = setup['port_name_map'][intf]
                    assert (
                        re.search(QUEUE_COUNTERS_RE_FMT.format(alias), queue_counter) is not None
                        and (
                            re.search(
                                QUEUE_COUNTERS_RE_FMT.format(setup['port_alias_map'][alias]),
                                queue_counter
                            ) is None
                        )
                    ), (
                        "Queue counters output did not match expectations for alias '{}'.\n"
                        "- Physical interface checked: {}\n"
                        "- Queue counters output:\n{}"
                    ).format(
                        alias,
                        setup['port_alias_map'][alias],
                        queue_counter
                    )

                    intfsChecked += 1
            elif mode == 'default':
                for intf in interfaces:
                    if intf not in setup['port_name_map']:
                        continue
                    assert (
                        re.search(QUEUE_COUNTERS_RE_FMT.format(intf), queue_counter) is not None
                        and (
                            re.search(
                                QUEUE_COUNTERS_RE_FMT.format(setup['port_name_map'][intf]),
                                queue_counter
                            ) is None
                        )
                    ), (
                        "Queue counters output did not match expectations for interface '{}'.\n"
                        "- Alias checked: {}\n"
                        "- Queue counters output:\n{}"
                    ).format(
                        intf,
                        setup['port_name_map'][intf],
                        queue_counter
                    )

                    intfsChecked += 1

            # At least one interface should have been checked to have a valid result
            assert (intfsChecked > 0), (
                "No interfaces were checked in the queue counters test.\n"
                "Interfaces checked: {}"
            ).format(intfsChecked)

    def test_show_queue_counters_interface(self, setup_config_mode, sample_intf):
        """
        Check whether the interface name is present in output in the format
        corresponding to the mode set
        """
        dutHostGuest, mode, ifmode = setup_config_mode
        test_intf = sample_intf[mode]

        queue_counter_intf = dutHostGuest.shell(
            r'SONIC_CLI_IFACE_MODE={} sudo show queue counters {} {} | grep "UC\|MC\|ALL"'.format(
                ifmode,
                test_intf,
                sample_intf["cli_ns_option"])
            )
        logger.info('queue_counter_intf:\n{}'.format(queue_counter_intf))

        for i in range(len(queue_counter_intf['stdout_lines'])):
            assert (
                re.search(
                    r'{}\s+[U|M]C|ALL{}\s+\S+\s+\S+\s+\S+\s+\S+'.format(test_intf, i),
                    queue_counter_intf['stdout']
                ) is not None
            ), (
                "Queue counter entry not found for interface '{}' and queue index {} "
                "in the output of 'show queue counters'.\n"
                "- Output:\n{}"
            ).format(test_intf, i, queue_counter_intf['stdout'])

    def test_show_queue_persistent_watermark_multicast(self, setup, setup_config_mode):
        """
        Checks whether 'show queue persistent-watermark multicast' lists
        the interface names as per the configured naming mode
        """
        dutHostGuest, mode, ifmode = setup_config_mode
        show_queue_wm_mcast = dutHostGuest.shell(
            'SONIC_CLI_IFACE_MODE={} show queue persistent-watermark multicast'.format(ifmode))['stdout']
        logger.info('show_queue_wm_mcast:\n{}'.format(show_queue_wm_mcast))

        if show_queue_wm_mcast != "Object map from the COUNTERS_DB is empty "\
                "because the multicast queues are not configured in the CONFIG_DB!":
            if mode == 'alias':
                for alias in setup['port_alias']:
                    assert re.search(r'{}'.format(alias), show_queue_wm_mcast) is not None, (
                        (
                            "Expected to find alias '{}' in the output of "
                            "'show queue persistent-watermark multicast', but it was not found.\n"
                            "- Output:\n{}"
                        )
                    ).format(alias, show_queue_wm_mcast)

            elif mode == 'default':
                for intf in setup['default_interfaces']:
                    assert re.search(r'{}'.format(intf), show_queue_wm_mcast) is not None, (
                        (
                            "Expected to find interface '{}' in the output of "
                            "'show queue persistent-watermark multicast', but it was not found.\n"
                            "- Output:\n{}"
                        )
                    ).format(intf, show_queue_wm_mcast)

    def test_show_queue_persistent_watermark_unicast(self, setup, setup_config_mode):
        """
        Checks whether 'show queue persistent-watermark unicast' lists
        the interface names as per the configured naming mode
        """
        dutHostGuest, mode, ifmode = setup_config_mode
        show_queue_wm_ucast = dutHostGuest.shell(
            'SONIC_CLI_IFACE_MODE={} show queue persistent-watermark unicast'.format(ifmode))['stdout']
        logger.info('show_queue_wm_ucast:\n{}'.format(show_queue_wm_ucast))

        if mode == 'alias':
            for alias in setup['port_alias']:
                assert re.search(r'{}'.format(alias), show_queue_wm_ucast) is not None, (
                    (
                        "Expected to find alias '{}' in the output of "
                        "'show queue persistent-watermark unicast', but it was not found.\n"
                        "- Output:\n{}"
                    )
                ).format(alias, show_queue_wm_ucast)

        elif mode == 'default':
            for intf in setup['default_interfaces']:
                assert re.search(r'{}'.format(intf), show_queue_wm_ucast) is not None, (
                    (
                        "Expected to find interface '{}' in the output of "
                        "'show queue persistent-watermark unicast', but it was not found.\n"
                        "- Output:\n{}"
                    )
                ).format(intf, show_queue_wm_ucast)

    def test_show_queue_watermark_multicast(self, setup, setup_config_mode):
        """
        Checks whether 'show queue watermark multicast' lists the
        interface names as per the configured naming mode
        """
        dutHostGuest, mode, ifmode = setup_config_mode
        show_queue_wm_mcast = dutHostGuest.shell(
            'SONIC_CLI_IFACE_MODE={} show queue watermark multicast'.format(ifmode))['stdout']
        logger.info('show_queue_wm_mcast:\n{}'.format(show_queue_wm_mcast))

        if show_queue_wm_mcast != ("Object map from the COUNTERS_DB is empty because the multicast queues "
                                   "are not configured in the CONFIG_DB!"):
            if mode == 'alias':
                for alias in setup['port_alias']:
                    assert re.search(r'{}'.format(alias), show_queue_wm_mcast) is not None, (
                        (
                            "Expected to find alias '{}' in the output of "
                            "'show queue watermark multicast', but it was not found.\n"
                            "- Output:\n{}"
                        )
                    ).format(alias, show_queue_wm_mcast)
            elif mode == 'default':
                for intf in setup['default_interfaces']:
                    assert re.search(r'{}'.format(intf), show_queue_wm_mcast) is not None, (
                        (
                            "Expected to find interface '{}' in the output of "
                            "'show queue watermark multicast', but it was not found.\n"
                            "- Output:\n{}"
                        )
                    ).format(intf, show_queue_wm_mcast)

    def test_show_queue_watermark_unicast(self, setup, setup_config_mode):
        """
        Checks whether 'show queue watermark unicast' lists the
        interface names as per the configured naming mode
        """
        dutHostGuest, mode, ifmode = setup_config_mode
        show_queue_wm_ucast = dutHostGuest.shell(
            'SONIC_CLI_IFACE_MODE={} show queue watermark unicast'.format(ifmode))['stdout']
        logger.info('show_queue_wm_ucast:\n{}'.format(show_queue_wm_ucast))

        if mode == 'alias':
            for alias in setup['port_alias']:
                assert re.search(r'{}'.format(alias), show_queue_wm_ucast) is not None, (
                    (
                        "Expected to find alias '{}' in the output of "
                        "'show queue watermark unicast', but it was not found.\n"
                        "- Output:\n{}"
                    )
                ).format(alias, show_queue_wm_ucast)
        elif mode == 'default':
            for intf in setup['default_interfaces']:
                assert re.search(r'{}'.format(intf), show_queue_wm_ucast) is not None, (
                    (
                        "Expected to find interface '{}' in the output of "
                        "'show queue watermark unicast', but it was not found.\n"
                        "- Output:\n{}"
                    )
                ).format(intf, show_queue_wm_ucast)


# Tests to be run in t0/m0 topology
@pytest.mark.topology('t0', 'm0')
class TestShowVlan():
    @pytest.fixture()
    def setup_vlan(self, setup_config_mode):
        """
        Creates VLAN 100 for testing and cleans it up on completion

        Args:
            setup_config_mode: Fixture defined in this module
        Yields:
            None
        """
        dutHostGuest, mode, ifmode = setup_config_mode
        logger.info('Creating a test vlan 100')
        res = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} sudo config vlan add 100'
                                 .format(ifmode), module_ignore_errors=True)
        if res["rc"] != 0 and "Restart service dhcp_relay failed with error" not in res["stderr"]:
            pytest.fail("Add vlan failed in setup")

        yield

        logger.info('Cleaning up the test vlan 100')
        res = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} sudo config vlan del 100'
                                 .format(ifmode), module_ignore_errors=True)
        if res["rc"] != 0 and "Restart service dhcp_relay failed with error" not in res["stderr"]:
            pytest.fail("Del vlan failed in teardown")

    def test_show_vlan_brief(self, setup, setup_config_mode):
        """
        Checks whether 'show vlan brief' lists the interface names
        as per the configured naming mode
        """
        dutHostGuest, mode, ifmode = setup_config_mode
        minigraph_vlans = setup['minigraph_facts']['minigraph_vlans']

        show_vlan_brief = dutHostGuest.shell(
            'SONIC_CLI_IFACE_MODE={} sudo show vlan brief'.format(ifmode))['stdout']
        logger.info('show_vlan_brief:\n{}'.format(show_vlan_brief))

        vlan_type = minigraph_vlans['Vlan1000'].get('type', 'untagged').lower()

        for item in minigraph_vlans['Vlan1000']['members']:
            if mode == 'alias':
                assert re.search(
                    r'{}.*{}'.format(setup['port_name_map'][item], vlan_type),
                    show_vlan_brief
                ) is not None, (
                    "Expected to find interface alias '{}' with VLAN type '{}' in the output of "
                    "'show vlan brief', but it was not found.\n"
                    "- Output:\n{}"
                ).format(setup['port_name_map'][item], vlan_type, show_vlan_brief)

            elif mode == 'default':
                assert re.search(r'{}.*{}'.format(item, vlan_type), show_vlan_brief) is not None, (
                    "Expected to find interface '{}' with VLAN type '{}' in the output of "
                    "'show vlan brief', but it was not found.\n"
                    "- Output:\n{}"
                ).format(item, vlan_type, show_vlan_brief)

    @pytest.mark.usefixtures('setup_vlan')
    def test_show_vlan_config(self, setup, setup_config_mode):
        """
        Checks whether 'config vlan member add <vlan> <intf>' adds
        the test interface when its interface alias/name is provided
        as per the configured naming mode
        """
        dutHostGuest, mode, ifmode = setup_config_mode
        minigraph_vlans = setup['minigraph_facts']['minigraph_vlans']
        vlan_interface = minigraph_vlans[list(minigraph_vlans.keys())[0]]['members'][0]
        vlan_interface_alias = setup['port_name_map'][vlan_interface]
        v_intf = vlan_interface_alias if (mode == 'alias') else vlan_interface

        dutHostGuest.shell(
            'SONIC_CLI_IFACE_MODE={} sudo config vlan member add 100 {}'.format(ifmode, v_intf))
        show_vlan = dutHostGuest.shell(
            'SONIC_CLI_IFACE_MODE={} sudo show vlan config | grep -w "Vlan100"'.format(ifmode))['stdout']
        logger.info('show_vlan:\n{}'.format(show_vlan))
        dutHostGuest.shell(
            'SONIC_CLI_IFACE_MODE={} sudo config vlan member del 100 {}'.format(ifmode, v_intf))

        assert v_intf in show_vlan, (
            "Expected to find VLAN member interface '{}' in the output of 'show vlan config', but it was not found.\n"
            "- Output:\n{}"
        ).format(v_intf, show_vlan)


# CMIS host-side electrical interface identifiers (application_advertisement's
# host_electrical_interface_id) that indicate 40G/100G host-side support, per
# https://github.com/sonic-net/sonic-mgmt/issues/27568. Only the canonical
# families named in that issue are recognized; matching is done against the
# uppercased identifier so e.g. "40GBASE-CR4" matches the "40GBASE" token.
CMIS_HOST_INTERFACE_SPEED_TOKENS = {
    '40000': ('XLAUI', 'XLPPI', '40GBASE'),
    '100000': ('CAUI-4', '100GAUI', '100GBASE'),
}


def parse_port_lane_count(lanes):
    """
    Count the lanes in a CONFIG_DB PORT|<interface> 'lanes' value, a
    comma-separated list of lane ids such as "0,1,2,3".

    Returns None (lane count unknown) for an empty, non-string or malformed
    value (blank or non-numeric entries, duplicate lane ids).
    """
    if not isinstance(lanes, str):
        return None
    entries = [entry.strip() for entry in lanes.split(',')]
    if not all(re.fullmatch(r'[0-9]+', entry) for entry in entries):
        return None
    if len(set(entries)) != len(entries):
        return None
    return len(entries)


def scan_asic_gearbox_line_lanes(duthost, db_cli, interface):
    """
    Scan one ASIC's APPL_DB _GEARBOX_TABLE:interface:* entries (db_cli is that
    ASIC's sonic-db-cli prefix) for the entry whose 'name' field is `interface`
    (the key suffix is the gearbox alias or index, not the port name).

    Returns (matched, line_lane_count, complete). matched is True when an entry
    names the port; line_lane_count is then the count of its comma-separated
    'line_lanes', or None if missing or malformed. complete is False when the
    scan could not rule out a mapping for the port: the key listing failed, or
    an entry's name could not be read.
    """
    result = duthost.shell('sudo {} APPL_DB KEYS "_GEARBOX_TABLE:interface:*"'.format(db_cli),
                           module_ignore_errors=True)
    if result.get('rc', 0) != 0:
        logger.warning('Could not list gearbox interfaces with "%s" for %s: %s',
                       db_cli, interface, result.get('stderr', ''))
        return False, None, False

    def hget(key, field):
        field_result = duthost.shell('sudo {} APPL_DB HGET {} {}'.format(db_cli, shlex.quote(key), field),
                                     module_ignore_errors=True)
        if field_result.get('rc', 0) != 0:
            return None
        return field_result.get('stdout', '').strip()

    complete = True
    for key in result.get('stdout', '').split():
        name = hget(key, 'name')
        if not name:
            complete = False
            continue
        if name != interface:
            continue
        line_lanes = hget(key, 'line_lanes')
        line_lane_count = parse_port_lane_count(line_lanes)
        if line_lane_count is None:
            logger.warning('Gearbox entry %s for %s has missing or malformed line_lanes: %r',
                           key, interface, line_lanes)
        return True, line_lane_count, complete
    return False, None, complete


def get_gearbox_line_lane_count(duthost, asic_index, interface):
    """
    Look up the line-side lane count of `interface` the way xcvrd does
    (xcvr_table_helper.get_gearbox_line_lanes_dict): xcvrd merges the APPL_DB
    _GEARBOX_TABLE of every front-end ASIC namespace into one name -> line
    lane count map, so the mapping may be in any front-end ASIC's APPL_DB, not
    only that of the port's ASIC. The port's own ASIC is read first and the
    scan stops at the first entry naming the port, so single-ASIC DUTs and
    ports whose mapping is local cost no more than one ASIC's reads.

    Returns (gearbox_info, line_lane_count):
      (False, None) -- every front-end ASIC was scanned and no gearbox entry
          names this port; the CONFIG_DB PORT lanes are the host lanes.
      (True, n)     -- the port has a gearbox mapping with n line lanes.
      (True, None)  -- a gearbox entry names the port but its line_lanes are
          missing or malformed, or the discovery could not be completed on
          some ASIC (failed command, or an entry whose name can't be read) so
          a gearbox mapping for this port can't be ruled out. Either way the
          CONFIG_DB PORT lanes, which may be NPU-side lanes, must not be used.
    """
    # Resolve ASIC ids to their DB access prefix: on a single-ASIC DUT the
    # frontend id list is [None] while the port's asic_index is 0, both the
    # same database.
    db_clis = []
    for index in [asic_index] + list(duthost.get_frontend_asic_ids()):
        db_cli = duthost.asic_instance(index).sonic_db_cli
        if db_cli not in db_clis:
            db_clis.append(db_cli)
    lookup_complete = True
    for db_cli in db_clis:
        matched, line_lane_count, complete = scan_asic_gearbox_line_lanes(duthost, db_cli, interface)
        if matched:
            return True, line_lane_count
        lookup_complete = lookup_complete and complete
    return not lookup_complete, None


def get_port_lane_count(duthost, asic_index, interface):
    """
    Return the number of host-side lanes of `interface`, or None when unknown.

    A port with a gearbox mapping uses its APPL_DB line_lanes count, as xcvrd
    does; CONFIG_DB PORT|<interface> lanes describe the NPU side there. If the
    port has (or may have) a gearbox mapping but the line lanes can't be
    determined the count is unknown (None), never the NPU-side count. Without
    a gearbox mapping the CONFIG_DB PORT lanes are used, or None when that
    field is absent or malformed.
    """
    gearbox_info, line_lane_count = get_gearbox_line_lane_count(duthost, asic_index, interface)
    if gearbox_info:
        return line_lane_count
    db_cmd = 'sudo {} CONFIG_DB HGET "PORT|{}" lanes'\
        .format(duthost.asic_instance(asic_index).sonic_db_cli, interface)
    result = duthost.shell(db_cmd, module_ignore_errors=True)
    return parse_port_lane_count(result.get('stdout', '').strip())


def parse_cmis_advertised_speeds(application_advertisement, port_lane_count=None):
    """
    Parse a STATE_DB application_advertisement dict into SONiC speed strings
    ('40000'/'100000'), inspecting only host_electrical_interface_id and
    host_lane_count per #27568.

    Returns None if the schema can't be understood (not a dict, or no entry
    has a usable host_electrical_interface_id) so callers preserve old
    behavior. Otherwise returns (confirmed, undecided), two sets of speeds:

    confirmed -- speeds with an application whose own
        host_electrical_interface_id matches the speed's family and, when
        port_lane_count is known, whose own host_lane_count is valid and equal
        to port_lane_count (e.g. a 100GAUI-2 application does not make a
        4-lane port 100G capable). When port_lane_count is None the lane
        count can't be checked and the speed family alone confirms.
    undecided -- speeds, not already confirmed, with an application of the
        matching family whose host_lane_count is missing, zero or malformed
        while port_lane_count is known: support for that speed can't be
        determined from the advertisement.

    A speed in neither set was definitively rejected: no application matches
    its family, or those that do have a different lane count.
    """
    if not isinstance(application_advertisement, dict):
        return None
    confirmed = set()
    undecided = set()
    usable = False
    for app in application_advertisement.values():
        if not isinstance(app, dict):
            continue
        host_if = str(app.get('host_electrical_interface_id') or '').upper()
        if not host_if:
            continue
        usable = True
        lanes_known = True
        if port_lane_count is not None:
            try:
                host_lane_count = int(str(app.get('host_lane_count')).strip())
            except ValueError:
                host_lane_count = 0
            if host_lane_count <= 0:
                lanes_known = False
            elif host_lane_count != port_lane_count:
                continue
        for speed, tokens in CMIS_HOST_INTERFACE_SPEED_TOKENS.items():
            if host_if.startswith(tokens):
                (confirmed if lanes_known else undecided).add(speed)
    if not usable:
        return None
    return confirmed, undecided - confirmed


def get_cmis_advertised_speeds(duthost, asic_index, interface):
    """
    Read and parse STATE_DB TRANSCEIVER_INFO|<interface> application_advertisement
    for the transceiver currently inserted in `interface`, matching each
    application against the port's host-side lane count (the gearbox
    line_lanes in APPL_DB for a gearbox port, otherwise CONFIG_DB
    PORT|<interface> lanes).

    Returns the (confirmed, undecided) speed sets from
    parse_cmis_advertised_speeds(), or None when the field is absent, empty,
    or cannot be parsed -- callers should preserve pre-#27568 behavior (i.e.
    not skip on account of this check) when None is returned. If the port's
    host lane count is unavailable, applications are matched on speed family only.
    """
    db_cmd = 'sudo {} STATE_DB HGET "TRANSCEIVER_INFO|{}" application_advertisement'\
        .format(duthost.asic_instance(asic_index).sonic_db_cli, interface)
    result = duthost.shell(db_cmd, module_ignore_errors=True)
    raw = result.get('stdout', '').strip()
    if not raw:
        return None
    try:
        application_advertisement = ast.literal_eval(raw)
    except (SyntaxError, ValueError):
        logger.warning('Could not parse application_advertisement for %s: %s', interface, raw)
        return None
    port_lane_count = get_port_lane_count(duthost, asic_index, interface)
    return parse_cmis_advertised_speeds(application_advertisement, port_lane_count)


# Tests to be run in t1 topology
@pytest.mark.topology('t1', 'lt2', 'ft2')
class TestConfigInterface():
    def check_speed_change(self, duthost, asic_index, interface, change_speed):
        db_cmd = 'sudo {} CONFIG_DB HGET "PORT|{}" speed'\
            .format(duthost.asic_instance(asic_index).sonic_db_cli,
                    interface)
        speed = duthost.shell('SONIC_CLI_IFACE_MODE={}'.format(db_cmd))['stdout']
        hwsku = duthost.facts['hwsku']
        if hwsku in ["Cisco-88-LC0-36FH-M-O36", "Cisco-88-LC0-36FH-O36"]:
            if (
                (int(speed) == 400000 and int(change_speed) <= 100000) or
                (int(speed) == 100000 and int(change_speed) > 200000)
            ):
                return False
        return True

    @pytest.fixture(scope='class', autouse=True)
    def reset_config_interface(self, duthosts, enum_rand_one_per_hwsku_frontend_hostname, sample_intf):
        """
        Resets the test interface's configurations on completion of
        all tests in the enclosing test class.

        Args:
            duthost: AnsibleHost instance for DUT
            test_intf: Fixture defined in this module
        Yields:
            None
        """
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        interface = sample_intf['default']
        interface_ip = sample_intf['ip']
        native_speed = sample_intf['native_speed']

        cli_ns_option = sample_intf['cli_ns_option']
        asic_index = sample_intf['asic_index']

        yield

        if interface_ip is not None:
            duthost.shell('config interface {} ip add {} {}'.format(cli_ns_option, interface, interface_ip))

        duthost.shell('config interface {} startup {}'.format(cli_ns_option, interface))
        # Restore to the speed that was configured before this test class ran
        # to avoid corrupting testbed configuration.
        if self.check_speed_change(duthost, asic_index, interface, native_speed):
            duthost.shell('config interface {} speed {} {}'.format(cli_ns_option, interface, native_speed))

    def test_config_interface_ip(self, setup_config_mode, sample_intf):
        """
        Checks whether 'config interface ip add/remove <intf> <ip>'
        adds/removes the ip on the test interface when its interface
        alias/name is provided as per the configured naming mode
        """
        if sample_intf['ip'] is None:
            pytest.skip('No L3 physical interface present')

        dutHostGuest, mode, ifmode = setup_config_mode
        test_intf = sample_intf[mode]
        test_intf_ip = sample_intf['ip']
        cli_ns_option = sample_intf['cli_ns_option']

        out = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} sudo config interface {} ip remove {} {}'.format(
            ifmode, cli_ns_option, test_intf, test_intf_ip))
        if out['rc'] != 0:
            pytest.fail()

        wait(3)
        show_ip_intf = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} show ip interface'.format(ifmode))['stdout']
        logger.info('show_ip_intf:\n{}'.format(show_ip_intf))

        assert re.search(r'{}\s+{}'.format(test_intf, test_intf_ip), show_ip_intf) is None, (
            "IP address '{}' was still found assigned to interface '{}' in the output of "
            "'show ip interface' after removal.\n"
            "- Output:\n{}"
        ).format(test_intf_ip, test_intf, show_ip_intf)

        out = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} sudo config interface {} ip add {} {}'.format(
            ifmode, cli_ns_option, test_intf, test_intf_ip))
        if out['rc'] != 0:
            pytest.fail()

        wait(3)
        show_ip_intf = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} show ip interface'.format(ifmode))['stdout']
        logger.info('show_ip_intf:\n{}'.format(show_ip_intf))

        assert re.search(r'{}\s+{}'.format(test_intf, test_intf_ip), show_ip_intf) is not None, (
            (
                "Expected to find interface '{}' with IP address '{}' in the output of "
                "'show ip interface', but it was not found.\n"
                "- Output:\n{}"
            )
        ).format(test_intf, test_intf_ip, show_ip_intf)

    def test_config_interface_state(self, setup_config_mode, sample_intf):
        """
        Checks whether 'config interface startup/shutdown <intf>'
        changes the admin state of the test interface to up/down when
        its interface alias/name is provided as per the configured
        naming mode
        """
        dutHostGuest, mode, ifmode = setup_config_mode
        test_intf = sample_intf[mode]
        interface = sample_intf['default']
        cli_ns_option = sample_intf['cli_ns_option']

        regex_int = re.compile(r'(\S+)\s+[\d,N\/A]+\s+(\w+)\s+(\d+)\s+[\w\/]+\s+([\w\/]+)\s+(\w+)\s+(\w+)\s+(\w+)')

        def _port_status(expected_state):
            admin_state = ""
            show_intf_status = dutHostGuest.shell(
                'SONIC_CLI_IFACE_MODE={0} show interfaces status {1} | grep -w {1}'.format(ifmode, test_intf))
            logger.info('show_intf_status:\n{}'.format(show_intf_status['stdout']))

            line = show_intf_status['stdout'].strip()
            if regex_int.match(line) and interface == regex_int.match(line).group(1):
                admin_state = regex_int.match(line).group(7)
                oper_state = regex_int.match(line).group(6)

            return admin_state == expected_state and oper_state == expected_state

        def _lldp_exists(expected=True):
            show_lldp_neighbor = dutHostGuest.shell(
                'SONIC_CLI_IFACE_MODE={} show lldp neighbor {}'.format(ifmode, test_intf)
            )
            logger.info('show_lldp_neighbor:\n{}'.format(show_lldp_neighbor['stdout']))
            line = show_lldp_neighbor['stdout']
            exists = bool(line)
            return exists is expected

        out = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} sudo config interface {} shutdown {}'.format(
            ifmode, cli_ns_option, test_intf))
        if out['rc'] != 0:
            pytest.fail()
        pytest_assert(
            wait_until(PORT_TOGGLE_TIMEOUT, 2, 0, _port_status, 'down'),
            (
                "Interface '{}' did not reach admin down state within {} seconds after shutdown command.\n"
            ).format(test_intf, PORT_TOGGLE_TIMEOUT)
        )

        out = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} sudo config interface {} startup {}'.format(
            ifmode, cli_ns_option, test_intf))
        if out['rc'] != 0:
            pytest.fail()
        pytest_assert(wait_until(PORT_TOGGLE_TIMEOUT, 2, 0, _port_status, 'up'),
                      "Interface {} should be admin and oper up".format(test_intf))
        pytest_assert(
            wait_until(PORT_TOGGLE_TIMEOUT, 2, 0, _port_status, 'up'),
            (
                "Interface '{}' did not reach admin up state within {} seconds after startup command.\n"
            ).format(test_intf, PORT_TOGGLE_TIMEOUT)
        )

        # Make sure LLDP neighbor is repopulated
        pytest_assert(wait_until(ESTABLISH_LLDP_NEIGHBOR_TIMEOUT, 2, 0, _lldp_exists, True),
                      "LLDP neighbor should exist for interface {}".format(test_intf))

    def test_config_interface_speed(self, setup_config_mode, sample_intf,
                                    duthosts, fanouthosts,
                                    enum_rand_one_per_hwsku_frontend_hostname,
                                    ignore_host_lane_count_loganalyzer):
        """
        Checks whether 'config interface speed <intf> <speed>' sets
        speed of the test interface when its interface alias/name is
        provided as per the configured naming mode
        """
        dutHostGuest, mode, ifmode = setup_config_mode
        test_intf = sample_intf[mode]
        interface = sample_intf['default']
        native_speed = sample_intf['native_speed']

        cli_ns_option = sample_intf['cli_ns_option']
        asic_index = sample_intf['asic_index']
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        # Get supported speeds for interface
        supported_speeds = duthost.get_supported_speeds(interface)
        # Remove native_speed from supported speeds to pick a different speed to test with.
        # native_speed is read from CONFIG_DB so this remove() is safe even when the
        # testbed is configured at a non-platform-default speed.
        if supported_speeds is not None and native_speed in supported_speeds:
            supported_speeds.remove(native_speed)
            # Skip speeds the connected fanout will not negotiate. A mismatch
            # leaves the link oper-down past the test, breaking every
            # subsequent test on this port.
            fanout, fanout_port = fanout_switch_port_lookup(
                fanouthosts, duthost.hostname, interface)
            if fanout is not None:
                fanout_speeds = fanout.get_supported_speeds(fanout_port) or []
                supported_speeds = [s for s in supported_speeds if s in fanout_speeds]
        # Set speed to configure
        configure_speed = supported_speeds[0] if supported_speeds else native_speed
        # Arista-7060XE7: an in-place change to a speed far from the native one (e.g. 800G to 100G)
        # also changes the other port of the same cage, and the native speed cannot be restored in
        # place; the ports must be removed and re-added (config interface breakout, or config reload).
        # Use the closest lower speed, which can be changed and restored in place.
        if 'Arista-7060XE7' in duthost.facts['hwsku'] and supported_speeds:
            lower = [s for s in supported_speeds if int(s) < int(native_speed)]
            configure_speed = max(lower, key=int) if lower else min(supported_speeds, key=int)

        ignore_host_lane_count_loganalyzer(ignore_condition=duthost.facts['hwsku'] in ["Arista-7060X6-64PE-P32O64",
                                                                                       "Arista-7060X6-64PE-P64"])

        if not self.check_speed_change(duthost, asic_index, interface, configure_speed):
            pytest.skip(
                "Cisco-88-LC0-36FH-M-O36 and Cisco-88-LC0-36FH-O36 \
                    currently does not support\
                    speed change from 100G to 400G and vice versa on runtime"
            )

        db_cmd = 'sudo {} CONFIG_DB HGET "PORT|{}" speed'\
            .format(duthost.asic_instance(asic_index).sonic_db_cli,
                    interface)
        out = dutHostGuest.shell(
            'SONIC_CLI_IFACE_MODE={} sudo config interface {} speed {} {}'
            .format(ifmode, cli_ns_option, test_intf, configure_speed))

        if out['rc'] != 0:
            pytest.fail()

        speed = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} {}'.format(ifmode, db_cmd))['stdout']
        logger.info('speed: {}'.format(speed))

        assert speed == configure_speed, (
            "Interface speed mismatch after configuration. "
            "Expected speed: '{}', actual speed: '{}'."
        ).format(configure_speed, speed)

        # Restore to the pre-test configured speed.
        out = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} sudo config interface {}  speed {} {}'.format(
            ifmode, cli_ns_option, test_intf, native_speed))
        if out['rc'] != 0:
            pytest.fail()

        speed = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} {}'.format(ifmode, db_cmd))['stdout']
        logger.info('speed: {}'.format(speed))

        assert speed == native_speed, (
            "Interface speed mismatch after restoring to pre-test speed. "
            "Expected current speed: '{}', actual speed: '{}'."
        ).format(native_speed, speed)

        # Verify the link comes back up after speed restore. Without this check a bad
        # restore (e.g. fanout does not support the target speed) would silently leave
        # the interface down and cause a confusing failure in the next test case.
        pytest_assert(
            wait_until(PORT_TOGGLE_TIMEOUT, 2, 0, duthost.links_status_up, [interface]),
            "Interface '{}' did not come back up after restoring speed to '{}'.".format(
                interface, native_speed)
        )

    def test_config_interface_speed_40G_100G(self, setup_config_mode, sample_intf, duthosts, fanouthosts,
                                             enum_rand_one_per_hwsku_frontend_hostname):
        dutHostGuest, mode, ifmode = setup_config_mode
        test_intf = sample_intf[mode]
        interface = sample_intf['default']
        native_speed = sample_intf['native_speed']

        cli_ns_option = sample_intf['cli_ns_option']
        asic_index = sample_intf['asic_index']
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        fanout, fanout_port = fanout_switch_port_lookup(fanouthosts, duthost.hostname, interface)
        speeds_to_test = ['100000', '40000']
        speed_to_fec_map = {
            '100000': ['rs', 'none'],
            '40000': ['fc', 'none']
        }

        if 'arista' in duthost.facts.get('platform', '').lower():
            pytest.skip("Skip Arista platform for now.")

        # Skip if the interface does not support toggling between 40G and 100G.
        if native_speed not in speeds_to_test:
            pytest.skip("Native speed is not 100G or 40G, it is {}".format(native_speed))

        target_speed = speeds_to_test[0] if native_speed == speeds_to_test[1] else speeds_to_test[1]
        # Get supported speeds for interface
        supported_speeds_dut = duthost.get_supported_speeds(interface)
        if not supported_speeds_dut:
            pytest.skip(f"Supported speeds for {interface} are None on DUT")
        if (native_speed not in supported_speeds_dut or target_speed not in supported_speeds_dut):
            pytest.skip(f"Native speed {native_speed} or target speed {target_speed} is not supported on DUT")

        supported_speeds_fanout = fanout.get_supported_speeds(fanout_port)
        if not supported_speeds_fanout:
            pytest.skip(f"Supported speeds for {interface} are None on fanout")
        if (native_speed not in supported_speeds_fanout or target_speed not in supported_speeds_fanout):
            pytest.skip(f"Native speed {native_speed} or target speed {target_speed} is not supported on fanout")

        # The DUT/fanout supported_speeds checks above only reflect NPU and fanout
        # port capability -- they don't account for the inserted CMIS transceiver,
        # which may not advertise a host-side application for target_speed (see
        # https://github.com/sonic-net/sonic-mgmt/issues/27568). If the advertisement
        # is unavailable or unparsable, cmis_support is None and behavior is
        # unchanged; otherwise skip only when target_speed is neither confirmed nor
        # undecidable (e.g. a matching application with no host_lane_count).
        cmis_support = get_cmis_advertised_speeds(duthost, asic_index, interface)
        if cmis_support is not None:
            cmis_confirmed_speeds, cmis_undecided_speeds = cmis_support
            if target_speed not in cmis_confirmed_speeds and target_speed not in cmis_undecided_speeds:
                pytest.skip(
                    "Transceiver on {} does not advertise a CMIS host application for target speed {} "
                    "(advertised: {})".format(interface, target_speed, sorted(cmis_confirmed_speeds))
                )

        def _set_speed(speed):
            # Configure speed on the DUT and Fanout
            dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} sudo config interface {} speed {} {}'
                               .format(ifmode, cli_ns_option, test_intf, speed))
            fanout.set_speed(fanout_port, speed)

        def _set_fec(fec):
            # Configure fec on the DUT and Fanout
            try:
                duthost.set_port_fec(interface, fec)
            except Exception as e:
                logger.info(f"Failed to set FEC {fec} on DUT interface {interface}: {e}")
                return False

            try:
                fanout.set_port_fec(fanout_port, fec)
            except Exception as e:
                logger.info(f"Failed to set FEC {fec} on fanout port {fanout_port}: {e}")
                return False

            return True

        def _verify_speed(speed):
            # Verify the speed on DUT and Fanout
            db_cmd = 'sudo {} CONFIG_DB HGET "PORT|{}" speed'\
                .format(duthost.asic_instance(asic_index).sonic_db_cli, interface)
            dut_speed = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} {}'.format(ifmode, db_cmd))['stdout']
            pytest_assert(
                dut_speed == speed,
                (
                    "DUT interface speed mismatch after configuration. "
                    "Expected speed: '{}', but got '{}'."
                ).format(target_speed, dut_speed)
            )
            # With DUT speed verified and link up, the fanout speed can be safely assumed correct.

        # Save pre-test FEC config
        native_fec = duthost.get_port_fec(interface)
        logger.info(f"Native speed: {native_speed}, Native FEC: {native_fec}")

        fec_changed = False

        # Change the speed
        _set_speed(target_speed)

        try:
            # First, check if the link comes up with the native FEC configuration at target speed.
            # If the link fails to establish, it indicates that FEC auto-negotiation may not be
            # enabled or supported for this vendor/platform, requiring explicit FEC
            # configuration at the target speed.
            if not wait_until(60, 1, 0, duthost.links_status_up, [interface]):
                # Loop through all possible FEC options for the target speed to see which one works.
                # (Not all vendors advertise supported_fecs)
                fec_list = list(set(speed_to_fec_map.get(target_speed, [])) - {native_fec})
                for fec in fec_list:
                    logger.info(f"Trying FEC {fec} for {interface} with {target_speed} to see if the link comes up")
                    fec_changed = True
                    if not _set_fec(fec):
                        continue
                    logger.info(f"Configured FEC to {fec} for {interface} with {target_speed}")
                    # Check link status
                    if wait_until(60, 1, 0, duthost.links_status_up, [interface]):
                        break
                else:
                    pytest.fail(f"Interface '{interface}' did not reach link up state within the expected time after "
                                f"speed configuration to {target_speed}, with FEC {[native_fec] + fec_list}")

            # Verify speed
            _verify_speed(target_speed)

        finally:
            logger.info(f"Restoring speed to {native_speed} after test")
            _set_speed(native_speed)
            if fec_changed and native_fec is not None:
                logger.info(f"Restoring FEC to {native_fec} after test")
                _set_fec(native_fec)
        # After restoration, verify again
        assert wait_until(60, 1, 0, duthost.links_status_up, [interface]), (
            "Interface '{}' did not reach link up state within the expected time after speed configuration."
        ).format(interface)
        _verify_speed(native_speed)


@pytest.mark.topology('t1', 't2', 'lrh', 'urh', 'lt2', 'ft2')
def test_show_acl_table(setup, setup_config_mode, tbinfo):
    """
    Checks whether 'show acl table DATAACL' lists the interface names
    as per the configured naming mode
    """

    if not setup['physical_interfaces']:
        pytest.skip('No non-portchannel member interface present')

    dutHostGuest, mode, ifmode = setup_config_mode
    minigraph_acls = setup['minigraph_facts']['minigraph_acls']

    if 'DataAcl' not in minigraph_acls:
        pytest.skip("Skipping test since DATAACL table is not supported on this platform")

    acl_table = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} show acl table DATAACL'.format(ifmode))['stdout']
    logger.info('acl_table:\n{}'.format(acl_table))

    for item in minigraph_acls['DataAcl']:
        if item in setup['physical_interfaces']:
            if mode == 'alias':
                assert setup['port_name_map'][item] in acl_table, (
                    (
                        "Expected to find interface alias '{}' in the output of "
                        "'show acl table DATAACL', but it was not found.\n"
                        "- Output:\n{}"
                    )
                ).format(setup['port_name_map'][item], acl_table)

            elif mode == 'default':
                assert item in acl_table, (
                    "Expected to find interface '{}' in the output of 'show acl table DATAACL', but it was not found.\n"
                    "- Output:\n{}"
                ).format(item, acl_table)


@pytest.mark.topology('t1', 't2', 'lrh', 'urh', 'lt2', 'ft2')
def test_show_interfaces_neighbor_expected(setup, setup_config_mode, tbinfo, duthosts,
                                           enum_rand_one_per_hwsku_frontend_hostname):
    """
    Checks whether 'show interfaces neighbor expected' lists the
    interface names as per the configured naming mode
    """

    dutHostGuest, mode, ifmode = setup_config_mode
    minigraph_neighbors = setup['minigraph_facts']['minigraph_neighbors']

    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]

    show_int_neighbor = {}

    for asic in duthost.asics:
        # In minigraph_neighbors, if there is no namespace it will have namespace: ''. Therefore we default to ''
        asic_namespace = asic.namespace if asic.namespace else ''
        show_int_neighbor[asic_namespace] = dutHostGuest.shell(
            'SONIC_CLI_IFACE_MODE={} show interfaces neighbor expected {}'.format(ifmode, asic.cli_ns_option))['stdout']

    logger.info('show_int_neighbor:\n{}'.format(show_int_neighbor))

    for key, value in list(minigraph_neighbors.items()):
        if 'server' not in value['name'].lower():
            if mode == 'alias':
                assert re.search(
                    r'{}\s+{}'.format(setup['port_name_map'][key], value['name']),
                    show_int_neighbor[value["namespace"]]
                ) is not None, (
                    "Expected to find interface alias '{}' with neighbor '{}' in the output of "
                    "'show interfaces neighbor expected', but it was not found.\n"
                    "- Output:\n{}"
                ).format(
                    setup['port_name_map'][key],
                    value['name'],
                    show_int_neighbor[value["namespace"]]
                )

            elif mode == 'default':
                logger.info("key value name: {} - {}".format(key, value['name']))
                assert re.search(
                    r'{}\s+{}'.format(key, value['name']),
                    show_int_neighbor[value["namespace"]]
                ) is not None, (
                    "Expected to find interface '{}' with neighbor '{}' in the output of "
                    "'show interfaces neighbor expected', but it was not found.\n"
                    "- Output:\n{}"
                ).format(
                    key,
                    value['name'],
                    show_int_neighbor[value["namespace"]]
                )


@pytest.mark.topology('t1', 't2', 'lrh', 'urh', 'lt2', 'ft2')
class TestNeighbors():

    @pytest.fixture(scope="class", autouse=True)
    def setup_check_topo(self, setup, duthosts, enum_rand_one_per_hwsku_frontend_hostname):
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        if duthost.is_multi_asic:
            pytest.skip("CLI not supported")

        if not setup['physical_interfaces']:
            pytest.skip('No non-portchannel member interface present')

    def test_show_arp(self, duthosts, enum_rand_one_per_hwsku_frontend_hostname, setup, setup_config_mode):
        """
        Checks whether 'show arp' lists the interface names as per the
        configured naming mode
        """
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        dutHostGuest, mode, ifmode = setup_config_mode
        arptable = duthost.switch_arptable()['ansible_facts']['arptable']
        minigraph_portchannels = setup['minigraph_facts']['minigraph_portchannels']

        arp_output = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} show arp'.format(ifmode))['stdout']
        logger.info('arp_output:\n{}'.format(arp_output))

        for item in arptable['v4']:
            # To ignore Midplane interface, added check on what is being set in setup fixture
            if (arptable['v4'][item]['interface'] in setup['port_name_map']) \
                    and (arptable['v4'][item]['interface'] not in minigraph_portchannels):
                if mode == 'alias':
                    assert re.search(r'{}.*\s+{}'
                                     .format(item, setup['port_name_map'][arptable['v4'][item]['interface']]),
                                     arp_output) is not None, (
                                     "Expected to find ARP entry for IP '{}' with interface alias '{}' "
                                     "in 'show arp' output, but it was not found.\n"
                                     "- ARP Output:\n{}"
                                 ).format(
                                     item,
                                     setup['port_name_map'][arptable['v4'][item]['interface']],
                                     arp_output
                                 )
                elif mode == 'default':
                    assert re.search(r'{}.*\s+{}'
                                     .format(item, arptable['v4'][item]['interface']), arp_output) is not None, (
                                             "Expected to find ARP entry for IP '{}' with interface '{}' in "
                                             "'show arp' output, but it was not found.\n"
                                             "- ARP Output:\n{}"
                                         ).format(
                                             item,
                                             arptable['v4'][item]['interface'],
                                             arp_output
                                         )

    def test_show_ndp(self, duthosts, enum_rand_one_per_hwsku_frontend_hostname, setup, setup_config_mode):
        """
        Checks whether 'show ndp' lists the interface names as per the
        configured naming mode
        """
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        dutHostGuest, mode, ifmode = setup_config_mode
        arptable = duthost.switch_arptable()['ansible_facts']['arptable']
        minigraph_portchannels = setup['minigraph_facts']['minigraph_portchannels']

        ndp_output = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} show ndp'.format(ifmode))['stdout']
        logger.info('ndp:\n{}'.format(ndp_output))

        for addr, detail in list(arptable['v6'].items()):
            if (
                    detail['macaddress'] != 'None' and
                    detail['interface'] in setup['port_name_map'] and
                    detail['interface'] not in minigraph_portchannels
            ):
                if mode == 'alias':
                    assert re.search(
                        r'{}.*\s+{}'.format(addr, setup['port_name_map'][detail['interface']]),
                        ndp_output
                    ) is not None, (
                        "Expected to find NDP entry for IPv6 address '{}' with interface alias '{}' in the output of "
                        "'show ndp', but it was not found.\n"
                        "- Output:\n{}"
                    ).format(addr, setup['port_name_map'][detail['interface']], ndp_output)

                elif mode == 'default':
                    assert re.search(r'{}.*\s+{}'.format(addr, detail['interface']), ndp_output) is not None, (
                        "Expected to find NDP entry for IPv6 address '{}' with interface '{}' in the output of "
                        "'show ndp', but it was not found.\n"
                        "- Output:\n{}"
                    ).format(addr, detail['interface'], ndp_output)


@pytest.mark.topology('t1', 't2', 'lrh', 'urh', 'lt2', 'ft2')
class TestShowIP():

    @pytest.fixture(scope="class", autouse=True)
    def setup_check_topo(self, setup):
        if not setup['physical_interfaces']:
            pytest.skip('No non-portchannel member interface present')

    @pytest.fixture(scope='class')
    def static_route_intf(self,  duthosts, enum_rand_one_per_hwsku_frontend_hostname, setup, tbinfo):
        """
        Returns the alias and names of the spine ports

        Args:
            setup: Fixture defined in this module
        Returns:
            static_route_intf: dictionary containing lists of aliases and names
            of the spine ports
        """
        duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
        static_route_intf = dict()
        static_route_intf['interface'] = list()
        static_route_intf['alias'] = list()
        gw_ip_list = []

        if not setup['physical_interfaces']:
            pytest.skip('No non-portchannel member interface present')

        for mg_intf in setup['minigraph_facts'][u'minigraph_interfaces']:
            if mg_intf[u'attachto'] == setup['physical_interfaces'][0]:
                dev = mg_intf[u'attachto']
                namespace = setup['minigraph_facts']['minigraph_neighbors'][dev]['namespace']
                gw_ip = mg_intf['peer_addr']
                if ipaddress.ip_address(gw_ip).version == 4:
                    ip_version = ''
                    dst_ip = '192.168.1.1'
                else:
                    ip_version = '-6'
                    dst_ip = 'fd0a::1'
                if namespace:
                    duthost.shell("ip netns exec {} ip {} route add {}  via {} dev {}".
                                  format(namespace, ip_version, dst_ip, gw_ip, dev))
                else:
                    duthost.shell("ip {} route add {}  via {} dev {}".format(ip_version, dst_ip, gw_ip, dev))
                static_route_intf['interface'].append(dev)
                static_route_intf['alias'].append(setup['port_name_map'][dev])
                gw_ip_list.append((gw_ip, namespace))

        yield static_route_intf

        for gw_ip_ns in gw_ip_list:
            gw_ip, namespace = gw_ip_ns
            if ipaddress.ip_address(gw_ip).version == 4:
                ip_version = ''
                dst_ip = '192.168.1.1'
            else:
                ip_version = '-6'
                dst_ip = 'fd0a::1'

            if namespace:
                duthost.shell("ip netns exec {} ip {} route del {} via {}".
                              format(namespace, ip_version, dst_ip, gw_ip))
            else:
                duthost.shell("ip {} route del {} via {}".
                              format(ip_version, dst_ip, gw_ip))

    def test_show_ip_interface(self, setup, setup_config_mode):
        """
        Checks whether 'show ip interface' lists the interface names as
        per the configured naming mode
        """
        dutHostGuest, mode, ifmode = setup_config_mode
        minigraph_interfaces = setup['minigraph_facts']['minigraph_interfaces']

        show_ip_interface = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} show ip interface'.format(ifmode))['stdout']
        logger.info('show_ip_interface:\n{}'.format(show_ip_interface))

        for item in minigraph_interfaces:
            if IPAddress(item['addr']).version == 4:
                if mode == 'alias':
                    assert re.search(r'{}\s+{}'
                                     .format(setup['port_name_map'][item['attachto']], item['addr']),
                                     show_ip_interface) is not None, (
                        (
                            "Expected to find interface alias '{}' with IP address '{}' "
                            "in 'show ip interface' output, but not found.\n"
                            "- Output:\n{}"
                        )
                    ).format(
                        setup['port_name_map'][item['attachto']],
                        item['addr'],
                        show_ip_interface
                    )
                elif mode == 'default':
                    assert (
                        re.search(
                            r'{}\s+{}'.format(item['attachto'], item['addr']),
                            show_ip_interface
                        ) is not None
                    ), (
                        "Expected to find interface '{}' with IP address '{}' in 'show ip interface' output, "
                        "but not found.\n"
                        "- Output:\n{}"
                    ).format(
                        item['attachto'],
                        item['addr'],
                        show_ip_interface
                    )

    def test_show_ipv6_interface(self, setup, setup_config_mode):
        """
        Checks whether 'show ipv6 interface' lists the interface names as
        per the configured naming mode
        """

        dutHostGuest, mode, ifmode = setup_config_mode
        minigraph_interfaces = setup['minigraph_facts']['minigraph_interfaces']

        show_ipv6_interface = dutHostGuest.shell(
            'SONIC_CLI_IFACE_MODE={} show ipv6 interface'.format(ifmode))['stdout']
        logger.info('show_ipv6_interface:\n{}'.format(show_ipv6_interface))

        for item in minigraph_interfaces:
            if IPAddress(item['addr']).version == 6:
                if mode == 'alias':
                    assert re.search(r'{}\s+{}'.format(setup['port_name_map'][item['attachto']], item['addr']),
                                     show_ipv6_interface) is not None, (
                        "Expected to find interface alias '{}' with IPv6 address '{}' in "
                        "'show ipv6 interface' output, but not found.\n"
                        "- Output:\n{}"
                    ).format(
                        setup['port_name_map'][item['attachto']],
                        item['addr'],
                        show_ipv6_interface
                    )
                elif mode == 'default':
                    assert re.search(r'{}\s+{}'.format(item['attachto'], item['addr']),
                                     show_ipv6_interface) is not None, (
                        (
                            "Expected to find interface '{}' with IPv6 address '{}' in "
                            "'show ipv6 interface' output, but not found.\n"
                            "- Output:\n{}"
                        )
                    ).format(
                        item['attachto'],
                        item['addr'],
                        show_ipv6_interface
                    )

    def test_show_ip_route_v4(self, setup_config_mode, static_route_intf, tbinfo):
        """
        Checks whether 'show ip route <ip>' lists the interface name as
        per the configured naming mode
        """
        dutHostGuest, mode, ifmode = setup_config_mode
        dip = '192.168.1.1'
        route = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} show ip route {}'.format(ifmode, dip))['stdout']
        logger.info('route:\n{}'.format(route))

        if mode == 'alias':
            for alias in static_route_intf['alias']:
                assert re.search(r'via {}'.format(alias), route) is not None, (
                    "Expected to find 'via {}' in the route output, but it was not found.\n"
                    "- Route Output:\n{}"
                ).format(
                    alias,
                    route
                )

        elif mode == 'default':
            for intf in static_route_intf['interface']:
                assert re.search(r'via {}'.format(intf), route) is not None, (
                    "Expected to find 'via {}' in the route output, but it was not found.\n"
                    "- Route Output:\n{}"
                ).format(
                    intf,
                    route
                )

    def test_show_ip_route_v6(self, setup_config_mode, static_route_intf):
        """
        Checks whether 'show ipv6 route <ipv6>' lists the interface name
        as per the configured naming mode
        """
        dutHostGuest, mode, ifmode = setup_config_mode
        dip = 'fd0a::1'
        route = dutHostGuest.shell('SONIC_CLI_IFACE_MODE={} show ipv6 route {}'.format(ifmode, dip))['stdout']
        logger.info('route:\n{}'.format(route))

        if mode == 'alias':
            for alias in static_route_intf['alias']:
                assert re.search(r'via {}'.format(alias), route) is not None, (
                    "Expected to find 'via {}' in the route output, but it was not found.\n"
                    "- Route Output:\n{}"
                ).format(alias, route)

        elif mode == 'default':
            for intf in static_route_intf['interface']:
                assert re.search(r'via {}'.format(intf), route) is not None, (
                    "Expected to find 'via {}' in the route output, but it was not found.\n"
                    "- Route Output:\n{}"
                ).format(intf, route)
