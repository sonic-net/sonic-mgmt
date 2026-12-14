import logging
import pytest
from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.snmp_helpers import get_snmp_facts
from tests.common.constants import CounterpollConstants
from tests.common.helpers.counterpoll_helper import ConterpollHelper
from tests.common.utilities import parse_rif_counters, wait_until
from tests.snmp.snmp_counter_restore import preserve_injected_snmp_rif_counter_fields

pytestmark = [
    pytest.mark.topology('any'),
    pytest.mark.device_type('vs')
]

logger = logging.getLogger(__name__)

SAI_PORT_STAT_IF_IN_ERRORS = 'SAI_PORT_STAT_IF_IN_ERRORS'
SAI_PORT_STAT_IF_OUT_ERRORS = 'SAI_PORT_STAT_IF_OUT_ERRORS'
SAI_PORT_STAT_IF_IN_DISCARDS = 'SAI_PORT_STAT_IF_IN_DISCARDS'
SAI_PORT_STAT_IF_OUT_DISCARDS = 'SAI_PORT_STAT_IF_OUT_DISCARDS'
SAI_ROUTER_INTERFACE_STAT_IN_ERROR_PACKETS = 'SAI_ROUTER_INTERFACE_STAT_IN_ERROR_PACKETS'
SAI_ROUTER_INTERFACE_STAT_OUT_ERROR_PACKETS = 'SAI_ROUTER_INTERFACE_STAT_OUT_ERROR_PACKETS'

COUNTERS_PORT_NAME_MAP = 'COUNTERS_PORT_NAME_MAP'
COUNTERS_RIF_NAME_MAP = 'COUNTERS_RIF_NAME_MAP'
COUNTER_VALUE = 5000
INTERNAL_PORT_PREFIXES = ('Ethernet-IB', 'Ethernet-Rec', 'Ethernet-BP')


@pytest.fixture()
def disable_conterpoll(duthosts, enum_rand_one_per_hwsku_hostname, enum_frontend_asic_index):
    """
    Disable conterpoll for RIF and PORT and re-enable it when TC finished
    :param duthosts: DUT hosts object
    :param enum_rand_one_per_hwsku_hostname: hostname of the DUT to run the test on
    :param enum_frontend_asic_index: ASIC under test on multi-ASIC DUTs
    """
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    # counterpoll only updates the namespace it runs in, so target the ASIC under test on multi-ASIC DUTs
    target = duthost.asic_instance(enum_frontend_asic_index) if duthost.is_multi_asic else duthost
    ConterpollHelper.disable_counterpoll(target, counter_type_list=[CounterpollConstants.PORT,
                                                                    CounterpollConstants.RIF])
    yield
    ConterpollHelper.enable_counterpoll(target, counter_type_list=[CounterpollConstants.PORT,
                                                                   CounterpollConstants.RIF])


@pytest.fixture(scope="module")
def snmp_interfaces_module_facts(duthosts, enum_rand_one_per_hwsku_hostname, localhost, creds_all_duts):
    """
    One SNMP walk per module except for test_snmp_interfaces_error_discard / verify_snmp_counter
    (needs fresh facts after counter writes).
    """
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    hostip = duthost.host.options['inventory_manager'].get_host(
        duthost.hostname).vars['ansible_host']
    return get_snmp_facts(
        duthost, localhost, host=hostip, version="v2c",
        community=creds_all_duts[duthost.hostname]["snmp_rocommunity"], wait=True)['ansible_facts']


def get_interfaces(duthost, tbinfo, ns_arg=""):
    """
    Method to get interfaces for testing
    :param duthost: DUT host object
    :param ns_arg: netns command prefix of the ASIC to pick interfaces from (multi-ASIC only)
    :return: RIF interface name in case available in topo. If not - return Port Channel name and interface in Port
     Channel
    """
    rif_counters = parse_rif_counters(duthost.command(f"{ns_arg}show interfaces counters rif")["stdout_lines"])
    for interface in rif_counters:
        if interface.startswith(INTERNAL_PORT_PREFIXES):
            # Skip internal ports of an ASIC namespace (inband, recirculation, backplane)
            continue
        if 'Eth' in interface:
            return [interface], interface
        else:
            mg_facts = duthost.get_extended_minigraph_facts(tbinfo)
            if interface not in mg_facts["minigraph_portchannels"].keys() or \
               not mg_facts["minigraph_portchannels"][interface]['members']:
                continue
            return mg_facts["minigraph_portchannels"][interface]['members'], interface
    pytest.skip("No RIF interfaces nor PortChannels, skipping the test")
    return None, None  # not reached: pytest.skip raises


def get_oid_for_interface(duthost, table_name, interface_name, database="database"):
    """
    Method to get interface oid from Counters DB
    :param duthost: DUT host object
    :param table_name: table name
    :param interface_name: interface name
    :param database: database container of the ASIC owning the interface
    :return: oid for specific interface
    """
    return duthost.command(f"docker exec -i {database} redis-cli --raw -n 2 HMGET "
                           f"{table_name} {interface_name}")["stdout"]


def set_counters_value(duthost, interface_oid, counter_name, counter_value, database=None):
    """
    Method to set interface counter value in Counters DB
    :param duthost: DUT host object
    :param interface_oid: oid value
    :param counter_name: counter name
    :param counter_value: counter value
    :param database: database container of the ASIC owning the interface (multi-ASIC only)
    """
    redis_cli = f"docker exec {database} redis-cli" if database else "sudo redis-cli"
    duthost.command(f"{redis_cli} -n 2 hset COUNTERS:{interface_oid} {counter_name} {counter_value}")


def get_port_interface_counter(duthost, interface_name):
    """
    Method to set interface counter value in Counters DB
    :param duthost: DUT host object
    :param interface_name: name of interface to collect counters
    :return : dict with counters
    """
    port_counters = duthost.show_and_parse("show interfaces counters")
    for port_counter in port_counters:
        if port_counter['iface'] == interface_name:
            for key, value in port_counter.items():
                if ',' in value:
                    port_counter[key] = value.replace(',', '')
            return port_counter


def collect_all_facts(duthost, ports_list, namespace=None):
    """
    Collect all data needed for test per each port from DUT
    :param duthost: DUT host object
    :return: dict with data collected from DUT per each port
    """
    result = {}
    setup = duthost.interface_facts(namespace=namespace)[
        'ansible_facts']['ansible_interface_facts']
    config_facts = duthost.config_facts(
        host=duthost.hostname, source="running", namespace=namespace)['ansible_facts']

    if not namespace:
        sonic_db_cmd = "sonic-db-cli"
    else:
        sonic_db_cmd = "sonic-db-cli -n {}".format(namespace)

    for name in ports_list:
        key = name
        # 6 stands for ethernet-csmacd and 161 stands for ieee8023adLag
        if_type = '161' if name.startswith("PortChannel") else '6'
        if name.startswith("Eth"):
            portname = config_facts['port_name_to_alias_map'][name]
            result.setdefault(portname, {})
            result[portname].update(
                {'speed': int(config_facts.get('PORT', {})[name]['speed'])})
            result[portname].update({'mtu': str(setup[key]['mtu'])})
            result[portname].update({'type': if_type})
            # Workaround, some ports have missing key admin_status in config
            try:
                admin = config_facts.get('PORT', {})[name]['admin_status']
            except KeyError:
                admin = duthost.shell('{} APPL_DB HGET "PORT_TABLE:{}" "admin_status"'.format(
                    sonic_db_cmd, name), module_ignore_errors=False)['stdout']
            result[portname].update({'adminstatus': admin})
            oper = duthost.shell('{} APPL_DB HGET "PORT_TABLE:{}" "oper_status"'.format(
                sonic_db_cmd, name), module_ignore_errors=False)['stdout']
            result[portname].update({'operstatus': oper})
            result[portname].update({'description': config_facts.get(
                'PORT', {})[name].get('description', '')})
        elif name.startswith("PortChannel"):
            result.setdefault(name, {})
            key_word = "PORTCHANNEL"
            result[name].update({'mtu': str(setup[key]['mtu'])})
            result[name].update({'type': if_type})
            result[name].update({'adminstatus': config_facts.get(
                key_word, {})[name]['admin_status']})
            oper = duthost.shell('{} APPL_DB HGET "LAG_TABLE:{}" "oper_status"'.format(
                sonic_db_cmd, name), module_ignore_errors=False)
            result[name].update({'operstatus': oper['stdout']})
            result[name].update({'description': config_facts.get(
                key_word, {})[name].get('description', '')})
        else:
            key_word = "MGMT_PORT"
            result.setdefault(name, {})
            result[name].update({'mtu': str(setup[key]['mtu'])})
            result[name].update({'type': if_type})
            result[name].update({'adminstatus': config_facts.get(
                key_word, {})[name]['admin_status']})
            oper = duthost.shell('{} STATE_DB HGET "MGMT_PORT_TABLE|{}" "oper_status"'.format(
                sonic_db_cmd, name), module_ignore_errors=False)
            result[name].update({'operstatus': oper['stdout']})
            result[name].update({'description': config_facts.get(
                key_word, {})[name].get('description', '')})
    return result


def verify_port_snmp(facts, snmp_facts):
    """
    Compare port MIBs with ports data received from DUT
    :param facts: Dict with facts collected from DUT
    :param snmp_facts: Collected snmp_facts
    :return: Dict with unequal snmp_facts
    """
    missed = {}
    snmp_port_map = {snmp_facts['snmp_interfaces'][idx]
                     ['name']: idx for idx in snmp_facts['snmp_interfaces']}

    for port_name in facts:
        idx = snmp_port_map[port_name]
        port_snmp = snmp_facts['snmp_interfaces'][idx]
        compare = ['operstatus', 'adminstatus', 'mtu', 'description', 'type']
        missed.setdefault(port_name, {})
        for field in compare:
            if field == 'mtu' and port_name.startswith('eth0'):
                continue
            elif facts[port_name][field] != port_snmp[field]:
                missed[port_name].update({field: port_snmp[field]})
    return missed


def verify_port_ifindex(snmp_facts, results):
    """
    Verify correct behaviour of ports ifindex MIB
    :param snmp_facts: Collected snmp_facts
    :param results: Dict with unequal snmp_facts
    :return: dict with unequal snmp_facts per port
    """
    unique = []
    snmp_port_map = {snmp_facts['snmp_interfaces'][idx]
                     ['name']: idx for idx in snmp_facts['snmp_interfaces']}
    for port_name in results:
        idx = snmp_port_map[port_name]
        port_snmp = snmp_facts['snmp_interfaces'][idx]
        unique.append(port_snmp['ifindex'])
        if int(idx) - 1 != int(port_snmp['ifindex']):
            results[port_name].update({'ifindex': port_snmp['ifindex']})
    if len(unique) != len(set(unique)):
        pytest.fail("Ifindex MIB values are not unique {}".format(unique))
    return {key: results[key] for key in results if results[key]}


def verify_snmp_speed(facts, snmp_facts, results):
    """
    Verify correct behaviour of physical ports MIBs ifSpeed, ifHighSpeed
    :param facts: Dict with facts collected from DUT
    :param snmp_facts: Collected snmp_facts
    :param results: Dict with unequal snmp_facts
    :return: Updated dict with unequal snmp_facts
    """
    speed, high_speed = "speed", "ifHighSpeed"
    snmp_port_map = {snmp_facts['snmp_interfaces'][idx]
                     ['name']: idx for idx in snmp_facts['snmp_interfaces']}
    for port_name in results:
        idx = snmp_port_map[port_name]
        port_snmp = snmp_facts['snmp_interfaces'][idx]
        if port_name.startswith('Eth'):
            speed_to_bps = facts[port_name][speed] * 1000000
            if speed_to_bps > int(port_snmp[speed]):
                # If the bandwidth of the interface is greater than the maximum value
                # reportable by this object then this object should report its
                # maximum value 4294967295 and ifHighSpeed must be used
                # to report the interace's speed.
                if int(port_snmp[speed]) != 4294967295:
                    results[port_name].update({speed: port_snmp[speed]})
                if int(port_snmp[high_speed]) != facts[port_name][speed]:
                    results[port_name].update(
                        {high_speed: port_snmp[high_speed]})
            elif speed_to_bps < int(port_snmp[speed]):
                results[port_name].update({speed: port_snmp[speed]})
                if int(port_snmp[high_speed]):
                    results[port_name].update(
                        {high_speed: port_snmp[high_speed]})
    return results


def _compare_snmp_facts(duthost, snmp_facts, ports_list, namespace=None):
    """Run the SNMP-vs-DUT comparison once. Returns the diff dict (empty == match)."""
    dut_facts = collect_all_facts(duthost, ports_list, namespace)
    ports_snmps = verify_port_snmp(dut_facts, snmp_facts)
    speed_snmp = verify_snmp_speed(dut_facts, snmp_facts, ports_snmps)
    return verify_port_ifindex(snmp_facts, speed_snmp)


def _wait_for_snmp_match(duthost, localhost, creds_all_duts, initial_snmp_facts,
                         ports_list, namespace=None, timeout=60, interval=10):
    """
    Compare DUT facts against SNMP facts with retry to absorb operstatus races.

    The first attempt reuses the module-scoped ``initial_snmp_facts`` (fast path).
    If that comparison reports a diff, subsequent retries re-fetch fresh SNMP facts
    so transient mismatches between SNMP walk time and DUT state (commonly seen as
    ``operstatus: unknown`` on the management port or PortChannel during startup)
    can settle without failing the test.

    Asserts via ``pytest_assert`` if no attempt succeeds within ``timeout`` seconds.
    """
    hostip = duthost.host.options['inventory_manager'].get_host(
        duthost.hostname).vars['ansible_host']
    snmp_community = creds_all_duts[duthost.hostname]["snmp_rocommunity"]

    state = {'snmp_facts': initial_snmp_facts, 'first_pass': True, 'last_diff': {}}

    def attempt():
        if not state['first_pass']:
            logger.info("Re-fetching SNMP facts before retry")
            state['snmp_facts'] = get_snmp_facts(
                duthost, localhost, host=hostip, version="v2c",
                community=snmp_community, wait=True)['ansible_facts']
        state['first_pass'] = False
        state['last_diff'] = _compare_snmp_facts(
            duthost, state['snmp_facts'], ports_list, namespace)
        if state['last_diff']:
            logger.info("SNMP comparison diff (will retry): {}".format(state['last_diff']))
        return not state['last_diff']

    pytest_assert(wait_until(timeout, interval, 0, attempt),
                  "Unexpected comparsion of SNMP: {}".format(state['last_diff']))


def verify_snmp_counter(duthost, localhost, creds_all_duts, hostip, mg_facts, rif_interface, rif_counters,
                        port_counters, num_port_intfs):
    """
    Verify correctness of SNMP counters with tolerance for live traffic.

    Allows a small margin of error to account for live traffic that may cause
    additional discards/errors between when counters are set and when SNMP is queried.
    The margin is the lesser of 5% of the expected value or 100 packets.

    Returns False if:
    - Counter is below expected value (test counters not applied)
    - Counter exceeds expected value + margin (excessive live traffic interference)
    """
    snmp_facts = get_snmp_facts(
        duthost, localhost, host=hostip, version="v2c",
        community=creds_all_duts[duthost.hostname]["snmp_rocommunity"], wait=True)['ansible_facts']

    minigraph_port_name_to_alias_map = mg_facts['minigraph_port_name_to_alias_map']
    snmp_port_map = {snmp_facts['snmp_interfaces'][idx]['name']: idx for idx in snmp_facts['snmp_interfaces']}
    interface = rif_interface if 'PortChannel' in rif_interface else minigraph_port_name_to_alias_map[rif_interface]
    rif_snmp_facts = snmp_facts['snmp_interfaces'][snmp_port_map[interface]]

    # Allow margin for live traffic: lesser of 5% of expected or 100 packets
    def check_counter_with_margin(actual, expected, counter_name):
        margin = min(int(expected * 0.05), 100)
        if actual < expected:
            logger.info(f"{counter_name} value is {actual} but must be at least {expected}")
            return False
        if actual > expected + margin:
            logger.info(f"{counter_name} value is {actual} but must not exceed {expected + margin} "
                        f"(expected {expected} + margin {margin})")
            return False
        return True

    expected_in_discards = int(rif_counters[rif_interface]['rx_err']) + int(port_counters['rx_drp'])
    if not check_counter_with_margin(int(rif_snmp_facts['ifInDiscards']), expected_in_discards, 'ifInDiscards'):
        return False

    expected_out_discards = int(rif_counters[rif_interface]['tx_err']) + int(port_counters['tx_drp'])
    if not check_counter_with_margin(int(rif_snmp_facts['ifOutDiscards']), expected_out_discards, 'ifOutDiscards'):
        return False

    if not check_counter_with_margin(int(rif_snmp_facts['ifInErrors']), COUNTER_VALUE * num_port_intfs, 'ifInErrors'):
        return False

    if not check_counter_with_margin(int(rif_snmp_facts['ifOutErrors']), COUNTER_VALUE * num_port_intfs, 'ifOutErrors'):
        return False

    return True


@pytest.mark.bsl
def test_snmp_interfaces(duthosts, enum_rand_one_per_hwsku_hostname, snmp_interfaces_module_facts):
    """compare the snmp facts between observed states and target state"""
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    snmp_facts = snmp_interfaces_module_facts

    snmp_ifnames = [v['name']
                    for k, v in list(snmp_facts['snmp_interfaces'].items())]
    logger.info('snmp_ifnames: {}'.format(snmp_ifnames))

    for asic in duthost.asics:
        config_facts = duthost.config_facts(
            host=duthost.hostname, source="persistent", namespace=asic.namespace)['ansible_facts']

        # Verify all physical ports of current ASIC are in snmp interface list
        for _, alias in list(config_facts['port_name_to_alias_map'].items()):
            assert alias in snmp_ifnames, "Interface not found in SNMP facts."

        # Verify all port channels of current ASIC are in snmp interface list
        for po_name in config_facts.get('PORTCHANNEL', {}):
            assert po_name in snmp_ifnames, "PortChannel not found in SNMP facts."


@pytest.mark.bsl
def test_snmp_mgmt_interface(duthosts, enum_rand_one_per_hwsku_hostname, snmp_interfaces_module_facts,
                             localhost, creds_all_duts):
    """compare the snmp facts between observed states and target state"""

    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    snmp_facts = snmp_interfaces_module_facts
    config_facts = duthost.config_facts(
        host=duthost.hostname, source="persistent")['ansible_facts']

    snmp_ifnames = [v['name']
                    for k, v in list(snmp_facts['snmp_interfaces'].items())]
    logger.info('snmp_ifnames: {}'.format(snmp_ifnames))

    # Verify management port in snmp interface list
    for name in config_facts.get('MGMT_INTERFACE', {}):
        assert name in snmp_ifnames, "Management Interface not found in SNMP facts."

    # TODO: Remove this check after operational status of mgmt interface
    # is implemented for multi-asic platform
    if duthost.num_asics() == 1:
        ports_list = []
        ports_list.extend(list(config_facts.get('MGMT_INTERFACE', {}).keys()))
        # Retry the comparison to absorb operstatus race during startup
        # (mgmt port operstatus may report 'unknown' if STATE_DB hasn't settled
        # by the time of the initial module-scoped SNMP walk).
        _wait_for_snmp_match(duthost, localhost, creds_all_duts,
                             snmp_facts, ports_list)


def test_snmp_interfaces_mibs(duthosts, enum_rand_one_per_hwsku_hostname, snmp_interfaces_module_facts,
                              localhost, creds_all_duts):
    """Verify correct behaviour of port MIBs ifIndex, ifMtu, ifSpeed,
       ifAdminStatus, ifOperStatus, ifAlias, ifHighSpeed, ifType """
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    snmp_facts = snmp_interfaces_module_facts

    for asic in duthost.asics:
        config_facts = duthost.config_facts(
            host=duthost.hostname, source="persistent", namespace=asic.namespace)['ansible_facts']

        ports_list = []
        for i in ['port_name_to_alias_map', 'PORTCHANNEL']:
            ports_list.extend(list(config_facts.get(i, {}).keys()))

        # Retry the comparison to absorb operstatus race during startup
        # (PortChannel/physical port operstatus may transiently mismatch the
        # cached SNMP walk if state hasn't fully settled).
        _wait_for_snmp_match(duthost, localhost, creds_all_duts,
                             snmp_facts, ports_list, asic.namespace)


@pytest.fixture()
def injected_snmp_rif_counter_fields(duthosts, enum_rand_one_per_hwsku_hostname, enum_frontend_asic_index,
                                     disable_conterpoll):
    """Restore the two injected RIF fields, then reset the CLI counter baselines."""
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    asic = duthost.asic_instance(enum_frontend_asic_index)
    database = asic.get_docker_name("database") if duthost.is_multi_asic else None
    try:
        with preserve_injected_snmp_rif_counter_fields(duthost, database) as counter_field_restorer:
            yield counter_field_restorer
    finally:
        duthost.shell('sonic-clear counters')
        # intfstat only reads the DB of the namespace it runs in
        duthost.shell(f'{asic.ns_arg}sonic-clear rifcounters')


def test_snmp_interfaces_error_discard(duthosts, enum_rand_one_per_hwsku_hostname, localhost, creds_all_duts,
                                       enum_frontend_asic_index, disable_conterpoll, injected_snmp_rif_counter_fields,
                                       tbinfo, mg_facts):
    """Inject deterministic DUT counters and verify their real CLI and SNMP exposure."""
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    # On multi-ASIC DUTs the interfaces and their COUNTERS_DB entries belong to the ASIC under test
    asic = duthost.asic_instance(enum_frontend_asic_index)
    database = asic.get_docker_name("database")
    multi_asic_db = database if duthost.is_multi_asic else None
    hostip = duthost.host.options['inventory_manager'].get_host(
        duthost.hostname).vars['ansible_host']
    port_interfaces, rif_interface = get_interfaces(duthost, tbinfo, asic.ns_arg)
    num_port_intfs = len(port_interfaces)
    logger.info(f'Selected interfaces: port(s) {port_interfaces}, rif {rif_interface}')
    # Get interfaces oid
    port_oids = []
    for port_interface in port_interfaces:
        port_oids.append(get_oid_for_interface(duthost, COUNTERS_PORT_NAME_MAP, port_interface, database))
    rif_oid = get_oid_for_interface(duthost, COUNTERS_RIF_NAME_MAP, rif_interface, database)
    # Clear the counters from the cache to make test stable
    # if "sonic-clear counters" was done before the test, /tmp/cache/intfstat and /tmp/cache/portstat will be created.
    # if /tmp/cache/portstat exist, show interfaces counters will calculate the counters that get from redis-db and the
    # value saved in the cache file. then the value will not be the number that get from the redis db
    # if /tmp/cache/intfstat exist, show interfaces counters rif will calculate the counters that get from redis-db and
    # the value saved in the cache file. then the value will not be the number that get from the redis db
    # Clear the cache file to make sure that the "show interfaces counters" and "show interfaces counters rif" return
    # the number that set in the redis-db.
    duthost.shell("rm -rf /tmp/cache/intfstat", module_ignore_errors=True)
    duthost.shell("rm -rf /tmp/cache/portstat", module_ignore_errors=True)

    logger.info('Set port and rif counters in COUNTERS DB')
    for i, port_oid in enumerate(port_oids):
        logger.info(f'Set port {port_interfaces[i]} {SAI_PORT_STAT_IF_IN_ERRORS} counter to {COUNTER_VALUE}')
        set_counters_value(duthost, port_oid, SAI_PORT_STAT_IF_IN_ERRORS, COUNTER_VALUE, multi_asic_db)
        logger.info(f'Set port {port_interfaces[i]} {SAI_PORT_STAT_IF_IN_DISCARDS} counter to {COUNTER_VALUE}')
        set_counters_value(duthost, port_oid, SAI_PORT_STAT_IF_IN_DISCARDS, COUNTER_VALUE, multi_asic_db)
        logger.info(f'Set port {port_interfaces[i]} {SAI_PORT_STAT_IF_OUT_DISCARDS} counter to {COUNTER_VALUE}')
        set_counters_value(duthost, port_oid, SAI_PORT_STAT_IF_OUT_DISCARDS, COUNTER_VALUE, multi_asic_db)
        logger.info(f'Set port {port_interfaces[i]} {SAI_PORT_STAT_IF_OUT_ERRORS} counter to {COUNTER_VALUE}')
        set_counters_value(duthost, port_oid, SAI_PORT_STAT_IF_OUT_ERRORS, COUNTER_VALUE, multi_asic_db)
    logger.info(f'Set port {rif_interface} {SAI_ROUTER_INTERFACE_STAT_IN_ERROR_PACKETS} counter to {COUNTER_VALUE}')
    injected_snmp_rif_counter_fields.set_counter_value(
        rif_oid, SAI_ROUTER_INTERFACE_STAT_IN_ERROR_PACKETS, COUNTER_VALUE)
    logger.info(f'Set port {rif_interface} {SAI_ROUTER_INTERFACE_STAT_OUT_ERROR_PACKETS} counter to {COUNTER_VALUE}')
    injected_snmp_rif_counter_fields.set_counter_value(
        rif_oid, SAI_ROUTER_INTERFACE_STAT_OUT_ERROR_PACKETS, COUNTER_VALUE)

    rif_counters = parse_rif_counters(
        duthost.command(f"{asic.ns_arg}show interfaces counters rif")["stdout_lines"])

    port_counters = {
        'tx_err': 0,
        'rx_err': 0,
        'tx_drp': 0,
        'rx_drp': 0
    }
    for port_interface in port_interfaces:
        counters = get_port_interface_counter(duthost, port_interface)
        port_counters['tx_err'] += int(counters['tx_err'])
        port_counters['rx_err'] += int(counters['rx_err'])
        port_counters['tx_drp'] += int(counters['tx_drp'])
        port_counters['rx_drp'] += int(counters['rx_drp'])

    logger.info('Compare rif counters in COUNTERS DB and counters get from SONiC CLI')
    assert int(rif_counters[rif_interface]['tx_err']) == COUNTER_VALUE, \
        f"tx_err value is {rif_counters[rif_interface]['tx_err']} not set to {COUNTER_VALUE}"
    assert int(rif_counters[rif_interface]['rx_err']) == COUNTER_VALUE, \
        f"rx_err value is {rif_counters[rif_interface]['rx_err']} not set to {COUNTER_VALUE}"

    logger.info('Compare port counters in COUNTERS DB and counters get from SONiC CLI')
    assert int(port_counters['tx_err']) == COUNTER_VALUE * num_port_intfs, \
        f"tx_err value is {port_counters['tx_err']} not set to {COUNTER_VALUE * num_port_intfs}"
    assert int(port_counters['rx_err']) == COUNTER_VALUE * num_port_intfs, \
        f"rx_err value is {port_counters['rx_err']} not set to {COUNTER_VALUE * num_port_intfs}"
    assert int(port_counters['tx_drp']) == COUNTER_VALUE * num_port_intfs, \
        f"tx_drp value is {port_counters['tx_drp']} not set to {COUNTER_VALUE * num_port_intfs}"
    assert int(port_counters['rx_drp']) == COUNTER_VALUE * num_port_intfs, \
        f"rx_drp value is {port_counters['rx_drp']} not set to {COUNTER_VALUE * num_port_intfs}"

    pytest_assert(wait_until(60, 10, 0, verify_snmp_counter, duthost, localhost, creds_all_duts, hostip, mg_facts,
                             rif_interface, rif_counters, port_counters, num_port_intfs),
                  "SNMP counter validate Failure")
