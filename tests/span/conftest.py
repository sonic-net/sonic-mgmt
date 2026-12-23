'''
Conftest file for span tests
'''

import pytest
import logging
import ipaddress
import json
from contextlib import ExitStack

from tests.common.storage_backend.backend_utils import skip_test_module_over_backend_topologies     # noqa F401
from tests.common.utilities import skip_release, wait_until
from tests.common.helpers.assertions import pytest_assert as _pytest_assert
from tests.common.helpers.dut_utils import restart_service_with_startlimit_guard
from tests.common.platform.interface_utils import get_dut_interfaces_status, wait_ports_oper_status
from tests.common.platform.processes_utils import get_docker_started_at, wait_critical_processes
from tests.common.plugins.loganalyzer.utils import support_ignore_loganalyzer
from erspan_helpers import (   # noqa F401
    ERSPAN_SESSION_NAME,
    ERSPAN_SRC_IP,
    ERSPAN_DST_IP,
    ERSPAN_DST_PREFIX,
    ERSPAN_DSCP,
    ERSPAN_TTL,
    ERSPAN_GRE_TYPE,
    ERSPAN_DEFAULT_DIRECTION,
    MIRROR_GRE_METADATA_LEN,
    collect_cleanup_error,
    remove_mirror_session,
    create_erspan_session_config,
    config_db_key_exists,
    sample_bindings,
    wait_for_sample_binding,
)

logger = logging.getLogger(__name__)


@pytest.fixture(scope="module")
def cfg_facts(duthosts, rand_one_dut_hostname, skip_test_module_over_backend_topologies):   # noqa F811
    '''
    Used to get config facts for selected DUT

    Args:
        duthosts: All DUTs belonging to the testbed.
        rand_one_dut_hostname: hostname of a random chosen dut to run test.
    '''
    duthost = duthosts[rand_one_dut_hostname]
    return duthost.config_facts(host=duthost.hostname, source="persistent")['ansible_facts']


@pytest.fixture(scope="module")
def ports_for_test(cfg_facts):
    '''
    Used to select 3 ports for test and generate info on them

    Args:
        duthosts: All DUTs belonging to the testbed.
        rand_one_dut_hostname: hostname of a random chosen dut to run test.
        cfg_facts: pytest fixture

    Return:
        dict: port info for 3 selected ports
    '''
    # Select vlan for test
    vlans = cfg_facts['VLAN']
    vlan_ids = [vlans[vlan]['vlanid'] for vlan in list(vlans.keys())]

    # Select 3 ports for test
    for vlan in vlan_ids:
        ports = cfg_facts['VLAN_MEMBER']['Vlan{}'.format(vlan)]
        port_names = [port_name for port_name in list(ports.keys()) if 'PortChannel' not in port_name]
        if len(port_names) >= 3:
            break
    selected_ports = [port_names[0], port_names[1], port_names[-1]]

    # Generate port info for selected ports
    port_info = []
    for port in selected_ports:
        port_info.append({'name': port,
                          'tagging_mode': ports[port]['tagging_mode'],
                          'index': cfg_facts['port_index_map'][port]}
                         )

    return {
        'source1': port_info[0],
        'source2': port_info[1],
        'monitor': port_info[2],
        'vlan': vlan
    }


@pytest.fixture(scope='session', autouse=True)
def skip_unsupported_release(duthost):
    """ Span mirror is not supported on release < 202012
    """
    skip_release(duthost, ["201811", "201911"])


@pytest.fixture(scope='module')
def setup_monitor_port(duthosts, rand_one_dut_hostname, ports_for_test):
    '''
    Used to prepare monitor port for test

    Args:
        duthosts: All DUTs belonging to the testbed.
        rand_one_dut_hostname: hostname of a random chosen dut to run test.
        ports_for_test: pytest fixture containing info on selected ports
    '''
    duthost = duthosts[rand_one_dut_hostname]

    port = ports_for_test['monitor']['name']
    tagging_mode = ports_for_test['monitor']['tagging_mode']
    vlan = ports_for_test['vlan']

    # Remove monitor port from vlan members
    duthost.command('config vlan member del {} {}'.format(vlan, port))

    yield

    # Add monitor port to vlan members
    duthost.command('config vlan member add {} {} --{}'.format(vlan, port, tagging_mode))


@pytest.fixture
def session_info(request, ports_for_test):
    '''
    Used to generate mirroring session info based on selected ports

    Args:
        request: pytest request object.
        ports_for_test: pytest fixture containing info on selected ports

    Return:
        dict: mirroring session configuration params and port indices
    '''
    src1 = ports_for_test['source1']
    src2 = ports_for_test['source2']
    dst = ports_for_test['monitor']
    src = src1['name']

    if 'rx' in request.node.name:
        direction = 'rx'
    elif 'tx' in request.node.name:
        direction = 'tx'
    elif 'both' in request.node.name:
        direction = 'both'
    elif 'multiple' in request.node.name:
        direction = 'rx'
        src = '{},{}'.format(src1['name'], src2['name'])

    return {
        'session_name': 'session_1',
        'session_destination_port': dst['name'],
        'destination_index': dst['index'],
        'session_source_ports': src,
        'source1_index': src1['index'],
        'source2_index': src2['index'],
        'session_direction': direction,
    }


@pytest.fixture
def setup_session(duthosts, rand_one_dut_hostname, session_info, erspan_capabilities):
    '''
    Used to add/remove mirroring session on DUT

    Args:
        duthosts: All DUTs belonging to the testbed.
        rand_one_dut_hostname: hostname of a random chosen dut to run test.
        session_info: pytest fixture containing mirroring session info
        erspan_capabilities: switch capability facts from STATE_DB

    Return:
        dict: ptf port indices for session source ports and monitor port
    '''
    direction = session_info["session_direction"]
    if direction in ("rx", "both") and erspan_capabilities.get("PORT_INGRESS_MIRROR_CAPABLE", "").lower() == "false":
        pytest.skip("Ingress port mirroring is not supported (PORT_INGRESS_MIRROR_CAPABLE == false)")
    if direction in ("tx", "both") and erspan_capabilities.get("PORT_EGRESS_MIRROR_CAPABLE", "").lower() == "false":
        pytest.skip("Egress port mirroring is not supported (PORT_EGRESS_MIRROR_CAPABLE == false)")

    duthost = duthosts[rand_one_dut_hostname]
    # Add mirroring session
    duthost.command('config mirror_session span add {} {} {} {}'.format(
        session_info["session_name"],
        session_info["session_destination_port"],
        session_info["session_source_ports"],
        session_info["session_direction"]
        ))
    mirror_session_output = duthost.shell("show mirror_session")
    assert session_info["session_name"] in mirror_session_output['stdout']

    yield {
        'source1_index': session_info['source1_index'],
        'source2_index': session_info['source2_index'],
        'destination_index': session_info['destination_index']
    }
    # Remove mirroring session
    duthost.command('config mirror_session remove {}'.format(session_info["session_name"]))


# ---------------------------------------------------------------------------
# ERSPAN sampling/truncation fixtures
# ---------------------------------------------------------------------------

# ERSPAN_* endpoint constants are imported from erspan_helpers (see imports above).

RX_PROBE_IP = '198.18.254.1'
TX_PROBE_IP = '198.18.254.2'


def _get_routed_candidates(ip_interfaces, minigraph, status, config):
    '''Select routed interfaces with no shared physical ports, preferring single-member interfaces.'''
    ptf_map = minigraph['minigraph_ptf_indices']
    candidates = []
    portchannels = minigraph.get('minigraph_portchannels', {})
    lag_members = {member for pc in config.get('PORTCHANNEL_MEMBER', {}).values() for member in pc}
    vlan_members = {member for vlan in config.get('VLAN_MEMBER', {}).values() for member in vlan}
    for name, addresses in ip_interfaces.items():
        if (addresses.get('admin') != 'up' or addresses.get('oper_state') != 'up'
                or not addresses.get('peer_ipv4') or addresses['peer_ipv4'] == 'N/A'):
            continue
        if name.startswith('PortChannel'):
            members = sorted(config.get('PORTCHANNEL_MEMBER', {}).get(name, {}))
            if not members or members != sorted(portchannels.get(name, {}).get('members', [])):
                continue
        else:
            if not name.startswith('Ethernet') or name in lag_members:
                continue
            members = [name]
        # As in Everflow get_port_info(), keep all LAG members in one path.
        if any(p not in ptf_map or p in vlan_members
               or status.get(p, {}).get('oper_state') != 'up' for p in members):
            continue
        members.sort(key=lambda p: int(ptf_map[p]))
        indices = [int(ptf_map[p]) for p in members]
        candidates.append({'name': members[0], 'index': indices[0], 'members': members,
                           'indices': indices, 'l3_interface': name,
                           'next_hop': addresses['peer_ipv4']})

    candidates.sort(key=lambda p: (len(p['members']), p['index']))
    disjoint = []
    used_indices = set()
    for candidate in candidates:
        if used_indices.intersection(candidate['indices']):
            continue
        disjoint.append(candidate)
        used_indices.update(candidate['indices'])
    return disjoint


def _kernel_routes(duthost, prefix):
    '''Return the kernel routes for `prefix`, with the gateway and device of a nexthop object filled in.'''
    routes = json.loads(duthost.shell('ip -j -4 route show exact {}'.format(prefix))['stdout'])
    for route in routes:
        if 'nhid' in route and 'dev' not in route:
            nexthops = json.loads(duthost.shell('ip -j nexthop show id {}'.format(route['nhid']))['stdout'])
            if len(nexthops) == 1 and 'group' not in nexthops[0]:
                route.update({key: nexthops[0][key] for key in ('gateway', 'dev') if key in nexthops[0]})
    return routes


def _add_route(duthost, cleanup, prefix, nexthop, interface):
    '''Reuse matching FRR/kernel routes; clean up only new routes.

    FRR may retain routes absent from the kernel while next hops are unresolved.
    '''
    existing = _kernel_routes(duthost, prefix)
    command = 'ip route {} {} {}'.format(prefix, nexthop, interface)
    running = duthost.shell('vtysh -c "show running-config"')['stdout']
    configured = [line.strip() for line in running.splitlines()
                  if line.strip().split()[:3] == ['ip', 'route', prefix]]
    accepted = {command, 'ip route {} {}'.format(prefix, nexthop)}
    _pytest_assert(not configured or (len(configured) == 1 and configured[0] in accepted),
                   'Conflicting FRR static route for {}: {}'.format(prefix, configured))

    if existing:
        _pytest_assert(_route_matches(existing, prefix, nexthop, interface),
                       'Conflicting ERSPAN route for {}: expected via {} dev {}, found {}'.format(
                           prefix, nexthop, interface, existing))
        logger.info('Reusing existing ERSPAN route: %s', existing)
    elif configured:
        logger.info('Reusing configured FRR route, waiting for kernel convergence: %s', configured)
    else:
        cleanup.callback(duthost.command, 'vtysh -c "configure terminal" -c "no {}"'.format(command))
        duthost.command('vtysh -c "configure terminal" -c "{}"'.format(command))

    def installed():
        routes = _kernel_routes(duthost, prefix)
        return _route_matches(routes, prefix, nexthop, interface)

    _pytest_assert(wait_until(30, 1, 0, installed),
                   'ERSPAN route {} via {} dev {} did not converge'.format(prefix, nexthop, interface))


def _route_matches(routes, prefix, nexthop, interface):
    '''Match one unicast next hop, including its logical egress interface.'''
    return (len(routes) == 1
            and ipaddress.ip_network(routes[0].get('dst', '0.0.0.0/0'), strict=False) == ipaddress.ip_network(prefix)
            and routes[0].get('dev') == interface and routes[0].get('gateway') == nexthop
            and routes[0].get('type', 'unicast') == 'unicast' and not routes[0].get('nexthops'))


def _setup_rx_discard(duthost, cleanup):
    '''Create or reuse an RX probe blackhole; clean up only our additions.'''
    prefix = RX_PROBE_IP + '/32'
    command = 'ip route {} blackhole'.format(prefix)
    running = duthost.shell('vtysh -c "show running-config"')['stdout']
    configured = [line.strip() for line in running.splitlines()
                  if line.strip().split()[:3] == ['ip', 'route', prefix]]
    _pytest_assert(not configured or configured == [command],
                   'Conflicting FRR RX probe route: {}'.format(configured))
    routes = json.loads(duthost.shell('ip -j -4 route show exact {}'.format(prefix))['stdout'])
    if routes:
        route = routes[0]
        blackhole = route.get('type') == 'blackhole'
        _pytest_assert(len(routes) == 1 and not route.get('nexthops')
                       and ipaddress.ip_network(route.get('dst', '0.0.0.0/0'), strict=False)
                       == ipaddress.ip_network(prefix)
                       and blackhole,
                       'Conflicting kernel RX probe route: {}'.format(routes))
        if blackhole and not configured:
            logger.info('Reusing existing RX probe blackhole: %s', routes)
            return

    if configured != [command]:
        cleanup.callback(duthost.command, 'vtysh -c "configure terminal" -c "no {}"'.format(command))
        duthost.command('vtysh -c "configure terminal" -c "{}"'.format(command))

    def installed():
        entries = json.loads(duthost.shell('ip -j -4 route show exact {}'.format(prefix))['stdout'])
        return (len(entries) == 1 and entries[0].get('type') == 'blackhole'
                and not entries[0].get('nexthops'))

    _pytest_assert(wait_until(30, 1, 0, installed), 'RX probe blackhole did not converge: {}'.format(prefix))
    logger.info('RX original probes to %s are discarded; ERSPAN collector route is separate', prefix)


@pytest.fixture(scope="module")
def erspan_capabilities(duthosts, rand_one_dut_hostname):
    '''
    Collect switch capability facts for sampling/truncation support.
    Follows the everflow conftest.py pattern using switch_capabilities_facts().
    '''
    duthost = duthosts[rand_one_dut_hostname]
    facts = duthost.switch_capabilities_facts()
    caps = (facts
            .get("ansible_facts", {})
            .get("switch_capabilities", {})
            .get("switch", {}))
    return caps


@pytest.fixture(scope="module")
def skip_if_ingress_sampling_unsupported(erspan_capabilities):
    '''Skip if the platform does not support RX (ingress) sampled port mirroring.

    Use for direction=rx dataplane tests, which require ingress sampling specifically.
    '''
    capable = erspan_capabilities.get("PORT_INGRESS_SAMPLE_MIRROR_CAPABLE", "false")
    if capable.lower() != 'true':
        pytest.skip("Skip: platform does not support ingress (RX) sampled port mirroring "
                    "(PORT_INGRESS_SAMPLE_MIRROR_CAPABLE != true)")


@pytest.fixture(scope="module")
def skip_if_egress_sampling_unsupported(erspan_capabilities):
    '''Skip if the platform does not support TX (egress) sampled port mirroring.

    Use for direction=tx dataplane tests, which require egress sampling specifically.
    '''
    capable = erspan_capabilities.get("PORT_EGRESS_SAMPLE_MIRROR_CAPABLE", "false")
    if capable.lower() != 'true':
        pytest.skip("Skip: platform does not support egress (TX) sampled port mirroring "
                    "(PORT_EGRESS_SAMPLE_MIRROR_CAPABLE != true)")


@pytest.fixture(scope="module")
def skip_if_truncation_unsupported(erspan_capabilities):
    '''Skip test if the platform does not support sample packet truncation.'''
    capable = erspan_capabilities.get("SAMPLEPACKET_TRUNCATION_CAPABLE", "false")
    if capable.lower() != 'true':
        pytest.skip(
            "Skip: platform does not support sample packet truncation "
            "(SAMPLEPACKET_TRUNCATION_CAPABLE != true)")


@pytest.fixture(scope="module")
def erspan_gre_metadata_len(duthosts, rand_one_dut_hostname):
    '''Select the supported Mellanox GRE metadata layout; skip other ASICs.'''
    duthost = duthosts[rand_one_dut_hostname]
    asic_type = duthost.facts.get('asic_type')
    if asic_type != 'mellanox':
        pytest.skip('ERSPAN probe decoding supports only Mellanox GRE 0x8949 with '
                    '22-byte metadata; unsupported ASIC: {}'.format(asic_type))
    return MIRROR_GRE_METADATA_LEN


@pytest.fixture(scope="module")
def skip_if_vs_platform(duthosts, rand_one_dut_hostname):
    '''Skip dataplane mirroring tests on the vs platform.
    '''
    duthost = duthosts[rand_one_dut_hostname]
    if duthost.facts["asic_type"] == "vs":
        pytest.skip("Dataplane sampled mirroring is not testable on the vs platform")


def _sampling_direction_supported(erspan_capabilities, direction):
    '''Return True if the platform advertises the sampled-mirroring capability that
    `direction` (rx/tx/both) requires (ingress for rx, egress for tx, both for both).'''
    ingress = erspan_capabilities.get("PORT_INGRESS_SAMPLE_MIRROR_CAPABLE", "false").lower() == 'true'
    egress = erspan_capabilities.get("PORT_EGRESS_SAMPLE_MIRROR_CAPABLE", "false").lower() == 'true'
    if direction in ('rx', 'both') and not ingress:
        return False
    if direction in ('tx', 'both') and not egress:
        return False
    return True


@pytest.fixture
def sampling_direction(request, erspan_capabilities):
    '''Parametrized sampled-mirroring direction (rx/tx/both) for config tests.

    Sampled mirroring requires an explicit direction (swss), and each direction needs
    the matching per-direction capability. Skip the parametrized direction when the
    platform does not advertise it, so we never configure an unsupported direction (which
    orchagent would reject with an ERR log).

    Usage:
        @pytest.mark.parametrize('sampling_direction', ['rx', 'tx', 'both'], indirect=True)
        def test_something(sampling_direction): ...
    '''
    direction = request.param
    if not _sampling_direction_supported(erspan_capabilities, direction):
        pytest.skip("Skip: platform does not support {} sampled port mirroring".format(direction))
    return direction


@support_ignore_loganalyzer
def _restart_sampling_runtime(duthost, up_ports, bgp_neighbors):
    '''The sampling mode is owned by orchagent for the lifetime of the process.'''
    before = get_docker_started_at(duthost, 'swss')
    # Cold swss restarts count against each dependent unit's own systemd start limit.
    for service in ('bgp', 'syncd'):
        duthost.reset_service(service)

    units = ' '.join(f'{s}.service' for s in ('teamd', 'radv', 'dhcp_relay', 'snmp', 'mux', 'dhcp_server', 'macsec'))
    loaded = duthost.command(f'systemctl list-units --all --state=loaded --plain --no-legend {units}')
    for line in loaded['stdout_lines']:
        unit, _, active, *_ = line.split()
        service = unit.partition('.')[0]
        running = active in ('active', 'activating', 'reloading', 'refreshing')
        if service in ('dhcp_relay', 'macsec'):
            state = duthost.command(f'sonic-db-cli -s CONFIG_DB HGET "FEATURE|{service}" state')['stdout'].strip()
        else:
            state = duthost.command(f'systemctl is-enabled {unit}', module_ignore_errors=True)['stdout'].strip()
        if state.startswith('enabled') or (running and (state == 'static' or service == 'macsec')):
            duthost.reset_service(service)

    restart_service_with_startlimit_guard(duthost, 'swss')
    wait_critical_processes(duthost)
    after = get_docker_started_at(duthost, 'swss')
    _pytest_assert(before and after and after != before, f'swss restart not confirmed: {before!r} -> {after!r}')
    pending = wait_ports_oper_status(duthost, up_ports, 'up', 300, poll_interval_sec=5)
    _pytest_assert(not pending, 'Ports did not recover after swss restart: {}'.format(pending))
    _pytest_assert(wait_until(300, 10, 0, duthost.check_bgp_session_state_all_asics, bgp_neighbors),
                   'Established BGP neighbors did not recover after swss restart')


@pytest.fixture(scope='module')
def sampled_mirror_cli(rand_selected_dut):
    if rand_selected_dut.is_multi_asic:
        pytest.skip('ERSPAN sampling session setup currently requires a single-ASIC DUT')
    result = rand_selected_dut.command('config mirror_session sample --help', module_ignore_errors=True)
    output = result['stderr'] + result['stdout']
    if result['rc'] and "No such command 'sample'" in output:
        pytest.skip('Image does not support per-port sampled ERSPAN')
    _pytest_assert(result['rc'] == 0, output)
    _skip_existing_sampling_config(rand_selected_dut)


def _skip_existing_sampling_config(duthost):
    if config_db_key_exists(duthost, 'SFLOW|global'):
        pytest.skip('Sampled bindings require SFLOW|global to be absent, even when disabled')
    if sample_bindings(duthost):
        pytest.skip('Preserving pre-existing sampled mirror bindings')


@pytest.fixture(scope='module')
def restart_sampling_runtime(rand_selected_dut, sampled_mirror_cli):
    baseline = None
    entry_ready = None

    def restart(*, entry=False, ignore_loganalyzer=None):
        nonlocal baseline, entry_ready
        if entry:
            if entry_ready is not None:
                _pytest_assert(entry_ready, 'The initial swss restart failed earlier in this module')
                return
            _skip_existing_sampling_config(rand_selected_dut)
            entry_ready = False
        if baseline is None:
            ports = get_dut_interfaces_status(rand_selected_dut)
            up_ports = [port for port, status in ports.items() if status['oper'] == 'up']
            baseline = up_ports, rand_selected_dut.get_bgp_neighbors_per_asic(state='established')
        _restart_sampling_runtime(rand_selected_dut, *baseline, ignore_loganalyzer=ignore_loganalyzer)
        if entry:
            entry_ready = True

    return restart


@pytest.fixture(scope='module')
def sampled_session_state(rand_selected_dut, restart_sampling_runtime):
    '''Track binding writes and unfinished session cleanup across tests.'''
    used, pending_cleanup = set(), set()
    yield used, pending_cleanup

    errors = []
    for name in sorted(pending_cleanup):
        with collect_cleanup_error(errors, f'retry cleanup of {name}'):
            remove_mirror_session(rand_selected_dut, name, on_binding=used.add)
    if used:
        # orchagent selects the sampling mode from these tables at startup.
        with collect_cleanup_error(errors, 'check sampled bindings'):
            remaining = sample_bindings(rand_selected_dut)
            _pytest_assert(not remaining, f'Sampling mode not restored: PORT_MIRROR_SAMPLE entries remain: {remaining}')
        with collect_cleanup_error(errors, 'check sFlow configuration'):
            _pytest_assert(not config_db_key_exists(rand_selected_dut, 'SFLOW|global'),
                           'Sampling mode not restored: SFLOW|global exists at teardown')
        with collect_cleanup_error(errors, 'restart swss'):
            restart_sampling_runtime()
    if errors:
        pytest.fail('Sampled ERSPAN module cleanup failed:\n' + '\n'.join(errors))


@pytest.fixture
def create_sampled_session(rand_selected_dut, restart_sampling_runtime, sampled_session_state, loganalyzer):
    '''Request after eligibility checks: the first use restarts swss.'''
    used, _ = sampled_session_state
    hostname = rand_selected_dut.hostname
    active = {hostname: loganalyzer[hostname]} if loganalyzer and hostname in loganalyzer else {}
    restart_sampling_runtime(entry=True, ignore_loganalyzer=active)

    def create(session_name, source_port, direction, sample_rate, truncate_size=None):
        result = create_erspan_session_config(rand_selected_dut, session_name, source_port, direction,
                                              sample_rate=sample_rate, truncate_size=truncate_size)
        if not used:
            rows = sample_bindings(rand_selected_dut)
            if any(row.get('mirror_session') == session_name for row in rows.values()):
                used.add(session_name)
        return result

    return create


@pytest.fixture
def mirror_session_cleanup(request, duthosts, rand_one_dut_hostname, sampled_session_state):
    '''Register mirror-session names for guaranteed removal at teardown.

    A lightweight alternative to per-test try/finally remove_mirror_session boilerplate for
    config-only tests. Unlike the erspan_session fixture it does no routing/STATE_DB setup.

    Usage:
        session_name = mirror_session_cleanup("my_session")
    '''
    duthost = duthosts[rand_one_dut_hostname]
    used, pending_cleanup = sampled_session_state

    def register(session_name):
        if config_db_key_exists(duthost, 'MIRROR_SESSION|' + session_name):
            pytest.skip('Preserving existing mirror session {}'.format(session_name))

        request.addfinalizer(lambda: remove_mirror_session(duthost, session_name, on_binding=used.add,
                                                           pending_cleanup=pending_cleanup))
        return session_name

    return register


@pytest.fixture(scope="module")
def erspan_config_source(duthosts, rand_one_dut_hostname):
    '''Select a front-panel physical source for CLI/configuration checks.'''
    duthost = duthosts[rand_one_dut_hostname]
    if duthost.is_multi_asic:
        pytest.skip('ERSPAN sampling session setup currently requires a single-ASIC DUT')
    config = duthost.config_facts(host=duthost.hostname, source='running')['ansible_facts']
    ports = [name for name, attrs in config.get('PORT', {}).items()
             if name.startswith('Ethernet') and name[len('Ethernet'):].isdigit()
             and attrs.get('role', 'Ext') == 'Ext']
    if not ports:
        pytest.skip('ERSPAN configuration tests require a front-panel physical port')
    return min(ports, key=lambda name: int(name[len('Ethernet'):]))


@pytest.fixture(scope="module")
def erspan_ports(duthosts, rand_one_dut_hostname, tbinfo, sampled_mirror_cli):
    '''Discover existing routed paths using the common active-interface API.'''
    duthost = duthosts[rand_one_dut_hostname]
    # Session CLI/STATE_DB operations below are single-ASIC scoped.
    if duthost.is_multi_asic:
        pytest.skip('ERSPAN sampling session setup currently requires a single-ASIC DUT')
    asic = duthost.asic_instance()
    ip_interfaces = asic.show_ip_interface()['ansible_facts']['ip_interfaces']
    minigraph = duthost.get_extended_minigraph_facts(tbinfo)
    status = duthost.show_interface(command='status')['ansible_facts']['int_status']
    config = duthost.config_facts(host=duthost.hostname, source='running')['ansible_facts']
    candidates = _get_routed_candidates(ip_interfaces, minigraph, status, config)
    if len(candidates) < 3:
        pytest.skip('ERSPAN needs three disjoint routed PTF paths')
    candidate_interfaces = {p['l3_interface']: ip_interfaces[p['l3_interface']] for p in candidates}
    active_interfaces = duthost.active_ip_interfaces(
        candidate_interfaces, tbinfo, ns_arg=asic.namespace, intf_num=3, ip_type='ipv4')
    usable = [p for p in candidates if p['l3_interface'] in active_interfaces]
    if len(usable) < 3:
        pytest.skip('ERSPAN needs three disjoint reachable routed PTF paths')
    ports = dict(zip(('source', 'gre_egress', 'tx_ingress'), usable))
    ports['namespace'] = asic.namespace
    for role in ('source', 'tx_ingress'):
        port = ports[role]
        port['router_mac'] = duthost.get_dut_iface_mac(port['l3_interface'])
        _pytest_assert(port['router_mac'], 'Cannot read router MAC for {}'.format(port['l3_interface']))
        port['router_mac'] = port['router_mac'].strip()
    logger.info('ERSPAN routed paths: %s', ports)
    return ports


@pytest.fixture(scope="module")
def erspan_lag_source(duthosts, rand_one_dut_hostname, tbinfo, erspan_ports):
    '''Select a routed PortChannel source that shares no port with the collector path.

    Prefers the PortChannel with the most members. RX probes to it are discarded on the
    DUT, so its peer does not need to be reachable.
    '''
    duthost = duthosts[rand_one_dut_hostname]
    asic = duthost.asic_instance()
    ip_interfaces = asic.show_ip_interface()['ansible_facts']['ip_interfaces']
    minigraph = duthost.get_extended_minigraph_facts(tbinfo)
    status = duthost.show_interface(command='status')['ansible_facts']['int_status']
    config = duthost.config_facts(host=duthost.hostname, source='running')['ansible_facts']
    collector = set(erspan_ports['gre_egress']['members'])
    lags = [p for p in _get_routed_candidates(ip_interfaces, minigraph, status, config)
            if p['l3_interface'].startswith('PortChannel') and not collector.intersection(p['members'])]
    if not lags:
        pytest.skip('Test requires a routed PortChannel source')
    lag = max(lags, key=lambda p: len(p['members']))
    lag['router_mac'] = duthost.get_dut_iface_mac(lag['l3_interface']).strip()
    return lag


@pytest.fixture(scope="module")
def setup_erspan_route(duthosts, rand_one_dut_hostname, erspan_ports):
    '''Route mirrors and TX probes through existing peers; discard RX originals.'''
    duthost = duthosts[rand_one_dut_hostname]
    with ExitStack() as cleanup:
        for prefix, port in ((ERSPAN_DST_PREFIX, erspan_ports['gre_egress']),
                             (TX_PROBE_IP + '/32', erspan_ports['source'])):
            # active_ip_interfaces() already checks peer reachability.
            _add_route(duthost, cleanup, prefix, port['next_hop'], port['l3_interface'])
        _setup_rx_discard(duthost, cleanup)
        yield


@pytest.fixture
def erspan_session(request, duthosts, rand_one_dut_hostname, mirror_session_cleanup):
    '''
    Create and teardown an export and source binding with a sample rate and optional truncation.

    Usage:
        @pytest.mark.parametrize('erspan_session', [{'sample_rate': 256}], indirect=True)
        def test_something(erspan_session): ...
    '''
    duthost = duthosts[rand_one_dut_hostname]
    params = getattr(request, 'param', {}) or {}
    sample_rate = params['sample_rate']
    truncate_size = params.get('truncate_size')
    metadata_len = request.getfixturevalue('erspan_gre_metadata_len')
    erspan_ports = request.getfixturevalue('erspan_ports')
    src_port = erspan_ports['source']['name']
    direction = params.get('direction', ERSPAN_DEFAULT_DIRECTION)
    # A single-member source ensures TX probes leave through the mirrored port.
    if direction in ('tx', 'both') and len(erspan_ports['source']['members']) != 1:
        pytest.skip('TX/BOTH ERSPAN dataplane tests require a single-member routed mirror source')
    mirror_session_cleanup(ERSPAN_SESSION_NAME)
    # A cold swss restart can drop temporary vtysh routes.
    create_session = request.getfixturevalue('create_sampled_session')
    wait_for_sample_binding(duthost, src_port, direction, enabled=False)
    request.getfixturevalue('setup_erspan_route')

    logger.info(
        "Creating ERSPAN session %s on %s (direction=%s, sample_rate=%s, truncate_size=%s)",
        ERSPAN_SESSION_NAME, src_port, direction, sample_rate, truncate_size)
    create_session(
        ERSPAN_SESSION_NAME,
        sample_rate=sample_rate, truncate_size=truncate_size,
        source_port=src_port, direction=direction)

    # CONFIG_DB sanity
    output = duthost.shell("show mirror_session")
    logger.info("show mirror_session \n%s", output['stdout'])
    _pytest_assert(
        ERSPAN_SESSION_NAME in output['stdout'],
        "Mirror session {} not found after creation".format(ERSPAN_SESSION_NAME),
    )

    # Wait for STATE_DB to converge: status=active AND monitor_port matches gre_egress
    collector = erspan_ports['gre_egress']
    expected_monitors = set(collector['members']) | {collector['l3_interface']}

    def _session_ready():
        status = duthost.shell(
            "sonic-db-cli -s STATE_DB HGET 'MIRROR_SESSION_TABLE|{}' status".format(ERSPAN_SESSION_NAME),
            module_ignore_errors=True
        )['stdout'].strip()
        monitor = duthost.shell(
            "sonic-db-cli -s STATE_DB HGET 'MIRROR_SESSION_TABLE|{}' monitor_port".format(ERSPAN_SESSION_NAME),
            module_ignore_errors=True
        )['stdout'].strip()
        return status == 'active' and monitor in expected_monitors

    ready = wait_until(30, 2, 0, _session_ready)
    state_dump = duthost.shell(
        "sonic-db-cli -s STATE_DB HGETALL 'MIRROR_SESSION_TABLE|{}'".format(ERSPAN_SESSION_NAME),
        module_ignore_errors=True
    )['stdout']
    config_dump = duthost.shell(
        "sonic-db-cli -s CONFIG_DB HGETALL 'MIRROR_SESSION|{}'".format(ERSPAN_SESSION_NAME),
        module_ignore_errors=True
    )['stdout']
    logger.info("STATE_DB MIRROR_SESSION_TABLE|%s \n%s", ERSPAN_SESSION_NAME, state_dump)
    logger.info("CONFIG_DB MIRROR_SESSION|%s \n%s", ERSPAN_SESSION_NAME, config_dump)
    logger.info("Expected monitor_port: %s", sorted(expected_monitors))
    _pytest_assert(
        ready,
        "Mirror session {} not active or monitor_port not in {}; STATE_DB: {}".format(
            ERSPAN_SESSION_NAME, sorted(expected_monitors), state_dump))
    wait_for_sample_binding(duthost, src_port, direction)

    yield {
        'session_name': ERSPAN_SESSION_NAME,
        'source_port': src_port,
        'source_index': erspan_ports['source']['index'],
        'gre_egress_indices': collector['indices'],
        'tx_ingress_index': erspan_ports['tx_ingress']['index'],
        'sample_rate': sample_rate,
        'truncate_size': truncate_size,
        'probes': {
            erspan_ports['source']['index']: {
                'eth_dst': erspan_ports['source']['router_mac'], 'ip_dst': RX_PROBE_IP},
            erspan_ports['tx_ingress']['index']: {
                'eth_dst': erspan_ports['tx_ingress']['router_mac'], 'ip_dst': TX_PROBE_IP},
        },
        'mirror_session_info': {
            'src_ip': ERSPAN_SRC_IP,
            'dst_ip': ERSPAN_DST_IP,
            'dscp': ERSPAN_DSCP,
            'ttl': ERSPAN_TTL,
            'gre_type': ERSPAN_GRE_TYPE,
            'gre_metadata_len': metadata_len,
        },
    }
