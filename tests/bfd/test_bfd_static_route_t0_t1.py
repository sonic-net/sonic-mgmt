"""
Static route BFD on T0 and T1 devices: the test cases that need no BFD peer.

Test plan: docs/testplan/BFD/Static-Route-BFD-test-plan.md

The next hops are the BGP neighbor addresses of two neighbor interfaces. The neighbors run no BFD session for them,
so every BFD session stays Down. This group therefore runs on every BFD path:
- HW path: BfdOrch creates the session in the ASIC and writes STATE_DB BFD_SESSION_TABLE with state Down. On KVM vs
  the session is created but is never brought up.
- Software path (no BFD offload): BfdOrch writes STATE_DB BFD_SOFTWARE_SESSION_TABLE.
The module changes no interface address except in TC-4.1, and needs no PTF.

N8 (HW path): BfdOrch::create_bfd_session reports the new session Down, and NeighOrch::updateNextHop sets
NHFLAGS_IFDOWN on every next hop with the peer address. BfdOrch::remove_bfd_session does not clear it, so after a
session was removed its next hop stays out of every ECMP group, and orchagent does not program a new route whose
next hops are all marked (sonic-net/sonic-buildimage#31853). The route checks keep the ASIC_DB check and xfail this
case. The module flaps the next-hop interfaces at the end to clear the mark (NeighOrch::ifChangeInformNextHop).

Covered: TC-1.1 (session fields), TC-1.2 steps 1 and 2, TC-1.4 and TC-1.6 (one session shared by two routes, route
deletion), TC-1.5 (sessions Down), TC-2.2 steps 1 and 2, TC-2.3 (sessions Down), TC-4.1, TC-4.2 (xfail, N1), TC-4.4,
TC-4.5 (the companion route is checked by its session) and the local address of TC-4.6 when the neighbor interfaces
are PortChannels. The data plane checks and the test cases that need an Up session (PTF bfdd-beacon peer) are not
covered yet.
"""
import ast
import ipaddress
import json
import logging
import time
from shlex import quote

import pytest

from tests.common.gu_utils import apply_patch, delete_tmpfile, expect_op_failure, expect_op_success, generate_tmpfile
from tests.common.helpers.assertions import pytest_assert, pytest_require
from tests.common.utilities import wait_until

pytestmark = [
    pytest.mark.topology('t0', 't1'),
]

logger = logging.getLogger(__name__)

VERSIONS = ['ipv4', 'ipv6']
# Documentation prefixes, not announced by the topology (plan "Addresses")
PREFIXES = {
    'ipv4': ('192.0.2.0/24', '198.51.100.0/24'),
    'ipv6': ('2001:db8:2::/64', '2001:db8:3::/64'),
}
PROBE_PREFIX = '203.0.113.0/24'
ALL_PREFIXES = PREFIXES['ipv4'] + PREFIXES['ipv6'] + (PROBE_PREFIX,)
# Constants of staticroutebfd (staticroutebfd/vars.py); they cannot be configured
SESSION_FIELDS = {'multihop': 'false', 'rx_interval': '50', 'tx_interval': '50', 'multiplier': '3'}
# Plan "Common checks": limit for a reaction of the daemons, and the fixed wait of the negative checks
REACTION_TIMEOUT = 10
NEGATIVE_WAIT = 10
BGP_TIMEOUT = 180
# staticroutebfd has no observable state for an interface address change, so give its select loop
# (1 second timeout) time to read the event before the next CONFIG_DB write
EVENT_SETTLE = 5
SEPARATOR = '@@SRBFD@@'
NH_DOWN_REASON = ('N8: on the HW BFD path orchagent keeps a next hop marked down (NHFLAGS_IFDOWN) after its BFD '
                  'session is removed, so the route is in FRR and APPL_DB ROUTE_TABLE but not in ASIC_DB. '
                  'https://github.com/sonic-net/sonic-buildimage/issues/31853')
# staticroutebfd and StaticRouteMgr (APPL_DB) use the APPL_DB table STATIC_ROUTE, key <vrf>:<prefix>
APPL_STATIC_ROUTE = 'STATIC_ROUTE:default:{}'
# Prints "<db>\t<key>\t<fields>" for every BFD session entry of APPL_DB and STATE_DB
SESSIONS_CMD = ("for k in $(sonic-db-cli APPL_DB KEYS 'BFD_SESSION_TABLE:*'); do "
                "printf 'APPL_DB\\t%s\\t%s\\n' \"$k\" \"$(sonic-db-cli APPL_DB HGETALL \"$k\")\"; done; "
                "for k in $(sonic-db-cli STATE_DB KEYS 'BFD_*SESSION_TABLE|*'); do "
                "printf 'STATE_DB\\t%s\\t%s\\n' \"$k\" \"$(sonic-db-cli STATE_DB HGETALL \"$k\")\"; done")


class Nexthop(object):
    def __init__(self, ip, intf, address):
        self.ip = ip
        self.intf = intf
        # Interface address in CONFIG_DB, "<ip>/<prefix length>"
        self.address = address

    @property
    def local_ip(self):
        return ipaddress.ip_interface(self.address).ip

    def __repr__(self):
        return '{} via {} ({})'.format(self.ip, self.intf, self.address)


def _same_ip(first, second):
    try:
        return ipaddress.ip_address(str(first)) == ipaddress.ip_address(str(second))
    except ValueError:
        return False


def _interface_addresses(config_facts, intf):
    for table in ('INTERFACE', 'PORTCHANNEL_INTERFACE', 'VLAN_INTERFACE'):
        if intf in config_facts.get(table, {}):
            return [a for a in config_facts[table][intf] if '/' in a]
    return []


def _select_nexthops(config_facts):
    """
    Plan "Next-hop interfaces by topology": for each family, two BGP neighbors on different interfaces (routed ports
    or PortChannels) whose interface has exactly one address of each family.
    """
    by_intf = {}
    for table in ('INTERFACE', 'PORTCHANNEL_INTERFACE'):
        for intf, addrs in config_facts.get(table, {}).items():
            for addr in addrs:
                if '/' in addr:
                    by_intf.setdefault(intf, []).append(addr)
    nexthops = {'ipv4': [], 'ipv6': []}
    for ip, nbr in sorted(config_facts.get('BGP_NEIGHBOR', {}).items()):
        local = nbr.get('local_addr')
        for intf, addrs in sorted(by_intf.items()):
            versions = [ipaddress.ip_interface(a).version for a in addrs]
            if sorted(versions) != [4, 6]:
                continue
            for addr in addrs:
                if local and _same_ip(ipaddress.ip_interface(addr).ip, local):
                    version = 'ipv6' if ipaddress.ip_address(ip).version == 6 else 'ipv4'
                    used = [nh.intf for nh in nexthops[version]]
                    if intf not in used and len(used) < 2:
                        nexthops[version].append(Nexthop(str(ipaddress.ip_address(ip)), intf, addr))
    return nexthops


class StaticRouteBfd(object):
    """Configuration and checks of static routes with BFD on the DUT."""

    def __init__(self, duthost, config_facts, nexthops):
        self.duthost = duthost
        self.config_facts = config_facts
        self.nexthops = nexthops
        self.bgp_neighbors = list(config_facts.get('BGP_NEIGHBOR', {}).keys())
        # 'hw' or 'sw', set by detect_path()
        self.path = None
        self.removed_addresses = []
        self.extra_ips = set()

    # Redis access
    def hgetall(self, db, key):
        out = self.duthost.shell('sonic-db-cli {} HGETALL {}'.format(db, quote(key)))['stdout'].strip()
        return ast.literal_eval(out) if out else {}

    def keys(self, db, pattern):
        out = self.duthost.shell('sonic-db-cli {} KEYS {}'.format(db, quote(pattern)))['stdout']
        return [k for k in out.splitlines() if k.strip()]

    # STATIC_ROUTE configuration
    @staticmethod
    def route_key(prefix, vrf=None):
        return 'STATIC_ROUTE|{}{}'.format(vrf + '|' if vrf else '', prefix)

    def set_route(self, prefix, fields, vrf=None):
        args = ' '.join('{} {}'.format(quote(k), quote(v)) for k, v in fields.items())
        self.duthost.shell('sonic-db-cli CONFIG_DB HSET {} {}'.format(quote(self.route_key(prefix, vrf)), args))

    def add_route(self, prefix, nexthops, bfd='true'):
        self.set_route(prefix, {'nexthop': ','.join(nh.ip for nh in nexthops),
                                'ifname': ','.join(nh.intf for nh in nexthops),
                                'bfd': bfd})

    def del_route(self, prefix, vrf=None):
        self.duthost.shell('sonic-db-cli CONFIG_DB DEL {}'.format(quote(self.route_key(prefix, vrf))))

    # BFD sessions
    def state_table(self):
        return 'BFD_SESSION_TABLE' if self.path == 'hw' else 'BFD_SOFTWARE_SESSION_TABLE'

    def sessions(self):
        """All BFD session entries of APPL_DB and STATE_DB, read in one command: {(db, key): fields}."""
        out = self.duthost.shell(SESSIONS_CMD)['stdout']
        result = {}
        for line in out.splitlines():
            parts = line.split('\t')
            if len(parts) == 3:
                result[(parts[0], parts[1])] = ast.literal_eval(parts[2]) if parts[2].strip() else {}
        return result

    def appl_session(self, ip, sessions=None):
        sessions = self.sessions() if sessions is None else sessions
        return sessions.get(('APPL_DB', 'BFD_SESSION_TABLE:default:default:{}'.format(ip)), {})

    def state_session(self, ip, sessions=None):
        sessions = self.sessions() if sessions is None else sessions
        return sessions.get(('STATE_DB', '{}|default|default|{}'.format(self.state_table(), ip)), {})

    def session_programmed(self, ip, sessions=None):
        """The session is in APPL_DB and in the STATE_DB table of the BFD path, and is Down on the HW path."""
        sessions = self.sessions() if sessions is None else sessions
        if not self.appl_session(ip, sessions):
            return False
        state = self.state_session(ip, sessions)
        if self.path == 'hw':
            return state.get('state') == 'Down'
        return bool(state)

    @staticmethod
    def _session_keys(ip, sessions):
        return [key for (_, key) in sessions if key.split(':', 3)[-1] == ip or key.split('|', 3)[-1] == ip]

    def session_absent(self, ip, sessions=None):
        sessions = self.sessions() if sessions is None else sessions
        return not self._session_keys(ip, sessions)

    def wait_sessions(self, ips, present=True, timeout=REACTION_TIMEOUT):
        check = self.session_programmed if present else self.session_absent

        def _all():
            sessions = self.sessions()
            return all(check(ip, sessions) for ip in ips)
        return wait_until(timeout, 1, 0, _all)

    def detect_path(self):
        """Plan "Preconditions" 3: the table that receives a session tells the BFD path."""
        nh = self.nexthops['ipv4'][0] if self.nexthops['ipv4'] else None
        pytest_require(nh is not None, 'No IPv4 next hop for the BFD path probe')
        self.add_route(PROBE_PREFIX, [nh])
        found = {}

        def _probe():
            sessions = self.sessions()
            for path, table in (('hw', 'BFD_SESSION_TABLE'), ('sw', 'BFD_SOFTWARE_SESSION_TABLE')):
                if ('STATE_DB', '{}|default|default|{}'.format(table, nh.ip)) in sessions:
                    found['path'] = path
                    return True
            return False

        try:
            received = wait_until(REACTION_TIMEOUT, 1, 0, _probe)
        finally:
            self.del_route(PROBE_PREFIX)
        pytest_assert(received, 'The probe session for {} is in no STATE_DB table (APPL_DB: {})'.format(
            nh.ip, self.appl_session(nh.ip)))
        pytest_assert(self.wait_sessions([nh.ip], present=False), 'The probe session for {} was not removed'.format(
            nh.ip))
        logger.info('BFD path: {}'.format(found['path']))
        return found['path']

    # Routes
    def appl_static_route(self, prefix):
        return self.hgetall('APPL_DB', APPL_STATIC_ROUTE.format(prefix))

    def route_state(self, prefix):
        """The route in APPL_DB STATIC_ROUTE, FRR, APPL_DB ROUTE_TABLE and ASIC_DB, read in one command."""
        show = 'show ipv6 route' if ':' in prefix else 'show ip route'
        cmd = ("vtysh -c '{show} {p} json'; echo {sep}; sonic-db-cli APPL_DB HGETALL 'STATIC_ROUTE:default:{p}';"
               " echo {sep}; sonic-db-cli APPL_DB HGETALL 'ROUTE_TABLE:{p}'; echo {sep};"
               " sonic-db-cli ASIC_DB KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:*\"dest\":\"{p}\"*'").format(
                   show=show, p=prefix, sep=SEPARATOR)
        frr_out, static_out, route_out, asic_out = self.duthost.shell(cmd)['stdout'].split(SEPARATOR)
        frr = set()
        for route in json.loads(frr_out.strip() or '{}').get(prefix, []):
            if route.get('protocol') != 'static' or not route.get('selected'):
                continue
            for nh in route.get('nexthops', []):
                if nh.get('active') and nh.get('ip'):
                    frr.add((str(ipaddress.ip_address(nh['ip'])), nh.get('interfaceName')))
        route_entry = ast.literal_eval(route_out.strip() or '{}')
        return {
            'appl_static': ast.literal_eval(static_out.strip() or '{}'),
            'frr': frr,
            'route_table': set(str(ipaddress.ip_address(ip)) for ip in route_entry.get('nexthop', '').split(',')
                               if ip) if route_entry else None,
            'asic': bool(asic_out.strip()),
        }

    @staticmethod
    def _in_frr_and_route_table(state, nexthops):
        return state['frr'] == set((nh.ip, nh.intf) for nh in nexthops) and \
            state['route_table'] == set(nh.ip for nh in nexthops)

    def route_installed(self, prefix, nexthops):
        state = self.route_state(prefix)
        return self._in_frr_and_route_table(state, nexthops) and state['asic']

    def assert_route_installed(self, prefix, nexthops, message):
        """Waits for the route in FRR, ROUTE_TABLE and ASIC_DB. Only the N8 case (missing from ASIC_DB on the HW path)
        is an xfail."""
        if wait_until(REACTION_TIMEOUT, 1, 0, self.route_installed, prefix, nexthops):
            return
        state = self.route_state(prefix)
        if self.path == 'hw' and self._in_frr_and_route_table(state, nexthops) and not state['asic']:
            pytest.xfail('{}: {}'.format(NH_DOWN_REASON, state))
        pytest_assert(False, '{}: {}'.format(message, state))

    def route_absent(self, prefix):
        state = self.route_state(prefix)
        return not state['appl_static'] and not state['frr'] and state['route_table'] is None and not state['asic']

    # Interface addresses (TC-4.1)
    def remove_address(self, nh):
        table = 'PORTCHANNEL_INTERFACE' if nh.intf in self.config_facts.get('PORTCHANNEL_INTERFACE', {}) \
            else 'INTERFACE'
        key = '{}|{}|{}'.format(table, nh.intf, nh.address)
        fields = self.hgetall('CONFIG_DB', key)
        pytest_assert(fields, 'No CONFIG_DB entry {}'.format(key))
        self.duthost.shell('config interface ip remove {} {}'.format(nh.intf, nh.address))
        self.removed_addresses.append((key, fields))

    def restore_addresses(self):
        # Write the original key back: 'config interface ip add' would write an IPv6 address in lower case
        while self.removed_addresses:
            key, fields = self.removed_addresses.pop()
            args = ' '.join('{} {}'.format(quote(k), quote(v)) for k, v in fields.items())
            self.duthost.shell('sonic-db-cli CONFIG_DB HSET {} {}'.format(quote(key), args))

    def restore_nexthop_state(self):
        """N8: an oper up of the interface clears the next hop down mark that the removed HW sessions left."""
        intfs = sorted(set(nh.intf for nhs in self.nexthops.values() for nh in nhs))
        logger.info('Flapping {} to clear the next hop down mark of the removed BFD sessions'.format(intfs))
        for intf in intfs:
            self.duthost.shell('config interface shutdown {}'.format(intf))
        for intf in intfs:
            self.duthost.shell('config interface startup {}'.format(intf))
        return wait_until(BGP_TIMEOUT, 5, 0, self.duthost.check_bgp_session_state, self.bgp_neighbors)

    def staticroutebfd_pid(self):
        out = self.duthost.shell('docker exec bgp supervisorctl status staticroutebfd', module_ignore_errors=True)
        fields = out['stdout'].split()
        return fields[3].rstrip(',') if len(fields) > 3 and fields[1] == 'RUNNING' else None

    # Cleanup and leftovers
    def test_ips(self):
        return set(nh.ip for nhs in self.nexthops.values() for nh in nhs) | self.extra_ips

    def leftovers(self):
        static_keys = self.keys('CONFIG_DB', 'STATIC_ROUTE|*') + self.keys('APPL_DB', 'STATIC_ROUTE:*')
        found = [k for k in static_keys if any(k.endswith(('|' + p, ':' + p)) for p in ALL_PREFIXES)]
        sessions = self.sessions()
        for ip in self.test_ips():
            found += self._session_keys(ip, sessions)
        return sorted(set(found))

    def interface_keys(self):
        intfs = set(nh.intf for nhs in self.nexthops.values() for nh in nhs)
        return sorted(k for table in ('INTERFACE', 'PORTCHANNEL_INTERFACE') for intf in intfs
                      for k in self.keys('CONFIG_DB', '{}|{}|*'.format(table, intf)))

    def frr_static_config(self):
        out = self.duthost.shell("vtysh -c 'show running-config'")['stdout']
        return sorted(line.strip() for line in out.splitlines()
                      if line.strip().startswith(('ip route', 'ipv6 route')) or 'STATIC_ROUTE_FILTER' in line or
                      'redistribute static' in line)

    def cleanup(self):
        # Restore the addresses before deleting the routes. staticroutebfd keeps a pending session after its route is
        # deleted, and would create it when the address comes back.
        restored = bool(self.removed_addresses)
        self.restore_addresses()
        for key in self.keys('CONFIG_DB', 'STATIC_ROUTE|*'):
            if any(key.endswith('|' + prefix) for prefix in ALL_PREFIXES):
                self.duthost.shell('sonic-db-cli CONFIG_DB DEL {}'.format(quote(key)))
        if not self.wait_sessions(self.test_ips(), present=False):
            logger.error('BFD sessions left after cleanup: {}'.format(self.leftovers()))
        if not wait_until(REACTION_TIMEOUT, 1, 0, lambda: not any(self.route_state(p)['frr'] for p in ALL_PREFIXES)):
            logger.error('Static routes left in FRR after cleanup')
        if restored and not wait_until(BGP_TIMEOUT, 5, 0, self.duthost.check_bgp_session_state, self.bgp_neighbors):
            logger.error('Not all BGP sessions are Established after the addresses were restored')


@pytest.fixture(scope='module')
def static_route_bfd(duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """Module setup: preconditions, next-hop selection and BFD path detection. Checks that nothing is left after."""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    pytest_require(not duthost.is_multi_asic, 'Multi-ASIC is not covered by this module')
    frrcfgd = duthost.shell("sonic-db-cli CONFIG_DB HGET 'DEVICE_METADATA|localhost' frr_mgmt_framework_config")[
        'stdout'].strip()
    pytest_require(frrcfgd != 'true', 'staticroutebfd runs only when frr_mgmt_framework_config is not true')
    status = duthost.shell('docker exec bgp supervisorctl status staticroutebfd', module_ignore_errors=True)['stdout']
    pytest_require('RUNNING' in status, 'staticroutebfd is not running: {}'.format(status))

    config_facts = duthost.config_facts(host=duthost.hostname, source='running')['ansible_facts']
    nexthops = _select_nexthops(config_facts)
    logger.info('Next hops under test: {}'.format(nexthops))
    pytest_require(any(len(nhs) == 2 for nhs in nexthops.values()),
                   'No two BGP neighbor interfaces with one IPv4 and one IPv6 address each')
    srb = StaticRouteBfd(duthost, config_facts, nexthops)
    leftovers = srb.leftovers()
    pytest_assert(not leftovers, 'Static routes or BFD sessions of this test already exist: {}'.format(leftovers))
    frr_before = srb.frr_static_config()
    addresses_before = srb.interface_keys()
    try:
        srb.path = srb.detect_path()
        yield srb
    finally:
        srb.cleanup()
        bgp_up = srb.restore_nexthop_state() if srb.path == 'hw' else True
    # Runs only after a normal teardown, so that it does not replace an error raised during setup
    pytest_assert(bgp_up, 'Not all BGP sessions are Established after the next-hop interfaces were flapped')
    leftovers = srb.leftovers()
    frr_after = srb.frr_static_config()
    pytest_assert(not leftovers, 'Left after the module: {}'.format(leftovers))
    pytest_assert(frr_before == frr_after, 'The FRR static route configuration changed: before {}, after {}'.format(
        frr_before, frr_after))
    pytest_assert(srb.interface_keys() == addresses_before, 'Interface addresses changed: before {}, after {}'.format(
        addresses_before, srb.interface_keys()))


@pytest.fixture
def srbfd(static_route_bfd):
    """Plan "static_route_bfd_case": removes the routes and restores the addresses of each test case."""
    try:
        yield static_route_bfd
    finally:
        static_route_bfd.cleanup()


def _nexthops(srb, version):
    nhs = srb.nexthops[version]
    pytest_require(len(nhs) == 2, 'No two {} next hops on this topology'.format(version))
    return nhs


def _check_session_fields(srb, nh):
    appl = srb.appl_session(nh.ip)
    expected = dict(SESSION_FIELDS)
    pytest_assert(all(appl.get(k) == v for k, v in expected.items()) and 'type' not in appl and
                  _same_ip(appl.get('local_addr'), nh.local_ip),
                  'APPL_DB session for {}: {}, expected {} with local_addr {} and no type'.format(
                      nh, appl, expected, nh.local_ip))
    state = srb.state_session(nh.ip)
    if srb.path == 'hw':
        expected.update({'type': 'async_active', 'state': 'Down'})
        expected.pop('multihop')
        pytest_assert(all(state.get(k) == v for k, v in expected.items()),
                      'STATE_DB session for {}: {}, expected {}'.format(nh, state, expected))
    else:
        pytest_assert(state == appl, 'BFD_SOFTWARE_SESSION_TABLE for {}: {}, expected the APPL_DB fields {}'.format(
            nh, state, appl))


def _session_id(srb, ip):
    """The value that must not change while a session is kept: local_discriminator on the HW path."""
    state = srb.state_session(ip)
    return state.get('local_discriminator') if srb.path == 'hw' else state


@pytest.mark.parametrize('version', VERSIONS)
def test_session_created_route_withheld(srbfd, version):
    """TC-1.1 (session fields) and TC-1.2 steps 1 and 2: a new route with BFD waits for its session."""
    a = _nexthops(srbfd, version)[0]
    prefix = PREFIXES[version][0]
    srbfd.add_route(prefix, [a])
    pytest_assert(srbfd.wait_sessions([a.ip]), 'The session for {} was not created: APPL_DB {}, STATE_DB {}'.format(
        a, srbfd.appl_session(a.ip), srbfd.state_session(a.ip)))
    _check_session_fields(srbfd, a)
    time.sleep(NEGATIVE_WAIT)
    pytest_assert(srbfd.route_absent(prefix), 'The route is installed although its session is not Up: {} {}'.format(
        srbfd.appl_static_route(prefix), srbfd.route_state(prefix)))
    pytest_assert(srbfd.session_programmed(a.ip), 'The session for {} changed: {}'.format(a, srbfd.state_session(a.ip)))


@pytest.mark.parametrize('version', VERSIONS)
def test_shared_session_and_route_delete(srbfd, version):
    """TC-1.4 and TC-1.6: one session serves every route of a next hop, and is removed with the last route."""
    a, b = _nexthops(srbfd, version)
    first, second = PREFIXES[version]
    srbfd.add_route(first, [a, b])
    srbfd.add_route(second, [a])
    pytest_assert(srbfd.wait_sessions([a.ip, b.ip]), 'The sessions for {} and {} were not created'.format(a, b))
    sessions = srbfd.keys('APPL_DB', 'BFD_SESSION_TABLE:*:{}'.format(a.ip))
    pytest_assert(sessions == ['BFD_SESSION_TABLE:default:default:{}'.format(a.ip)],
                  'Expected one session for {}: {}'.format(a, sessions))
    session_a = _session_id(srbfd, a.ip)

    # Deleting the first route removes the session for B, which only that route uses, and keeps the one for A
    srbfd.del_route(first)
    pytest_assert(srbfd.wait_sessions([b.ip], present=False), 'The session for {} was not removed'.format(b))
    pytest_assert(srbfd.session_programmed(a.ip) and _session_id(srbfd, a.ip) == session_a,
                  'The shared session for {} changed: before {}, after {}'.format(
                      a, session_a, _session_id(srbfd, a.ip)))
    pytest_assert(srbfd.route_absent(first), 'Route {} is left: {}'.format(first, srbfd.route_state(first)))

    srbfd.del_route(second)
    pytest_assert(srbfd.wait_sessions([a.ip], present=False), 'The session for {} was not removed'.format(a))
    pytest_assert(srbfd.route_absent(second), 'Route {} is left: {}'.format(second, srbfd.route_state(second)))


@pytest.mark.parametrize('version', VERSIONS)
def test_nexthop_list_update(srbfd, version):
    """TC-1.5 with the sessions Down: a change of the next-hop list adds and removes sessions."""
    a, b = _nexthops(srbfd, version)
    prefix = PREFIXES[version][0]
    srbfd.add_route(prefix, [a])
    pytest_assert(srbfd.wait_sessions([a.ip]), 'The session for {} was not created'.format(a))
    session_a = _session_id(srbfd, a.ip)

    srbfd.add_route(prefix, [a, b])
    pytest_assert(srbfd.wait_sessions([b.ip]), 'The session for {} was not created'.format(b))
    _check_session_fields(srbfd, b)
    pytest_assert(_session_id(srbfd, a.ip) == session_a, 'The session for {} changed: before {}, after {}'.format(
        a, session_a, _session_id(srbfd, a.ip)))

    srbfd.add_route(prefix, [b])
    pytest_assert(srbfd.wait_sessions([a.ip], present=False), 'The session for {} was not removed'.format(a))
    pytest_assert(srbfd.session_programmed(b.ip), 'The session for {} was removed'.format(b))
    pytest_assert(srbfd.route_absent(prefix), 'The route is installed: {}'.format(srbfd.route_state(prefix)))


@pytest.mark.parametrize('version', VERSIONS)
def test_bfd_false_to_true_hold_state(srbfd, version):
    """TC-2.2 steps 1 and 2: when bfd changes to true, the route keeps all its next hops until a session is Up."""
    a, b = _nexthops(srbfd, version)
    prefix = PREFIXES[version][0]
    srbfd.add_route(prefix, [a, b], bfd='false')
    srbfd.assert_route_installed(prefix, [a, b], 'The route without BFD is not installed')
    pytest_assert(not srbfd.appl_static_route(prefix) and srbfd.session_absent(a.ip) and srbfd.session_absent(b.ip),
                  'staticroutebfd handled a route without BFD: {} {}'.format(
                      srbfd.appl_static_route(prefix), srbfd.leftovers()))

    srbfd.set_route(prefix, {'bfd': 'true'})
    pytest_assert(srbfd.wait_sessions([a.ip, b.ip]), 'The sessions for {} and {} were not created'.format(a, b))
    entry = srbfd.appl_static_route(prefix)
    expected = {'nexthop': '{},{}'.format(a.ip, b.ip), 'ifname': '{},{}'.format(a.intf, b.intf),
                'expiry': 'false', 'bfd': 'false'}
    pytest_assert(all(entry.get(k) == v for k, v in expected.items()),
                  'APPL_DB STATIC_ROUTE in the hold state: {}, expected {}'.format(entry, expected))
    deadline = time.time() + NEGATIVE_WAIT
    while time.time() < deadline:
        pytest_assert(srbfd.route_installed(prefix, [a, b]), 'The route left the hold state: {}'.format(
            srbfd.route_state(prefix)))
        time.sleep(2)


@pytest.mark.parametrize('version', VERSIONS)
def test_bfd_true_to_false(srbfd, version):
    """TC-2.3 with the sessions Down: when bfd changes to false, the sessions are removed and the route installed."""
    a, b = _nexthops(srbfd, version)
    prefix = PREFIXES[version][0]
    srbfd.add_route(prefix, [a, b])
    pytest_assert(srbfd.wait_sessions([a.ip, b.ip]), 'The sessions for {} and {} were not created'.format(a, b))
    pytest_assert(srbfd.route_absent(prefix), 'The route is installed: {}'.format(srbfd.route_state(prefix)))

    srbfd.set_route(prefix, {'bfd': 'false'})
    pytest_assert(srbfd.wait_sessions([a.ip, b.ip], present=False), 'The sessions were not removed: {}'.format(
        srbfd.leftovers()))
    pytest_assert(not srbfd.appl_static_route(prefix), 'APPL_DB STATIC_ROUTE entry is left: {}'.format(
        srbfd.appl_static_route(prefix)))
    srbfd.assert_route_installed(prefix, [a, b], 'The route is not installed after bfd changed to false')


@pytest.mark.parametrize('version', VERSIONS)
def test_pending_session_until_address_added(srbfd, version):
    """TC-4.1: a session whose interface has no address of the family is created when the address is added."""
    a, b = _nexthops(srbfd, version)
    prefix = PREFIXES[version][0]
    srbfd.remove_address(a)
    time.sleep(EVENT_SETTLE)
    srbfd.add_route(prefix, [a, b])
    # The session for B shows that staticroutebfd has handled the route
    pytest_assert(srbfd.wait_sessions([b.ip]), 'The session for {} was not created'.format(b))
    pytest_assert(srbfd.session_absent(a.ip), 'A session for {} was created without an interface address: {}'.format(
        a, srbfd.appl_session(a.ip)))

    srbfd.restore_addresses()
    pytest_assert(srbfd.wait_sessions([a.ip]), 'The pending session for {} was not created'.format(a))
    _check_session_fields(srbfd, a)
    pytest_assert(wait_until(BGP_TIMEOUT, 5, 0, srbfd.duthost.check_bgp_session_state, srbfd.bgp_neighbors),
                  'Not all BGP sessions are Established after the address was added again')


@pytest.mark.parametrize('version', VERSIONS)
def test_vlan_interface_nexthop(srbfd, version, loganalyzer):
    """TC-4.2: static route BFD toward a host on a VLAN interface (HLD behavior; xfail on master, N1)."""
    duthost = srbfd.duthost
    family = 6 if version == 'ipv6' else 4
    vlan = None
    for name, addrs in sorted(srbfd.config_facts.get('VLAN_INTERFACE', {}).items()):
        for addr in addrs:
            if '/' in addr and ipaddress.ip_interface(addr).version == family:
                vlan = Nexthop(None, name, addr)
                break
        if vlan:
            break
    pytest_require(vlan is not None, 'No VLAN interface with an {} address'.format(version))
    vlan.ip = str(ipaddress.ip_interface(vlan.address).network[-2])
    srbfd.extra_ips.add(vlan.ip)
    if loganalyzer:
        # staticroutebfd deletes a session that it never created when the route is deleted, and BfdOrch logs it
        loganalyzer[duthost.hostname].ignore_regex.append(
            r'.*ERR swss#orchagent:.*BFD session for default:default:{} does not exist.*'.format(vlan.ip))
    srbfd.add_route(PREFIXES[version][0], [vlan])
    pytest_assert(srbfd.wait_sessions([vlan.ip]), 'No session for the VLAN next hop {}: APPL_DB {}'.format(
        vlan, srbfd.appl_session(vlan.ip)))
    _check_session_fields(srbfd, vlan)


def _gcu(duthost, patch):
    tmpfile = generate_tmpfile(duthost)
    try:
        return apply_patch(duthost, json_data=patch, dest_file=tmpfile)
    finally:
        delete_tmpfile(duthost, tmpfile)


def _gcu_add_route(srb, key, fields):
    if srb.keys('CONFIG_DB', 'STATIC_ROUTE|*'):
        return [{'op': 'add', 'path': '/STATIC_ROUTE/{}'.format(key.replace('~', '~0').replace('/', '~1')),
                 'value': fields}]
    return [{'op': 'add', 'path': '/STATIC_ROUTE', 'value': {key: fields}}]


@pytest.fixture
def ignore_gcu_errors(duthosts, enum_rand_one_per_hwsku_frontend_hostname, loganalyzer):
    """GCU logs the YANG validation errors of the rejected patches."""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    if loganalyzer:
        loganalyzer[duthost.hostname].ignore_regex.extend([
            r'.*ERR sonic_yang.*',
            r'.*ERR GenericConfigUpdater.*',
        ])


def test_bfd_requires_ifname_yang(srbfd, ignore_gcu_errors):
    """TC-4.4 step 1: YANG rejects bfd true without ifname for the <prefix> key (master, sonic-buildimage PR 28578)."""
    a = _nexthops(srbfd, 'ipv4')[0]
    prefix = PREFIXES['ipv4'][0]
    output = _gcu(srbfd.duthost, _gcu_add_route(srbfd, prefix, {'nexthop': a.ip, 'bfd': 'true'}))
    expect_op_failure(output)
    pytest_assert('bfd requires ifname' in output['stdout'] + output['stderr'],
                  'GCU did not reject the patch for the missing ifname: {} {}'.format(output['stdout'],
                                                                                      output['stderr']))
    pytest_assert(not srbfd.keys('CONFIG_DB', srbfd.route_key(prefix)), 'The rejected route is in CONFIG_DB')

    # The same route with ifname is accepted, so the rejection above comes from the bfd rule
    output = _gcu(srbfd.duthost, _gcu_add_route(srbfd, prefix, {'nexthop': a.ip, 'ifname': a.intf, 'bfd': 'true'}))
    expect_op_success(srbfd.duthost, output)
    pytest_assert(srbfd.wait_sessions([a.ip]), 'The session for {} was not created'.format(a))


def test_bfd_without_ifname(srbfd, ignore_gcu_errors):
    """TC-4.4 steps 2 and 3: a <vrf>|<prefix> route with bfd and no ifname is rejected by GCU, and skipped (N2)."""
    a = _nexthops(srbfd, 'ipv4')[0]
    first, second = PREFIXES['ipv4']
    key = 'default|{}'.format(first)
    # Rejected on master because STATIC_ROUTE_LIST has no bfd leaf (N2), and by the bfd rule once it has one
    output = _gcu(srbfd.duthost, _gcu_add_route(srbfd, key, {'nexthop': a.ip, 'bfd': 'true'}))
    expect_op_failure(output)
    pytest_assert(not srbfd.keys('CONFIG_DB', srbfd.route_key(first, 'default')), 'The rejected route is in CONFIG_DB')

    pid = srbfd.staticroutebfd_pid()
    srbfd.set_route(first, {'nexthop': a.ip, 'bfd': 'true'}, vrf='default')
    time.sleep(NEGATIVE_WAIT)
    pytest_assert(srbfd.session_absent(a.ip), 'A session was created for a route without ifname: {}'.format(
        srbfd.appl_session(a.ip)))
    pytest_assert(srbfd.route_absent(first), 'The route without ifname is installed: {}'.format(
        srbfd.route_state(first)))
    # staticroutebfd still handles the next route
    srbfd.add_route(second, [a])
    pytest_assert(srbfd.wait_sessions([a.ip]), 'staticroutebfd did not handle the next route')
    pytest_assert(pid is not None and srbfd.staticroutebfd_pid() == pid, 'staticroutebfd restarted')


def test_blackhole_with_bfd(srbfd):
    """TC-4.5: a blackhole route with bfd is skipped (N3) and does not affect the next route."""
    a = _nexthops(srbfd, 'ipv4')[0]
    first, second = PREFIXES['ipv4']
    pid = srbfd.staticroutebfd_pid()
    srbfd.set_route(first, {'nexthop': '0.0.0.0', 'ifname': 'null', 'blackhole': 'true', 'bfd': 'true'})
    time.sleep(NEGATIVE_WAIT)
    pytest_assert(srbfd.route_absent(first), 'The blackhole route with bfd is installed: {} {}'.format(
        srbfd.appl_static_route(first), srbfd.route_state(first)))
    pytest_assert(srbfd.session_absent('0.0.0.0'), 'A session was created for the blackhole route')
    srbfd.add_route(second, [a])
    pytest_assert(srbfd.wait_sessions([a.ip]), 'staticroutebfd did not handle the next route')
    pytest_assert(pid is not None and srbfd.staticroutebfd_pid() == pid, 'staticroutebfd restarted')
