"""
Tests for the modules of 'dump state' (sonic-utilities dump/plugins/).

Test plan: docs/testplan/dump/Dump-State-test-plan.md

This module covers TC-3.1 to TC-3.7 of the plan: port, vlan, vlan_member, portchannel, portchannel_member, interface
and route. The expected results are taken from sonic-utilities dump/ at 52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8
(the submodule commit of sonic-buildimage master), which has the same dump/ as
b284645fbe5db5e2963fe546437d6085386393a5 that the plan pins. The line numbers in the docstrings refer to that commit.

Each case runs 'dump state <module> <identifier> --key-map' and compares every section with the keys that the test
reads from the databases: CONFIG_DB, APPL_DB and STATE_DB by the key name, and ASIC_DB by following the SAI
attributes (hostif name, port, LAG, VLAN, bridge port, router interface, next hop). The vidtorid map of ASIC_DB is
compared with the VIDTORID hash.

All cases only read the DUT state, so nothing is restored. The objects are discovered from CONFIG_DB, and a case
skips when its object type does not exist on the topology. The cases read the default namespace, which has no ASIC
objects on a multi-ASIC DUT, so tests_mark_conditions.yaml skips the module there. test_vlan_member_prefix (TC-3.3
step 3) asserts the intended result of the bug N14 of the plan, with a conditional xfail on
sonic-net/sonic-utilities#5224 in tests_mark_conditions.yaml.
"""
import ipaddress
import json
import logging
import re
import shlex

import pytest
from natsort import natsorted

from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.sonic_db import APPL_DB, CONFIG_DB, STATE_DB, AsicDbCli, redis_hgetall, redis_keys

pytestmark = [
    pytest.mark.topology('any')
]

logger = logging.getLogger(__name__)

ASIC_DB = 'ASIC_DB'

ASIC_HOSTIF = 'ASIC_STATE:SAI_OBJECT_TYPE_HOSTIF'
ASIC_PORT = 'ASIC_STATE:SAI_OBJECT_TYPE_PORT'
ASIC_VLAN = 'ASIC_STATE:SAI_OBJECT_TYPE_VLAN'
ASIC_BRIDGE_PORT = 'ASIC_STATE:SAI_OBJECT_TYPE_BRIDGE_PORT'
ASIC_VLAN_MEMBER = 'ASIC_STATE:SAI_OBJECT_TYPE_VLAN_MEMBER'
ASIC_LAG = 'ASIC_STATE:SAI_OBJECT_TYPE_LAG'
ASIC_LAG_MEMBER = 'ASIC_STATE:SAI_OBJECT_TYPE_LAG_MEMBER'
ASIC_RIF = 'ASIC_STATE:SAI_OBJECT_TYPE_ROUTER_INTERFACE'
ASIC_ROUTE_ENTRY = 'ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY'
ASIC_VR = 'ASIC_STATE:SAI_OBJECT_TYPE_VIRTUAL_ROUTER'
ASIC_NHG = 'ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP_GROUP'
ASIC_NHG_MEMBER = 'ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP_GROUP_MEMBER'
ASIC_NH = 'ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP'

# Names that the plan uses for objects that do not exist ("Test objects")
ABSENT_PORT = 'Ethernet9999'
ABSENT_VLAN = 'Vlan9999'
ABSENT_LAG = 'PortChannel999'
ABSENT_ROUTE = '99.99.99.0/24'
DEFAULT_ROUTE = '0.0.0.0/0'

# Keys that get a vidtorid entry, the VID part of such a key, and the value without a RID (dump/main.py L122-139)
ASIC_OID_KEY_RE = re.compile(r'ASIC_STATE:.*:oid:0x\w{1,14}')
OID_RE = re.compile(r'oid:0x\w{1,14}')
RID_NOT_FOUND = 'Real ID Not Found'

# CONFIG_DB table of each interface kind (sonic_py_common.interface.get_interface_table_name)
INTF_TABLES = {
    'portchannel': 'PORTCHANNEL_INTERFACE',
    'vlan': 'VLAN_INTERFACE',
    'loopback': 'LOOPBACK_INTERFACE',
    'no_ip_port': 'INTERFACE',
}


class AsicTables(object):
    """ASIC_DB objects of one SAI type as {key: {field: value}}, each type read once with sonic-db-dump."""

    def __init__(self, asic):
        self.cli = AsicDbCli(asic)
        self.tables = {}
        self.vid_map = None

    def __getitem__(self, table):
        if table not in self.tables:
            # The ':' after the type keeps LAG from matching LAG_MEMBER, and NEXT_HOP from NEXT_HOP_GROUP
            prefix = table + ':'
            dumped = self.cli.dump(prefix)
            self.tables[table] = {key: entry.get('value', {}) for key, entry in dumped.items()
                                  if key.startswith(prefix)}
        return self.tables[table]

    def vidtorid(self):
        if self.vid_map is None:
            self.vid_map = self.cli.dump('VIDTORID').get('VIDTORID', {}).get('value', {})
        return self.vid_map


def run_dump(duthost, module, ident):
    """
    Runs 'dump state <module> <ident> --key-map' and returns the result of <ident>. Only stdout is parsed (plan N1).
    """
    cmd = 'dump state {} {} --key-map'.format(shlex.quote(module), shlex.quote(ident))
    res = duthost.shell(cmd, module_ignore_errors=True)
    logger.info('%s: rc %s, stdout: %s, stderr: %s', cmd, res['rc'], res['stdout'], res['stderr'])
    pytest_assert(res['rc'] == 0, "'{}' exited with {}: {}".format(cmd, res['rc'], res['stderr']))
    parsed = None
    try:
        parsed = json.loads(res['stdout'])
    except ValueError:
        logger.error("stdout of '%s' is not JSON", cmd)
    pytest_assert(isinstance(parsed, dict) and list(parsed) == [ident],
                  "Expected a JSON object with the one key {} from '{}', got: {}".format(ident, cmd, res['stdout']))
    return parsed[ident]


def section(keys=(), missing=()):
    return {'keys': list(keys), 'tables_not_found': list(missing)}


def config_names(asic, table):
    """Natsorted names of the CONFIG_DB keys '<table>|<name>' (keys with one '|')."""
    return natsorted(key.split('|', 1)[1] for key in redis_keys(asic, CONFIG_DB, table + '|*') if key.count('|') == 1)


def lag_member_map(asic):
    """{lag: [port, ...]} from PORTCHANNEL_MEMBER of CONFIG_DB."""
    members = {}
    for key in natsorted(redis_keys(asic, CONFIG_DB, 'PORTCHANNEL_MEMBER|*')):
        _, lag, port = key.split('|', 2)
        members.setdefault(lag, []).append(port)
    return members


def require_key(asic, db, key):
    """Returns <key>, or fails when <db> does not have it. The key names used here have no glob characters."""
    pytest_assert(redis_keys(asic, db, key) == [key], '{} has no key {}'.format(db, key))
    return key


def assert_absent(asic, name, pairs):
    """Fails when a name that the plan uses as absent exists, because the case cannot check it then."""
    found = [(db, key) for db, key in pairs if redis_keys(asic, db, key)]
    pytest_assert(not found, '{} must not exist on the DUT for this case, found {}'.format(name, found))


def oid_of(asic_key):
    """'ASIC_STATE:SAI_OBJECT_TYPE_<T>:oid:0x..' -> 'oid:0x..'"""
    return asic_key.split(':', 2)[2]


def require_asic_key(asic_db, table, oid):
    key = '{}:{}'.format(table, oid)
    pytest_assert(oid and key in asic_db[table], 'ASIC_DB has no key {}'.format(key))
    return key


def asic_keys_where(asic_db, table, field, value):
    return natsorted(key for key, fvs in asic_db[table].items() if fvs.get(field) == value)


def hostif_of(asic_db, port):
    """
    The hostif with SAI_HOSTIF_ATTR_NAME equal to <port> and its SAI_HOSTIF_ATTR_OBJ_ID, which is how the modules
    find the port OID (dump/match_helper.py L23-35).
    """
    found = asic_keys_where(asic_db, ASIC_HOSTIF, 'SAI_HOSTIF_ATTR_NAME', port)
    pytest_assert(len(found) == 1, 'Expected one ASIC_DB hostif named {}, found {}'.format(port, found))
    port_oid = asic_db[ASIC_HOSTIF][found[0]].get('SAI_HOSTIF_ATTR_OBJ_ID', '')
    pytest_assert(port_oid, 'The hostif {} of {} has no SAI_HOSTIF_ATTR_OBJ_ID'.format(found[0], port))
    return found[0], port_oid


def vlan_keys(asic_db, vlan):
    """ASIC_DB VLANs whose SAI_VLAN_ATTR_VLAN_ID is the number of <vlan> (dump/match_helper.py L39-53)."""
    return asic_keys_where(asic_db, ASIC_VLAN, 'SAI_VLAN_ATTR_VLAN_ID', vlan[len('Vlan'):])


def vlan_key(asic_db, vlan):
    found = vlan_keys(asic_db, vlan)
    pytest_assert(len(found) == 1, 'Expected one ASIC_DB VLAN for {}, found {}'.format(vlan, found))
    return found[0]


def vlan_and_members(asic):
    """
    The first VLAN of CONFIG_DB, the natsorted names of all its members, and the names of its port members. Skips when
    there is no VLAN.
    """
    vlans = config_names(asic, 'VLAN')
    if not vlans:
        pytest.skip('No VLAN in CONFIG_DB on this topology')
    vlan = vlans[0]
    ports = set(config_names(asic, 'PORT'))
    members = natsorted(key.split('|', 2)[2] for key in redis_keys(asic, CONFIG_DB, 'VLAN_MEMBER|{}|*'.format(vlan)))
    return vlan, members, [name for name in members if name in ports]


def is_name_prefix(name, members):
    """True when <name> is the start of another member name (plan N14)."""
    return any(other != name and other.startswith(name) for other in members)


def vlan_member_expected(asic, asic_db, vlan, member):
    """
    The keys of the VLAN member '<vlan>|<member>' only. The ASIC_DB keys are the VLAN member of the bridge port of
    the port in that VLAN, and the bridge port (plugins/vlan_member.py L59-134).
    """
    ident = '{}|{}'.format(vlan, member)
    vlan_oid = oid_of(vlan_key(asic_db, vlan))
    port_oid = hostif_of(asic_db, member)[1]
    bridge_ports = asic_keys_where(asic_db, ASIC_BRIDGE_PORT, 'SAI_BRIDGE_PORT_ATTR_PORT_ID', port_oid)
    pytest_assert(len(bridge_ports) == 1,
                  'Expected one ASIC_DB bridge port for {}, found {}'.format(member, bridge_ports))
    vlan_members = [key for key in asic_keys_where(asic_db, ASIC_VLAN_MEMBER, 'SAI_VLAN_MEMBER_ATTR_BRIDGE_PORT_ID',
                                                   oid_of(bridge_ports[0]))
                    if asic_db[ASIC_VLAN_MEMBER][key].get('SAI_VLAN_MEMBER_ATTR_VLAN_ID') == vlan_oid]
    pytest_assert(len(vlan_members) == 1,
                  'Expected one ASIC_DB VLAN member for {}, found {}'.format(ident, vlan_members))
    return {
        CONFIG_DB: section([require_key(asic, CONFIG_DB, 'VLAN_MEMBER|' + ident)]),
        APPL_DB: section([require_key(asic, APPL_DB, 'VLAN_MEMBER_TABLE:{}:{}'.format(vlan, member))]),
        ASIC_DB: section([vlan_members[0], bridge_ports[0]]),
        STATE_DB: section([require_key(asic, STATE_DB, 'VLAN_MEMBER_TABLE|' + ident)]),
    }


def lag_oid_of(asic_db, lag, ports):
    """
    OID of <lag> found through its CONFIG_DB members, as fetch_lag_oid() does (dump/match_helper.py L83-102): the
    port OID of each member, the LAG member with that port, and its SAI_LAG_MEMBER_ATTR_LAG_ID.
    """
    lag_oids = set()
    for port in ports:
        port_oid = hostif_of(asic_db, port)[1]
        members = asic_keys_where(asic_db, ASIC_LAG_MEMBER, 'SAI_LAG_MEMBER_ATTR_PORT_ID', port_oid)
        pytest_assert(len(members) == 1,
                      'Expected one ASIC_DB LAG member for {} of {}, found {}'.format(port, lag, members))
        lag_oids.add(asic_db[ASIC_LAG_MEMBER][members[0]].get('SAI_LAG_MEMBER_ATTR_LAG_ID', ''))
    pytest_assert(len(lag_oids) == 1, 'The members {} of {} are in the LAGs {}'.format(ports, lag, lag_oids))
    return lag_oids.pop()


def expected_vidtorid(asic_db, asic_keys):
    """The vidtorid that dump/main.py L122-139 builds for <asic_keys>: one entry per key with an object ID."""
    vids = [OID_RE.findall(key)[0] for key in asic_keys if ASIC_OID_KEY_RE.match(key)]
    if not vids:
        return {}
    vid_map = asic_db.vidtorid()
    expected = {vid: vid_map.get(vid) or RID_NOT_FOUND for vid in vids}
    no_rid = natsorted(vid for vid, rid in expected.items() if rid == RID_NOT_FOUND)
    pytest_assert(not no_rid, 'VIDTORID of ASIC_DB has no RID for {}'.format(no_rid))
    return expected


def check_view(what, view, expected, asic_db):
    """
    Structure and key check of the plan ("Standard checks"): the result has the expected sections, each with the
    expected keys and tables_not_found in any order, and ASIC_DB has a vidtorid only when a key has an object ID.
    The expected keys were read from the databases, so the key check is part of the comparison.
    """
    pytest_assert(set(view) == set(expected),
                  '{}: sections {}, expected {}'.format(what, sorted(view), sorted(expected)))
    for db, exp in expected.items():
        got = view[db]
        vids = expected_vidtorid(asic_db, exp['keys']) if db == ASIC_DB else {}
        fields = {'keys', 'tables_not_found'} | ({'vidtorid'} if vids else set())
        pytest_assert(isinstance(got, dict) and set(got) == fields,
                      '{} {}: fields {}, expected {}'.format(what, db, got, sorted(fields)))
        for field in ('keys', 'tables_not_found'):
            pytest_assert(isinstance(got[field], list) and sorted(got[field]) == sorted(exp[field]),
                          '{} {} {}: {}, expected {}'.format(what, db, field, got[field], exp[field]))
        if vids:
            pytest_assert(got['vidtorid'] == vids,
                          '{} {} vidtorid: {}, expected {}'.format(what, db, got['vidtorid'], vids))


def intf_section(asic, db, table, name):
    """
    The keys that add_intf_keys() finds (plugins/interface.py L60-68): '<name>', then '<name><sep>*'. Only a missing
    '<name>' key is listed in tables_not_found.
    """
    sep = ':' if db == APPL_DB else '|'
    exact = redis_keys(asic, db, '{}{}{}'.format(table, sep, name))
    related = redis_keys(asic, db, '{0}{1}{2}{1}*'.format(table, sep, name))
    return section(exact + related, [] if exact else [table])


def ip_intf(text):
    """The IP interface of '<address>/<length>', or None. 'FC00::71/126' and 'fc00::71/126' are equal."""
    intf = None
    try:
        intf = ipaddress.ip_interface(text)
    except ValueError:
        logger.info('Not an address: %s', text)
    return intf


def addresses(keys, prefix):
    """The IP interfaces of the keys '<prefix><address>'."""
    return set(intf for intf in (ip_intf(key[len(prefix):]) for key in keys if key.startswith(prefix)) if intf)


def route_entry_pattern(prefix):
    """KEYS pattern of the ASIC_DB route entry of <prefix>, as in plugins/route.py L20-21."""
    return '{}:*"dest":"{}"*'.format(ASIC_ROUTE_ENTRY, prefix)


def route_appl(asic, prefix):
    """
    APPL_DB keys that 'route' finds for an existing prefix (plugins/route.py L90-119), and the next-hop IPs of the
    route, or None when they are in a class-based group.
    """
    route_key = 'ROUTE_TABLE:' + prefix
    fields = redis_hgetall(asic, APPL_DB, route_key)
    pytest_assert(fields, 'APPL_DB has no {}'.format(route_key))
    keys = [route_key]
    nexthops = fields.get('nexthop', '')
    group = fields.get('nexthop_group', '')
    if group:
        cbf_key = 'CLASS_BASED_NEXT_HOP_GROUP_TABLE:' + group
        cbf = redis_hgetall(asic, APPL_DB, cbf_key)
        if cbf:
            keys.append(cbf_key)
            group = cbf.get('members', '')
            nexthops = None
        group_key = 'NEXTHOP_GROUP_TABLE:' + group
        group_fields = redis_hgetall(asic, APPL_DB, group_key) if group else {}
        if group_fields:
            keys.append(group_key)
            if nexthops is not None:
                nexthops = group_fields.get('nexthop', '')
    return keys, (None if nexthops is None else natsorted(nexthops.split(',')))


def route_asic(asic, asic_db, prefix):
    """
    ASIC_DB keys that 'route' finds for an existing prefix (plugins/route.py L121-262): the route entry, its virtual
    router, and the objects of SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID: a group with its members, next hops and their RIFs,
    one next hop and its RIF, or one RIF. Returns the keys, the next-hop IPs, and the RIF keys.
    """
    entries = redis_keys(asic, ASIC_DB, route_entry_pattern(prefix))
    pytest_assert(len(entries) == 1, 'Expected one ASIC_DB route entry for {}, found {}'.format(prefix, entries))
    entry = entries[0]
    keys = [entry, require_asic_key(asic_db, ASIC_VR, json.loads(entry.split(':', 2)[2]).get('vr', ''))]
    nh_id = redis_hgetall(asic, ASIC_DB, entry).get('SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID', '')
    nh_keys = []
    if '{}:{}'.format(ASIC_NHG, nh_id) in asic_db[ASIC_NHG]:
        members = asic_keys_where(asic_db, ASIC_NHG_MEMBER, 'SAI_NEXT_HOP_GROUP_MEMBER_ATTR_NEXT_HOP_GROUP_ID', nh_id)
        pytest_assert(members, 'The next-hop group {} of {} has no member'.format(nh_id, prefix))
        nh_keys = [require_asic_key(asic_db, ASIC_NH,
                                    asic_db[ASIC_NHG_MEMBER][key].get('SAI_NEXT_HOP_GROUP_MEMBER_ATTR_NEXT_HOP_ID', ''))
                   for key in members]
        keys += ['{}:{}'.format(ASIC_NHG, nh_id)] + members
    elif '{}:{}'.format(ASIC_NH, nh_id) in asic_db[ASIC_NH]:
        nh_keys = ['{}:{}'.format(ASIC_NH, nh_id)]
    rif_oids = [asic_db[ASIC_NH][key].get('SAI_NEXT_HOP_ATTR_ROUTER_INTERFACE_ID', '') for key in nh_keys] or [nh_id]
    rif_keys = [require_asic_key(asic_db, ASIC_RIF, oid) for oid in rif_oids]
    nh_ips = natsorted(asic_db[ASIC_NH][key].get('SAI_NEXT_HOP_ATTR_IP', '') for key in nh_keys)
    return keys + nh_keys + rif_keys, nh_ips, rif_keys


def pick_route(asic, kind):
    """
    The prefix of a route kind (plan "Test objects"), and for 'connected' the PortChannel of the route. Skips when the
    topology has no such route.
    """
    if kind == 'default':
        if not redis_keys(asic, APPL_DB, 'ROUTE_TABLE:' + DEFAULT_ROUTE):
            pytest.skip('No default route in APPL_DB on this topology')
        return DEFAULT_ROUTE, None
    if kind == 'connected':
        lag_members = lag_member_map(asic)
        candidates = []
        for key in natsorted(redis_keys(asic, CONFIG_DB, 'PORTCHANNEL_INTERFACE|*|*')):
            _, lag, addr = key.split('|', 2)
            intf = ip_intf(addr)
            if intf and intf.version == 4 and intf.network.prefixlen < 32 and lag_members.get(lag):
                candidates.append((str(intf.network), lag))
        if not candidates:
            pytest.skip('No PortChannel with an IPv4 address and a member on this topology')
        found = [(net, lag) for net, lag in candidates if redis_keys(asic, APPL_DB, 'ROUTE_TABLE:' + net)]
        pytest_assert(found, 'APPL_DB has no connected route of the PortChannel addresses {}'.format(candidates))
        return found[0]
    assert_absent(asic, ABSENT_ROUTE, [(CONFIG_DB, 'STATIC_ROUTE|' + ABSENT_ROUTE),
                                       (APPL_DB, 'ROUTE_TABLE:' + ABSENT_ROUTE),
                                       (ASIC_DB, route_entry_pattern(ABSENT_ROUTE))])
    return ABSENT_ROUTE, None


def test_port(duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """
    TC-3.1: 'dump state port' for a port and for an absent port (plugins/port.py L22-59).

    The ASIC_DB keys are the hostif named after the port and the port in its SAI_HOSTIF_ATTR_OBJ_ID. An absent port
    lists every table in tables_not_found, and ASIC_PORT is added without a lookup (L53-56).
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    asic = duthost.asic_instance()
    asic_db = AsicTables(asic)
    ports = config_names(asic, 'PORT')
    pytest_assert(ports, 'No PORT key in CONFIG_DB')
    vlan_members = set(key.split('|')[-1] for key in redis_keys(asic, CONFIG_DB, 'VLAN_MEMBER|*'))
    port = next((name for name in ports if name in vlan_members), ports[0])

    view = run_dump(duthost, 'port', port)
    hostif_key, port_oid = hostif_of(asic_db, port)
    expected = {
        CONFIG_DB: section([require_key(asic, CONFIG_DB, 'PORT|' + port)]),
        APPL_DB: section([require_key(asic, APPL_DB, 'PORT_TABLE:' + port)]),
        ASIC_DB: section([hostif_key, require_asic_key(asic_db, ASIC_PORT, port_oid)]),
        STATE_DB: section([require_key(asic, STATE_DB, 'PORT_TABLE|' + port)]),
    }
    check_view('port ' + port, view, expected, asic_db)

    assert_absent(asic, ABSENT_PORT, [(CONFIG_DB, 'PORT|' + ABSENT_PORT), (APPL_DB, 'PORT_TABLE:' + ABSENT_PORT),
                                      (STATE_DB, 'PORT_TABLE|' + ABSENT_PORT)])
    pytest_assert(not asic_keys_where(asic_db, ASIC_HOSTIF, 'SAI_HOSTIF_ATTR_NAME', ABSENT_PORT),
                  'ASIC_DB has a hostif named {}'.format(ABSENT_PORT))
    view = run_dump(duthost, 'port', ABSENT_PORT)
    expected = {
        CONFIG_DB: section(missing=['PORT']),
        APPL_DB: section(missing=['PORT_TABLE']),
        ASIC_DB: section(missing=[ASIC_HOSTIF, ASIC_PORT]),
        STATE_DB: section(missing=['PORT_TABLE']),
    }
    check_view('port ' + ABSENT_PORT, view, expected, asic_db)


def test_vlan(duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """
    TC-3.2: 'dump state vlan' for a VLAN and for an absent VLAN (plugins/vlan.py L21-48).

    The ASIC_DB key is the VLAN whose SAI_VLAN_ATTR_VLAN_ID is the number in the name.
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    asic = duthost.asic_instance()
    asic_db = AsicTables(asic)
    vlans = config_names(asic, 'VLAN')
    if not vlans:
        pytest.skip('No VLAN in CONFIG_DB on this topology')
    vlan = vlans[0]

    view = run_dump(duthost, 'vlan', vlan)
    expected = {
        CONFIG_DB: section([require_key(asic, CONFIG_DB, 'VLAN|' + vlan)]),
        APPL_DB: section([require_key(asic, APPL_DB, 'VLAN_TABLE:' + vlan)]),
        ASIC_DB: section([vlan_key(asic_db, vlan)]),
        STATE_DB: section([require_key(asic, STATE_DB, 'VLAN_TABLE|' + vlan)]),
    }
    check_view('vlan ' + vlan, view, expected, asic_db)

    assert_absent(asic, ABSENT_VLAN, [(CONFIG_DB, 'VLAN|' + ABSENT_VLAN), (APPL_DB, 'VLAN_TABLE:' + ABSENT_VLAN),
                                      (STATE_DB, 'VLAN_TABLE|' + ABSENT_VLAN)])
    pytest_assert(not vlan_keys(asic_db, ABSENT_VLAN), 'ASIC_DB has a VLAN for {}'.format(ABSENT_VLAN))
    view = run_dump(duthost, 'vlan', ABSENT_VLAN)
    expected = {
        CONFIG_DB: section(missing=['VLAN']),
        APPL_DB: section(missing=['VLAN_TABLE']),
        ASIC_DB: section(missing=[ASIC_VLAN]),
        STATE_DB: section(missing=['VLAN_TABLE']),
    }
    check_view('vlan ' + ABSENT_VLAN, view, expected, asic_db)


def test_vlan_member(duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """
    TC-3.3 steps 1 and 2: 'dump state vlan_member' for '<vlan>|<port>' and for '<vlan>' (plugins/vlan_member.py).

    The member is a port whose name is not the start of another member name of the VLAN, because the module adds
    '*' to the name (L41, L50, L55, plan N14). test_vlan_member_prefix checks the other members. Without '|' every
    table is in tables_not_found (L24-30).
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    asic = duthost.asic_instance()
    asic_db = AsicTables(asic)
    vlan, members, port_members = vlan_and_members(asic)
    member = next((name for name in port_members if not is_name_prefix(name, members)), None)
    if not member:
        pytest.skip('{} has no port member whose name is not the start of another member name'.format(vlan))
    ident = '{}|{}'.format(vlan, member)

    view = run_dump(duthost, 'vlan_member', ident)
    check_view('vlan_member ' + ident, view, vlan_member_expected(asic, asic_db, vlan, member), asic_db)

    view = run_dump(duthost, 'vlan_member', vlan)
    expected = {
        CONFIG_DB: section(missing=['VLAN_MEMBER']),
        APPL_DB: section(missing=['VLAN_MEMBER_TABLE']),
        ASIC_DB: section(missing=[ASIC_BRIDGE_PORT, ASIC_VLAN_MEMBER]),
        STATE_DB: section(missing=['VLAN_MEMBER_TABLE']),
    }
    check_view('vlan_member ' + vlan, view, expected, asic_db)


def test_vlan_member_prefix(duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """
    TC-3.3 step 3: 'dump state vlan_member <vlan>|<short>' for a member whose name is the start of another member
    name (on KVM t0 Ethernet4 of Vlan1000, with Ethernet40 and Ethernet44). The intended result has the keys of
    <short> only. The module adds '*' to the name in CONFIG_DB, APPL_DB and STATE_DB (plugins/vlan_member.py L41,
    L50, L55), so the current code also returns the longer member names there (plan N14,
    sonic-net/sonic-utilities#5224). This check has its own test because it has the conditional xfail of that issue
    in tests_mark_conditions.yaml.
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    asic = duthost.asic_instance()
    asic_db = AsicTables(asic)
    vlan, members, port_members = vlan_and_members(asic)
    short = next((name for name in port_members if is_name_prefix(name, members)), None)
    if not short:
        pytest.skip('{} has no port member whose name is the start of another member name'.format(vlan))
    ident = '{}|{}'.format(vlan, short)

    view = run_dump(duthost, 'vlan_member', ident)
    check_view('vlan_member ' + ident, view, vlan_member_expected(asic, asic_db, vlan, short), asic_db)


def test_portchannel(duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """
    TC-3.4: 'dump state portchannel' for a PortChannel with a member and for an absent one (plugins/portchannel.py).

    The ASIC_DB key is the LAG found through the members in CONFIG_DB (L53-58). An absent PortChannel has no member,
    so the LAG lookup has an empty key and ASIC_DB lists the LAG table.
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    asic = duthost.asic_instance()
    asic_db = AsicTables(asic)
    lag_members = lag_member_map(asic)
    lag = next((name for name in config_names(asic, 'PORTCHANNEL') if lag_members.get(name)), None)
    if not lag:
        pytest.skip('No PortChannel with a member in CONFIG_DB on this topology')

    view = run_dump(duthost, 'portchannel', lag)
    expected = {
        CONFIG_DB: section([require_key(asic, CONFIG_DB, 'PORTCHANNEL|' + lag)]),
        APPL_DB: section([require_key(asic, APPL_DB, 'LAG_TABLE:' + lag)]),
        ASIC_DB: section([require_asic_key(asic_db, ASIC_LAG, lag_oid_of(asic_db, lag, lag_members[lag]))]),
        STATE_DB: section([require_key(asic, STATE_DB, 'LAG_TABLE|' + lag)]),
    }
    check_view('portchannel ' + lag, view, expected, asic_db)

    assert_absent(asic, ABSENT_LAG, [(CONFIG_DB, 'PORTCHANNEL|' + ABSENT_LAG),
                                     (CONFIG_DB, 'PORTCHANNEL_MEMBER|{}|*'.format(ABSENT_LAG)),
                                     (APPL_DB, 'LAG_TABLE:' + ABSENT_LAG), (STATE_DB, 'LAG_TABLE|' + ABSENT_LAG)])
    view = run_dump(duthost, 'portchannel', ABSENT_LAG)
    expected = {
        CONFIG_DB: section(missing=['PORTCHANNEL']),
        APPL_DB: section(missing=['LAG_TABLE']),
        ASIC_DB: section(missing=[ASIC_LAG]),
        STATE_DB: section(missing=['LAG_TABLE']),
    }
    check_view('portchannel ' + ABSENT_LAG, view, expected, asic_db)


def test_portchannel_member(duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """
    TC-3.5: 'dump state portchannel_member' for '<lag>|<port>' and for '<lag>' (plugins/portchannel_member.py).

    APPL_DB uses ':' between the names (L46-49). The ASIC_DB key is the LAG member with the port OID (L56-64).
    Without '|' the module returns all sections empty (L27-28, plan N3).
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    asic = duthost.asic_instance()
    asic_db = AsicTables(asic)
    lag_members = lag_member_map(asic)
    if not lag_members:
        pytest.skip('No PortChannel member in CONFIG_DB on this topology')
    lag = natsorted(lag_members)[0]
    port = lag_members[lag][0]
    ident = '{}|{}'.format(lag, port)

    view = run_dump(duthost, 'portchannel_member', ident)
    members = asic_keys_where(asic_db, ASIC_LAG_MEMBER, 'SAI_LAG_MEMBER_ATTR_PORT_ID', hostif_of(asic_db, port)[1])
    pytest_assert(len(members) == 1, 'Expected one ASIC_DB LAG member for {}, found {}'.format(ident, members))
    require_asic_key(asic_db, ASIC_LAG, asic_db[ASIC_LAG_MEMBER][members[0]].get('SAI_LAG_MEMBER_ATTR_LAG_ID', ''))
    expected = {
        CONFIG_DB: section([require_key(asic, CONFIG_DB, 'PORTCHANNEL_MEMBER|' + ident)]),
        APPL_DB: section([require_key(asic, APPL_DB, 'LAG_MEMBER_TABLE:{}:{}'.format(lag, port))]),
        ASIC_DB: section(members),
        STATE_DB: section([require_key(asic, STATE_DB, 'LAG_MEMBER_TABLE|' + ident)]),
    }
    check_view('portchannel_member ' + ident, view, expected, asic_db)

    view = run_dump(duthost, 'portchannel_member', lag)
    expected = {db: section() for db in (CONFIG_DB, APPL_DB, ASIC_DB, STATE_DB)}
    check_view('portchannel_member ' + lag, view, expected, asic_db)


@pytest.mark.parametrize('kind', list(INTF_TABLES))
def test_interface(duthosts, enum_rand_one_per_hwsku_frontend_hostname, kind):
    """
    TC-3.6: 'dump state interface' for a PortChannel, a VLAN, a Loopback and a port without an IP address
    (plugins/interface.py).

    CONFIG_DB, APPL_DB and STATE_DB have the interface key and its address keys (L60-82). ASIC_DB has the RIF with
    the port ID of the LAG (L204-217) or the VLAN ID of the VLAN (L180-201), nothing for a Loopback (L153-161), and
    lists the RIF table for a port without a RIF (L164-177).
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    asic = duthost.asic_instance()
    asic_db = AsicTables(asic)
    table = INTF_TABLES[kind]
    lag_members = lag_member_map(asic)
    if kind == 'no_ip_port':
        with_ip = set(key.split('|')[1] for key in redis_keys(asic, CONFIG_DB, 'INTERFACE|*'))
        names = [name for name in config_names(asic, 'PORT') if name not in with_ip]
    else:
        names = [name for name in config_names(asic, table) if kind != 'portchannel' or lag_members.get(name)]
    if not names:
        pytest.skip('No {} interface in CONFIG_DB on this topology'.format(kind))
    name = names[0]

    view = run_dump(duthost, 'interface', name)
    expected = {
        CONFIG_DB: intf_section(asic, CONFIG_DB, table, name),
        APPL_DB: intf_section(asic, APPL_DB, 'INTF_TABLE', name),
        STATE_DB: intf_section(asic, STATE_DB, 'INTERFACE_TABLE', name),
    }
    if kind == 'no_ip_port':
        pytest_assert(not any(expected[db]['keys'] for db in expected),
                      'The port {} without an address in CONFIG_DB has interface keys: {}'.format(name, expected))
        rifs = asic_keys_where(asic_db, ASIC_RIF, 'SAI_ROUTER_INTERFACE_ATTR_PORT_ID', hostif_of(asic_db, name)[1])
        pytest_assert(not rifs, 'The port {} without an address has the RIFs {}'.format(name, rifs))
        expected[ASIC_DB] = section(missing=[ASIC_RIF])
    else:
        missing = [db for db in expected if expected[db]['tables_not_found']]
        pytest_assert(not missing, '{} has no key in {}'.format(name, missing))
        config_addrs = addresses(expected[CONFIG_DB]['keys'], '{}|{}|'.format(table, name))
        for db, prefix in ((APPL_DB, 'INTF_TABLE:{}:'), (STATE_DB, 'INTERFACE_TABLE|{}|')):
            db_addrs = addresses(expected[db]['keys'], prefix.format(name))
            pytest_assert(config_addrs <= db_addrs,
                          '{} has the addresses {} in {}, expected {}'.format(name, db_addrs, db, config_addrs))
        expected[ASIC_DB] = section()
        if kind != 'loopback':
            if kind == 'portchannel':
                field, value = 'SAI_ROUTER_INTERFACE_ATTR_PORT_ID', lag_oid_of(asic_db, name, lag_members[name])
                rif_type = 'SAI_ROUTER_INTERFACE_TYPE_PORT'
            else:
                field, value = 'SAI_ROUTER_INTERFACE_ATTR_VLAN_ID', oid_of(vlan_key(asic_db, name))
                rif_type = 'SAI_ROUTER_INTERFACE_TYPE_VLAN'
            rifs = asic_keys_where(asic_db, ASIC_RIF, field, value)
            pytest_assert(len(rifs) == 1, 'Expected one ASIC_DB RIF for {}, found {}'.format(name, rifs))
            pytest_assert(asic_db[ASIC_RIF][rifs[0]].get('SAI_ROUTER_INTERFACE_ATTR_TYPE') == rif_type,
                          'The RIF {} of {} is not {}: {}'.format(rifs[0], name, rif_type, asic_db[ASIC_RIF][rifs[0]]))
            expected[ASIC_DB] = section(rifs)
    check_view('interface ' + name, view, expected, asic_db)


@pytest.mark.parametrize('kind', ['default', 'connected', 'absent'])
def test_route(duthosts, enum_rand_one_per_hwsku_frontend_hostname, kind):
    """
    TC-3.7: 'dump state route' for the default route, a connected route of a PortChannel, and an absent prefix
    (plugins/route.py).

    The CONFIG_DB section exists only with a STATIC_ROUTE key (L72-73, plan N9). ASIC_DB has the route entry, its
    virtual router, and the objects of its next hop. The route entry has no vidtorid, because its key has no
    ':oid:0x' (dump/main.py L124). An absent prefix lists the route entry and virtual router tables.
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    asic = duthost.asic_instance()
    asic_db = AsicTables(asic)
    prefix, lag = pick_route(asic, kind)

    view = run_dump(duthost, 'route', prefix)
    if kind == 'absent':
        expected = {
            APPL_DB: section(missing=['ROUTE_TABLE']),
            ASIC_DB: section(missing=[ASIC_ROUTE_ENTRY, ASIC_VR]),
        }
    else:
        appl_keys, nexthops = route_appl(asic, prefix)
        asic_keys, nh_ips, rif_keys = route_asic(asic, asic_db, prefix)
        expected = {APPL_DB: section(appl_keys), ASIC_DB: section(asic_keys)}
        static = redis_keys(asic, CONFIG_DB, 'STATIC_ROUTE|' + prefix)
        if static:
            expected[CONFIG_DB] = section(static)
        if nh_ips and nexthops is not None:
            pytest_assert(nh_ips == nexthops,
                          'The ASIC_DB next hops of {} are {}, APPL_DB has {}'.format(prefix, nh_ips, nexthops))
        if kind == 'connected':
            lag_oid = lag_oid_of(asic_db, lag, lag_member_map(asic)[lag])
            pytest_assert(not nh_ips and len(rif_keys) == 1 and
                          asic_db[ASIC_RIF][rif_keys[0]].get('SAI_ROUTER_INTERFACE_ATTR_PORT_ID') == lag_oid,
                          'The connected route {} does not point to the RIF of {} ({}): {}'.format(
                              prefix, lag, lag_oid, asic_keys))
    check_view('route ' + prefix, view, expected, asic_db)
