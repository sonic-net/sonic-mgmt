"""
Tests for the command line and the output options of 'dump state' (sonic-utilities dump/main.py).

Test plan: docs/testplan/dump/Dump-State-test-plan.md

This module covers TC-1.1 to TC-1.4 and TC-2.1 to TC-2.3 of the plan. The expected results are taken from
sonic-utilities dump/ at 52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8 (the submodule commit of sonic-buildimage
master), which has the same dump/ as b284645fbe5db5e2963fe546437d6085386393a5 that the plan pins. The line numbers
in the docstrings refer to that commit.

All cases only read the DUT state, so nothing is restored. The objects are discovered from CONFIG_DB and APPL_DB,
and a case skips when its object type does not exist on the topology.
"""
import json
import logging
import re
import shlex

import pytest
from natsort import natsorted

from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.sonic_db import redis_hgetall, redis_keys

pytestmark = [
    pytest.mark.topology('any')
]

logger = logging.getLogger(__name__)

# Modules and identifiers of 'dump state --show', in the order of the plugin files (plan TC-1.1)
MODULES = [
    ('acl_rule', 'acl_rule_name'),
    ('acl_table', 'acl_table_name'),
    ('copp', 'trap_id'),
    ('evpn', 'Remote VNI'),
    ('fdb', 'Vlan:fdb_entry'),
    ('interface', 'intf_name'),
    ('port', 'port_name'),
    ('portchannel', 'portchannel_name'),
    ('portchannel_member', 'portchannel_member'),
    ('route', 'destination_network'),
    ('vlan', 'vlan_name'),
    ('vlan_member', 'vlan_member_name'),
    ('vxlan_tunnel', 'vxlan_tunnel_name'),
    ('vxlan_tunnel_map', 'vxlan_tunnel_map_name'),
]

NO_PLUGIN_MSG = 'No Matching Plugin has been Implemented'
SINGLE_ASIC_NS_MSG = 'Namespace option is not valid for a single-ASIC device'

# Sections that each module creates (create_template_dict in the execute() of each plugin)
SECTIONS = {
    'port': ['CONFIG_DB', 'APPL_DB', 'ASIC_DB', 'STATE_DB'],
    'vlan': ['CONFIG_DB', 'APPL_DB', 'ASIC_DB', 'STATE_DB'],
    'portchannel': ['CONFIG_DB', 'APPL_DB', 'ASIC_DB', 'STATE_DB'],
    'interface': ['CONFIG_DB', 'APPL_DB', 'STATE_DB', 'ASIC_DB'],
    'route': ['CONFIG_DB', 'APPL_DB', 'ASIC_DB'],
}
# route removes its CONFIG_DB section when there is no STATIC_ROUTE key (plugins/route.py L72-73, plan N9)
OPTIONAL_SECTIONS = {'route': {'CONFIG_DB'}}

# ASIC object types that each module finds for an existing object
ASIC_TYPES = {
    'port': ['SAI_OBJECT_TYPE_HOSTIF', 'SAI_OBJECT_TYPE_PORT'],
    'vlan': ['SAI_OBJECT_TYPE_VLAN'],
    'portchannel': ['SAI_OBJECT_TYPE_LAG'],
    'interface': ['SAI_OBJECT_TYPE_ROUTER_INTERFACE'],
    'route': ['SAI_OBJECT_TYPE_ROUTE_ENTRY'],
}

# Interface tables in the order the test picks the interface. A loopback has no RIF (plugins/interface.py L153-161)
INTF_TABLES = ['PORTCHANNEL_INTERFACE', 'VLAN_INTERFACE', 'INTERFACE', 'LOOPBACK_INTERFACE']

DEFAULT_ROUTE = '0.0.0.0/0'

# Keys that get a vidtorid entry, and the VID part of such a key (dump/main.py L124, L128-129)
ASIC_OID_KEY_RE = re.compile(r'ASIC_STATE:.*:oid:0x\w{1,14}')
OID_RE = re.compile(r'oid:0x\w{1,14}')


def run_dump(duthost, *args):
    """Runs 'dump state' with the arguments and returns the result with rc, stdout and stderr."""
    cmd = 'dump state {}'.format(' '.join(shlex.quote(arg) for arg in args)).strip()
    res = duthost.shell(cmd, module_ignore_errors=True)
    logger.info('%s: rc %s, stdout %d bytes, stderr: %s', cmd, res['rc'], len(res['stdout']), res['stderr'])
    return res


def dump_json(duthost, *args):
    """Runs 'dump state' and parses stdout as JSON. Stderr is not parsed (plan N1)."""
    res = run_dump(duthost, *args)
    pytest_assert(res['rc'] == 0, "'dump state {}' exited with {}: {}".format(' '.join(args), res['rc'], res['stderr']))
    try:
        return json.loads(res['stdout'])
    except ValueError:
        pytest.fail("stdout of 'dump state {}' is not JSON: {}".format(' '.join(args), res['stdout']))


def db_batch(duthost, command, pairs):
    """Runs 'sonic-db-cli <db> <command> <key>' for each (db, key) pair, and returns one output line per pair."""
    if not pairs:
        return []
    cmd = ' && '.join('sonic-db-cli {} {} {}'.format(db, command, shlex.quote(key)) for db, key in pairs)
    lines = duthost.shell(cmd)['stdout_lines']
    pytest_assert(len(lines) == len(pairs),
                  'Expected {} lines from sonic-db-cli {}, got {}: {}'.format(len(pairs), command, len(lines), lines))
    return lines


def check_unified_view(duthost, module, ident, result, key_map):
    """
    Structure and key check of the plan ("Standard checks"), and the vidtorid check of TC-2.1.

    Returns {section: [key, ...]} of the result.
    """
    pytest_assert(isinstance(result, dict) and list(result) == [ident],
                  'Expected one top-level key {}, got {}'.format(ident, result))
    view = result[ident]
    declared = SECTIONS[module]
    required = [db for db in declared if db not in OPTIONAL_SECTIONS.get(module, set())]
    pytest_assert(set(view) <= set(declared) and set(required) <= set(view),
                  '{} {}: sections {}, expected {} (required {})'.format(module, ident, list(view), declared, required))

    keys = {}
    for db, section in view.items():
        allowed = {'keys', 'tables_not_found'} | ({'vidtorid'} if db == 'ASIC_DB' else set())
        pytest_assert({'keys', 'tables_not_found'} <= set(section) <= allowed,
                      '{} {} {}: fields {}, expected {}'.format(module, ident, db, list(section), sorted(allowed)))
        pytest_assert(isinstance(section['keys'], list) and isinstance(section['tables_not_found'], list),
                      '{} {} {}: keys and tables_not_found are not lists: {}'.format(module, ident, db, section))
        names = []
        for entry in section['keys']:
            if key_map:
                pytest_assert(isinstance(entry, str),
                              '{} {} {}: key-map entry is not a string: {}'.format(module, ident, db, entry))
                names.append(entry)
            else:
                pytest_assert(isinstance(entry, dict) and len(entry) == 1 and isinstance(list(entry.values())[0], dict),
                              '{} {} {}: entry is not {{key: {{field: value}}}}: {}'.format(module, ident, db, entry))
                names.append(list(entry)[0])
        keys[db] = names

        if db == 'ASIC_DB':
            expected_vids = set(OID_RE.findall(key)[0] for key in names if ASIC_OID_KEY_RE.match(key))
            vidtorid = section.get('vidtorid', {})
            pytest_assert(isinstance(vidtorid, dict) and set(vidtorid) == expected_vids,
                          '{} {}: vidtorid {}, expected the VIDs {}'.format(module, ident, vidtorid, expected_vids))
            no_rid = {vid: rid for vid, rid in vidtorid.items() if not str(rid).startswith('oid:0x')}
            pytest_assert(not no_rid, '{} {}: vidtorid without a RID: {}'.format(module, ident, no_rid))

    pairs = [(db, key) for db, names in keys.items() for key in names]
    missing = [pair for pair, out in zip(pairs, db_batch(duthost, 'EXISTS', pairs)) if out.strip() != '1']
    pytest_assert(not missing, '{} {}: keys not in the database: {}'.format(module, ident, missing))
    return keys


@pytest.fixture(scope='module')
def dump_objects(duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """Discovers one object of each module from the default namespace (plan "Test objects")."""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    ports = [key.split('|', 1)[1] for key in natsorted(redis_keys(duthost, 'CONFIG_DB', 'PORT|*'))]
    # redis_keys returns [] on a sonic-db-cli error; fail here instead of skipping every case
    pytest_assert(ports, 'No PORT key in CONFIG_DB')
    vlans = [key.split('|', 1)[1] for key in natsorted(redis_keys(duthost, 'CONFIG_DB', 'VLAN|*'))]
    members = set(key.split('|')[-1] for key in redis_keys(duthost, 'CONFIG_DB', 'VLAN_MEMBER|*'))
    lags = [key.split('|', 1)[1] for key in natsorted(redis_keys(duthost, 'CONFIG_DB', 'PORTCHANNEL|*'))]
    # The LAG OID is found through the members in CONFIG_DB (dump/match_helper.py L83-102)
    lag_members = set(key.split('|')[1] for key in redis_keys(duthost, 'CONFIG_DB', 'PORTCHANNEL_MEMBER|*'))

    intf = None
    for table in INTF_TABLES:
        names = [key.split('|')[1] for key in natsorted(redis_keys(duthost, 'CONFIG_DB', table + '|*'))
                 if key.count('|') == 1]
        if names:
            intf = (names[0], table)
            break

    route_exists = duthost.shell("sonic-db-cli APPL_DB EXISTS 'ROUTE_TABLE:{}'".format(DEFAULT_ROUTE))['stdout']
    objects = {
        'port': next((port for port in ports if port in members), ports[0] if ports else None),
        'vlan': vlans[0] if vlans else None,
        'portchannel': next((lag for lag in lags if lag in lag_members), None),
        'interface': intf,
        'route': DEFAULT_ROUTE if route_exists.strip() == '1' else None,
    }
    logger.info('Objects for dump state: %s', objects)
    return objects


def target(dump_objects, module):
    """Returns the identifier, and the section and key that the result must have, or skips."""
    obj = dump_objects[module]
    if not obj:
        what = 'portchannel with a member' if module == 'portchannel' else '{} object'.format(module)
        pytest.skip('No {} in the default namespace of this topology'.format(what))
    if module == 'port':
        return obj, 'CONFIG_DB', 'PORT|' + obj
    if module == 'vlan':
        return obj, 'CONFIG_DB', 'VLAN|' + obj
    if module == 'portchannel':
        return obj, 'CONFIG_DB', 'PORTCHANNEL|' + obj
    if module == 'interface':
        return obj[0], 'CONFIG_DB', '{}|{}'.format(obj[1], obj[0])
    return obj, 'APPL_DB', 'ROUTE_TABLE:' + obj


def test_show_modules(duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """
    TC-1.1: '--show' and '-s' list the 14 modules and their identifiers.

    dump/main.py L20-28, L41-42: the option is eager, prints tabulate(["Module", "Identifier"]) and exits.
    dump/plugins/__init__.py L12-22: the modules are the Executor classes of the plugin files. Other rows are
    allowed only for the 'dash_' modules of a DPU image (plan N16).
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    outputs = {}
    for option in ('--show', '-s'):
        res = run_dump(duthost, option)
        pytest_assert(res['rc'] == 0, "'dump state {}' exited with {}: {}".format(option, res['rc'], res['stderr']))
        outputs[option] = res['stdout']
    pytest_assert(outputs['--show'] == outputs['-s'],
                  "'--show' and '-s' differ:\n{}\n{}".format(outputs['--show'], outputs['-s']))

    lines = outputs['--show'].splitlines()
    pytest_assert(len(lines) > 2 and lines[0].split() == ['Module', 'Identifier'] and
                  set(lines[1].replace(' ', '')) == {'-'},
                  'Unexpected header of dump state --show: {}'.format(lines[:2]))
    rows = []
    for line in lines[2:]:
        parts = line.split(None, 1)
        if parts:
            rows.append((parts[0], parts[1].strip() if len(parts) > 1 else ''))
    known = [row for row in rows if not row[0].startswith('dash_')]
    pytest_assert(known == MODULES, 'Modules of dump state --show: {}, expected {} and dash_ modules'.format(
        rows, MODULES))


def test_unknown_module(duthosts, enum_rand_one_per_hwsku_frontend_hostname, dump_objects):
    """
    TC-1.2: an unknown module, and a module name in upper case, print only the 'no plugin' message.

    dump/main.py L68-70: the module name must be a key of plugins.dump_modules. The exit code is 0 (ctx.exit()),
    which the plan records and does not check (plan N2).
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    # main.py checks the module before it reads the identifier, so any port name works
    port = dump_objects['port'] or 'Ethernet0'
    for args in (('foo', 'bar'), ('PORT', port)):
        res = run_dump(duthost, *args)
        logger.info("'dump state %s' exit code %s (plan N2)", ' '.join(args), res['rc'])
        pytest_assert(res['stdout'].strip() == NO_PLUGIN_MSG, "'dump state {}' printed {!r}, expected {!r}".format(
            ' '.join(args), res['stdout'], NO_PLUGIN_MSG))


def test_missing_argument(duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """
    TC-1.3: a missing identifier or module is a click usage error with exit code 2.

    dump/main.py L39-40: MODULE and IDENTIFIER are required arguments. click writes the usage error to stderr.
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    for args, missing in ((('port',), 'IDENTIFIER'), ((), 'MODULE')):
        res = run_dump(duthost, *args)
        cmd = 'dump state {}'.format(' '.join(args)).strip()
        pytest_assert(res['rc'] == 2, "'{}' exited with {}, expected 2".format(cmd, res['rc']))
        pytest_assert(res['stdout'].strip() == '', "'{}' printed on stdout: {}".format(cmd, res['stdout']))
        for text in ("Try 'dump state --help' for help.", "Error: Missing argument '{}'.".format(missing)):
            pytest_assert(text in res['stderr'], "'{}': {!r} not in stderr: {}".format(cmd, text, res['stderr']))


def test_namespace_single_asic(duthosts, enum_rand_one_per_hwsku_frontend_hostname, dump_objects):
    """
    TC-1.4: '-n asic0' and '--namespace asic0' are refused on a single-ASIC DUT, and no JSON is printed.

    dump/main.py L57-59. The exit code is 0 (ctx.exit()), which the plan records and does not check (plan N2).
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    if duthost.is_multi_asic:
        pytest.skip('TC-1.4 runs on single-ASIC DUTs only')
    # main.py checks the namespace before it reads the identifier, so any port name works
    port = dump_objects['port'] or 'Ethernet0'
    for option in ('-n', '--namespace'):
        res = run_dump(duthost, 'port', port, option, 'asic0')
        logger.info("'dump state port %s %s asic0' exit code %s (plan N2)", port, option, res['rc'])
        pytest_assert(res['stdout'].strip() == SINGLE_ASIC_NS_MSG,
                      "'{} asic0' printed {!r}, expected {!r}".format(option, res['stdout'], SINGLE_ASIC_NS_MSG))


@pytest.mark.parametrize('module', ['port', 'vlan', 'portchannel', 'interface', 'route'])
def test_key_map_structure(duthosts, enum_rand_one_per_hwsku_frontend_hostname, dump_objects, module):
    """
    TC-2.1: the '--key-map' result of an existing object has the sections of the module, and its keys exist.

    dump/helper.py L4-6 and the execute() of each plugin: the sections, each with 'keys' and 'tables_not_found'.
    dump/main.py L97, L102-103, L122-138: 'vidtorid' has the VID of each ASIC_DB key that matches
    'ASIC_STATE:.*:oid:0x...', mapped to its RID. The ASIC types come from plugins/port.py L48-59,
    plugins/vlan.py L46-48, plugins/portchannel.py L53-58, plugins/interface.py L97-113 (no RIF for a loopback,
    L153-161) and plugins/route.py L121-130. They are checked on a single-ASIC DUT only, because the default
    namespace of a multi-ASIC DUT has no ASIC objects.
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    ident, own_db, own_key = target(dump_objects, module)
    keys = check_unified_view(duthost, module, ident, dump_json(duthost, module, ident, '--key-map'), key_map=True)
    pytest_assert(own_key in keys.get(own_db, []), '{} {}: {} not in {} keys {}'.format(
        module, ident, own_key, own_db, keys.get(own_db)))
    if duthost.is_multi_asic or own_key.startswith('LOOPBACK_INTERFACE|'):
        return
    for sai_type in ASIC_TYPES[module]:
        pytest_assert(any(key.startswith('ASIC_STATE:{}:'.format(sai_type)) for key in keys['ASIC_DB']),
                      '{} {}: no {} key in ASIC_DB {}'.format(module, ident, sai_type, keys['ASIC_DB']))


def test_field_values(duthosts, enum_rand_one_per_hwsku_frontend_hostname, dump_objects):
    """
    TC-2.2: without '--key-map', the field-value pairs of each key are equal to HGETALL.

    dump/main.py L99-100, L152-190: populate_fv reads each key with get_all(). A field is compared when two HGETALL
    reads, before and after the dump, give the same value, so a field that changes at run time is not compared.
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    port, _, _ = target(dump_objects, 'port')
    key_map = check_unified_view(duthost, 'port', port, dump_json(duthost, 'port', port, '--key-map'), key_map=True)
    pairs = [(db, key) for db, names in key_map.items() for key in names]
    before = [redis_hgetall(duthost, db, key) for db, key in pairs]
    result = dump_json(duthost, 'port', port)
    after = [redis_hgetall(duthost, db, key) for db, key in pairs]

    keys = check_unified_view(duthost, 'port', port, result, key_map=False)
    pytest_assert({db: sorted(names) for db, names in keys.items()} ==
                  {db: sorted(names) for db, names in key_map.items()},
                  'Keys differ between the result with and without --key-map: {} {}'.format(keys, key_map))
    dumped = {}
    for db, section in result[port].items():
        for entry in section['keys']:
            for key, fvs in entry.items():
                dumped[(db, key)] = fvs

    errors = []
    for pair, first, second in zip(pairs, before, after):
        fvs = dumped[pair]
        not_str = {field: value for field, value in fvs.items() if not isinstance(value, str)}
        stable = {field: value for field, value in first.items() if second.get(field) == value}
        wrong = {field: (fvs.get(field), value) for field, value in stable.items() if fvs.get(field) != value}
        extra = set(fvs) ^ set(first) if set(first) == set(second) else set()
        if not_str or wrong or extra:
            errors.append('{} {}: not strings {}, (dump, HGETALL) {}, fields only on one side {}'.format(
                pair[0], pair[1], not_str, wrong, sorted(extra)))
    pytest_assert(not errors, 'Field-value pairs differ from HGETALL:\n' + '\n'.join(errors))


def test_db_filter(duthosts, enum_rand_one_per_hwsku_frontend_hostname, dump_objects):
    """
    TC-2.3: '--db' keeps only the named sections, and the name match is exact and case-sensitive.

    dump/main.py L94-95, L142-149: filter_out_dbs deletes every section whose name is not in the list, before the
    vidtorid lookup (L97). A name that no section has leaves an empty object for the identifier (plan N6).
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    port, _, _ = target(dump_objects, 'port')
    vlan, _, vlan_key = target(dump_objects, 'vlan')

    full = dump_json(duthost, 'port', port, '--key-map')
    result = dump_json(duthost, 'port', port, '--key-map', '-d', 'CONFIG_DB', '-d', 'STATE_DB')
    pytest_assert(list(result) == [port] and sorted(result[port]) == ['CONFIG_DB', 'STATE_DB'],
                  'port {} -d CONFIG_DB -d STATE_DB: {}'.format(port, result))
    for db in ('CONFIG_DB', 'STATE_DB'):
        for field in ('keys', 'tables_not_found'):
            pytest_assert(sorted(result[port][db][field]) == sorted(full[port][db][field]),
                          'port {} {} {}: {} with --db, {} without'.format(
                              port, db, field, result[port][db][field], full[port][db][field]))

    result = dump_json(duthost, 'vlan', vlan, '--key-map', '-d', 'CONFIG_DB')
    pytest_assert(list(result) == [vlan] and list(result[vlan]) == ['CONFIG_DB'] and
                  vlan_key in result[vlan]['CONFIG_DB']['keys'],
                  'vlan {} -d CONFIG_DB: {}'.format(vlan, result))

    for name in ('FOO', 'config_db'):
        result = dump_json(duthost, 'vlan', vlan, '--key-map', '-d', name)
        pytest_assert(result == {vlan: {}}, 'vlan {} -d {}: {}, expected {}'.format(vlan, name, result, {vlan: {}}))
