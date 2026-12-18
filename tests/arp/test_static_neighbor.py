"""
Tests for static neighbors configured through the CONFIG_DB NEIGH table and installed by nbrmgrd.

Test plan: docs/testplan/neighbor/Static-Neighbor-test-plan.md

This module covers the control plane test cases of the plan: TC-1.1 to TC-1.8, TC-2.1, TC-2.2, TC-3.1,
TC-3.2, TC-6.1 and TC-6.2. Known differences from the target behavior are marked in
tests/common/plugins/conditional_mark/tests_mark_conditions.yaml.
"""
import ipaddress
import json
import logging
import re
import time

import ptf.mask as mask
import ptf.testutils as testutils
import pytest
from scapy.all import ARP, ICMPv6ND_NS, ICMPv6NDOptSrcLLAddr, IPv6, Ether, in6_getnsma, in6_getnsmac, inet_ntop, \
    inet_pton, socket

from tests.common.config_reload import config_reload
from tests.common.gu_utils import apply_patch, delete_tmpfile, expect_op_failure, expect_op_success, \
    generate_tmpfile
from tests.common.helpers.assertions import pytest_assert
from tests.common.platform.interface_utils import check_interface_status_of_up_ports
from tests.common.platform.processes_utils import wait_critical_processes
from tests.common.plugins.loganalyzer.loganalyzer import LogAnalyzer
from tests.common.utilities import wait_until

pytestmark = [
    pytest.mark.topology('t0', 't1')
]

logger = logging.getLogger(__name__)

CONFIG_DB_PATH = '/etc/sonic/config_db.json'
CONFIG_DB_BACKUP = '/etc/sonic/config_db.json.static_neigh_bak'
STATE_SCRIPT_PATH = '/tmp/static_neigh_state.py'

INTF1_V4 = '10.10.1.2/28'
INTF2_V4 = '10.10.1.20/28'
INTF1_V6 = 'fc00:10:10:1::2/64'
PC1_V4 = '10.10.2.1/28'
PC1_V6 = 'fc00:10:10:2::1/64'
VRF_NAME = 'Vrf_static'
VRF_INTF2_V6 = 'fc00:10:10:3::2/64'

# Static neighbor addresses and MACs from the "Test addresses" table of the plan
NEIGH_ADDR = {4: ('10.10.1.5', '02:11:22:33:44:05'), 6: ('fc00:10:10:1::5', '02:11:22:33:66:05')}
NEIGH2_ADDR = {4: ('10.10.1.6', '02:11:22:33:44:06'), 6: ('fc00:10:10:1::6', '02:11:22:33:66:06')}
PC1_NEIGH_ADDR = {4: ('10.10.2.5', '02:11:22:33:45:05'), 6: ('fc00:10:10:2::5', '02:11:22:33:67:05')}
VRF_NEIGH_ADDR = {4: ('10.10.1.21', '02:11:22:33:44:21'), 6: ('fc00:10:10:3::5', '02:11:22:33:68:05')}
NEW_MAC = {4: '02:11:22:33:44:55', 6: '02:11:22:33:66:55'}
DYNAMIC_MAC = '02:aa:bb:cc:dd:05'
NO_MAC_ADDR = ('10.10.1.8', '02:11:22:33:44:08')

# Runs on the DUT and prints the kernel, APPL_DB, STATE_DB and ASIC_DB state of one neighbor as JSON.
STATE_SCRIPT = r'''
import ipaddress
import json
import subprocess
import sys

from swsscommon.swsscommon import SonicV2Connector

port, ip = sys.argv[1], sys.argv[2]
addr = ipaddress.ip_address(ip)
out = {}
try:
    kernel = subprocess.check_output(['ip', '-j', 'neigh', 'show', ip, 'dev', port], stderr=subprocess.DEVNULL)
    out['kernel'] = json.loads(kernel or b'[]')
except (subprocess.CalledProcessError, ValueError):
    out['kernel'] = []

db = SonicV2Connector(use_unix_socket_path=True)
for name in ('APPL_DB', 'ASIC_DB', 'CONFIG_DB', 'COUNTERS_DB', 'STATE_DB'):
    db.connect(name)

out['appl'] = db.get_all('APPL_DB', 'NEIGH_TABLE:{}:{}'.format(port, ip)) or {}
out['state_intf'] = bool(db.exists('STATE_DB', 'INTERFACE_TABLE|{}'.format(port)))
port_oid = db.get('COUNTERS_DB', 'COUNTERS_PORT_NAME_MAP', port)


def oid(key):
    return key.split(':', 2)[2]


# The LAG object of a PortChannel, found through the ASIC LAG members of its member ports
lag_oids = set()
if port.startswith('PortChannel'):
    lag_oid = db.get('COUNTERS_DB', 'COUNTERS_LAG_NAME_MAP', port)
    if lag_oid:
        lag_oids.add(lag_oid)
    member_oids = set(db.get('COUNTERS_DB', 'COUNTERS_PORT_NAME_MAP', key.split('|')[2])
                      for key in db.keys('CONFIG_DB', 'PORTCHANNEL_MEMBER|{}|*'.format(port)) or [])
    for key in db.keys('ASIC_DB', 'ASIC_STATE:SAI_OBJECT_TYPE_LAG_MEMBER:*') or []:
        if db.get('ASIC_DB', key, 'SAI_LAG_MEMBER_ATTR_PORT_ID') in member_oids:
            lag_oids.add(db.get('ASIC_DB', key, 'SAI_LAG_MEMBER_ATTR_LAG_ID'))

rifs = {}
for key in db.keys('ASIC_DB', 'ASIC_STATE:SAI_OBJECT_TYPE_ROUTER_INTERFACE:*') or []:
    rifs[oid(key)] = db.get_all('ASIC_DB', key) or {}
out['port_rifs'] = [
    {'rif': rif, 'vr': attrs.get('SAI_ROUTER_INTERFACE_ATTR_VIRTUAL_ROUTER_ID', '')}
    for rif, attrs in rifs.items()
    if port_oid and attrs.get('SAI_ROUTER_INTERFACE_ATTR_PORT_ID') == port_oid
]

asic = []
for key in db.keys('ASIC_DB', 'ASIC_STATE:SAI_OBJECT_TYPE_NEIGHBOR_ENTRY:*') or []:
    entry = json.loads(oid(key))
    if ipaddress.ip_address(entry['ip']) != addr:
        continue
    rif = rifs.get(entry['rif'], {})
    rif_port = rif.get('SAI_ROUTER_INTERFACE_ATTR_PORT_ID', '')
    vlan = rif.get('SAI_ROUTER_INTERFACE_ATTR_VLAN_ID', '')
    vlan_id = db.get('ASIC_DB', 'ASIC_STATE:SAI_OBJECT_TYPE_VLAN:' + vlan, 'SAI_VLAN_ATTR_VLAN_ID') if vlan else ''
    if port.startswith('Vlan'):
        rif_ok = bool(vlan_id) and vlan_id == port[len('Vlan'):]
    elif port.startswith('PortChannel'):
        rif_ok = rif_port in lag_oids
    else:
        rif_ok = bool(port_oid) and rif_port == port_oid
    asic.append({
        'rif': entry['rif'],
        'mac': db.get('ASIC_DB', key, 'SAI_NEIGHBOR_ENTRY_ATTR_DST_MAC_ADDRESS') or '',
        'rif_type': rif.get('SAI_ROUTER_INTERFACE_ATTR_TYPE', ''),
        'rif_ok': rif_ok,
        'rif_vlan_id': vlan_id,
        'rif_vr': rif.get('SAI_ROUTER_INTERFACE_ATTR_VIRTUAL_ROUTER_ID', ''),
    })
out['asic'] = asic

nexthops = []
for key in db.keys('ASIC_DB', 'ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP:*') or []:
    nh_ip = db.get('ASIC_DB', key, 'SAI_NEXT_HOP_ATTR_IP')
    if nh_ip and ipaddress.ip_address(nh_ip) == addr:
        nexthops.append(oid(key))
out['nexthops'] = sorted(nexthops)
print(json.dumps(out))
'''


class Neigh(object):
    """One NEIGH entry. A neighbor without a MAC asks the kernel to resolve the address."""

    def __init__(self, port, ip, mac=None):
        self.port = port
        self.ip = ip
        self.mac = mac
        self.family = 'IPv{}'.format(ipaddress.ip_address(ip).version)

    @property
    def key(self):
        return '{}|{}'.format(self.port, self.ip)

    def fields(self):
        fields = {'family': self.family}
        if self.mac:
            fields['neigh'] = self.mac
        return fields

    def __repr__(self):
        return 'NEIGH|{} {}'.format(self.key, self.fields())


class StaticNeighHelper(object):
    """Configures NEIGH entries, reads their state, and removes them at the end of a test."""

    def __init__(self, duthost):
        self.duthost = duthost
        self.added = []

    def track(self, entries):
        for entry in entries:
            if entry.key not in [e.key for e in self.added]:
                self.added.append(entry)

    def state(self, port, ip):
        return json.loads(self.duthost.shell('sudo python3 {} {} {}'.format(STATE_SCRIPT_PATH, port, ip))['stdout'])

    def neigh_keys(self):
        out = self.duthost.shell("sonic-db-cli CONFIG_DB KEYS 'NEIGH|*'")['stdout']
        return set(key.split('|', 1)[1] for key in out.split())

    def db_set(self, entry):
        self.track([entry])
        fields = ' '.join('{} {}'.format(k, v) for k, v in entry.fields().items())
        self.duthost.shell("sonic-db-cli CONFIG_DB HSET 'NEIGH|{}' {}".format(entry.key, fields))

    def db_del(self, entry):
        self.duthost.shell("sonic-db-cli CONFIG_DB DEL 'NEIGH|{}'".format(entry.key))

    def config_load(self, entries):
        self.track(entries)
        config = {'NEIGH': {entry.key: entry.fields() for entry in entries}}
        self.duthost.copy(content=json.dumps(config, indent=4), dest='/tmp/static_neigh.json')
        self.duthost.shell('sudo config load -y /tmp/static_neigh.json')

    def apply_patch(self, patch):
        logger.info('Applying patch {}'.format(patch))
        tmpfile = generate_tmpfile(self.duthost)
        try:
            return apply_patch(self.duthost, json_data=patch, dest_file=tmpfile)
        finally:
            delete_tmpfile(self.duthost, tmpfile)

    def gcu_add(self, entries):
        self.track(entries)
        if self.neigh_keys():
            patch = [{'op': 'add', 'path': '/NEIGH/{}'.format(e.key), 'value': e.fields()} for e in entries]
        else:
            patch = [{'op': 'add', 'path': '/NEIGH', 'value': {e.key: e.fields() for e in entries}}]
        return self.apply_patch(patch)

    def gcu_remove(self, entries):
        if self.neigh_keys() == set(e.key for e in entries):
            patch = [{'op': 'remove', 'path': '/NEIGH'}]
        else:
            patch = [{'op': 'remove', 'path': '/NEIGH/{}'.format(e.key)} for e in entries]
        return self.apply_patch(patch)

    def crm_used(self, version):
        out = self.duthost.shell(
            'sonic-db-cli COUNTERS_DB HGET CRM:STATS crm_stats_ipv{}_neighbor_used'.format(version))['stdout']
        return int(out.strip() or 0)

    def is_installed(self, entry, static=True, mac=None):
        """The kernel, APPL_DB and ASIC_DB have exactly one entry for the address with the expected MAC."""
        mac = (mac or entry.mac).lower()
        st = self.state(entry.port, entry.ip)
        kernel = [k for k in st['kernel'] if k.get('lladdr')]
        if len(kernel) != 1 or kernel[0]['lladdr'].lower() != mac:
            logger.info('{}: kernel {}'.format(entry, st['kernel']))
            return False
        if ('PERMANENT' in kernel[0].get('state', [])) != static:
            logger.info('{}: kernel state {}'.format(entry, kernel[0].get('state')))
            return False
        if st['appl'].get('neigh', '').lower() != mac or st['appl'].get('family') != entry.family:
            logger.info('{}: APPL_DB {}'.format(entry, st['appl']))
            return False
        if len(st['asic']) != 1 or st['asic'][0]['mac'].lower() != mac or not st['asic'][0]['rif_ok']:
            logger.info('{}: ASIC_DB {}'.format(entry, st['asic']))
            return False
        return True

    def is_removed(self, entry):
        st = self.state(entry.port, entry.ip)
        return not st['kernel'] and not st['appl'] and not st['asic']

    def wait_crm(self, version, expected, timeout=10):
        pytest_assert(wait_until(timeout, 1, 0, lambda: self.crm_used(version) == expected),
                      'CRM ipv{}_neighbor used is {}, expected {}'.format(version, self.crm_used(version), expected))

    def wait_installed(self, entry, timeout=10, static=True, mac=None):
        pytest_assert(wait_until(timeout, 1, 0, self.is_installed, entry, static, mac),
                      '{} is not installed in the kernel, APPL_DB and ASIC_DB within {} s'.format(entry, timeout))

    def wait_removed(self, entry, timeout=10):
        return wait_until(timeout, 1, 0, self.is_removed, entry)

    def cleanup(self):
        """Delete the NEIGH keys and, because nbrmgrd does not handle a delete (N1), the kernel entries."""
        for entry in self.added:
            self.db_del(entry)
            self.duthost.shell('sudo ip neigh del {} dev {}'.format(entry.ip, entry.port), module_ignore_errors=True)
        not_removed = [entry for entry in self.added if not self.wait_removed(entry)]
        self.added = []
        pytest_assert(not not_removed, 'Entries are not removed after cleanup: {}'.format(not_removed))


def intf_addresses(duthost, intf):
    out = duthost.shell("sonic-db-cli CONFIG_DB KEYS 'INTERFACE|{}|*'".format(intf))['stdout']
    return sorted(key.split('|', 2)[2] for key in out.split())


def remove_addresses(duthost, helper, intf, addresses):
    """Remove the given addresses (every address of the port), so that STATE_DB INTERFACE_TABLE|<intf> is removed."""
    for addr in addresses:
        duthost.shell('sudo config interface ip remove {} {}'.format(intf, addr))
    pytest_assert(wait_until(30, 1, 0, lambda: not helper.state(intf, '0.0.0.0')['state_intf']),
                  'STATE_DB INTERFACE_TABLE|{} still exists'.format(intf))


def add_addresses(duthost, intf, addresses):
    current = intf_addresses(duthost, intf)
    for addr in addresses:
        if addr not in current:
            duthost.shell('sudo config interface ip add {} {}'.format(intf, addr), module_ignore_errors=True)


def intf_ready(helper, intf):
    return helper.state(intf, '0.0.0.0')['state_intf']


def nbrmgrd_running(duthost):
    out = duthost.shell('docker exec swss supervisorctl status nbrmgrd', module_ignore_errors=True)['stdout']
    return 'RUNNING' in out


def swss_started_at(duthost):
    return json.loads(duthost.shell('docker inspect swss')['stdout'])[0]['State']['StartedAt']


def ptf_mac(ptfadapter, index):
    mac = ptfadapter.dataplane.get_mac(0, index)
    return mac.decode() if isinstance(mac, bytes) else mac


def log_expect(duthost, name, regexes):
    """LogAnalyzer that only checks that the given messages are logged. Errors are checked by the global one."""
    analyzer = LogAnalyzer(ansible_host=duthost, marker_prefix='static_neigh_{}'.format(name))
    analyzer.match_regex = []
    analyzer.expect_regex = regexes
    return analyzer


def neigh_added_re(entry):
    return r".*nbrmgrd.*Neigh entry added for '{}'.*".format(re.escape(entry.key))


@pytest.fixture(scope='module')
def static_neigh_restore(duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """
    Back up config_db.json, and restore it with config reload at the end of the module.

    Requested before intfs_for_test, so that it is torn down after it, and also restores the DUT when a later
    setup step fails. The backup is needed because some test cases run 'config save'.
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    duthost.shell('sudo cp {} {}'.format(CONFIG_DB_PATH, CONFIG_DB_BACKUP))
    try:
        yield
    finally:
        duthost.shell('sudo mv {} {}'.format(CONFIG_DB_BACKUP, CONFIG_DB_PATH))
        config_reload(duthost, config_source='config_db', safe_reload=True, check_intf_up_ports=True)


@pytest.fixture(scope='module')
def static_neigh_setup(static_neigh_restore, intfs_for_test, duthosts, enum_rand_one_per_hwsku_frontend_hostname,
                       tbinfo, config_facts):
    """
    Prepare the test interfaces. On t0, make two routed ports from Vlan1000 members and add the IPv4 addresses
    (intfs_for_test adds them only on t1). On all topologies, add the IPv6 address and the PortChannel addresses.
    The teardown removes only what this fixture added, so that the intfs_for_test teardown works.
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    intf1, intf2, intf1_index, intf2_index = intfs_for_test
    is_t0 = tbinfo['topo']['type'] == 't0'
    duthost.copy(content=STATE_SCRIPT, dest=STATE_SCRIPT_PATH)
    helper = StaticNeighHelper(duthost)

    vlan_members = config_facts.get('VLAN_MEMBER', {})
    removed_members = []
    added = []
    try:
        if is_t0:
            for intf, addr in ((intf1, INTF1_V4), (intf2, INTF2_V4)):
                for vlan, members in vlan_members.items():
                    if intf in members:
                        vid = vlan.replace('Vlan', '')
                        duthost.shell('sudo config vlan member del {} {}'.format(vid, intf))
                        removed_members.append((vid, intf, members[intf].get('tagging_mode', 'untagged')))
                duthost.shell('sudo config interface ip add {} {}'.format(intf, addr))
                added.append((intf, addr))
        duthost.shell('sudo config interface ip add {} {}'.format(intf1, INTF1_V6))
        added.append((intf1, INTF1_V6))

        pc1 = None
        pc_members = config_facts.get('PORTCHANNEL_MEMBER', {})
        for pc in sorted(config_facts.get('PORTCHANNEL_INTERFACE', {})):
            if intf1 not in pc_members.get(pc, {}) and intf2 not in pc_members.get(pc, {}):
                pc1 = pc
                break
        if pc1:
            for addr in (PC1_V4, PC1_V6):
                duthost.shell('sudo config interface ip add {} {}'.format(pc1, addr))
                added.append((pc1, addr))

        for intf in (intf1, intf2) + ((pc1,) if pc1 else ()):
            pytest_assert(wait_until(30, 1, 0, intf_ready, helper, intf),
                          'STATE_DB INTERFACE_TABLE|{} does not exist'.format(intf))
        # Wait for IPv6 duplicate address detection on the new addresses
        time.sleep(5)

        vlan = None
        if is_t0:
            mg_facts = duthost.get_extended_minigraph_facts(tbinfo)

            def oper_up(port):
                return duthost.shell("sonic-db-cli APPL_DB HGET 'PORT_TABLE:{}' oper_status".format(port))[
                    'stdout'].strip() == 'up'

            for name, addrs in config_facts.get('VLAN_INTERFACE', {}).items():
                # A member that is up, so that the frame from its PTF port reaches the FDB
                vlan_members_left = [p for p in sorted(vlan_members.get(name, {}))
                                     if p not in (intf1, intf2) and oper_up(p)]
                if vlan_members_left:
                    vlan = {
                        'name': name,
                        'vid': name.replace('Vlan', ''),
                        'addrs': [a for a in addrs if '/' in a],
                        'member': vlan_members_left[0],
                        'member_index': mg_facts['minigraph_ptf_indices'][vlan_members_left[0]],
                    }
                    break

        yield {
            'intf1': intf1,
            'intf2': intf2,
            'intf1_index': intf1_index,
            'intf2_index': intf2_index,
            'pc1': pc1,
            'vlan': vlan,
            'router_mac': duthost.shell(
                "sonic-cfggen -d -v 'DEVICE_METADATA.localhost.mac'")['stdout'].strip().lower(),
        }
    finally:
        for intf, addr in reversed(added):
            duthost.shell('sudo config interface ip remove {} {}'.format(intf, addr), module_ignore_errors=True)
        for vid, intf, mode in removed_members:
            duthost.shell('sudo config vlan member add {} {} {}'.format('-u' if mode == 'untagged' else '', vid, intf),
                          module_ignore_errors=True)


@pytest.fixture
def snh(duthosts, enum_rand_one_per_hwsku_frontend_hostname, static_neigh_setup):
    """Function-scoped helper. Removes the entries that the test case added."""
    helper = StaticNeighHelper(duthosts[enum_rand_one_per_hwsku_frontend_hostname])
    yield helper
    helper.cleanup()


@pytest.fixture
def ignore_invalid_mac_log(duthosts, enum_rand_one_per_hwsku_frontend_hostname, loganalyzer):
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    if loganalyzer:
        loganalyzer[duthost.hostname].ignore_regex.extend([r".*nbrmgrd.*Invalid Mac addr .*"])


@pytest.fixture
def ignore_yang_rejection_log(duthosts, enum_rand_one_per_hwsku_frontend_hostname, loganalyzer):
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    if loganalyzer:
        loganalyzer[duthost.hostname].ignore_regex.extend([r".*ERR sonic_yang: Data Loading Failed.*"])


def default_entries(setup):
    return [Neigh(setup['intf1'], *NEIGH_ADDR[4]), Neigh(setup['intf1'], *NEIGH_ADDR[6])]


def test_add_static_neighbors(duthosts, enum_rand_one_per_hwsku_frontend_hostname, static_neigh_setup, snh):
    """TC-1.1: Add IPv4 and IPv6 static neighbors with config load."""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    entries = default_entries(static_neigh_setup)
    crm_before = {4: snh.crm_used(4), 6: snh.crm_used(6)}

    regexes = [neigh_added_re(e) for e in entries]
    regexes += [r'.*orchagent.*Created neighbor ip {}, {} on {}.*'.format(re.escape(e.ip), e.mac, e.port)
                for e in entries]
    with log_expect(duthost, 'add', regexes):
        snh.config_load(entries)
        for entry in entries:
            snh.wait_installed(entry)

    for cmd, entry in (('show arp', entries[0]), ('show ndp', entries[1])):
        out = duthost.shell('{} {}'.format(cmd, entry.ip))['stdout']
        pytest_assert(entry.mac in out.lower() and entry.port in out,
                      "'{} {}' does not show {} on {}: {}".format(cmd, entry.ip, entry.mac, entry.port, out))

    for version in (4, 6):
        snh.wait_crm(version, crm_before[version] + 1)


@pytest.mark.parametrize('intf_type', ['routed_port', 'portchannel', 'vlan_interface', 'vrf_routed_port'])
def test_interface_types(duthosts, enum_rand_one_per_hwsku_frontend_hostname, static_neigh_setup, snh, ptfadapter,
                         intf_type):
    """TC-1.2: Static neighbors on a routed port, a PortChannel, a VLAN interface and a port in a VRF."""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    setup = static_neigh_setup
    vrf_bound = False
    try:
        if intf_type == 'routed_port':
            entries = default_entries(setup)
        elif intf_type == 'portchannel':
            if not setup['pc1']:
                pytest.skip('No PortChannel without the test ports on this topology')
            entries = [Neigh(setup['pc1'], *PC1_NEIGH_ADDR[v]) for v in (4, 6)]
        elif intf_type == 'vlan_interface':
            vlan = setup['vlan']
            if not vlan:
                pytest.skip('The VLAN interface case runs only on t0')
            mac = ptf_mac(ptfadapter, vlan['member_index'])
            entries = []
            for addr in vlan['addrs']:
                network = ipaddress.ip_interface(addr).network
                own = ipaddress.ip_interface(addr).ip
                for host in network.hosts():
                    if int(host) - int(network.network_address) < 100 or host == own:
                        continue
                    if not snh.state(vlan['name'], str(host))['kernel']:
                        entries.append(Neigh(vlan['name'], str(host), mac))
                        break
            # Let the FDB learn the PTF port MAC on the VLAN member, so that routed traffic uses the member port
            pkt = testutils.simple_eth_packet(eth_dst='ff:ff:ff:ff:ff:ff', eth_src=mac, eth_type=0x88b5)
            testutils.send(ptfadapter, vlan['member_index'], pkt, count=3)
            pytest_assert(wait_until(10, 1, 0, lambda: mac in duthost.shell(
                'show mac -v {}'.format(vlan['vid']))['stdout'].lower()),
                'The FDB did not learn {} on {}'.format(mac, vlan['name']))
        else:
            intf2 = setup['intf2']
            # 'config interface vrf bind' and 'unbind' remove every address of the port, BGP addresses included
            intf2_addresses = intf_addresses(duthost, intf2)
            vrf_bound = True
            # Remove the default VRF RIF before the bind. A bind that arrives while orchagent still has a
            # pending removal of the old RIF leaves the port on the old RIF in the default virtual router.
            remove_addresses(duthost, snh, intf2, intf2_addresses)
            pytest_assert(wait_until(30, 1, 0, lambda: not snh.state(intf2, '0.0.0.0')['port_rifs']),
                          'The RIF of {} is not removed'.format(intf2))
            duthost.shell('sudo config vrf add {}'.format(VRF_NAME))
            duthost.shell('sudo config interface vrf bind {} {}'.format(intf2, VRF_NAME))
            duthost.shell('sudo config interface ip add {} {}'.format(intf2, INTF2_V4))
            duthost.shell('sudo config interface ip add {} {}'.format(intf2, VRF_INTF2_V6))
            pytest_assert(wait_until(30, 1, 0, intf_ready, snh, intf2),
                          'STATE_DB INTERFACE_TABLE|{} does not exist'.format(intf2))
            time.sleep(5)
            entries = [Neigh(intf2, *VRF_NEIGH_ADDR[v]) for v in (4, 6)]

        snh.config_load(entries)
        for entry in entries:
            snh.wait_installed(entry)
            asic = snh.state(entry.port, entry.ip)['asic'][0]
            if intf_type == 'vlan_interface':
                pytest_assert(asic['rif_type'] == 'SAI_ROUTER_INTERFACE_TYPE_VLAN',
                              '{}: the RIF is not a VLAN RIF: {}'.format(entry, asic))
            if intf_type == 'vrf_routed_port':
                default_vrs = [r['vr'] for r in snh.state(setup['intf1'], entry.ip)['port_rifs']]
                pytest_assert(default_vrs and asic['rif_vr'] not in default_vrs,
                              '{}: the RIF is in the default virtual router {}'.format(entry, default_vrs))
                master = duthost.shell('ip -j link show {}'.format(entry.port))['stdout']
                pytest_assert(json.loads(master)[0].get('master') == VRF_NAME,
                              '{} is not enslaved to {}'.format(entry.port, VRF_NAME))
    finally:
        if vrf_bound:
            intf2 = setup['intf2']
            try:
                snh.cleanup()
            finally:
                duthost.shell('sudo config interface vrf unbind {}'.format(intf2), module_ignore_errors=True)
                duthost.shell('sudo config vrf del {}'.format(VRF_NAME), module_ignore_errors=True)
                add_addresses(duthost, intf2, intf2_addresses)
                pytest_assert(wait_until(30, 1, 0, intf_ready, snh, intf2),
                              'STATE_DB INTERFACE_TABLE|{} does not exist'.format(intf2))


@pytest.mark.parametrize('method', ['config_load', 'gcu', 'config_reload'])
def test_config_methods(duthosts, enum_rand_one_per_hwsku_frontend_hostname, static_neigh_setup, snh, loganalyzer,
                        method):
    """TC-1.3: Add static neighbors with config load, GCU, and config_db.json with config reload."""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    entries = default_entries(static_neigh_setup)
    if method == 'config_load':
        snh.config_load(entries)
        for entry in entries:
            snh.wait_installed(entry)
    elif method == 'gcu':
        output = snh.gcu_add(entries)
        expect_op_success(duthost, output)
        pytest_assert('Patch applied successfully' in output['stdout'], 'Unexpected output: {}'.format(output))
        for entry in entries:
            snh.wait_installed(entry)
    else:
        snh.track(entries)
        try:
            duthost.shell('sudo config save -y')
            config = json.loads(duthost.shell('cat {}'.format(CONFIG_DB_PATH))['stdout'])
            config.setdefault('NEIGH', {}).update({e.key: e.fields() for e in entries})
            duthost.copy(content=json.dumps(config, indent=4), dest='/tmp/static_neigh_config_db.json')
            duthost.shell('sudo cp /tmp/static_neigh_config_db.json {}'.format(CONFIG_DB_PATH))
            # config reload stops chrony and breaks the rsyslog RELP sessions of the containers, which the log
            # analyzer reports as errors
            config_reload(duthost, config_source='config_db', safe_reload=True, check_intf_up_ports=True,
                          ignore_loganalyzer=loganalyzer)
            for entry in entries:
                snh.wait_installed(entry, timeout=60)
        finally:
            # Remove the entries from the running and the saved configuration
            snh.cleanup()
            duthost.shell('sudo config save -y')


@pytest.mark.parametrize('invalid_entry', ['unknown_port', 'bad_mac', 'bad_family', 'bad_ip'])
def test_gcu_rejects_invalid_entry(duthosts, enum_rand_one_per_hwsku_frontend_hostname, static_neigh_setup, snh,
                                   ignore_yang_rejection_log, invalid_entry):
    """TC-1.4: GCU rejects NEIGH entries that the sonic-neigh YANG model does not allow."""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    intf1 = static_neigh_setup['intf1']
    ip, mac = NEIGH_ADDR[4]
    # (key, fields, text that the GCU error must contain). Neigh() is not used, because it rejects a bad address.
    invalid = {
        'unknown_port': ('Ethernet9999|{}'.format(ip), {'neigh': mac, 'family': 'IPv4'}, 'Ethernet9999'),
        'bad_mac': ('{}|{}'.format(intf1, ip), {'neigh': 'zz:11:22:33:44:05', 'family': 'IPv4'},
                    'zz:11:22:33:44:05'),
        'bad_family': ('{}|{}'.format(intf1, ip), {'neigh': mac, 'family': 'ipv4'}, 'IPv4|IPV4|IPv6|IPV6'),
        'bad_ip': ('{}|10.10.1.300'.format(intf1), {'neigh': mac, 'family': 'IPv4'}, '10.10.1.300'),
    }
    key, fields, expected = invalid[invalid_entry]
    keys_before = snh.neigh_keys()
    if keys_before:
        patch = [{'op': 'add', 'path': '/NEIGH/{}'.format(key), 'value': fields}]
    else:
        patch = [{'op': 'add', 'path': '/NEIGH', 'value': {key: fields}}]

    try:
        output = snh.apply_patch(patch)
        expect_op_failure(output)
        text = output['stdout'] + output['stderr']
        pytest_assert(expected in text, "The GCU error does not name '{}': {}".format(expected, text))
        pytest_assert(snh.neigh_keys() == keys_before, 'CONFIG_DB NEIGH changed after a rejected patch')
    finally:
        # If GCU accepted the entry, remove it, because an invalid entry makes later patches fail
        if key not in keys_before and key in snh.neigh_keys():
            duthost.shell("sonic-db-cli CONFIG_DB DEL 'NEIGH|{}'".format(key))
            if invalid_entry != 'bad_ip':
                duthost.shell('sudo ip neigh del {} dev {}'.format(ip, key.split('|')[0]), module_ignore_errors=True)

    valid = Neigh(intf1, *NEIGH2_ADDR[4])
    expect_op_success(duthost, snh.gcu_add([valid]))
    snh.wait_installed(valid)


def test_invalid_mac_in_config_db(duthosts, enum_rand_one_per_hwsku_frontend_hostname, static_neigh_setup, snh,
                                  ignore_invalid_mac_log):
    """TC-1.5: nbrmgrd drops an entry with an invalid MAC that was written directly to CONFIG_DB."""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    intf1 = static_neigh_setup['intf1']
    invalid = Neigh(intf1, '10.10.1.7', 'zz:11:22:33:44:07')
    regex = r".*nbrmgrd.*Invalid Mac addr 'zz:11:22:33:44:07' for '{}'.*".format(re.escape(invalid.key))
    try:
        with log_expect(duthost, 'invalid_mac', [regex]):
            snh.db_set(invalid)
            time.sleep(5)
        pytest_assert(snh.is_removed(invalid), 'An entry exists for {}'.format(invalid))
        pytest_assert(nbrmgrd_running(duthost), 'nbrmgrd is not running')

        valid = Neigh(intf1, *NEIGH_ADDR[4])
        snh.config_load([valid])
        snh.wait_installed(valid)
    finally:
        # With an invalid entry in CONFIG_DB, every GCU patch fails, so delete it now
        snh.db_del(invalid)


def test_entry_before_interface_ready(duthosts, enum_rand_one_per_hwsku_frontend_hostname, static_neigh_setup,
                                      snh):
    """TC-1.6: An entry configured before the interface has an address is installed when the address is added."""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    intf1 = static_neigh_setup['intf1']
    entry = Neigh(intf1, *NEIGH_ADDR[4])
    addresses = intf_addresses(duthost, intf1)
    try:
        remove_addresses(duthost, snh, intf1, addresses)
        snh.config_load([entry])
        time.sleep(10)
        pytest_assert(not snh.state(entry.port, entry.ip)['kernel'],
                      'A kernel entry exists for {} before the interface is ready'.format(entry))

        with log_expect(duthost, 'intf_ready', [neigh_added_re(entry)]):
            duthost.shell('sudo config interface ip add {} {}'.format(intf1, INTF1_V4))
            snh.wait_installed(entry)
    finally:
        add_addresses(duthost, intf1, [INTF1_V4] + addresses)
        pytest_assert(wait_until(30, 1, 0, intf_ready, snh, intf1),
                      'STATE_DB INTERFACE_TABLE|{} does not exist'.format(intf1))


def test_entry_without_mac(duthosts, enum_rand_one_per_hwsku_frontend_hostname, static_neigh_setup, snh,
                           ptfadapter):
    """TC-1.7: An entry without a MAC makes the kernel resolve the address. The result is a dynamic entry."""
    setup = static_neigh_setup
    ip, mac = NO_MAC_ADDR
    router_mac = setup['router_mac']
    entry = Neigh(setup['intf1'], ip)

    exp_pkt = testutils.simple_arp_packet(pktlen=42, eth_dst='ff:ff:ff:ff:ff:ff', eth_src=router_mac, arp_op=1,
                                          ip_snd=INTF1_V4.split('/')[0], ip_tgt=ip, hw_snd=router_mac)
    exp_pkt = mask.Mask(exp_pkt)
    exp_pkt.set_do_not_care_scapy(Ether, 'src')
    exp_pkt.set_do_not_care_scapy(ARP, 'hwsrc')
    exp_pkt.set_do_not_care_scapy(ARP, 'hwdst')
    exp_pkt.set_do_not_care_scapy(ARP, 'psrc')
    exp_pkt.set_ignore_extra_bytes()

    ptfadapter.dataplane.flush()
    snh.db_set(entry)
    testutils.verify_packet(ptfadapter, exp_pkt, setup['intf1_index'], timeout=10)

    reply = testutils.simple_arp_packet(eth_dst=router_mac, eth_src=mac, arp_op=2, ip_snd=ip,
                                        ip_tgt=INTF1_V4.split('/')[0], hw_snd=mac, hw_tgt=router_mac)
    testutils.send(ptfadapter, setup['intf1_index'], reply)
    snh.wait_installed(Neigh(entry.port, ip, mac), static=False)


@pytest.mark.parametrize('version', [4, 6])
def test_change_mac(duthosts, enum_rand_one_per_hwsku_frontend_hostname, static_neigh_setup, snh, version):
    """TC-2.1: A MAC change updates the neighbor in place."""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    entry = Neigh(static_neigh_setup['intf1'], *NEIGH_ADDR[version])
    new_mac = NEW_MAC[version]
    crm_before = snh.crm_used(version)
    snh.config_load([entry])
    snh.wait_installed(entry)
    # CRM publishes the counters on a timer, so wait for the new entry to be counted before the change
    snh.wait_crm(version, crm_before + 1)
    nexthops = snh.state(entry.port, entry.ip)['nexthops']
    rec_lines = int(duthost.shell("sudo wc -l /var/log/swss/sairedis.rec | awk '{print $1}'")['stdout'].strip())

    regex = r'.*orchagent.*Updated neighbor {} on {}.*'.format(new_mac, re.escape(entry.port))
    with log_expect(duthost, 'change_mac', [regex]):
        patch = [{'op': 'replace', 'path': '/NEIGH/{}/neigh'.format(entry.key), 'value': new_mac}]
        expect_op_success(duthost, snh.apply_patch(patch))
        snh.wait_installed(entry, timeout=5, mac=new_mac)

    pytest_assert(snh.state(entry.port, entry.ip)['nexthops'] == nexthops,
                  'The NEXT_HOP object of {} changed'.format(entry))
    # Recorder lines are '<timestamp>|<op>|<object type>:<object key>|<attributes>'
    rec = duthost.shell("sudo tail -n +{} /var/log/swss/sairedis.rec | grep -F 'SAI_OBJECT_TYPE_NEIGHBOR_ENTRY:' "
                        "|| true".format(rec_lines + 1))['stdout_lines']
    ops = []
    for line in rec:
        fields = line.split('|')
        if len(fields) < 3 or not fields[2].startswith('SAI_OBJECT_TYPE_NEIGHBOR_ENTRY:'):
            continue
        key = json.loads(fields[2].split(':', 1)[1])
        if ipaddress.ip_address(key['ip']) == ipaddress.ip_address(entry.ip):
            ops.append(fields[1])
    pytest_assert('s' in ops, 'sairedis.rec has no set for the neighbor entry of {}: {}'.format(entry.ip, ops))
    pytest_assert('r' not in ops, 'sairedis.rec has a remove for the neighbor entry of {}: {}'.format(entry.ip, ops))
    snh.wait_crm(version, crm_before + 1, timeout=5)


@pytest.mark.parametrize('version', [4, 6])
def test_static_replaces_dynamic(duthosts, enum_rand_one_per_hwsku_frontend_hostname, static_neigh_setup, snh,
                                 ptfadapter, version):
    """TC-2.2: A static entry replaces a dynamic entry for the same address."""
    setup = static_neigh_setup
    ip, mac = NEIGH_ADDR[version]
    entry = Neigh(setup['intf1'], ip, mac)
    dut_ip = (INTF1_V4 if version == 4 else INTF1_V6).split('/')[0]
    if version == 4:
        pkt = testutils.simple_arp_packet(eth_dst='ff:ff:ff:ff:ff:ff', eth_src=DYNAMIC_MAC, arp_op=1, ip_snd=ip,
                                          ip_tgt=dut_ip, hw_snd=DYNAMIC_MAC)
    else:
        nsma = inet_ntop(socket.AF_INET6, in6_getnsma(inet_pton(socket.AF_INET6, dut_ip)))
        pkt = Ether(src=DYNAMIC_MAC, dst=in6_getnsmac(inet_pton(socket.AF_INET6, nsma)))
        pkt /= IPv6(src=ip, dst=nsma, hlim=255)
        pkt /= ICMPv6ND_NS(tgt=dut_ip)
        pkt /= ICMPv6NDOptSrcLLAddr(lladdr=DYNAMIC_MAC)

    snh.track([entry])

    def learned():
        testutils.send(ptfadapter, setup['intf1_index'], pkt)
        return snh.is_installed(entry, static=False, mac=DYNAMIC_MAC)

    pytest_assert(wait_until(10, 2, 0, learned), 'The DUT did not learn a dynamic entry for {}'.format(ip))
    snh.config_load([entry])
    snh.wait_installed(entry)


@pytest.mark.parametrize('method', ['gcu_remove', 'cli_del'])
def test_delete_static_neighbor(duthosts, enum_rand_one_per_hwsku_frontend_hostname, static_neigh_setup, snh,
                                method):
    """TC-3.1: Deleting a NEIGH key removes the entry (target behavior, N1)."""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    entries = default_entries(static_neigh_setup)
    crm_before = {4: snh.crm_used(4), 6: snh.crm_used(6)}
    snh.config_load(entries)
    for entry in entries:
        snh.wait_installed(entry)
    for version in (4, 6):
        snh.wait_crm(version, crm_before[version] + 1)

    if method == 'gcu_remove':
        expect_op_success(duthost, snh.gcu_remove(entries))
    else:
        for entry in entries:
            snh.db_del(entry)

    for entry in entries:
        pytest_assert(snh.wait_removed(entry), '{} is not removed after the NEIGH key is deleted'.format(entry))
    for version in (4, 6):
        snh.wait_crm(version, crm_before[version])


def test_intf_ip_removal_removes_static_neighbor(duthosts, enum_rand_one_per_hwsku_frontend_hostname,
                                                 static_neigh_setup, snh):
    """TC-3.2 step 2: Removing every address of the port removes the entry and the RIF."""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    intf1 = static_neigh_setup['intf1']
    entry = Neigh(intf1, *NEIGH_ADDR[4])
    snh.config_load([entry])
    snh.wait_installed(entry)
    addresses = intf_addresses(duthost, intf1)
    try:
        remove_addresses(duthost, snh, intf1, addresses)
        pytest_assert(snh.wait_removed(entry), '{} is not removed with the interface addresses'.format(entry))
        pytest_assert(wait_until(10, 1, 0, lambda: not snh.state(intf1, entry.ip)['port_rifs']),
                      'The RIF of {} is not removed'.format(intf1))
    finally:
        add_addresses(duthost, intf1, addresses)
        pytest_assert(wait_until(30, 1, 0, intf_ready, snh, intf1),
                      'STATE_DB INTERFACE_TABLE|{} does not exist'.format(intf1))


def test_intf_ip_readd_reinstalls_static_neighbor(duthosts, enum_rand_one_per_hwsku_frontend_hostname,
                                                  static_neigh_setup, snh):
    """TC-3.2 step 3: Adding the addresses back reinstalls the entry from CONFIG_DB (target behavior, N3)."""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    intf1 = static_neigh_setup['intf1']
    entry = Neigh(intf1, *NEIGH_ADDR[4])
    snh.config_load([entry])
    snh.wait_installed(entry)
    addresses = intf_addresses(duthost, intf1)
    try:
        remove_addresses(duthost, snh, intf1, addresses)
        pytest_assert(snh.wait_removed(entry), '{} is not removed with the interface addresses'.format(entry))
    finally:
        add_addresses(duthost, intf1, addresses)
    pytest_assert(wait_until(30, 1, 0, intf_ready, snh, intf1),
                  'STATE_DB INTERFACE_TABLE|{} does not exist'.format(intf1))
    snh.wait_installed(entry)


@pytest.mark.parametrize('restart', ['nbrmgrd', pytest.param('swss', marks=pytest.mark.disable_loganalyzer)])
def test_restart(duthosts, enum_rand_one_per_hwsku_frontend_hostname, static_neigh_setup, snh, restart):
    """TC-6.1: nbrmgrd and swss restarts reinstall the entries from CONFIG_DB."""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    entries = default_entries(static_neigh_setup)
    snh.config_load(entries)
    for entry in entries:
        snh.wait_installed(entry)

    if restart == 'nbrmgrd':
        duthost.shell('sudo ip neigh flush dev {} nud permanent'.format(static_neigh_setup['intf1']))
        duthost.shell('sudo ip -6 neigh flush dev {} nud permanent'.format(static_neigh_setup['intf1']))
        for entry in entries:
            pytest_assert(snh.wait_removed(entry), '{} is not flushed'.format(entry))
        duthost.shell('docker exec swss supervisorctl restart nbrmgrd')
        pytest_assert(wait_until(30, 1, 0, nbrmgrd_running, duthost), 'nbrmgrd is not running after the restart')
        timeout = 10
    else:
        duthost.shell('sudo systemctl reset-failed swss; sudo systemctl restart swss')
        wait_critical_processes(duthost)
        pytest_assert(wait_until(300, 20, 0, check_interface_status_of_up_ports, duthost),
                      'Not all up ports are up after the swss restart')
        timeout = 60
    for entry in entries:
        snh.wait_installed(entry, timeout=timeout)


def test_config_reload(duthosts, enum_rand_one_per_hwsku_frontend_hostname, static_neigh_setup, snh, loganalyzer):
    """TC-6.2: Saved static neighbors are installed after config reload."""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    entries = default_entries(static_neigh_setup)
    snh.config_load(entries)
    for entry in entries:
        snh.wait_installed(entry)
    try:
        duthost.shell('sudo config save -y')
        config_reload(duthost, config_source='config_db', safe_reload=True, check_intf_up_ports=True,
                      ignore_loganalyzer=loganalyzer)
        for entry in entries:
            snh.wait_installed(entry, timeout=60)
    finally:
        snh.cleanup()
        duthost.shell('sudo config save -y')


@pytest.mark.disable_loganalyzer
def test_invalid_ip_key_in_config_db(duthosts, enum_rand_one_per_hwsku_frontend_hostname, static_neigh_setup, snh):
    """
    TC-1.8: nbrmgrd drops a NEIGH key with an invalid IP address and still processes the keys after it
    (target behavior, N4).

    Runs last in the module. Without the fix, nbrmgrd exits and swss restarts (202511), or nbrmgrd keeps the
    invalid key queued and does not process the keys that sort after it until it restarts (master).
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    intf1 = static_neigh_setup['intf1']
    valid = Neigh(intf1, *NEIGH_ADDR[4])
    # The key '<intf1>|10.10.1.6' sorts after '<intf1>|10.10.1.300' in the nbrmgrd queue
    later = Neigh(intf1, *NEIGH2_ADDR[4])
    snh.config_load([valid])
    snh.wait_installed(valid)
    started_at = swss_started_at(duthost)
    invalid_key = '{}|10.10.1.300'.format(intf1)
    processed = False
    try:
        # Neigh() would reject the address, so write the key directly
        duthost.shell("sonic-db-cli CONFIG_DB HSET 'NEIGH|{}' neigh 02:11:22:33:44:30 family IPv4".format(invalid_key))
        time.sleep(30)
        pytest_assert(nbrmgrd_running(duthost), 'nbrmgrd is not running')
        pytest_assert(swss_started_at(duthost) == started_at, 'The swss container restarted')
        pytest_assert(snh.is_installed(valid), '{} changed'.format(valid))
        # nbrmgrd must drop the invalid key and still process the keys after it
        snh.db_set(later)
        snh.wait_installed(later)
        processed = True
    finally:
        duthost.shell("sonic-db-cli CONFIG_DB DEL 'NEIGH|{}'".format(invalid_key))
        if not nbrmgrd_running(duthost) or swss_started_at(duthost) != started_at:
            duthost.shell('sudo config save -y')
            config_reload(duthost, config_source='config_db', safe_reload=True, check_intf_up_ports=True)
        elif not processed:
            # The invalid key may still block the queue, with the later keys and the DEL above behind it.
            # A restart clears the queue, and nbrmgrd reads the NEIGH table again.
            duthost.shell('docker exec swss supervisorctl restart nbrmgrd')
            pytest_assert(wait_until(30, 1, 0, nbrmgrd_running, duthost), 'nbrmgrd is not running after the restart')
            if later.key in snh.neigh_keys():
                snh.wait_installed(later, timeout=30)
