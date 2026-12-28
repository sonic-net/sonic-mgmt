"""
Tests for BFD for BGP with FRR bfdd, single-hop sessions.

Test plan: docs/testplan/BFD/BFD-BGP-test-plan.md

This module covers TC-1.1, TC-2.1, TC-2.2, TC-2.3, TC-2.4, TC-2.7, TC-2.8, TC-3.1, TC-3.2, TC-5.2, TC-6.1, TC-6.2,
TC-8.1, TC-8.2 and TC-10.1 of the plan, in the default FRR configuration mode, with EOS (eos or ceos) neighbors.
Multi-hop (including the multihop variant of TC-8.1), frrcfgd mode, reboots, scale, PTF-emulated peers and the PTF
traffic checks of TC-2.3 are not covered yet. TC-2.4 is skipped when no fanout switch port faces the DUT.
Step 4 of TC-10.1 is not covered, because F2 is an FRR command on the neighbor and the neighbors are EOS.
TC-5.1 is not covered: minigraph sets min_links of a PortChannel to 75 percent of its members, and the PortChannels
of the t0 and t1 topologies have one or two members, so removing one member brings the PortChannel down.
"""
import contextlib
import ipaddress
import json
import logging
import re
import struct
import time

import pytest
from ptf import testutils
from scapy.all import Ether, IP, IPv6, UDP

from tests.common.config_reload import config_reload
from tests.common.errors import RunAnsibleModuleFail
from tests.common.helpers.assertions import pytest_assert, pytest_require
from tests.common.helpers.dut_utils import get_available_tech_support_files, get_new_techsupport_files_list
from tests.common.platform.device_utils import fanout_switch_port_lookup
from tests.common.plugins.loganalyzer.loganalyzer import LogAnalyzer
from tests.common.utilities import wait_until

pytestmark = [
    pytest.mark.topology('t0', 't1'),
]

logger = logging.getLogger(__name__)

PROFILE = 'BFD_BGP_TEST'
GROUP_PROFILE = 'BFD_BGP_TEST_GROUP'
# Default timers for VM and container neighbors (plan: "BFD timers by neighbor type")
TIMERS = (1000, 1000, 3)
CACL_PORTS = '3784,4784'
DROP_SCRIPT_PATH = '/tmp/bfd_bgp_drop.py'
# The DUT-side poll runs vtysh twice per loop (about 0.3 s), so the measured times can be late by up to this value
POLL_SLACK = 1.0
# Extra tolerance for the detection time on KVM testbeds (plan: "a wider tolerance on KVM testbeds")
KVM_SLACK = 2.0

# Runs on the DUT. Applies F1 (drop BFD from one peer) and measures, from the DUT clock, when the BFD session
# leaves Up and when BGP leaves Established. Prints the result as JSON. The rule is removed by the caller.
DROP_SCRIPT = r'''
import json
import subprocess
import sys
import time

peer, family, timeout = sys.argv[1], sys.argv[2], float(sys.argv[3])
iptables = 'ip6tables' if family == '6' else 'iptables'


def vtysh(cmd):
    return json.loads(subprocess.check_output(['docker', 'exec', 'bgp', 'vtysh', '-c', cmd]))


start = time.time()
subprocess.check_call([iptables, '-I', 'INPUT', '1', '-s', peer, '-p', 'udp', '-m', 'multiport',
                       '--dports', '3784,4784', '-j', 'DROP'])
out = {'bfd_down': None, 'bgp_down': None}
while time.time() - start < timeout and None in out.values():
    now = time.time() - start
    if out['bfd_down'] is None and vtysh('show bfd peer {} json'.format(peer)).get('status') != 'up':
        out['bfd_down'] = now
    if out['bgp_down'] is None and \
            vtysh('show bgp neighbors {} json'.format(peer)).get(peer, {}).get('bgpState') != 'Established':
        out['bgp_down'] = now
    time.sleep(0.1)
print(json.dumps(out))
'''


class BgpBfdPeer(object):
    """One BGP neighbor of the DUT with BFD enabled, and its EOS neighbor device."""

    def __init__(self, ip, name, asn, local_addr, interface, host):
        self.ip = ip
        self.name = name
        self.asn = asn
        self.local_addr = local_addr
        self.interface = interface
        self.host = host
        self.version = ipaddress.ip_address(ip).version

    @property
    def is_portchannel(self):
        return self.interface.startswith('PortChannel')

    def __repr__(self):
        return '{} ({}, {})'.format(self.ip, self.name, self.interface)


class BgpBfd(object):
    """DUT and neighbor configuration and state for the module."""

    def __init__(self, duthost, dut_asn, peers, nbr_intfs):
        self.duthost = duthost
        self.dut_asn = dut_asn
        self.peers = peers
        # Neighbor interface that faces the DUT, per neighbor name
        self.nbr_intfs = nbr_intfs
        # Neighbors that had no explicit timers, so the test added them
        self.added_timers = set()

    # DUT side
    def vtysh(self, *cmds):
        return self.duthost.shell('sudo vtysh ' + ' '.join("-c '{}'".format(c) for c in cmds))['stdout']

    def vtysh_json(self, cmd):
        return json.loads(self.vtysh(cmd) or '{}')

    def configure(self, *cmds):
        self.vtysh('configure terminal', *cmds)

    def bfdd_running(self):
        return self.duthost.shell('docker exec bgp pgrep -x bfdd', module_ignore_errors=True)['rc'] == 0

    def start_bfdd(self):
        if not self.bfdd_running():
            self.duthost.shell('docker exec bgp /usr/lib/frr/bfdd -d -A 127.0.0.1')
        pytest_assert(wait_until(30, 1, 0, lambda: self.vtysh('show bfd peers brief') != ''),
                      'bfdd does not answer vtysh')

    def kill_bfdd(self):
        self.duthost.shell('docker exec bgp pkill -9 -x bfdd', module_ignore_errors=True)
        pytest_assert(wait_until(10, 1, 0, lambda: not self.bfdd_running()), 'bfdd is still running')

    def apply_profile(self, name=PROFILE, timers=TIMERS, extra=()):
        tx, rx, mult = timers
        self.configure('bfd', 'profile {}'.format(name), 'transmit-interval {}'.format(tx),
                       'receive-interval {}'.format(rx), 'detect-multiplier {}'.format(mult), *extra)

    def enable_peer(self, peer, strict=False):
        cmds = ['router bgp {}'.format(self.dut_asn), 'neighbor {} bfd profile {}'.format(peer.ip, PROFILE)]
        if strict:
            cmds.append('neighbor {} bfd strict'.format(peer.ip))
        self.configure(*cmds)

    def disable_peer(self, peer):
        self.configure('router bgp {}'.format(self.dut_asn), 'no neighbor {} bfd'.format(peer.ip))

    def ensure_timers(self, peers=None):
        """
        BGP is reset on BFD Down without waiting only when the neighbor has explicit timers (FRR before 10.7).
        The minigraph template renders them for most neighbors; add them only where they are missing.
        """
        running = self.vtysh('show running-config bgpd')
        for peer in peers or self.peers:
            if not re.search(r'^ neighbor {} timers \d+ \d+$'.format(re.escape(peer.ip)), running, re.M):
                self.configure('router bgp {}'.format(self.dut_asn), 'neighbor {} timers 3 10'.format(peer.ip))
                self.added_timers.add(peer.ip)

    def apply_dut_config(self):
        """Start bfdd and apply the BFD configuration. In default mode it is lost when bfdd or bgp restarts."""
        self.start_bfdd()
        # A manually started bfdd has no logging configuration of its own
        self.configure('log syslog informational')
        self.apply_profile()
        self.ensure_timers()
        for peer in self.peers:
            self.enable_peer(peer)

    def remove_dut_config(self):
        for peer in self.peers:
            self.configure('router bgp {}'.format(self.dut_asn), 'no neighbor {} bfd'.format(peer.ip))
            if peer.ip in self.added_timers:
                self.configure('router bgp {}'.format(self.dut_asn), 'no neighbor {} timers 3 10'.format(peer.ip))
        if self.bfdd_running():
            self.configure('bfd', 'no profile {}'.format(PROFILE))
            self.configure('bfd', 'no profile {}'.format(GROUP_PROFILE))

    def sessions(self):
        return {p['peer']: p for p in self.vtysh_json('show bfd peers json') or []}

    def counters(self):
        return {p['peer']: p for p in self.vtysh_json('show bfd peers counters json') or []}

    def session(self, peer):
        return self.sessions().get(peer.ip)

    def bgp(self, peer):
        return self.vtysh_json('show bgp neighbors {} json'.format(peer.ip)).get(peer.ip, {})

    def is_up(self, peer):
        session = self.session(peer)
        return bool(session) and session['status'] == 'up' and self.bgp(peer).get('bgpState') == 'Established'

    def all_up(self, peers=None):
        sessions = self.sessions()
        for peer in peers or self.peers:
            if sessions.get(peer.ip, {}).get('status') != 'up':
                return False
        return True

    def wait_all_up(self, timeout=60, peers=None):
        pytest_assert(wait_until(timeout, 2, 0, self.all_up, peers),
                      'BFD sessions are not Up: {}'.format({k: v['status'] for k, v in self.sessions().items()}))
        for peer in peers or self.peers:
            pytest_assert(wait_until(timeout, 2, 0, lambda p: self.bgp(p).get('bgpState') == 'Established', peer),
                          'BGP to {} is not Established'.format(peer))

    # Neighbor side
    def nbr_peers(self):
        names = []
        for peer in self.peers:
            if peer.name not in names:
                names.append(peer.name)
        return [(name, next(p.host for p in self.peers if p.name == name)) for name in names]

    def nbr_bfd_agent_on(self):
        for name, host in self.nbr_peers():
            host.enable_bfd()

    def nbr_set_timers(self, name, host, timers=TIMERS):
        host.set_bfd_timers(self.nbr_intfs[name], *timers)

    def nbr_enable(self):
        for name, host in self.nbr_peers():
            asn = next(p.asn for p in self.peers if p.name == name)
            host.set_bgp_neighbor_bfd(asn, [p.local_addr for p in self.peers if p.name == name])
            self.nbr_set_timers(name, host)

    def nbr_disable(self):
        for name, host in self.nbr_peers():
            asn = next(p.asn for p in self.peers if p.name == name)
            host.set_bgp_neighbor_bfd(asn, [p.local_addr for p in self.peers if p.name == name], enable=False)
            host.set_bfd_timers(self.nbr_intfs[name])
            host.restore_bfd()

    def nbr_session(self, peer):
        """The neighbor view of the session: {'status': ..., 'diagnostic': ...} as in FRR bfdd, or None."""
        return peer.host.get_bfd_session(peer.local_addr, peer.ip)


def _interface_of(config_facts, local_addr):
    addr = ipaddress.ip_address(local_addr)
    for table in ('PORTCHANNEL_INTERFACE', 'INTERFACE'):
        for intf, addrs in config_facts.get(table, {}).items():
            for prefix in addrs:
                if '/' in prefix and addr in ipaddress.ip_interface(prefix).network and \
                        ipaddress.ip_interface(prefix).ip == addr:
                    return intf
    return None


def _cacl_rule(duthost, action):
    for cmd in ('iptables', 'ip6tables'):
        rule = '-p udp -m multiport --dports {} -j ACCEPT'.format(CACL_PORTS)
        if action == 'add':
            duthost.shell('sudo {0} -C INPUT {1} || sudo {0} -I INPUT 2 {1}'.format(cmd, rule))
        else:
            duthost.shell('while sudo {0} -C INPUT {1} 2>/dev/null; do sudo {0} -D INPUT {1}; done'.format(cmd, rule))


def _cacl_rule_present(duthost):
    return all(duthost.shell('sudo {} -C INPUT -p udp -m multiport --dports {} -j ACCEPT'.format(cmd, CACL_PORTS),
                             module_ignore_errors=True)['rc'] == 0 for cmd in ('iptables', 'ip6tables'))


def _restart_caclmgrd(duthost):
    duthost.shell('sudo systemctl reset-failed caclmgrd; sudo systemctl restart caclmgrd')
    pytest_assert(wait_until(60, 2, 0, lambda: duthost.shell('systemctl is-active caclmgrd',
                                                             module_ignore_errors=True)['stdout'].strip() == 'active'),
                  'caclmgrd is not running')
    # caclmgrd renders the iptables rules a few seconds after it starts
    time.sleep(10)


@pytest.fixture(scope='module')
def bgp_bfd(duthosts, enum_rand_one_per_hwsku_frontend_hostname, nbrhosts, tbinfo, request):
    """
    Module setup (plan "Setup Configuration"): check the FRR mode, start bfdd, restart caclmgrd and add the BFD
    ACCEPT rule, enable the BFD agent on the EOS neighbors, and enable BFD on the selected BGP peers on both ends.
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    pytest_require(not duthost.is_multi_asic, 'Multi-ASIC is not covered by this module yet')

    metadata = duthost.shell("sonic-db-cli CONFIG_DB HGETALL 'DEVICE_METADATA|localhost'")['stdout']
    mode = duthost.shell("sonic-db-cli CONFIG_DB HGET 'DEVICE_METADATA|localhost' docker_routing_config_mode")[
        'stdout'].strip()
    frrcfgd = duthost.shell("sonic-db-cli CONFIG_DB HGET 'DEVICE_METADATA|localhost' frr_mgmt_framework_config")[
        'stdout'].strip()
    software_bfd = duthost.shell("sonic-db-cli CONFIG_DB HGET 'SYSTEM_DEFAULTS|software_bfd' status")[
        'stdout'].strip()
    logger.info('DEVICE_METADATA: {}'.format(metadata))
    pytest_require(mode in ('', 'separated') and frrcfgd != 'true',
                   'Only the default FRR mode is covered (docker_routing_config_mode {}, '
                   'frr_mgmt_framework_config {})'.format(mode or 'not set', frrcfgd or 'not set'))
    pytest_require(software_bfd != 'enabled', 'software_bfd is enabled, so bfdd is shared with BfdOrch sessions')
    pytest_require(duthost.shell('docker exec bgp pgrep -x bfdd', module_ignore_errors=True)['rc'] != 0,
                   'bfdd is already running, started by another component')

    config_facts = duthost.config_facts(host=duthost.hostname, source='running')['ansible_facts']
    dut_asn = config_facts['DEVICE_METADATA']['localhost']['bgp_asn']
    neighbor_type = request.config.getoption('--neighbor_type')
    pytest_require(neighbor_type in ('eos', 'ceos'),
                   'Only EOS neighbors are covered yet, neighbor type is {}'.format(neighbor_type))

    # Group the BGP neighbors by remote ASN. Neighbors with the same ASN advertise the same prefixes, so a pair of
    # them gives the ECMP routes that TC-2.3 needs.
    candidates = {}
    for ip, nbr in config_facts.get('BGP_NEIGHBOR', {}).items():
        name = nbr.get('name')
        intf = _interface_of(config_facts, nbr.get('local_addr', ''))
        if name not in nbrhosts or not intf:
            continue
        candidates.setdefault(nbr['asn'], {}).setdefault(name, []).append(
            BgpBfdPeer(ip, name, nbr['asn'], nbr['local_addr'], intf, nbrhosts[name]['host']))
    groups = [g for g in candidates.values() if len(g) >= 2]
    pytest_require(groups, 'No two BGP neighbors with the same ASN')
    group = max(groups, key=len)
    names = sorted(group)[:2]
    # Add a routed port neighbor for TC-2.1 if the two selected ones are PortChannels
    routed = [n for g in candidates.values() for n in sorted(g)
              if n not in names and not g[n][0].is_portchannel]
    if routed and all(group[n][0].is_portchannel for n in names):
        names.append(routed[0])
    peers = [p for g in candidates.values() for n, ps in g.items() if n in names for p in ps]
    logger.info('BFD peers under test: {}'.format(peers))

    nbr_intfs = {}
    for name in names:
        peer_ip = next(p.ip for p in peers if p.name == name and p.version == 4)
        # On a converged cEOS host, this is the logical name of the neighbor (intf_map)
        nbr_intfs[name] = nbrhosts[name]['host'].get_interface_by_ip(peer_ip)
        pytest_assert(nbr_intfs[name], '{}: no interface with {}'.format(name, peer_ip))

    bfd = BgpBfd(duthost, dut_asn, peers, nbr_intfs)
    bgp_config_before = sorted(bfd.vtysh('show running-config bgpd').splitlines())
    try:
        _restart_caclmgrd(duthost)
        _cacl_rule(duthost, 'add')
        bfd.nbr_bfd_agent_on()
        bfd.apply_dut_config()
        bfd.nbr_enable()
        bfd.wait_all_up(timeout=90)
        yield bfd
    finally:
        bfd.remove_dut_config()
        bfd.nbr_disable()
        if bfd.bfdd_running():
            bfd.kill_bfdd()
        _cacl_rule(duthost, 'remove')
        established = wait_until(120, 5, 0, duthost.check_bgp_session_state,
                                 list(config_facts.get('BGP_NEIGHBOR', {}).keys()))
        if not established:
            logger.error('Not all BGP sessions are Established after teardown, running config reload')
            config_reload(duthost, safe_reload=True, check_intf_up_ports=True, wait_for_bgp=True)
    # Runs only after a normal teardown, so that it does not replace an error raised during setup
    bgp_config_after = sorted(bfd.vtysh('show running-config bgpd').splitlines())
    changed = sorted(set(bgp_config_before) ^ set(bgp_config_after))
    pytest_assert(not changed, 'The BGP configuration changed during the test: {}'.format(changed))


@pytest.fixture
def bfd_cacl_allow(bgp_bfd):
    """Every test case starts with the BFD ACCEPT rule and all sessions Up, so that it can run alone."""
    if not _cacl_rule_present(bgp_bfd.duthost):
        _cacl_rule(bgp_bfd.duthost, 'add')
    if not bgp_bfd.bfdd_running() or set(p.ip for p in bgp_bfd.peers) - set(bgp_bfd.sessions()):
        bgp_bfd.apply_dut_config()
    bgp_bfd.wait_all_up()
    yield bgp_bfd


@pytest.fixture
def ignore_bfd_down_logs(duthosts, enum_rand_one_per_hwsku_frontend_hostname, loganalyzer):
    """Messages expected from intentional BFD and BGP failures."""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    if loganalyzer:
        loganalyzer[duthost.hostname].ignore_regex.extend([
            r'.*bgpd.*%NOTIFICATION.*Cease/BFD Down.*',
        ])


def _peers(bfd, peer_type=None):
    peers = bfd.peers
    if peer_type == 'portchannel':
        peers = [p for p in peers if p.is_portchannel]
    elif peer_type == 'routed_port':
        peers = [p for p in peers if not p.is_portchannel]
    return peers


def _ecmp_state(duthost, version, peers):
    """Next hops of the default route in APPL_DB, and the next-hop group member count of its ASIC route."""
    prefix = '0.0.0.0/0' if version == 4 else '::/0'
    appl = duthost.shell("sonic-db-cli APPL_DB HGET 'ROUTE_TABLE:{}' nexthop".format(prefix))['stdout'].strip()
    script = (
        "import json\n"
        "from swsscommon.swsscommon import SonicV2Connector\n"
        "db = SonicV2Connector(use_unix_socket_path=True)\n"
        "db.connect('ASIC_DB')\n"
        "nh = ''\n"
        "for k in db.keys('ASIC_DB', 'ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:*') or []:\n"
        "    if json.loads(k.split(':', 2)[2]).get('dest') == '{}':\n"
        "        nh = db.get('ASIC_DB', k, 'SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID') or ''\n"
        "members = 0\n"
        "for k in db.keys('ASIC_DB', 'ASIC_STATE:SAI_OBJECT_TYPE_NEXT_HOP_GROUP_MEMBER:*') or []:\n"
        "    if db.get('ASIC_DB', k, 'SAI_NEXT_HOP_GROUP_MEMBER_ATTR_NEXT_HOP_GROUP_ID') == nh:\n"
        "        members += 1\n"
        "print(json.dumps({{'nh': nh, 'members': members}}))\n"
    ).format(prefix)
    duthost.copy(content=script, dest='/tmp/bfd_bgp_ecmp.py')
    asic = json.loads(duthost.shell('sudo python3 /tmp/bfd_bgp_ecmp.py')['stdout'])
    nexthops = set(appl.split(',')) if appl else set()
    return {'nexthops': nexthops, 'members': asic['members'], 'nh': asic['nh'],
            'peers_in_route': set(p.ip for p in peers if p.ip in nexthops)}


@pytest.mark.parametrize('peer_type', ['portchannel', 'routed_port'])
def test_session_establishment(bfd_cacl_allow, peer_type):
    """TC-2.1: Session fields for single-hop sessions created by BGP, for IPv4 and IPv6."""
    bfd = bfd_cacl_allow
    peers = _peers(bfd, peer_type)
    if not peers:
        pytest.skip('No {} BGP neighbor on this topology'.format(peer_type))
    before = bfd.counters()
    time.sleep(5)
    after = bfd.counters()
    sessions = bfd.sessions()
    for peer in peers:
        session = sessions[peer.ip]
        for field, expected in (('multihop', False), ('status', 'up'), ('diagnostic', 'ok'), ('type', 'dynamic'),
                                ('interface', peer.interface), ('local', peer.local_addr)):
            pytest_assert(session.get(field) == expected,
                          '{}: {} is {}, expected {}'.format(peer, field, session.get(field), expected))
        pytest_assert(session.get('remote-id'), '{}: remote-id is 0'.format(peer))
        info = bfd.bgp(peer).get('peerBfdInfo', {})
        pytest_assert(info.get('type') == 'single hop' and info.get('status') == 'Up',
                      '{}: peerBfdInfo is {}'.format(peer, info))
        for counter in ('control-packet-input', 'control-packet-output'):
            pytest_assert(after[peer.ip][counter] > before[peer.ip][counter],
                          '{}: {} does not increase'.format(peer, counter))


def test_session_follows_bgp_config(bfd_cacl_allow, ignore_bfd_down_logs):
    """TC-2.2: The BFD session is removed and recreated with the BGP neighbor BFD configuration."""
    bfd = bfd_cacl_allow
    duthost = bfd.duthost
    for peer in [p for p in bfd.peers if p.name == bfd.peers[0].name]:
        bfd.disable_peer(peer)
        try:
            pytest_assert(wait_until(10, 1, 0, lambda: peer.ip not in bfd.sessions()),
                          '{}: the DUT still has a BFD session'.format(peer))
            pytest_assert(wait_until(10, 1, 0, lambda: (bfd.nbr_session(peer) or {}).get('status') == 'down'),
                          '{}: the neighbor session is not Down'.format(peer))
            # The DUT sends a final Down packet, so the neighbor reports "neighbor signaled session down"
            nbr_session = bfd.nbr_session(peer) or {}
            pytest_assert(nbr_session.get('status') == 'down' and
                          nbr_session.get('diagnostic') == 'neighbor signaled session down',
                          '{}: neighbor session after the DUT removed BFD: {}'.format(peer, nbr_session))
            pytest_assert(wait_until(60, 2, 0, lambda: bfd.bgp(peer).get('bgpState') == 'Established'),
                          '{}: BGP is not Established after BFD is removed'.format(peer))
        finally:
            bfd.enable_peer(peer)
        bfd.wait_all_up(peers=[peer])
        pytest_assert((bfd.nbr_session(peer) or {}).get('status') == 'up',
                      '{}: the neighbor session is not Up'.format(peer))

    # Remove the BGP neighbor (bgpcfgd removes it from FRR), then restore it with BFD enabled
    peer = bfd.peers[0]
    key = 'BGP_NEIGHBOR|{}'.format(peer.ip)
    fields = json.loads(duthost.shell(
        "sonic-db-cli CONFIG_DB HGETALL '{}' | python3 -c "
        "\"import ast,json,sys; print(json.dumps(ast.literal_eval(sys.stdin.read())))\"".format(key))['stdout'])
    try:
        duthost.shell("sonic-db-cli CONFIG_DB DEL '{}'".format(key))
        pytest_assert(wait_until(30, 2, 0, lambda: not bfd.bgp(peer)),
                      '{}: the BGP neighbor is not removed'.format(peer))
        pytest_assert(wait_until(10, 1, 0, lambda: peer.ip not in bfd.sessions()),
                      '{}: a BFD session remains for the removed neighbor'.format(peer))
    finally:
        # Only restore the entry here, so that a failure above is not hidden by a check of the restore
        args = ' '.join("'{}' '{}'".format(k, v) for k, v in fields.items())
        duthost.shell("sonic-db-cli CONFIG_DB HSET '{}' {}".format(key, args))
    pytest_assert(wait_until(30, 2, 0, lambda: bool(bfd.bgp(peer))),
                  '{}: the BGP neighbor is not restored'.format(peer))
    bfd.ensure_timers([peer])
    bfd.enable_peer(peer)
    bfd.wait_all_up(timeout=90, peers=[peer])


@pytest.mark.parametrize('version', [4, 6])
def test_fast_failure_detection(bfd_cacl_allow, ignore_bfd_down_logs, version):
    """TC-2.3: F1 makes BFD and then BGP go down within DetectTime, and the ECMP path is removed."""
    bfd = bfd_cacl_allow
    duthost = bfd.duthost
    peers = [p for p in bfd.peers if p.version == version]
    pytest_require(len(peers) >= 2, 'Need two IPv{} BFD peers'.format(version))
    before = _ecmp_state(duthost, version, peers)
    logger.info('ECMP before: {}'.format(before))
    candidates = [p for p in peers if p.ip in before['peers_in_route']]
    pytest_require(len(candidates) >= 2 and before['members'] >= 2,
                   'The default route is not ECMP over two BFD peers: {}'.format(before))
    peer = candidates[0]
    session = bfd.session(peer)
    detect = session['remote-detect-multiplier'] * max(session['receive-interval'],
                                                       session['remote-transmit-interval']) / 1000.0
    slack = POLL_SLACK + (KVM_SLACK if duthost.facts.get('asic_type') == 'vs' else 0)
    bfd.configure('router bgp {}'.format(bfd.dut_asn), 'neighbor {} bfd strict'.format(peer.ip))
    duthost.copy(content=DROP_SCRIPT, dest=DROP_SCRIPT_PATH)
    iptables = 'ip6tables' if version == 6 else 'iptables'
    try:
        result = json.loads(duthost.shell('sudo python3 {} {} {} {}'.format(
            DROP_SCRIPT_PATH, peer.ip, version, detect + 10))['stdout'])
        logger.info('{}: DetectTime {} s, {}'.format(peer, detect, result))
        pytest_assert(result['bfd_down'] is not None and result['bfd_down'] <= detect + 0.5 + slack,
                      '{}: BFD Down after {} s, DetectTime {} s'.format(peer, result['bfd_down'], detect))
        pytest_assert(result['bgp_down'] is not None and result['bgp_down'] <= detect + 2 + slack,
                      '{}: BGP down after {} s, DetectTime {} s'.format(peer, result['bgp_down'], detect))
        session = bfd.session(peer)
        pytest_assert(session['status'] == 'down' and session['diagnostic'] == 'control detection time expired',
                      '{}: session {}'.format(peer, session))
        bgp = bfd.bgp(peer)
        # FRR 10.5 and later (202605, master) show the Cease that the DUT sends only as lastResetDueTo
        pytest_assert(bgp.get('lastNotificationReason') == 'Cease/BFD Down' or
                      bgp.get('lastResetDueTo') == 'BFD down initiated',
                      '{}: lastResetDueTo is {}, lastNotificationReason is {}'.format(
                          peer, bgp.get('lastResetDueTo'), bgp.get('lastNotificationReason')))
        time.sleep(5)
        pytest_assert(bfd.bgp(peer).get('bgpState') != 'Established',
                      '{}: BGP re-established while BFD is down (bfd strict)'.format(peer))
        pytest_assert(wait_until(10, 1, 0, lambda: peer.ip not in _ecmp_state(duthost, version, peers)['nexthops']),
                      '{}: the next hop is still in APPL_DB ROUTE_TABLE'.format(peer))
        during = _ecmp_state(duthost, version, peers)
        expected_members = before['members'] - 1
        pytest_assert(during['members'] == expected_members or (expected_members == 1 and during['members'] == 0),
                      'ASIC next-hop group members {} -> {}'.format(before['members'], during['members']))
    finally:
        duthost.shell('sudo {} -D INPUT -s {} -p udp -m multiport --dports {} -j DROP'.format(
            iptables, peer.ip, CACL_PORTS), module_ignore_errors=True)
        bfd.configure('router bgp {}'.format(bfd.dut_asn), 'no neighbor {} bfd strict'.format(peer.ip))
    bfd.wait_all_up(timeout=90)
    pytest_assert(wait_until(30, 2, 0, lambda: _ecmp_state(duthost, version, peers)['nexthops'] ==
                             before['nexthops']),
                  'APPL_DB next hops are not restored')
    pytest_assert(wait_until(30, 2, 0, lambda: _ecmp_state(duthost, version, peers)['members'] == before['members']),
                  'ASIC next-hop group members are not restored')


NBR_TIMERS = (1500, 1500, 4)


@contextlib.contextmanager
def _changed_timers(bfd, timers):
    """
    Change the DUT profile timers at runtime, and set different timers on the neighbor. Yields the sessions of one
    neighbor after the poll sequence. Restores the timers, and checks that no session went down.
    """
    name, host = bfd.nbr_peers()[0]
    peers = [p for p in bfd.peers if p.name == name]
    down_before = {ip: c['session-down'] for ip, c in bfd.counters().items()}
    try:
        bfd.nbr_set_timers(name, host, NBR_TIMERS)
        bfd.apply_profile(timers=timers)

        def negotiated():
            sessions = bfd.sessions()
            return all(sessions[p.ip]['status'] == 'up' and
                       (sessions[p.ip]['transmit-interval'], sessions[p.ip]['receive-interval'],
                        sessions[p.ip]['detect-multiplier']) == timers and
                       (sessions[p.ip]['remote-transmit-interval'], sessions[p.ip]['remote-receive-interval'],
                        sessions[p.ip]['remote-detect-multiplier']) == NBR_TIMERS for p in peers)
        pytest_assert(wait_until(30, 2, 0, negotiated),
                      'Timers are not negotiated: {}'.format({p.ip: bfd.sessions()[p.ip] for p in peers}))
        yield peers
    finally:
        bfd.apply_profile()
        bfd.nbr_set_timers(name, host)
    bfd.wait_all_up()
    down_after = {ip: c['session-down'] for ip, c in bfd.counters().items()}
    pytest_assert(all(down_after[ip] == down for ip, down in down_before.items() if ip in down_after),
                  'session-down changed: {} -> {}'.format(down_before, down_after))


@pytest.mark.parametrize('timers', [(1000, 1000, 3), (2000, 2000, 5)], ids=['1000x3', '2000x5'])
def test_timer_change(bfd_cacl_allow, timers):
    """TC-2.7: Timers change at runtime through the profile, and the neighbor uses different values."""
    bfd = bfd_cacl_allow
    with _changed_timers(bfd, timers) as peers:
        for peer in peers:
            session = bfd.sessions()[peer.ip]
            detect = session['remote-detect-multiplier'] * max(session['receive-interval'],
                                                               session['remote-transmit-interval'])
            # FRR 10.7.0 and later report the DetectTime
            if 'detection-timeout' in session:
                pytest_assert(session['detection-timeout'] == detect,
                              '{}: detection-timeout {}, expected {}'.format(
                                  peer, session['detection-timeout'], detect))


@pytest.mark.parametrize('timers', [(1000, 1000, 3), (2000, 2000, 5)], ids=['1000x3', '2000x5'])
def test_timer_change_packet_rate(bfd_cacl_allow, timers):
    """
    TC-2.7: After the timer change, the DUT sends at the larger of its transmit-interval and the remote
    receive-interval (RFC 5880 6.8.7).
    """
    bfd = bfd_cacl_allow
    with _changed_timers(bfd, timers) as peers:
        start = bfd.counters()
        time.sleep(30)
        end = bfd.counters()
        interval = max(timers[0], NBR_TIMERS[1]) / 1000.0
        for peer in peers:
            sent = end[peer.ip]['control-packet-output'] - start[peer.ip]['control-packet-output']
            # RFC 5880 6.8.7: each interval is reduced by 0 to 25 percent
            pytest_assert(30 / interval - 1 <= sent <= 30 / (interval * 0.75) + 1,
                          '{}: {} packets in 30 s, expected an interval of {} s'.format(peer, sent, interval))


def test_profile_on_peer_group(bfd_cacl_allow):
    """TC-2.8: A BFD profile on the peer group applies to the member sessions, and a profile change too."""
    bfd = bfd_cacl_allow
    peers = bfd.peers
    groups = {}
    for peer in peers:
        group = bfd.bgp(peer).get('peerGroup')
        if group:
            groups.setdefault(group, []).append(peer)
    pytest_require(groups, 'The BGP neighbors under test are not in a peer group')
    group_timers = (1200, 1200, 3)
    down_before = {ip: c['session-down'] for ip, c in bfd.counters().items()}
    try:
        bfd.apply_profile(name=GROUP_PROFILE, timers=group_timers, extra=['log-session-changes'])
        for peer in peers:
            bfd.disable_peer(peer)
        for group in groups:
            bfd.configure('router bgp {}'.format(bfd.dut_asn), 'neighbor {} bfd profile {}'.format(
                group, GROUP_PROFILE))

        def member_timers(expected):
            sessions = bfd.sessions()
            return all(sessions.get(p.ip, {}).get('status') == 'up' and
                       sessions[p.ip]['transmit-interval'] == expected[0] and
                       sessions[p.ip]['receive-interval'] == expected[1] and
                       sessions[p.ip]['log-session-changes'] for p in peers)
        pytest_assert(wait_until(60, 2, 0, member_timers, group_timers),
                      'Member sessions do not use the peer group profile: {}'.format(bfd.sessions()))
        down_group = {ip: c['session-down'] for ip, c in bfd.counters().items()}
        new_timers = (1500, 1200, 3)
        bfd.apply_profile(name=GROUP_PROFILE, timers=new_timers, extra=['log-session-changes'])
        pytest_assert(wait_until(30, 2, 0, member_timers, new_timers),
                      'Member sessions do not use the changed profile: {}'.format(bfd.sessions()))
        down_changed = {ip: c['session-down'] for ip, c in bfd.counters().items()}
        pytest_assert(all(down_changed.get(p.ip) == down_group.get(p.ip) for p in peers),
                      'session-down changed after the profile change: {} -> {}'.format(down_group, down_changed))
    finally:
        for group in groups:
            bfd.configure('router bgp {}'.format(bfd.dut_asn), 'no neighbor {} bfd'.format(group))
        for peer in peers:
            bfd.enable_peer(peer)
        bfd.configure('bfd', 'no profile {}'.format(GROUP_PROFILE))
    bfd.wait_all_up()
    logger.info('session-down before the test: {}'.format(down_before))


def test_cacl_without_rule(bfd_cacl_allow):
    """
    TC-3.1 step 3 (target behavior): without the BFD ACCEPT rule, the sessions come Up, because caclmgrd allows
    BFD when bfdd runs. In the default FRR mode the DUT addresses that match an ip2me DROP rule drop BFD
    (https://github.com/sonic-net/sonic-host-services/issues/571).
    """
    bfd = bfd_cacl_allow
    duthost = bfd.duthost
    pytest_assert(not duthost.shell("sonic-db-cli STATE_DB KEYS 'BFD_SESSION_TABLE|*'")['stdout'].strip(),
                  'A HW BFD session exists, so caclmgrd allows BFD for its lifetime')
    try:
        _cacl_rule(duthost, 'remove')
        _restart_caclmgrd(duthost)
        rules = duthost.shell('sudo iptables -S INPUT; sudo ip6tables -S INPUT')['stdout']
        logger.info('iptables without the test rule:\n{}'.format(rules))
        time.sleep(15)
        before = bfd.counters()
        time.sleep(5)
        after = bfd.counters()
        sessions = bfd.sessions()
        down = [p for p in bfd.peers if sessions[p.ip]['status'] != 'up' or
                after[p.ip]['control-packet-input'] <= before[p.ip]['control-packet-input']]
        pytest_assert(not down, 'Sessions are not Up without the BFD ACCEPT rule: {}'.format(down))
    finally:
        _cacl_rule(duthost, 'add')
    bfd.wait_all_up(timeout=90)


def test_cacl_with_rule(bfd_cacl_allow):
    """TC-3.1 step 4: with the BFD ACCEPT rule before the ip2me DROP rules, all sessions are Up and receive BFD."""
    bfd = bfd_cacl_allow
    duthost = bfd.duthost
    for cmd in ('iptables', 'ip6tables'):
        rules = duthost.shell('sudo {} -S INPUT'.format(cmd))['stdout_lines']
        accept = [i for i, r in enumerate(rules) if '--dports {}'.format(CACL_PORTS) in r and 'ACCEPT' in r]
        drop = [i for i, r in enumerate(rules) if r.startswith('-A INPUT -d ') and r.endswith('-j DROP')]
        pytest_assert(accept, '{}: no BFD ACCEPT rule'.format(cmd))
        pytest_assert(not drop or accept[0] < drop[0], '{}: the BFD rule is after an ip2me DROP rule'.format(cmd))
    before = bfd.counters()
    time.sleep(5)
    after = bfd.counters()
    for peer in bfd.peers:
        pytest_assert(after[peer.ip]['control-packet-input'] > before[peer.ip]['control-packet-input'],
                      '{}: control-packet-input does not increase'.format(peer))


def test_cacl_rule_kept_after_caclmgrd_restart(bfd_cacl_allow, ignore_bfd_down_logs):
    """
    TC-3.2 step 1 (target behavior): a caclmgrd restart keeps BFD allowed
    (https://github.com/sonic-net/sonic-host-services/issues/571).
    """
    bfd = bfd_cacl_allow
    try:
        _restart_caclmgrd(bfd.duthost)
        time.sleep(10)
        pytest_assert(bfd.all_up(), 'Sessions went down after a caclmgrd restart: {}'.format(
            {k: v['status'] for k, v in bfd.sessions().items()}))
    finally:
        _cacl_rule(bfd.duthost, 'add')
    bfd.wait_all_up(timeout=90)


def test_sessions_recover_after_cacl_rerender(bfd_cacl_allow, ignore_bfd_down_logs):
    """TC-3.2 steps 2 and 3: after caclmgrd re-renders the rules, the sessions recover when the rule is re-added."""
    bfd = bfd_cacl_allow
    duthost = bfd.duthost
    _restart_caclmgrd(duthost)
    _cacl_rule(duthost, 'add')
    bfd.wait_all_up(timeout=30)

    table = 'BFD_BGP_TEST_CP'
    key = 'ACL_TABLE|{}'.format(table)
    try:
        # 'config acl add table' has no option for the services of a CTRLPLANE table
        duthost.shell("sonic-db-cli CONFIG_DB HSET '{}' type CTRLPLANE policy_desc {} stage ingress "
                      "'services@' SNMP".format(key, table))
        time.sleep(10)
        duthost.shell("sonic-db-cli CONFIG_DB DEL '{}'".format(key))
        time.sleep(10)
    finally:
        duthost.shell("sonic-db-cli CONFIG_DB DEL '{}'".format(key), module_ignore_errors=True)
        _cacl_rule(duthost, 'add')
    bfd.wait_all_up(timeout=30)


def test_bfdd_process_failure(bfd_cacl_allow, ignore_bfd_down_logs):
    """TC-1.1: While bfdd is down, BGP re-establishes, also with bfd strict. bfdd restores the sessions."""
    bfd = bfd_cacl_allow
    duthost = bfd.duthost
    peer = bfd.peers[0]
    cores_before = duthost.shell('ls /var/core/ 2>/dev/null | grep -c bfdd || true')['stdout'].strip()
    bfd.configure('router bgp {}'.format(bfd.dut_asn), 'neighbor {} bfd strict'.format(peer.ip))
    try:
        bfd.kill_bfdd()
        pytest_assert(wait_until(30, 2, 0, lambda: (bfd.nbr_session(peer) or {}).get('status') == 'down'),
                      '{}: the neighbor does not detect BFD Down'.format(peer))
        pytest_assert(wait_until(90, 2, 0, lambda: all(bfd.bgp(p).get('bgpState') == 'Established'
                                                       for p in bfd.peers)),
                      'BGP does not re-establish while bfdd is down')
    finally:
        bfd.apply_dut_config()
        bfd.configure('router bgp {}'.format(bfd.dut_asn), 'no neighbor {} bfd strict'.format(peer.ip))
    bfd.wait_all_up(timeout=90)
    cores_after = duthost.shell('ls /var/core/ 2>/dev/null | grep -c bfdd || true')['stdout'].strip()
    pytest_assert(cores_after == cores_before, 'A bfdd core file was produced')


def test_bfdd_restart(bfd_cacl_allow, ignore_bfd_down_logs):
    """TC-6.1: After a bfdd restart, all sessions are Up within 30 s, and no stale or missing session remains."""
    bfd = bfd_cacl_allow
    bfd.kill_bfdd()
    bfd.apply_dut_config()
    bfd.wait_all_up(timeout=30)
    sessions = bfd.sessions()
    pytest_assert(set(sessions) == set(p.ip for p in bfd.peers), 'Stale or missing sessions: {}'.format(
        sorted(sessions)))


def test_bfdd_restart_bgp_reset(bfd_cacl_allow, ignore_bfd_down_logs):
    """TC-6.1: A bfdd restart resets BGP at most once per neighbor."""
    bfd = bfd_cacl_allow
    dropped_before = {p.ip: bfd.bgp(p).get('connectionsDropped', 0) for p in bfd.peers}
    bfd.kill_bfdd()
    bfd.apply_dut_config()
    # The 30 s limit is checked by test_bfdd_restart
    bfd.wait_all_up(timeout=90)
    reset_more = []
    for peer in bfd.peers:
        bgp = bfd.bgp(peer)
        dropped = bgp.get('connectionsDropped', 0) - dropped_before[peer.ip]
        if dropped > 1:
            reset_more.append('{}: {} resets, last reset due to {}'.format(peer, dropped, bgp.get('lastResetDueTo')))
    pytest_assert(not reset_more, 'BGP was reset more than once: {}'.format(reset_more))


@pytest.mark.disable_loganalyzer
def test_bgp_container_restart(bfd_cacl_allow):
    """TC-6.2: After a bgp container restart, the fixture restores bfdd and the configuration in default mode."""
    bfd = bfd_cacl_allow
    duthost = bfd.duthost
    duthost.shell('sudo systemctl restart bgp')
    pytest_assert(wait_until(120, 5, 10, lambda: duthost.shell('docker exec bgp pgrep -x bgpd',
                                                               module_ignore_errors=True)['rc'] == 0),
                  'bgpd is not running after the restart')
    pytest_assert(not bfd.bfdd_running(), 'bfdd is running after the restart in default mode')
    pytest_assert(wait_until(30, 2, 0, lambda: 'neighbor' in bfd.vtysh('show running-config bgpd')),
                  'The BGP configuration is not restored')
    bfd.apply_dut_config()
    bfd.wait_all_up(timeout=180)


def _first_peer(bfd, version):
    peers = [p for p in bfd.peers if p.version == version]
    pytest_require(peers, 'No IPv{} BFD peer'.format(version))
    return peers[0]


def _ports_of(duthost, intf):
    """The DUT ports of a PortChannel or a routed port."""
    if not intf.startswith('PortChannel'):
        return [intf]
    config_facts = duthost.config_facts(host=duthost.hostname, source='running')['ansible_facts']
    return sorted(config_facts.get('PORTCHANNEL_MEMBER', {}).get(intf, {}))


def _ptf_port_of_peer(tbinfo, peer):
    """The PTF port on the link to a neighbor VM, from the topology file (the DUT port numbering does not matter)."""
    vlans = tbinfo['topo']['properties']['topology'].get('VMs', {}).get(peer.name, {}).get('vlans', [])
    return int(vlans[0]) if vlans else None


def _link_down_target(bfd, portchannel=False):
    """
    An interface with a BFD peer that is a next hop of the default route. Returns the interface, all BFD peers on it
    (IPv4 and IPv6), and the default route state for each address family.
    """
    before = {version: _ecmp_state(bfd.duthost, version, bfd.peers) for version in (4, 6)}
    logger.info('Default route before: {}'.format(before))
    routed = [p for p in bfd.peers if p.ip in before[p.version]['peers_in_route'] and
              (p.is_portchannel or not portchannel)]
    pytest_require(routed, 'No {}BFD peer is a next hop of the default route'.format(
        'PortChannel ' if portchannel else ''))
    intf = routed[0].interface
    return intf, [p for p in bfd.peers if p.interface == intf], before


def _check_down_and_withdrawn(bfd, peers, before):
    """BFD expires on the DUT, BGP goes down, and the peers are removed from the default route in APPL_DB."""
    pytest_assert(wait_until(30, 1, 0, lambda: all((bfd.session(p) or {}).get('status') == 'down' for p in peers)),
                  'BFD is not Down: {}'.format({p.ip: (bfd.session(p) or {}).get('status') for p in peers}))
    for peer in peers:
        session = bfd.session(peer)
        # bfdd disables a session only when its interface is deleted, so on link down the detection timer expires
        pytest_assert(session['diagnostic'] == 'control detection time expired',
                      '{}: diagnostic is {}'.format(peer, session['diagnostic']))
        pytest_assert(wait_until(30, 2, 0, lambda p: bfd.bgp(p).get('bgpState') != 'Established', peer),
                      '{}: BGP is still Established'.format(peer))
    for version in (4, 6):
        in_route = set(p.ip for p in peers if p.ip in before[version]['peers_in_route'])
        if in_route:
            pytest_assert(wait_until(30, 2, 0, lambda v, ips: not ips & _ecmp_state(bfd.duthost, v, peers)['nexthops'],
                                     version, in_route),
                          '{} are still next hops of the IPv{} default route'.format(sorted(in_route), version))


def _check_recovered(bfd, before):
    bfd.wait_all_up(timeout=180)
    for version in (4, 6):
        pytest_assert(wait_until(60, 2, 0, lambda v: _ecmp_state(bfd.duthost, v, bfd.peers)['nexthops'] ==
                                 before[v]['nexthops'], version),
                      'The IPv{} default route next hops are not restored'.format(version))


def test_link_down_detection(bfd_cacl_allow, ignore_bfd_down_logs, request):
    """TC-2.4: F3 on the fanout ports that face the DUT. BFD and BGP go down, the routes are withdrawn, and recover."""
    try:
        fanouthosts = request.getfixturevalue('fanouthosts')
    except RunAnsibleModuleFail as e:
        pytest.skip('No lab connection graph for the fanout: {}'.format(str(e).splitlines()[0][:120]))
    bfd = bfd_cacl_allow
    duthost = bfd.duthost
    intf, peers, before = _link_down_target(bfd)
    fanout_ports = []
    for port in _ports_of(duthost, intf):
        fanout, fanout_port = fanout_switch_port_lookup(fanouthosts, duthost.hostname, port)
        pytest_require(fanout and fanout_port, 'No fanout switch port faces {} ({})'.format(port, intf))
        fanout_ports.append((fanout, fanout_port))
    logger.info('Shut down the fanout ports of {}: {}'.format(intf, [p for _, p in fanout_ports]))
    try:
        for fanout, fanout_port in fanout_ports:
            fanout.shutdown(fanout_port)
        _check_down_and_withdrawn(bfd, peers, before)
    finally:
        for fanout, fanout_port in fanout_ports:
            fanout.no_shutdown(fanout_port)
    _check_recovered(bfd, before)


def test_last_lag_member_down(bfd_cacl_allow, ignore_bfd_down_logs):
    """TC-5.2: Shut down all members of a PortChannel. BFD and BGP go down, the routes are withdrawn, and recover."""
    bfd = bfd_cacl_allow
    duthost = bfd.duthost
    intf, peers, before = _link_down_target(bfd, portchannel=True)
    members = _ports_of(duthost, intf)
    pytest_require(members, '{} has no members'.format(intf))
    logger.info('Shut down the members of {}: {}'.format(intf, members))
    try:
        duthost.shutdown_multiple(members)
        _check_down_and_withdrawn(bfd, peers, before)
    finally:
        duthost.no_shutdown_multiple(members)
    _check_recovered(bfd, before)


@pytest.mark.parametrize('version', [4, 6])
@pytest.mark.parametrize('variant', ['interface', 'local-address'])
def test_static_peer(bfd_cacl_allow, ignore_bfd_down_logs, variant, version):
    """
    TC-8.1: A static single-hop peer comes Up as configured, and is deleted with its configuration. The BGP
    registration of the peer is removed first, so that the session is only static. The EOS neighbor keeps the
    session of its BGP neighbor BFD configuration.
    """
    bfd = bfd_cacl_allow
    peer = _first_peer(bfd, version)
    if variant == 'interface':
        peer_cmd = 'peer {} interface {}'.format(peer.ip, peer.interface)
        # Without local-address, bfdd uses the first address of the interface (bfd_session_get_key)
        expected = {'interface': peer.interface, 'local': peer.local_addr}
    else:
        peer_cmd = 'peer {} local-address {}'.format(peer.ip, peer.local_addr)
        expected = {'interface': None, 'local': peer.local_addr}
    expected.update({'status': 'up', 'type': 'configured', 'multihop': False})
    configured = False
    bfd.disable_peer(peer)
    try:
        pytest_assert(wait_until(10, 1, 0, lambda: peer.ip not in bfd.sessions()),
                      '{}: the session of BGP is not removed'.format(peer))
        bfd.configure('bfd', peer_cmd, 'profile {}'.format(PROFILE))
        configured = True
        pytest_assert(wait_until(60, 2, 0, lambda: (bfd.session(peer) or {}).get('status') == 'up'),
                      '{}: the static session is not Up: {}'.format(peer, bfd.session(peer)))
        session = bfd.session(peer)
        for field, value in expected.items():
            pytest_assert(session.get(field) == value,
                          '{}: {} is {}, expected {}'.format(peer, field, session.get(field), value))
        bfd.configure('bfd', 'no ' + peer_cmd)
        configured = False
        pytest_assert(wait_until(10, 1, 0, lambda: peer.ip not in bfd.sessions()),
                      '{}: the static session is not deleted'.format(peer))
    finally:
        if configured:
            bfd.configure('bfd', 'no ' + peer_cmd)
        bfd.enable_peer(peer)
    bfd.wait_all_up(timeout=90, peers=[peer])


BFD_PORT = 3784
BFD_STATE_UP = 3
# One invalid field per packet, in the order of the checks in bfd_recv_cb() (RFC 5880 section 6.8.6)
INVALID_CONTROL_PACKETS = [
    ('ttl-254', {'ttl': 254}),
    ('version-0', {'version': 0}),
    ('detect-mult-0', {'mult': 0}),
    ('length-20', {'length': 20}),
    ('m-bit', {'flags': 0x01}),
    ('my-discr-0', {'my_discr': 0}),
]


def _bfd_control_packet(router_mac, src_mac, peer, session, invalid):
    """A BFD control packet from the peer, with the DUT session id as Your Discriminator and one invalid field."""
    fields = {'ttl': 255, 'version': 1, 'mult': 3, 'length': 24, 'flags': 0, 'my_discr': session['remote-id']}
    fields.update(invalid)
    payload = struct.pack('!BBBBIIIII', fields['version'] << 5, (BFD_STATE_UP << 6) | fields['flags'],
                          fields['mult'], fields['length'], fields['my_discr'], session['id'], 1000000, 1000000, 0)
    if peer.version == 4:
        ip = IP(src=peer.ip, dst=peer.local_addr, ttl=fields['ttl'])
    else:
        ip = IPv6(src=peer.ip, dst=peer.local_addr, hlim=fields['ttl'])
    return Ether(dst=router_mac, src=src_mac) / ip / UDP(sport=49152, dport=BFD_PORT) / payload


@pytest.mark.parametrize('version', [4, 6])
def test_invalid_control_packets(bfd_cacl_allow, ptfadapter, tbinfo, version):
    """TC-8.2: Invalid control packets from PTF do not change the session, and are counted as bad input."""
    bfd = bfd_cacl_allow
    duthost = bfd.duthost
    peer = _first_peer(bfd, version)
    ptf_port = _ptf_port_of_peer(tbinfo, peer)
    pytest_require(ptf_port is not None, '{}: the topology has no PTF port for {}'.format(peer, peer.name))
    session = bfd.session(peer)
    counters = bfd.counters()[peer.ip]
    # FRR 10.7.1 reports controlPacketBadInput, FRR 10.4.1 does not
    bad_input = 'controlPacketBadInput' in counters
    router_mac = duthost.facts['router_mac']
    src_mac = ptfadapter.dataplane.get_mac(0, ptf_port).decode()
    # The ptfadapter replaces the UDP payload of injected packets with the test name,
    # so clear the pattern to let the invalid field reach bfdd
    ptfadapter.payload_pattern = ''
    not_counted = []
    for name, invalid in INVALID_CONTROL_PACKETS:
        bad_before = bfd.counters()[peer.ip].get('controlPacketBadInput')
        logger.info('{}: send {} from PTF port {}'.format(peer, name, ptf_port))
        testutils.send(ptfadapter, ptf_port, _bfd_control_packet(router_mac, src_mac, peer, session, invalid))
        if bad_input and not wait_until(10, 1, 0, lambda: bfd.counters()[peer.ip]['controlPacketBadInput'] ==
                                        bad_before + 1):
            not_counted.append(name)
    if not bad_input:
        logger.info('This FRR version does not report controlPacketBadInput, the counter is not checked')
    pytest_assert(bfd.bfdd_running(), 'bfdd is not running after the invalid control packets')
    after = bfd.session(peer)
    pytest_assert(after['status'] == 'up' and after['id'] == session['id'],
                  '{}: session after the invalid control packets: {}'.format(peer, after))
    pytest_assert(bfd.counters()[peer.ip]['session-down'] == counters['session-down'],
                  '{}: session-down changed'.format(peer))
    pytest_assert(not not_counted, '{}: controlPacketBadInput does not increase by 1 for {}'.format(peer, not_counted))


@pytest.mark.parametrize('version', [4, 6])
def test_session_change_log_and_counters(bfd_cacl_allow, ignore_bfd_down_logs, version):
    """
    TC-10.1 steps 1 to 3: with log-session-changes in the profile, F1 logs a Session-Change message out of Up with
    reason control-expired and one back into Up. session-up increases by one, and session-down by at least one.
    """
    bfd = bfd_cacl_allow
    duthost = bfd.duthost
    peer = _first_peer(bfd, version)
    iptables = 'ip6tables' if version == 6 else 'iptables'
    rule = '-s {} -p udp -m multiport --dports {} -j DROP'.format(peer.ip, CACL_PORTS)
    # bs_to_string(): "mhop:no peer:<ip> local:<ip>", then the vrf and the interface
    key = r'mhop:no peer:{} local:{}[^\]]*'.format(re.escape(peer.ip), re.escape(peer.local_addr))
    loganalyzer = LogAnalyzer(ansible_host=duthost, marker_prefix='bfd_bgp_session_change')
    loganalyzer.match_regex = []
    loganalyzer.expect_regex = [
        r'.*Session-Change: \[{}\] up -> down reason:control-expired.*'.format(key),
        r'.*Session-Change: \[{}\] (down|init) -> up.*'.format(key),
    ]
    # One message out of Up and one back into Up, so that a flap is not hidden
    loganalyzer.expected_matches_target = 2
    before = bfd.counters()[peer.ip]
    bfd.apply_profile(extra=['log-session-changes'])
    try:
        pytest_assert(wait_until(10, 1, 0, lambda: (bfd.session(peer) or {}).get('log-session-changes')),
                      '{}: log-session-changes is not set on the session'.format(peer))
        marker = loganalyzer.init()
        duthost.shell('sudo {} -I INPUT 1 {}'.format(iptables, rule))
        went_down = wait_until(30, 1, 0, lambda: (bfd.session(peer) or {}).get('status') == 'down')
        duthost.shell('sudo {} -D INPUT {}'.format(iptables, rule))
        came_up = went_down and wait_until(90, 2, 0, lambda: (bfd.session(peer) or {}).get('status') == 'up')
    finally:
        duthost.shell('sudo {} -D INPUT {}'.format(iptables, rule), module_ignore_errors=True)
        bfd.apply_profile(extra=['no log-session-changes'])
    pytest_assert(went_down, '{}: BFD does not go down with F1'.format(peer))
    pytest_assert(came_up, '{}: BFD does not come Up after F1 is removed'.format(peer))
    bfd.wait_all_up(timeout=90)
    after = bfd.counters()[peer.ip]
    delta = {c: after[c] - before[c] for c in ('session-down', 'session-up')}
    # session-down also counts Init to Down during the bring-up after F1 (plan: general rules of the test cases)
    pytest_assert(delta['session-up'] == 1 and delta['session-down'] >= 1,
                  '{}: counter changes {}, expected one Up and at least one Down'.format(peer, delta))
    loganalyzer.analyze(marker)


TECHSUPPORT_BFD_FILES = ['frr.bfd.peers', 'frr.bfd.peers.counters', 'frr.bfd.peers.json', 'frr.bfd.peers.counters.json']


def test_techsupport_bfd_files(bfd_cacl_allow):
    """TC-10.1 step 5: the techsupport archive contains the BFD files, and frr.bfd.peers.json has the sessions."""
    bfd = bfd_cacl_allow
    duthost = bfd.duthost
    available = get_available_tech_support_files(duthost)
    members, peers_json = [], ''
    try:
        result = duthost.shell('show techsupport -r --since="10 minutes ago"', module_ignore_errors=True)
        new_files = get_new_techsupport_files_list(duthost, available)
        if len(new_files) == 1:
            members = duthost.shell("sudo tar -tzf {} | grep '/dump/frr\\.bfd\\.'".format(new_files[0]),
                                    module_ignore_errors=True)['stdout_lines']
            peers_json = duthost.shell("sudo tar -xzOf {} --wildcards '*/dump/frr.bfd.peers.json'".format(
                new_files[0]), module_ignore_errors=True)['stdout']
    finally:
        for archive in get_new_techsupport_files_list(duthost, available):
            duthost.shell('sudo rm -f {}'.format(archive), module_ignore_errors=True)
    pytest_assert(result['rc'] == 0, 'show techsupport failed: {}'.format(result.get('stderr')))
    pytest_assert(len(new_files) == 1, 'Expected one new techsupport archive: {}'.format(new_files))
    logger.info('BFD files in the techsupport archive: {}'.format(members))
    missing = [f for f in TECHSUPPORT_BFD_FILES if not any(m.endswith('/dump/' + f) for m in members)]
    pytest_assert(not missing, 'The techsupport archive has no {}'.format(missing))
    saved = set(p.get('peer') for p in json.loads(peers_json or '[]'))
    pytest_assert(set(p.ip for p in bfd.peers) <= saved,
                  'frr.bfd.peers.json does not have all sessions: {}'.format(sorted(saved)))
