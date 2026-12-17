"""Test BGP allowas-in on a ToR DUT.

The ToR template renders "allowas-in 1" on the PEER_V4 and PEER_V6 peer-groups, and the CONFIG_DB BGP_BBR|all status
adds or removes it through bgpcfgd (BBRMgr). A route whose AS_PATH carries the DUT ASN is accepted only while
allowas-in covers the number of occurrences.
"""
import json
import logging

import pytest
import requests

from natsort import natsorted
from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import wait_until, delete_running_config, is_ipv6_only_topology

from bgp_bbr_helpers import config_bbr_by_gcu

pytestmark = [
    pytest.mark.topology('t0')
]

logger = logging.getLogger(__name__)

EXABGP_BASE_PORT = 5000
EXABGP_BASE_PORT_V6 = 6000

DUMMY_ASN1 = 64101
DUMMY_ASN2 = 64102

PREFIXES = {
    'ipv4': {'once': '172.16.10.0/24', 'twice': '172.16.11.0/24'},
    'ipv6': {'once': '2000:172:16:10::/64', 'twice': '2000:172:16:11::/64'}
}


def get_allowas_in_config(duthost):
    cmd = 'show runningconfiguration bgp | grep -E "neighbor PEER_V[46] allowas-in"'
    return [line.strip() for line in duthost.shell(cmd, module_ignore_errors=True)['stdout_lines']]


def get_route_aspath(duthost, prefix):
    paths = duthost.get_route(prefix).get('paths')
    return paths[0]['aspath']['string'] if paths else None


def is_route_accepted(duthost, prefix, aspath):
    actual_aspath = get_route_aspath(duthost, prefix)
    return actual_aspath is not None and actual_aspath.endswith(aspath)


def is_route_present(duthost, prefix):
    return get_route_aspath(duthost, prefix) is not None


def update_route(action, ptfip, port, prefix, nexthop, aspath):
    msg = '{} route {} next-hop {}'.format(action, prefix, nexthop)
    if action == 'announce':
        msg += ' as-path [ {} ]'.format(aspath)
    r = requests.post('http://{}:{}'.format(ptfip, port), data={'commands': msg},
                      proxies={"http": None, "https": None})
    pytest_assert(r.status_code == 200, 'Failed to {} route {}, status {}'.format(action, prefix, r.status_code))


@pytest.fixture(scope='module')
def setup(duthosts, rand_one_dut_hostname, tbinfo, nbrhosts, ptfhost):
    duthost = duthosts[rand_one_dut_hostname]
    frr_mgmt_framework_config = duthost.shell(
        'sonic-db-cli CONFIG_DB HGET "DEVICE_METADATA|localhost" "frr_mgmt_framework_config"',
        module_ignore_errors=True)['stdout'].strip()
    if frr_mgmt_framework_config == 'true':
        pytest.skip('The ToR peer-group template and BGP_BBR do not apply in frrcfgd mode')
    common = tbinfo['topo']['properties']['configuration_properties']['common']
    dut_asn = common['dut_asn']

    neighbor = natsorted([name for name in nbrhosts if name.endswith('T1')])[0]
    vm_offset = tbinfo['topo']['properties']['topology']['VMs'][neighbor]['vm_offset']
    neighbor_asn = nbrhosts[neighbor]['conf']['bgp']['asn']

    families = {
        'ipv4': {'port': EXABGP_BASE_PORT + vm_offset, 'nexthop': common.get('nhipv4')},
        'ipv6': {'port': EXABGP_BASE_PORT_V6 + vm_offset, 'nexthop': common.get('nhipv6')}
    }
    if is_ipv6_only_topology(tbinfo):
        del families['ipv4']
    families = {name: family for name, family in families.items() if family['nexthop']}
    for family in families.values():
        family['aspath'] = {
            'once': '{} {}'.format(dut_asn, DUMMY_ASN1),
            'twice': '{} {} {} {}'.format(dut_asn, DUMMY_ASN1, dut_asn, DUMMY_ASN2)
        }

    bgp_neighbors = json.loads(duthost.shell("sonic-cfggen -d --var-json 'BGP_NEIGHBOR'")['stdout'])
    setup_info = {
        'ptf_ip': ptfhost.mgmt_ip,
        'neighbor': neighbor,
        'neighbor_asn': neighbor_asn,
        'families': families,
        'bgp_neighbors': list(bgp_neighbors.keys())
    }
    logger.info('setup_info: {}'.format(json.dumps(setup_info, indent=2)))
    return setup_info


@pytest.fixture
def announce(setup):
    announced = []

    def _announce(ip_version, kind):
        family = setup['families'][ip_version]
        prefix = PREFIXES[ip_version][kind]
        logger.info('Announce {} with AS_PATH [{}] via {}'.format(prefix, family['aspath'][kind], setup['neighbor']))
        update_route('announce', setup['ptf_ip'], family['port'], prefix, family['nexthop'], family['aspath'][kind])
        announced.append((family, prefix))

    yield _announce

    for family, prefix in announced:
        update_route('withdraw', setup['ptf_ip'], family['port'], prefix, family['nexthop'], None)


@pytest.fixture(scope='module')
def restore_bbr_config(duthosts, rand_one_dut_hostname, setup):
    duthost = duthosts[rand_one_dut_hostname]
    key_exists = int(duthost.shell('redis-cli -n 4 EXISTS "BGP_BBR|all"')['stdout'])
    status = duthost.shell('redis-cli -n 4 HGET "BGP_BBR|all" "status"')['stdout'].strip() if key_exists else ''
    allowas_in_config = get_allowas_in_config(duthost)

    yield

    config_bbr_by_gcu(duthost, status or ('enabled' if allowas_in_config else 'disabled'))
    if not key_exists:
        delete_running_config([{"BGP_BBR": {}}], duthost)
    pytest_assert(wait_until(60, 5, 0, lambda: get_allowas_in_config(duthost) == allowas_in_config),
                  'allowas-in config {} was not restored to {}'.format(get_allowas_in_config(duthost),
                                                                       allowas_in_config))
    pytest_assert(wait_until(300, 10, 0, duthost.check_bgp_session_state, setup['bgp_neighbors']),
                  'BGP sessions did not recover after restoring allowas-in config')


def set_allowas_in(duthost, setup, enabled):
    config_bbr_by_gcu(duthost, 'enabled' if enabled else 'disabled')
    pytest_assert(wait_until(60, 5, 0, lambda: bool(get_allowas_in_config(duthost)) == enabled),
                  'allowas-in config did not become {}'.format('enabled' if enabled else 'disabled'))
    pytest_assert(wait_until(300, 10, 0, duthost.check_bgp_session_state, setup['bgp_neighbors']),
                  'BGP sessions did not recover after changing allowas-in config')


@pytest.mark.parametrize('ip_version', ['ipv4', 'ipv6'])
def test_allow_as_in_own_asn_limit(duthosts, rand_one_dut_hostname, setup, announce, ip_version):
    """With allowas-in 1, the DUT ASN may appear once in the AS_PATH of a received route, not twice."""
    duthost = duthosts[rand_one_dut_hostname]
    if ip_version not in setup['families']:
        pytest.skip('No {} BGP sessions on this topology'.format(ip_version))
    family = setup['families'][ip_version]
    pytest_assert(wait_until(10, 5, 0, lambda: bool(get_allowas_in_config(duthost))),
                  'allowas-in is not configured on the DUT peer-groups')

    announce(ip_version, 'twice')
    announce(ip_version, 'once')

    once = PREFIXES[ip_version]['once']
    expected_aspath = '{} {}'.format(setup['neighbor_asn'], family['aspath']['once'])
    pytest_assert(wait_until(60, 3, 0, is_route_accepted, duthost, once, family['aspath']['once']),
                  'Route {} with the DUT ASN once in AS_PATH was not accepted, expected AS_PATH {}'
                  .format(once, expected_aspath))

    twice = PREFIXES[ip_version]['twice']
    pytest_assert(not wait_until(10, 2, 0, is_route_present, duthost, twice),
                  'Route {} with the DUT ASN twice in AS_PATH should not be accepted'.format(twice))


def test_allow_as_in_disabled(duthosts, rand_one_dut_hostname, setup, announce, restore_bbr_config):
    """Without allowas-in the DUT rejects its own ASN in the AS_PATH, and accepts it again once re-enabled."""
    duthost = duthosts[rand_one_dut_hostname]
    ip_versions = sorted(setup['families'])

    set_allowas_in(duthost, setup, enabled=False)
    for ip_version in ip_versions:
        announce(ip_version, 'once')
    for ip_version in ip_versions:
        prefix = PREFIXES[ip_version]['once']
        pytest_assert(not wait_until(15, 3, 0, is_route_present, duthost, prefix),
                      'Route {} with the DUT ASN in AS_PATH should not be accepted without allowas-in'.format(prefix))

    set_allowas_in(duthost, setup, enabled=True)
    for ip_version in ip_versions:
        prefix = PREFIXES[ip_version]['once']
        aspath = setup['families'][ip_version]['aspath']['once']
        pytest_assert(wait_until(120, 5, 0, is_route_accepted, duthost, prefix, aspath),
                      'Route {} with the DUT ASN in AS_PATH was not accepted after enabling allowas-in'
                      .format(prefix))
