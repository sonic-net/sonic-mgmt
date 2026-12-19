import json
import pytest
import logging

from .common.helpers.assertions import pytest_assert
from .common.devices.eos import EosHost
from .common.devices.sonic import SonicHost
from .common.devices.csonic import CsonicHost

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.sanity_check(skip_sanity=True),
    pytest.mark.disable_loganalyzer,
    pytest.mark.topology('any')
]


def check_snmp(hostname, mgmt_addr, localhost, community, is_eos):
    logger.info("Check neighbor {}, mgmt ip {} snmp".format(hostname, mgmt_addr))
    res = localhost.snmp_facts(host=mgmt_addr, version='v2c', is_eos=is_eos, community=community)
    try:
        snmp_data = res['ansible_facts']
    except Exception as e:
        return "neighbor {} has no snmp data, exception: {}".format(hostname, repr(e))
    logger.info("Neighbor {}, sysdescr {}".format(hostname, snmp_data['ansible_sysdescr']))


def check_eos_facts(hostname, mgmt_addr, host):
    logger.info("Check neighbor {} eos facts".format(hostname))
    res = host.eos_facts(gather_subset=["!config"])
    logger.info("facts: {}".format(json.dumps(res, indent=4, cls=res.encoder)))
    try:
        eos_facts = res['ansible_facts']
    except Exception as e:
        return "neighbor {} has no eos_facts, exception: {}".format(hostname, repr(e))

    mgmt_ifnames = [x for x in eos_facts['ansible_net_interfaces'] if x.startswith('Management')]
    if len(mgmt_ifnames) == 0:
        return "there is no management interface in neighbor {}".format(hostname)
    for ifname in mgmt_ifnames:
        try:
            mgmt_ip = eos_facts['ansible_net_interfaces'][ifname]['ipv4']['address']
        except Exception as e:
            logger.info("interface {} has no managment address on neighbor {}, exception: {}"
                        .format(ifname, hostname, repr(e)))

        if mgmt_ip == mgmt_addr:
            return

    return "neighbor {} has no management address {}".format(hostname, mgmt_ip)


def check_sonic_facts(hostname, mgmt_addr, host):
    logger.info("Check neighbor {} eos facts".format(hostname))
    res = host.facts
    logger.info("facts: {}".format(json.dumps(res, indent=4)))
    mgmt_addrs = host.facts['mgmt_interface']
    if len(mgmt_addrs) == 0:
        return "there is no management interface in neighbor {}".format(hostname)
    for addr in mgmt_addrs:
        if addr.split('/')[0] == mgmt_addr:
            return
    return "neighbor {} has no management address {}".format(hostname, mgmt_addr)


def check_eos_bgp_facts(hostname, host):
    logger.info("Check neighbor {} bgp facts".format(hostname))

    vrf_output = host.eos_command(commands=['show vrf | json'])
    if 'stdout_lines' in vrf_output and len(vrf_output['stdout_lines'][0].get('vrfs', {})) > 2:
        err = "neighbor {} bgp not configured correctly".format(hostname)
        output = host.eos_command(commands=['show ip bgp summary vrf all | json'])
        logger.info("bgp: {}".format(output))
        if "stdout_lines" not in output:
            return err

        output = output["stdout_lines"][0]
        for vrf, data in output["vrfs"].items():
            for _, peerData in data["peers"].items():
                if peerData["peerState"] != "Established":
                    return err
    else:
        res = host.eos_command(commands=['show ip bgp summary vrf all'])
        logger.info("bgp: {}".format(res))
        if 'stdout_lines' not in res or u'BGP summary' not in res['stdout_lines'][0][0]:
            return "neighbor {} bgp not configured correctly".format(hostname)


def check_sonic_bgp_facts(hostname, host):
    logger.info("Check neighbor {} bgp facts".format(hostname))
    if isinstance(host, CsonicHost):
        # Keep this command bare so a converged logical CsonicHost can scope it
        # to its runtime VRF.  Stock cSONiC still passes it through unchanged.
        res = host.command("show ip bgp summary")
    else:
        res = host.command('vtysh -c "show ip bgp sum"')
    logger.info("bgp: {}".format(res))
    if 'stdout_lines' not in res or u'Unicast Summary' not in "\n".join(res['stdout_lines']):
        return "neighbor {} bgp not configured correctly".format(hostname)


def get_health_check_neighbors(nei_meta, nbrhosts, dut_type):
    """Keep only primary cEOS peers for multi-VRF topologies."""
    selected = []
    for name, metadata in nei_meta.items():
        if metadata['type'] in ['SmartCable', 'Server', 'Asic'] or metadata['type'] == dut_type:
            # Smart cable doesn't respond to snmp, it doesn't have BGP session either.
            # DualToR has the peer ToR listed in device as well. If the device type
            # is the same as testing DUT, then it is the peer.
            # The server neighbors need to be skipped too.
            # Skip if the neigbhor is asic as well.
            continue

        neighbor = nbrhosts[name]
        is_multi_vrf = isinstance(neighbor['host'], EosHost) and neighbor.get('is_multi_vrf_peer', False)
        # VRF peers share a cEOS VM, management IP, SNMP agent, and EOS facts.
        # BGP is checked with "vrf all", so only the primary peer needs checking.
        if not is_multi_vrf or name == neighbor['multi_vrf_data']['primary_host']:
            selected.append((name, metadata))

    return selected


def test_neighbors_health(duthosts, localhost, nbrhosts, eos, sonic, enum_frontend_dut_hostname):
    """Check each neighbor device health"""

    fails = []
    # Physical cEOS VMs already health-checked this run. On converged
    # multi-VRF topologies, several logical neighbors (nbrhosts entries)
    # share one physical EosHost VM (same nbrhost.hostname); skip repeating
    # the device-wide checks for every logical sibling.
    checked_eos_hosts = set()
    duthost = duthosts[enum_frontend_dut_hostname]

    config_facts = duthost.config_facts(host=duthost.hostname, source="running")['ansible_facts']
    nei_meta = config_facts.get('DEVICE_NEIGHBOR_METADATA', {})

    dut_type = None
    dev_meta = config_facts.get('DEVICE_METADATA', {})
    if "localhost" in dev_meta and "type" in dev_meta["localhost"]:
        dut_type = dev_meta["localhost"]["type"]

    neighbors = get_health_check_neighbors(nei_meta, nbrhosts, dut_type)
    for k, v in neighbors:
        nbrhost = nbrhosts[k]['host']

        if isinstance(nbrhost, EosHost):
            if nbrhost.hostname in checked_eos_hosts:
                logger.info("Skipping neighbor {}, physical host {} already checked"
                            .format(k, nbrhost.hostname))
                continue
            checked_eos_hosts.add(nbrhost.hostname)

            failmsg = check_snmp(k, v['mgmt_addr'], localhost, eos['snmp_rocommunity'], True)
            if failmsg:
                fails.append(failmsg)

            failmsg = check_eos_facts(k, v['mgmt_addr'], nbrhost)
            if failmsg:
                fails.append(failmsg)

            failmsg = check_eos_bgp_facts(k, nbrhost)
            if failmsg:
                fails.append(failmsg)

        elif isinstance(nbrhost, SonicHost):
            snmp_community = sonic(nbrhosts, k)['snmp_rocommunity']
            failmsg = check_snmp(
                k, v['mgmt_addr'], localhost, snmp_community, False)
            if failmsg:
                fails.append(failmsg)

            failmsg = check_sonic_facts(k, v['mgmt_addr'], nbrhost)
            if failmsg:
                fails.append(failmsg)

            failmsg = check_sonic_bgp_facts(k, nbrhost)
            if failmsg:
                fails.append(failmsg)

        elif isinstance(nbrhost, CsonicHost):
            # A cSONiC (docker-sonic-vs) neighbor is reached via 'docker exec',
            # not SSH: by design it has no dedicated management IP and no
            # SNMP-over-mgmt endpoint (see CsonicHost docstring). The mgmt-addr
            # and SNMP checks used for EOS/SonicHost neighbors therefore do not
            # apply. Its health is verified by confirming BGP is configured
            # correctly via vtysh (the same check used for SonicHost neighbors).
            failmsg = check_sonic_bgp_facts(k, nbrhost)
            if failmsg:
                fails.append(failmsg)

        else:
            failmsg = "neighbor type {} is unknown".format(k)
            fails.append(failmsg)

    # TODO: check link, bgp, etc. on

    pytest_assert(len(fails) == 0, "\n".join(fails))
