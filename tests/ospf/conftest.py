'''Conftest file for OSPF tests.'''

import re
import time

import pytest

from tests.common.config_reload import config_reload
from tests.ospf import ospf_helpers


@pytest.fixture(scope="module")
def trap_copp_ospf(duthosts, rand_one_dut_hostname):
    duthost = duthosts[rand_one_dut_hostname]

    copp_trap_ospf_rule_json = "/tmp/copp_trap_ospf.json"

    cmd_copp_trap_group = '''
cat << EOF >  %s
{
    "COPP_TRAP": {
        "ospf": {
            "trap_ids": "ospf,ospfv6",
            "trap_group": "queue4_group1",
            "always_enabled": "true"
        }
    }
}
EOF
''' % (copp_trap_ospf_rule_json)

    duthost.shell(cmd_copp_trap_group)

    copp_config_file = copp_trap_ospf_rule_json if not duthost.is_multi_asic else \
        ",".join([copp_trap_ospf_rule_json for _ in range(duthost.num_asics() + 1)])

    duthost.command("sudo config load {} -y".format(copp_config_file))

    yield

    duthost.command(f"sudo rm {copp_trap_ospf_rule_json}")
    config_reload(duthost, config_source='config_db', safe_reload=True)
    time.sleep(10)
    return duthost


def _validate_selection(duthost, nbrhosts, tbinfo):
    backend = ospf_helpers.neighbor_backend(nbrhosts)
    if backend == "eos" and not ospf_helpers.is_qualified_eos_backend(
        duthost, nbrhosts, tbinfo
    ):
        pytest.skip("cEOS neighbors are qualified only on exact t0 with a VPP DUT")
    return backend


def _route_prefixes(output, protocol):
    pattern = re.compile(
        r"^\s*{}[^\n]*?([0-9]+(?:\.[0-9]+){{3}}/[0-9]+)".format(protocol),
        re.MULTILINE,
    )
    return sorted(set(pattern.findall(output)))


def _expected_ospf_routes(eos_neighbors, bgp_routes, configured):
    """Select the route contract implemented by the resolved neighbor backend.

    SONiC/cSONiC redistribute the preexisting BGP RIB (and originate default),
    so their expected prefixes are snapshotted before OSPF setup. cEOS instead
    advertises the configured loopbacks as native OSPF interface networks.
    Both backends redistribute static routes for the dynamic-route test.
    """
    if eos_neighbors:
        return sorted({details["loopback"] for details in configured})
    return bgp_routes


@pytest.fixture(scope="module")
def ospf_Bfd_setup(duthosts, rand_one_dut_hostname, nbrhosts, trap_copp_ospf,
                   tbinfo):
    duthost = duthosts[rand_one_dut_hostname]
    backend = _validate_selection(duthost, nbrhosts, tbinfo)
    _, peer_addresses = ospf_helpers.collect_ospf_peers(duthost, nbrhosts, tbinfo)

    peers = {}
    for asic in duthost.asics:
        bgp_neighbors = asic.bgp_facts()['ansible_facts']['bgp_neighbors']
        for peer_ip, facts in bgp_neighbors.items():
            if facts["ip_version"] == 4 and facts["description"] in peer_addresses:
                peers[peer_ip] = {
                    "asic": asic,
                    "neighbor_name": facts["description"],
                }
    assert peers, "No IPv4 peers found for OSPF/BFD"

    try:
        with ospf_helpers.neighbor_ospf_setup(
            duthost,
            nbrhosts,
            peer_addresses,
            tbinfo,
            enable_bfd=True,
        ) as configured:
            by_name = {details["neighbor_name"]: details for details in configured}
            for details in peers.values():
                details.update(by_name[details["neighbor_name"]])
            yield {
                "eos_neighbors": backend == "eos",
                "peers": peers,
            }
    finally:
        config_reload(duthost, config_source='config_db', safe_reload=True)
        time.sleep(10)


@pytest.fixture(scope='module')
def ospf_setup(duthosts, rand_one_dut_hostname, nbrhosts, tbinfo,
               trap_copp_ospf):
    duthost = duthosts[rand_one_dut_hostname]
    backend = _validate_selection(duthost, nbrhosts, tbinfo)
    _, peer_addresses = ospf_helpers.collect_ospf_peers(duthost, nbrhosts, tbinfo)

    bgp_routes = _route_prefixes(duthost.shell("show ip route bgp")['stdout'], "B")
    try:
        with ospf_helpers.neighbor_ospf_setup(
            duthost,
            nbrhosts,
            peer_addresses,
            tbinfo,
            enable_bfd=False,
        ) as configured:
            neighbors = {
                details["neighbor_name"]: details
                for details in configured
            }
            expected_routes = _expected_ospf_routes(
                backend == "eos",
                bgp_routes,
                configured,
            )
            assert expected_routes, "OSPF route comparison requires nonempty expected prefixes"

            yield {
                "eos_neighbors": backend == "eos",
                "nbr_addr": peer_addresses,
                "bgp_routes": expected_routes,
                "neighbors": neighbors,
            }
    finally:
        config_reload(duthost, safe_reload=True)
        time.sleep(10)
