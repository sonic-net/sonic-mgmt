import json
import pytest
import logging
from tests.common.helpers.assertions import pytest_assert as py_assert
from tests.common.devices.eos import EosHost
from tests.common.devices.sonic import SonicHost
from tests.common.devices.csonic import CsonicHost
from tests.common.utilities import wait_until
pytestmark = [
    pytest.mark.topology('t0'),
    pytest.mark.device_type('vs')
]

Logger = logging.getLogger(__name__)

AFI_CONFIG = {
    "v4": {
        "afi": "ipv4Unicast",
        "prefix": "77.88.99.1",
        "mask": "32",
        "loopback_cmd_eos": "ip address {}/{}",
        "afi_cmd_eos": "address-family ipv4",
        "afi_cmd_sonic": "address-family ipv4 unicast",
    },
    "v6": {
        "afi": "ipv6Unicast",
        "prefix": "2001:db8:100::1",
        "mask": "128",
        "loopback_cmd_eos": "ipv6 address {}/{}",
        "afi_cmd_eos": "address-family ipv6",
        "afi_cmd_sonic": "address-family ipv6 unicast",
    },
}


def add_route_to_nbr(data, name, prefix, mask, afi_cmd_eos, loopback_cmd_eos):
    loopback = 1
    vrf = "default"
    if data["nbr"][name].get("is_multi_vrf_peer", False):
        vrf = name
        loopback += data["nbr"][name]["multi_vrf_data"]["intf_offset"]

    bgp_as_num = data['bgp'][name]
    # add a route in the neighbor T1 eos device
    cmds = ["configure",
            "interface loopback {}".format(loopback),
            "vrf {}".format(vrf),
            loopback_cmd_eos.format(prefix, mask),
            "exit",
            "router bgp {}".format(bgp_as_num),
            "vrf {}".format(vrf),
            afi_cmd_eos,
            "network {}/{}".format(prefix, mask),
            "exit",
            ]
    data['nbr'][name]['host'].run_command_list(cmds)
    Logger.info("Route %s added to vrf %s on %s", prefix, vrf, name)


def rm_route_from_nbr(data, name, prefix, mask, afi_cmd_eos):
    loopback = 1
    vrf = "default"
    if data["nbr"][name].get("is_multi_vrf_peer", False):
        vrf = name
        loopback += data["nbr"][name]["multi_vrf_data"]["intf_offset"]

    bgp_as_num = data['bgp'][name]
    # remove the route in the neighbor T1 eos device
    cmds = ["configure",
            "router bgp {}".format(bgp_as_num),
            "vrf {}".format(vrf),
            afi_cmd_eos,
            f"no network {prefix}/{mask}",
            "no interface loopback {}".format(loopback),
            "exit",
            ]
    data['nbr'][name]['host'].run_command_list(cmds)
    Logger.info("Route, IP and Loopback %d removed from %s on %s", loopback, vrf, name)


@pytest.fixture(name="setUp", scope="module")
def fixture_setUp(nbrhosts, duthosts, enum_frontend_dut_hostname, ip_version):
    '''
    This fixture setup filters the T1 neigbor names from the nbrhosts. and T the end cleans up the routes
    from the T1 neighbors.
    '''
    duthost = duthosts[enum_frontend_dut_hostname]
    afi_cfg = AFI_CONFIG[ip_version]

    data = {}
    # On multi-ASIC, BGP runs per ASIC namespace and the ASICs may not be connected to
    # each other, so use T1 neighbors of a single front-end ASIC and check routes there.
    for namespace in duthost.get_frontend_asic_namespace_list():
        bgp_info = _get_bgp_peer_asns(duthost, afi_cfg, namespace)
        t1_names = []
        for name in nbrhosts:
            if 'T1' in name and (not namespace or name in bgp_info):
                t1_names.append(name)
            if len(t1_names) == 2:
                break
        if not data or len(t1_names) > len(data['T1']):
            data['namespace'] = namespace
            data['bgp'] = bgp_info
            data['T1'] = t1_names
        if len(t1_names) == 2:
            break

    data['nbr'] = nbrhosts
    data['afi_cfg'] = afi_cfg
    yield data

    Logger.info("Performing cleanup")
    prefix, mask = afi_cfg["prefix"], afi_cfg["mask"]
    for name in data['T1']:
        nbrhost = data['nbr'][name]['host']
        bgp_as_num = data['bgp'][name]
        # remove the route in the neighbor T1 eos device
        if isinstance(nbrhost, EosHost):
            rm_route_from_nbr(data, name, prefix, mask, afi_cfg["afi_cmd_eos"])
        elif isinstance(nbrhost, (SonicHost, CsonicHost)):
            cmd = "sudo vtysh -c 'configure terminal' " \
                  f"-c 'router bgp {bgp_as_num}' " \
                  f"-c \"{afi_cfg['afi_cmd_sonic']}\" " \
                  f"-c 'no network {prefix}/{mask}' " \
                  "-c 'exit-address-family'"
            result = nbrhost.shell(cmd)
            py_assert(result['rc'] == 0, "BGP network not removed")
            loopback = "Loopback1"
            if isinstance(nbrhost, CsonicHost) and nbrhost.bgp_vrf:
                loopback = "Loopback{}".format(
                    1001 + data['nbr'][name]['multi_vrf_data']['intf_offset'])
            result = nbrhost.shell(
                "sudo config interface ip remove {} {}/{}".format(
                    loopback, prefix, mask))
            py_assert(result['rc'] == 0, "loopback address not removed")
            if isinstance(nbrhost, CsonicHost) and nbrhost.bgp_vrf:
                nbrhost.shell("sudo config interface vrf unbind {}".format(loopback),
                              module_ignore_errors=True)
                nbrhost.shell("sudo config loopback del {}".format(loopback),
                              module_ignore_errors=True)
        else:
            raise ValueError("Unsupported neighbor type")


def _get_bgp_peer_asns(duthost, afi_cfg, namespace):
    cmd = duthost.get_vtysh_cmd_for_namespace("vtysh -c 'show bgp summary json'", namespace)
    bgp_summary_json = json.loads(duthost.shell(cmd)['stdout'])
    bgp_info = {}
    py_assert(afi_cfg["afi"] in bgp_summary_json)
    py_assert("peers" in bgp_summary_json[afi_cfg["afi"]])
    for neighbor in bgp_summary_json[afi_cfg["afi"]]['peers']:
        neighbor_info = bgp_summary_json[afi_cfg["afi"]]['peers'][neighbor]
        bgp_info[neighbor_info['desc']] = neighbor_info['remoteAs']
    return bgp_info


def _check_route_propagation(duthost, data):
    if data['namespace']:
        cmd = "sonic-db-cli -n {} APPL_DB hget \"ROUTE_TABLE:{}\" 'nexthop'".format(
            data['namespace'], data["afi_cfg"]["prefix"])
    else:
        cmd = "redis-cli -n 0 hget \"ROUTE_TABLE:{}\" 'nexthop'".format(data["afi_cfg"]["prefix"])
    result = duthost.shell(cmd)
    if result['stdout'] == "":
        return None
    Logger.info("Route table nexthops are %s", result)
    nexthops = result['stdout'].split(",")
    if len(nexthops) != len(data['T1']):
        return False
    return True


def run_bgp_neighbor_route_learning(duthosts, enum_frontend_dut_hostname, data):
    """ Route added on All neighbor should be learned by the DUT"""
    Logger.info("Adding routes on neighbors")
    afi_cfg = data["afi_cfg"]
    prefix, mask = afi_cfg["prefix"], afi_cfg["mask"]
    for name in data['T1']:
        bgp_as_num = data['bgp'][name]
        nbrhost = data['nbr'][name]['host']
        # add a route in the neighbor T1 eos device
        if isinstance(nbrhost, EosHost):
            add_route_to_nbr(data, name, prefix, mask, afi_cfg["afi_cmd_eos"], afi_cfg["loopback_cmd_eos"])
        elif isinstance(nbrhost, (SonicHost, CsonicHost)):
            # Create and configure a collision-free loopback in the logical
            # peer's VRF. Stock SONiC retains the historical Loopback1 path.
            loopback = "Loopback1"
            if isinstance(nbrhost, CsonicHost) and nbrhost.bgp_vrf:
                loopback = "Loopback{}".format(
                    1001 + data['nbr'][name]['multi_vrf_data']['intf_offset'])
                nbrhost.shell("sudo config loopback add {}".format(loopback),
                              module_ignore_errors=True)
                result = nbrhost.shell(
                    "sudo config interface vrf bind {} {}".format(
                        loopback, nbrhost.bgp_vrf))
                py_assert(result['rc'] == 0, "Failed to bind loopback to logical VRF")
            cmd = "sudo config interface ip add {} {}/{}".format(
                loopback, prefix, mask)
            result = nbrhost.shell(cmd)
            py_assert(result['rc'] == 0, "Failed to configure loopback interface")
            # Configure BGP network
            cmd = "sudo vtysh -c 'configure terminal' " \
                  f"-c 'router bgp {bgp_as_num}' " \
                  f"-c \"{afi_cfg['afi_cmd_sonic']}\" " \
                  f"-c 'network {prefix}/{mask}' " \
                  "-c 'exit-address-family'"
            result = nbrhost.shell(cmd)
            py_assert(result['rc'] == 0, "Failed to configure BGP network")
        else:
            raise ValueError("Unsupported neighbor type")

    duthost = duthosts[enum_frontend_dut_hostname]
    Logger.info("checking  DUT for route %s", prefix)
    is_route_propagated = wait_until(60, 5, 0, lambda: _check_route_propagation(duthost, data))
    py_assert(is_route_propagated, "Route did not propagate to the DUT")


def test_bgp_neighbor_route_learnning(duthosts, enum_frontend_dut_hostname, setUp):
    run_bgp_neighbor_route_learning(duthosts, enum_frontend_dut_hostname, setUp)
