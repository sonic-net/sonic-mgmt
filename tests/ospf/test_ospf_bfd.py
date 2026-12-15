import logging
import shlex
import time

import pytest

from tests.ospf import ospf_helpers

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology('t0', 't1', 't2', 'lrh', 'urh')
]


@pytest.fixture(scope="module")
def start_ospfd(duthosts, rand_one_dut_hostname):
    duthost = duthosts[rand_one_dut_hostname]
    cmd = 'docker exec bgp bash -c "/usr/lib/frr/ospfd &"'

    for asic in duthost.asics:
        if duthost.is_multi_asic:
            duthost.shell(cmd.replace("bgp", f"bgp{asic.asic_index}", 1))
        else:
            duthost.shell(cmd)


@pytest.fixture(scope="module")
def start_bfdd(duthosts, rand_one_dut_hostname):
    duthost = duthosts[rand_one_dut_hostname]
    cmd = 'docker exec bgp bash -c "/usr/lib/frr/bfdd &"'

    for asic in duthost.asics:
        if duthost.is_multi_asic:
            duthost.shell(cmd.replace("bgp", f"bgp{asic.asic_index}", 1))
        else:
            duthost.shell(cmd)


def _vtysh(commands):
    return "vtysh {}".format(
        " ".join("-c {}".format(shlex.quote(command)) for command in commands)
    )


def _dut_ospf_commands(peer_ips, mtu_ignore_interfaces=()):
    commands = [
        'configure terminal',
        'no router bgp',
        'router ospf',
    ]
    commands.extend('network {}/31 area 0'.format(peer_ip) for peer_ip in peer_ips)
    commands.append('exit')
    for interface in sorted(set(mtu_ignore_interfaces)):
        commands.extend([
            'interface {}'.format(interface),
            'ip ospf mtu-ignore',
            'exit',
        ])
    commands.extend(['do write', 'end'])
    return commands


def _dut_bfd_commands(interface):
    return [
        'configure terminal',
        'interface {}'.format(interface),
        'ip ospf bfd',
        'do write',
        'end',
    ]


def test_ospf_with_bfd(ospf_Bfd_setup, duthosts, rand_one_dut_hostname,
                       start_ospfd, start_bfdd):
    duthost = duthosts[rand_one_dut_hostname]
    peers = ospf_Bfd_setup['peers']
    neighbor_ip_addrs = list(peers)
    assert neighbor_ip_addrs, "No OSPF/BFD peers were configured"

    for asic in duthost.asics:
        asic_peers = [
            peer_ip for peer_ip, details in peers.items()
            if details['asic'] is asic
        ]
        if not asic_peers:
            continue
        mtu_interfaces = [
            peers[peer_ip]['dut_interface']
            for peer_ip in asic_peers
            if peers[peer_ip].get('dut_interface')
        ]
        command = asic.get_vtysh_cmd_for_namespace(
            _vtysh(_dut_ospf_commands(asic_peers, mtu_interfaces))
        )
        ospf_helpers.assert_command_succeeded(
            duthost.shell(command, module_ignore_errors=True),
            "configuring DUT OSPF",
        )
        ospf_helpers.wait_for_ospf_peers(duthost, asic_peers, asic=asic)

    ospf_interfaces = {}
    for peer_ip, details in peers.items():
        asic = details['asic']
        if details.get('dut_interface'):
            ospf_interfaces[(asic, details['dut_interface'])] = None
            continue
        for neighbor_id, interface_info in (get_ospf_dut_interfaces(asic) or {}).items():
            ospf_interfaces[(asic, interface_info['interface'])] = neighbor_id
    assert ospf_interfaces, "No DUT OSPF interfaces were discovered for BFD"

    for asic, interface_name in ospf_interfaces:
        command = asic.get_vtysh_cmd_for_namespace(
            _vtysh(_dut_bfd_commands(interface_name))
        )
        ospf_helpers.assert_command_succeeded(
            duthost.command(command),
            "enabling OSPF BFD on {}".format(interface_name),
        )

    if ospf_helpers.is_eos_setup(ospf_Bfd_setup):
        # Qualified cEOS uses an ACL to create silent BFD loss while keeping
        # carrier up. Legacy SONiC/cSONiC continues below and shuts the DUT
        # interface, preserving its established failure-injection contract.
        ospf_helpers.wait_for_ospf_peers(duthost, neighbor_ip_addrs)
        ospf_helpers.wait_for_ospf_routes(
            duthost,
            [details['loopback'] for details in peers.values()],
        )
        ospf_helpers.wait_for_bfd_peers(duthost, peers)
        ospf_helpers.verify_bfd_failure(ospf_Bfd_setup, duthost)
        return

    for asic in duthost.asics:
        expected_routes = [
            details['loopback']
            for details in peers.values()
            if details['asic'] is asic
        ]
        if expected_routes:
            ospf_helpers.wait_for_ospf_routes(
                duthost,
                expected_routes,
                asic=asic,
            )

    for asic, interface_name in ospf_interfaces:
        route_command = asic.get_vtysh_cmd_for_namespace('vtysh -c "show ip route ospf"')
        ospf_routes = duthost.command(route_command)['stdout'].split("\n")
        assert any("O>" in route for route in ospf_routes)

        faulty_neighbor_ip = simulate_link_failure(asic, interface_name)
        assert faulty_neighbor_ip, "Could not map {} to an OSPF neighbor".format(interface_name)
        ospf_routes = duthost.command(route_command)['stdout'].split("\n")
        assert all(faulty_neighbor_ip not in route for route in ospf_routes)


def simulate_link_failure(asic, interface_name):
    neighbor_ip = get_ospf_neighbor_ip(asic, interface_name)
    if not neighbor_ip:
        return None

    asic.shutdown_interface(interface_name)
    time.sleep(5)
    return neighbor_ip


def _ospf_neighbor_fields(line):
    """Parse FRR neighbor rows from their stable trailing columns.

    Older FRR omits ``Up Time`` while newer FRR inserts it before ``Dead
    Time``. The address, interface, and three retransmission counters remain
    the final five columns in both layouts.
    """
    columns = line.split()
    if len(columns) < 9 or not columns[0][0].isdigit():
        return None
    return {
        'neighbor_id': columns[0],
        'address': columns[-5],
        'interface': columns[-4],
    }


def get_ospf_neighbor_ip(asic, interface_name):
    cmd = asic.get_vtysh_cmd_for_namespace('vtysh -c "show ip ospf neighbor"')
    ospf_neighbor_output = asic.shell(cmd)['stdout']

    for line in ospf_neighbor_output.split('\n'):
        fields = _ospf_neighbor_fields(line)
        if fields and fields['interface'].split(':', 1)[0] == interface_name:
            return fields['address']
    return None


def get_ospf_dut_interfaces(asic):
    cmd = asic.get_vtysh_cmd_for_namespace('vtysh -c "show ip ospf neighbor"')
    ospf_neighbor_output = asic.shell(cmd)['stdout']
    dut_int_info = {}

    for line in ospf_neighbor_output.split('\n'):
        fields = _ospf_neighbor_fields(line)
        interface_info = fields['interface'].split(':', 1) if fields else []
        if interface_info and interface_info[0].startswith(('PortChannel', 'Ethernet')):
            dut_int_info[fields['neighbor_id']] = {
                'interface': interface_info[0],
                'ip': interface_info[1] if len(interface_info) == 2 else '',
            }
    return dut_int_info or None
