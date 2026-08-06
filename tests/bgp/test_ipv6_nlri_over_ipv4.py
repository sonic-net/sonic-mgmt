"""

This script is to verify DUT's ability to carry both IPv4 and IPv6
Network Layer Reachability Information (NLRI) over a single IPv4 BGP session.

"""
import logging
import re
import tempfile
import time
import uuid

import pytest
from tests.bgp.bgp_helpers import eos_bgp_neighbor_config_parents
from tests.common.config_reload import config_reload
from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.constants import DEFAULT_NAMESPACE
from tests.common.utilities import wait_until

logger = logging.getLogger(__name__)

pytestmark = [
    # NOT frr_generic. This module builds its entire test topology with vtysh -- 17 vtysh calls
    # and zero CONFIG_DB writes: it deletes the neighbour from its peer-group, creates an "NLRI"
    # peer-group, activates the IPv6 address-family on an IPv4 session and applies route-maps,
    # all directly in FRR. frrcfgd drives FRR from CONFIG_DB, so that out-of-band config does not
    # hold and the advertised route never appears ("Routing entry for DUT not established").
    # It passes in traditional on the same DUT and session.
    #
    # frr_generic was actively harmful here: it made the module run in frrcfgd mode *only* --
    # the one mode it cannot work in -- so the traditional coverage that does pass was skipped.
    pytest.mark.frr_bgpcfgd_only(
        "this module configures BGP entirely through vtysh rather than CONFIG_DB, so frrcfgd "
        "does not carry the config and the advertised route never installs"),
    pytest.mark.topology('t2', 'lrh', 'urh')
]

EOS_NEIGH_BACKUP_CONFIG_FILE = "/tmp/ipv6_nlri_eos_backup_config_{}"


def _eos_vrf_restore_config(config, parents):
    router, vrf = parents
    lines = config.splitlines()
    try:
        router_index = next(i for i, line in enumerate(lines) if line.strip() == router)
    except StopIteration:
        raise ValueError("Selected EOS BGP process is absent from the backup")

    vrf_index = None
    for i in range(router_index + 1, len(lines)):
        line = lines[i]
        if not line.strip() or line.lstrip().startswith("!"):
            continue
        if not line[0].isspace():
            break
        if line.strip() == vrf:
            vrf_index = i
            break
    if vrf_index is None:
        raise ValueError("Selected EOS BGP VRF is absent from the backup")

    indent = len(lines[vrf_index]) - len(lines[vrf_index].lstrip())
    end = vrf_index + 1
    while end < len(lines):
        line = lines[end]
        if line.strip() and not line.lstrip().startswith("!"):
            if len(line) - len(line.lstrip()) <= indent:
                break
        end += 1
    block = [line for line in lines[vrf_index:end] if line.strip() and not line.lstrip().startswith("!")]
    return "\n".join([router, " " * indent + "no " + vrf] + block) + "\n"


@pytest.fixture(scope='module')
def setup(frr_config_mode, tbinfo, nbrhosts, duthosts, enum_frontend_dut_hostname, request):
    neighbor_type = request.config.getoption("neighbor_type")
    if neighbor_type not in ["sonic", "csonic", "eos"]:
        pytest.skip("Unsupported neighbor type: {}".format(neighbor_type))

    is_sonic_neigh = True
    if neighbor_type not in ("sonic", "csonic"):
        is_sonic_neigh = False

    duthost = duthosts[enum_frontend_dut_hostname]
    dut_asn = tbinfo['topo']['properties']['configuration_properties']['common']['dut_asn']
    confed_asn = duthost.get_bgp_confed_asn()

    lldp_table = duthost.shell("show lldp table")['stdout'].split("\n")[3].split()
    neigh_name = lldp_table[1]
    dut_int = lldp_table[0]
    neigh_int = lldp_table[2]
    if duthost.is_multi_asic:
        asic_index = duthost.get_port_asic_instance(dut_int).asic_index
    else:
        asic_index = None

    if is_sonic_neigh:
        if nbrhosts[neigh_name]["host"].is_multi_asic:
            neigh_asic_index = nbrhosts[neigh_name]["host"].get_port_asic_instance(neigh_int).asic_index
        else:
            neigh_asic_index = None
    else:
        neigh_asic_index = None

    namespace = duthost.get_namespace_from_asic_id(asic_index)

    skip_hosts = duthost.get_asic_namespace_list()
    bgp_facts = duthost.bgp_facts(instance_id=asic_index)['ansible_facts']

    neigh_ip_v4 = None
    neigh_ip_v6 = None
    peer_group_v4 = None
    peer_group_v6 = None
    neigh_asn = dict()

    # verify sessions are established and gather neighbor information
    for k, v in bgp_facts['bgp_neighbors'].items():
        if v['description'].lower() not in skip_hosts:
            if v['description'] == neigh_name:
                if v['ip_version'] == 4:
                    neigh_ip_v4 = k
                    peer_group_v4 = v['peer group']
                    assert v['state'] == 'established'
                elif v['ip_version'] == 6:
                    neigh_ip_v6 = k
                    peer_group_v6 = v['peer group']
                    assert v['state'] == 'established'
            neigh_asn[v['description']] = v['remote AS']
            logger.debug(v['description'])

    # FRR / vtysh needs the advertised dut_asn, not the confed ASN
    dut_frr_asn = int(dut_asn)

    if (neigh_ip_v4 is None or neigh_ip_v6 is None or peer_group_v4 is None or
            peer_group_v6 is None or neigh_asn is None):
        pytest.skip("Failed to get neighbor info")

    neigh_bgp_config = tbinfo['topo']['properties']['configuration'][neigh_name]['bgp']
    peer_in_bgp_confed = neigh_bgp_config.get('peer_in_bgp_confed', False)
    dut_asn = int(confed_asn) if peer_in_bgp_confed else int(dut_asn)
    dut_ip_v4 = tbinfo['topo']['properties']['configuration'][neigh_name]['bgp']['peers'][dut_asn][0]
    dut_ip_v6 = tbinfo['topo']['properties']['configuration'][neigh_name]['bgp']['peers'][dut_asn][1].lower()

    neigh_eos_vrf = None
    neigh_eos_bgp_parents = None
    if not is_sonic_neigh:
        neigh_eos_bgp_parents = eos_bgp_neighbor_config_parents(
            tbinfo, nbrhosts, neigh_name, neigh_asn[neigh_name])
        if len(neigh_eos_bgp_parents) > 1 and neigh_eos_bgp_parents[1].startswith("vrf "):
            neigh_eos_vrf = neigh_eos_bgp_parents[1].split(None, 1)[1]

    neigh_namespace = DEFAULT_NAMESPACE
    mg_facts = duthost.get_extended_minigraph_facts(tbinfo)
    for dut_port, neigh in mg_facts['minigraph_neighbors'].items():
        if neigh_name == neigh['name']:
            neigh_namespace = neigh['namespace']
            break

    logger.debug(duthost.shell('show ip bgp summary')['stdout'])
    logger.debug(duthost.shell('show ipv6 bgp summary')['stdout'])

    dut_namespace = " -n " + namespace if duthost.is_multi_asic else ""
    vtysh_ns = " -n {}".format(asic_index) if duthost.is_multi_asic else ""
    cmd = "show ipv6 bgp neighbor {} received-routes {}".format(neigh_ip_v6, dut_namespace)
    dut_received_routes = duthost.shell(cmd, module_ignore_errors=True)['stdout']
    dut_nlri_routes = parse_dut_received_routes(dut_received_routes)
    dut_nlri_route = dut_nlri_routes[2]
    logger.debug("DUT NLRI route: {}".format(dut_nlri_route))

    neigh_host = nbrhosts[neigh_name]["host"]
    if is_sonic_neigh:
        logger.debug(neigh_host.shell('vtysh -n {} -c "clear bgp * soft"'.format(vtysh_ns)))
        cmd = "show ipv6 bgp neighbor {} received-routes".format(dut_ip_v6)
        neigh_nlri_routes = neigh_host.shell(cmd, module_ignore_errors=True)['stdout'].split('\n')
        pytest_assert(len(neigh_nlri_routes) >= 3, "Neighbor didn't receive enough routes")
        logger.debug("neighbor routes: {}".format(neigh_nlri_routes[len(neigh_nlri_routes) - 3]))
        neigh_nlri_route = neigh_nlri_routes[len(neigh_nlri_routes) - 3].split()[1]
    else:
        logger.debug(neigh_host.eos_command(commands=["clear bgp * soft"]))
        if neigh_eos_vrf:
            # EOS: vrf after received-routes (same pattern as "routes vrf", not "peers ... vrf ... received-routes")
            cmd = "show ipv6 bgp peers {} received-routes vrf {}".format(dut_ip_v6, neigh_eos_vrf)
        else:
            cmd = "show ipv6 bgp peers {} received-routes".format(dut_ip_v6)
        neigh_nlri_routes = [
            ln for ln in neigh_host.eos_command(commands=[cmd])['stdout'][0].split('\n') if ln.strip()
        ]
        pytest_assert(len(neigh_nlri_routes) >= 1, "Neighbor received-routes empty (cmd={})".format(cmd))
        neigh_nlri_route_output = neigh_nlri_routes[-1]
        logger.debug("neighbor routes: {}".format(neigh_nlri_route_output))
        parts = neigh_nlri_route_output.split()
        pytest_assert(len(parts) >= 3, "Unexpected neighbor NLRI line: {}".format(neigh_nlri_route_output))
        neigh_nlri_route = parts[2]

    setup_info = {
        'duthost': duthost,
        'neighhost': nbrhosts[neigh_name]["host"],
        'neigh_name': neigh_name,
        'dut_asn': dut_asn,
        'dut_frr_asn': dut_frr_asn,
        'neigh_asn': neigh_asn[neigh_name],
        'namespace': namespace,
        'dut_ip_v4': dut_ip_v4,
        'dut_ip_v6': dut_ip_v6,
        'neigh_ip_v4': neigh_ip_v4,
        'neigh_ip_v6': neigh_ip_v6,
        'peer_group_v4': peer_group_v4,
        'peer_group_v6': peer_group_v6,
        'dut_nlri_route': dut_nlri_route,
        'neigh_nlri_route': neigh_nlri_route,
        'neigh_namespace': neigh_namespace,
        'dut_namespace': dut_namespace,
        'vtysh_ns': vtysh_ns,
        'asic_index': asic_index,
        'neigh_asic_index': neigh_asic_index,
        'is_sonic_neigh': is_sonic_neigh,
        'neigh_eos_vrf': neigh_eos_vrf,
        'neigh_eos_bgp_parents': neigh_eos_bgp_parents,
    }

    eos_vrf_restore_config = None
    logger.debug("DUT BGP Config: {}".format(duthost.shell('show run bgp')['stdout']))
    if is_sonic_neigh:
        logger.debug("Neighbor BGP Config: {}".format(neigh_host.shell("show run bgp")['stdout']))
    else:
        neighbor_config = neigh_host.eos_command(commands=["show run | section bgp"])['stdout'][0]
        logger.debug("Neighbor BGP Config: {}".format(neighbor_config))
        if neigh_eos_vrf:
            eos_vrf_restore_config = _eos_vrf_restore_config(neighbor_config, neigh_eos_bgp_parents)
            setup_info["eos_nlri_route_map"] = "NLRI_IPV6_NH_" + uuid.uuid4().hex
            setup_info["eos_nlri_peer_group"] = "NLRI_" + uuid.uuid4().hex
        else:
            logger.debug(neigh_host.eos_config(
                backup=True,
                backup_options={'filename': EOS_NEIGH_BACKUP_CONFIG_FILE.format(neigh_host.hostname)},
            ))

    logger.debug('Setup_info: {}'.format(setup_info))

    yield setup_info

    try:
        if is_sonic_neigh:
            config_reload(nbrhosts[neigh_name]["host"], wait=60, is_dut=False)
        elif eos_vrf_restore_config is not None:
            try:
                with tempfile.NamedTemporaryFile(mode="w", suffix=".cfg") as backup:
                    backup.write(eos_vrf_restore_config)
                    backup.flush()
                    neigh_host.eos_config(src=backup.name, match="none", replace="line", verbose=False)
            finally:
                try:
                    if setup_info.get("eos_nlri_peer_group_created"):
                        neigh_host.eos_config(
                            lines=["no neighbor {} peer group".format(setup_info["eos_nlri_peer_group"])],
                            parents=neigh_eos_bgp_parents[:1],
                            match="none", replace="line", verbose=False,
                        )
                finally:
                    if setup_info.get("eos_nlri_route_map_created"):
                        neigh_host.eos_config(
                            lines=["no route-map {}".format(setup_info["eos_nlri_route_map"])],
                            match="none", replace="line", verbose=False,
                        )
        else:
            neigh_host.load_configuration(EOS_NEIGH_BACKUP_CONFIG_FILE.format(neigh_host.hostname))
    finally:
        config_reload(duthost, safe_reload=True, check_intf_up_ports=True, wait_for_bgp=True)


def test_nlri(setup):
    # show current adjacency
    cmd = "show ipv6 route {} {}".format(setup['dut_nlri_route'], setup['dut_namespace'])
    logger.debug("DUT Route from neighbor: {}".format(setup['duthost'].shell(cmd)['stdout']))
    if setup['is_sonic_neigh']:
        cmd = "show ipv6 route {}".format(setup['neigh_nlri_route'])
        logger.debug("Neighbor Route from DUT: {}".format(setup['neighhost'].shell(cmd)['stdout']))
    elif setup.get('neigh_eos_vrf'):
        cmd = "show ipv6 route vrf {} {}".format(setup['neigh_eos_vrf'], setup['neigh_nlri_route'])
        logger.debug("Neighbor Route from DUT: {}".format(setup['neighhost'].eos_command(commands=[cmd])['stdout'][0]))
    else:
        cmd = "show ipv6 route {}".format(setup['neigh_nlri_route'])
        logger.debug("Neighbor Route from DUT: {}".format(setup['neighhost'].eos_command(commands=[cmd])['stdout'][0]))

    # remove current neighbor adjacency
    cmd = 'vtysh {} -c "config" -c "router bgp {}" -c "no neighbor {} peer-group {}" \
        -c "no neighbor {} peer-group {}"'\
        .format(setup['vtysh_ns'], setup['dut_frr_asn'], setup['neigh_ip_v4'], setup['peer_group_v4'],
                setup['neigh_ip_v6'], setup['peer_group_v6'])
    setup['duthost'].shell(cmd, module_ignore_errors=True)
    logger.debug("DUT BGP Config After Neighbor Removal: {}".format(setup['duthost'].shell('show run bgp')['stdout']))

    if setup['is_sonic_neigh']:
        cmd = (
            'vtysh {} -c "config" -c "router bgp {}" -c "no neighbor {} peer-group {}" '
            '-c "no neighbor {} peer-group {}"'.format(
                setup['vtysh_ns'],
                setup['neigh_asn'],
                setup['dut_ip_v4'],
                setup['peer_group_v4'],
                setup['dut_ip_v6'],
                setup['peer_group_v6'],
            )
        )

        setup['neighhost'].shell(cmd, module_ignore_errors=True)
        logger.debug("Neighbor BGP Config After Neighbor Removal: {}".format(
            setup['neighhost'].shell(cmd="show run bgp")['stdout'])
        )
    else:
        cmds = [
            "no neighbor {}".format(setup['dut_ip_v4']),
            "no neighbor {}".format(setup['dut_ip_v6']),
        ]

        setup['neighhost'].eos_config(
            lines=cmds,
            parents=setup['neigh_eos_bgp_parents'],
        )

    wait_until(
        180,
        10,
        0,
        check_bgp_summary,
        setup['neighhost'],
        setup['dut_ip_v4'],
        False,
        setup['dut_ip_v6'],
        False,
        setup['is_sonic_neigh'],
        setup.get('neigh_eos_vrf'),
    )

    # clear BGP table
    cmd = 'vtysh {} -c "clear ip bgp * soft"'.format(setup['vtysh_ns'])
    setup['duthost'].shell(cmd)
    if setup['is_sonic_neigh']:
        cmd = 'vtysh -c "clear ip bgp * soft"'
        setup['neighhost'].shell(cmd)
    else:
        setup['neighhost'].eos_command(commands=["clear ip bgp * soft"])

    # verify route is no longer shared
    time.sleep(30)
    cmd = "show ipv6 route {} {}".format(setup['dut_nlri_route'], setup['dut_namespace'])
    dut_route_out = setup['duthost'].shell(cmd)['stdout']
    pytest_assert(
        setup['neigh_ip_v6'] not in get_addresses_from_show_route(dut_route_out),
        "neigh_ip_v6 route still exists in DUT",
    )

    if setup['is_sonic_neigh']:
        neigh_route_cmd_rm = "show ipv6 route {}".format(setup['neigh_nlri_route'])
        neigh_route_out = setup['neighhost'].shell(neigh_route_cmd_rm)['stdout']
    elif setup.get('neigh_eos_vrf'):
        neigh_route_cmd_rm = "show ipv6 route vrf {} {}".format(
            setup['neigh_eos_vrf'], setup['neigh_nlri_route'])
        neigh_route_out = setup['neighhost'].eos_command(commands=[neigh_route_cmd_rm])['stdout'][0]
    else:
        neigh_route_cmd_rm = "show ipv6 route {}".format(setup['neigh_nlri_route'])
        neigh_route_out = setup['neighhost'].eos_command(commands=[neigh_route_cmd_rm])['stdout'][0]

    pytest_assert(setup['dut_ip_v6'] not in neigh_route_out, "No route to IPv6 DUT.")

    # configure IPv4 peer config on DUT
    cmd = 'vtysh {} -c "config" -c "router bgp {}" -c "neighbor NLRI peer-group" -c "address-family ipv4 unicast" \
        -c "neighbor NLRI allowas-in" -c "neighbor NLRI send-community both" \
        -c "neighbor NLRI soft-reconfiguration inbound" -c "exit-address-family" -c "address-family ipv6 unicast" \
        -c "neighbor NLRI allowas-in" -c "neighbor NLRI send-community both" \
            -c "neighbor NLRI soft-reconfiguration inbound"'.format(setup['vtysh_ns'], setup['dut_frr_asn'])
    setup['duthost'].shell(cmd, module_ignore_errors=True)

    cmd = 'vtysh {} -c "config" -c "router bgp {}" -c "neighbor {} peer-group NLRI" -c "neighbor {} remote-as {}"\
        -c "address-family ipv4 unicast" -c "neighbor NLRI activate" -c "exit-address-family" \
        -c "address-family ipv6 unicast" -c "neighbor NLRI activate"'\
            .format(setup['vtysh_ns'], setup['dut_frr_asn'], setup['neigh_ip_v4'], setup['neigh_ip_v4'],
                    setup['neigh_asn'])
    setup['duthost'].shell(cmd, module_ignore_errors=True)
    logger.debug("DUT BGP Config After Peer Config: {}".format(setup['duthost'].shell('show run bgp')['stdout']))

    # configure IPv4 peer on neighbor
    if setup['is_sonic_neigh']:
        cmd = (
            'vtysh -c "config" -c "router bgp {}" -c "neighbor NLRI peer-group" '
            '-c "address-family ipv4 unicast" -c "neighbor NLRI allowas-in" '
            '-c "neighbor NLRI send-community both" -c "neighbor NLRI soft-reconfiguration inbound" '
            '-c "address-family ipv6 unicast" -c "neighbor NLRI activate" '
            '-c "neighbor NLRI allowas-in" -c "neighbor NLRI soft-reconfiguration inbound"'
        ).format(setup['neigh_asn'])
        setup['neighhost'].shell(cmd, module_ignore_errors=True)

        cmd = (
            'vtysh -c "config" -c "router bgp {}" -c "neighbor {} peer-group NLRI" -c "neighbor {} remote-as {}" '
            '-c "address-family ipv4 unicast" -c "neighbor NLRI activate"'
        ).format(setup['neigh_asn'], setup['dut_ip_v4'], setup['dut_ip_v4'], setup['dut_asn'])
        setup['neighhost'].shell(cmd, module_ignore_errors=True)
        logger.debug(
            "Neighbor BGP Config After Peer Config: {}".format(setup['neighhost'].shell('show run bgp')['stdout'])
        )
    else:
        # Get the IPv6 address of the neighbor interface to use as next-hop
        neigh_ipv6_addr = setup['neigh_ip_v6']

        # Configure route-map to set IPv6 next-hop for route advertisements.
        # This is needed because when advertising IPv6 NLRI over an IPv4 BGP session,
        # the IPv6 next-hop must be explicitly set. Without this route-map, the IPv6
        # routes would be advertised with an invalid or missing next-hop, causing the
        # DUT to reject them. The route-map sets the IPv6 next-hop to the neighbor's
        # own IPv6 address, ensuring the DUT can properly install the IPv6 routes.
        route_map = setup.get("eos_nlri_route_map", "SET_IPV6_NH_TO_SELF")
        setup["eos_nlri_route_map_created"] = True
        setup['neighhost'].eos_config(
            lines=[
                "set ipv6 next-hop {}".format(neigh_ipv6_addr),
            ],
            parents=["route-map {} permit 10".format(route_map)]
        )

        # Configure BGP peer-group at global level using eos_config
        peer_group = setup.get("eos_nlri_peer_group", "NLRI")
        setup["eos_nlri_peer_group_created"] = True
        setup['neighhost'].eos_config(
            lines=[
                "neighbor {} peer group".format(peer_group),
                "neighbor {} allowas-in".format(peer_group),
                "neighbor {} send-community".format(peer_group),
                "neighbor {} rib-in pre-policy retain all".format(peer_group),
                "neighbor {} peer group {}".format(setup['dut_ip_v4'], peer_group),
                "neighbor {} remote-as {}".format(setup['dut_ip_v4'], setup['dut_asn']),
            ],
            parents=setup['neigh_eos_bgp_parents'],
        )

        # Configure IPv6 address-family and activate the neighbor along with applying the route map
        setup['neighhost'].eos_config(
            lines=[
                "neighbor {} route-map {} out".format(peer_group, route_map),
                "neighbor {} activate".format(peer_group),
                ],
            parents=setup['neigh_eos_bgp_parents'] + ["address-family ipv6"],
        )

        logger.debug("Neighbor BGP Config After Peer Config: {}".format(
            setup['neighhost'].eos_command(commands=["show run | section bgp"])['stdout']
        ))

    wait_until(
        180,
        10,
        0,
        check_bgp_summary,
        setup['neighhost'],
        setup['dut_ip_v4'],
        True,
        setup['dut_ip_v6'],
        False,
        setup['is_sonic_neigh'],
        setup.get('neigh_eos_vrf'),
    )

    bgp_facts = setup['duthost'].bgp_facts(instance_id=setup['asic_index'])['ansible_facts']
    pytest_assert(bgp_facts['bgp_neighbors'][setup['neigh_ip_v4']]['state'] == 'established',
                  "Neighbor IPv4 state is no established.")

    # verify route is shared
    cmd = "show ipv6 route {} {}".format(setup['dut_nlri_route'], setup['dut_namespace'])
    pytest_assert(
        wait_until(
            180,
            15,
            0,
            check_dut_routing_entry, setup['duthost'], cmd, setup['dut_nlri_route'],
        ),
        "Routing entry for DUT not established.",
    )
    if setup['is_sonic_neigh']:
        neigh_route_cmd = "show ipv6 route {}".format(setup['neigh_nlri_route'])
    elif setup.get('neigh_eos_vrf'):
        neigh_route_cmd = "show ipv6 route vrf {} {}".format(
            setup['neigh_eos_vrf'], setup['neigh_nlri_route'])
    else:
        neigh_route_cmd = "show ipv6 route {}".format(setup['neigh_nlri_route'])

    def verify_neigh_route():
        if setup['is_sonic_neigh']:
            neigh_route_out = setup['neighhost'].shell(neigh_route_cmd)['stdout']
        else:
            neigh_route_out = setup['neighhost'].eos_command(commands=[neigh_route_cmd])['stdout'][0]
        return setup['neigh_nlri_route'] in neigh_route_out

    pytest_assert(
        wait_until(180, 15, 0, verify_neigh_route),
        f"Routing entry for {setup['neigh_nlri_route']} not established.")


def parse_dut_received_routes(command_output):
    lines = command_output.split('\n')
    combined_lines = []
    current_line = ""
    for line in lines:
        if line.startswith(" *>"):
            if current_line:
                combined_lines.append(current_line)

            current_line = line
        else:
            current_line += " " + line.strip()

    if current_line:
        combined_lines.append(current_line)

    # Regular expression to match the routes
    route_pattern = re.compile(r'^\s*\*>\s+([\da-fA-F:\/]+)\s+([\da-fA-F:]+)\s+.*$')
    routes = []
    for line in combined_lines:
        match = route_pattern.match(line)
        if match:
            network = match.group(1)
            routes.append(network)

    return routes


def check_bgp_summary(host, neighbor_v4, v4_present, neighbor_v6, v6_present, is_sonic_neigh, eos_vrf=None):
    if is_sonic_neigh:
        ipv4_sum = host.shell(cmd="show ip bgp summary")[u'stdout']
        is_present = neighbor_v4 in ipv4_sum
        if is_present != v4_present:
            return False

        ipv6_sum = host.shell(cmd="show ipv6 bgp summary")[u'stdout']
        is_present = neighbor_v6 in ipv6_sum
        if is_present != v6_present:
            return False
        return True
    else:
        if eos_vrf:
            ipv4_sum = host.eos_command(commands=["show ip bgp summary vrf {}".format(eos_vrf)])['stdout'][0]
            ipv6_sum = host.eos_command(commands=["show ipv6 bgp summary vrf {}".format(eos_vrf)])['stdout'][0]
        else:
            ipv4_sum = host.eos_command(commands=["show ip bgp summary"])['stdout'][0]
            ipv6_sum = host.eos_command(commands=["show ipv6 bgp summary"])['stdout'][0]
        is_present = neighbor_v4 in ipv4_sum
        if is_present != v4_present:
            return False

        is_present = neighbor_v6 in ipv6_sum
        if is_present != v6_present:
            return False
        return True


def get_addresses_from_show_route(cmd_output):
    matches = re.findall(r'\* ([^,]+), via', cmd_output)
    return set(matches)


def check_dut_routing_entry(duthost, cmd, route_to_check):
    dut_route_out = duthost.shell(cmd)['stdout']
    return "Routing entry for {}".format(route_to_check) in dut_route_out
