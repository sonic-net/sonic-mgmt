import pytest
import logging
import ptf.testutils as testutils
import ptf.mask as mask
import time

from functools import partial
from netaddr import IPNetwork, NOHOST
from tests.common.helpers.assertions import pytest_assert
from scapy.all import IP, Ether

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology('t0')
]


@pytest.fixture(scope='module')
def vlan_ports_setup(duthosts, rand_one_dut_hostname, request):
    """
    Setup:      Brings down all member ports of a VLAN.
    Teardown:   Restores the admin state of all member ports of the VLAN selected in the Setup phase.
    Returns:    The VLAN name and the ASIC of the VLAN on multi-ASIC DUTs (None on single-ASIC DUTs).
    """
    duthost = duthosts[rand_one_dut_hostname]
    asic = None
    vlan_brief = {}
    if duthost.is_multi_asic:
        # The VLANs are configured in the ASIC namespaces and the ASICs may not be connected to each other,
        # so use a VLAN of a single ASIC: the first front-end ASIC that has one.
        for asic in duthost.frontend_asics:
            vlan_members_facts = asic.config_facts(source='running', verbose=False)['ansible_facts'].get('VLAN_MEMBER')
            vlan_brief = {vlan: {"members": list(members)} for vlan, members in (vlan_members_facts or {}).items()}
            if vlan_brief:
                break
    else:
        vlan_brief = duthost.get_vlan_brief()
    if not vlan_brief:
        pytest.skip("The testbed does not have any VLANs.")
    # Selecting the first VLAN in 'vlan_brief'
    vlan_name = next(iter(vlan_brief))
    vlan_members = vlan_brief[vlan_name]["members"]
    ifs_status = duthost.get_interfaces_status(asic.namespace if asic else None)
    vlan_up_members = [port for port in vlan_members if ifs_status[port]["admin"] == "up"]
    logger.info(f"Bringing down all member ports of {vlan_name}...")
    if asic is None:
        for vlan_up_port in vlan_up_members:
            # A shutdown command may change state before reporting a failure.
            request.addfinalizer(partial(duthost.shell, f"sudo config interface startup {vlan_up_port}"))
            duthost.shell(f"sudo config interface shutdown {vlan_up_port}")
    elif vlan_up_members:
        # Use one command per action, a VLAN may have hundreds of members.
        ports = ",".join(vlan_up_members)
        request.addfinalizer(partial(duthost.shell, f"sudo config interface {asic.cli_ns_option} startup {ports}"))
        duthost.shell(f"sudo config interface {asic.cli_ns_option} shutdown {ports}")
    time.sleep(5)  # Sleep for 5 seconds to ensure T1 switches update their routing table
    return vlan_name, asic


def is_route_advertised(route_info):
    """
    Returns True if a neighbor's get_route() output contains the prefix.
    EOS neighbors return 'vrfs.default.bgpRouteEntries'; SONiC/FRR neighbors return
    'show bgp ... json' output with a 'paths' list.
    """
    if "vrfs" in route_info:
        return bool(route_info["vrfs"]["default"]["bgpRouteEntries"])
    return bool(route_info.get("paths"))


def test_vlan_ports_down(vlan_ports_setup, duthosts, rand_one_dut_hostname, nbrhosts, tbinfo, ptfadapter):
    """
    Asserts the following conditions when all member ports of a VLAN interface are down:
        1. The VLAN interface's oper status remains Up.
        2. The VLAN's subnet IP is advertised to the T1 neighbors.
        3. The IP decapsulation feature works for packets that are sent to the VLAN interfaces's IP address.

    Supports dual-stack, IPv4-only, and IPv6-only topologies.
    """
    duthost = duthosts[rand_one_dut_hostname]
    vlan_name, asic = vlan_ports_setup

    # Gather IPv4 and IPv6 interface info; either may be absent depending on topology
    ip_interfaces = (asic or duthost).show_ip_interface()["ansible_facts"]["ip_interfaces"]
    vlan_has_ipv4 = vlan_name in ip_interfaces
    vlan_info = ip_interfaces.get(vlan_name)

    if asic is None:
        ipv6_interfaces = duthost.show_ipv6_interfaces()
    else:
        ipv6_interfaces = {
            intf: {"oper": info["oper_state"], "ipv6 address/mask": f"{info['ipv6']}/{info['prefix_len']}"}
            for intf, info in asic.show_ipv6_interface()["ansible_facts"]["ipv6_interfaces"].items()
        }
    vlan_has_ipv6 = vlan_name in ipv6_interfaces
    vlan_info_ipv6 = ipv6_interfaces.get(vlan_name)

    if not vlan_has_ipv4 and not vlan_has_ipv6:
        pytest.fail(f"{vlan_name} has neither IPv4 nor IPv6 address configured.")

    # 1. Check VLAN oper status
    logger.info(f"Checking if {vlan_name} is oper UP...")
    if vlan_has_ipv4:
        pytest_assert(vlan_info["oper_state"] == "up", f"{vlan_name} is operationally down (IPv4).")
    if vlan_has_ipv6:
        pytest_assert(vlan_info_ipv6["oper"] == "up", f"{vlan_name} is operationally down (IPv6).")

    # 2. Check BGP route advertisement on T1 neighbors
    logger.info("Checking BGP routes on T1 neighbors...")
    vlan_subnet = None
    vlan_subnet_ipv6 = None
    if vlan_has_ipv4:
        vlan_subnet = str(IPNetwork(f"{vlan_info['ipv4']}/{vlan_info['prefix_len']}", flags=NOHOST))
    if vlan_has_ipv6:
        vlan_subnet_ipv6 = str(IPNetwork(vlan_info_ipv6["ipv6 address/mask"], flags=NOHOST))

    # On multi-ASIC DUTs only the neighbors of the VLAN's ASIC are expected to learn the VLAN subnet.
    asic_mg_facts = None
    asic_nbr_names = None
    if asic is not None:
        asic_mg_facts = asic.get_extended_minigraph_facts(tbinfo)
        asic_nbr_names = {nbr["name"] for nbr in asic_mg_facts["minigraph_neighbors"].values()}

    nbrcount = 0
    for nbrname, nbrhost in nbrhosts.items():
        if 'PT0' in nbrname:
            # Skip PT0 neighbors as only specific routes are being advertised to them.
            continue
        if asic_nbr_names is not None and nbrname not in asic_nbr_names:
            continue
        nbrhost = nbrhost["host"]
        route_info = None
        route_info_ipv6 = None
        try:
            # Only neighbor access is guarded here; the advertisement assertions are made below so that
            # a genuinely missing route fails the test instead of being treated as an unreachable neighbor.
            if vlan_subnet:
                logger.info(f"Checking IPv4 routes on {nbrname}...")
                route_info = nbrhost.get_route(vlan_subnet)
            if vlan_subnet_ipv6:
                logger.info(f"Checking IPv6 routes on {nbrname}...")
                route_info_ipv6 = nbrhost.get_route(vlan_subnet_ipv6)
        except Exception:
            # nbrhost might be unreachable. Skip it.
            logger.info(f"{nbrname} might be unreachable.")
            continue
        if vlan_subnet:
            pytest_assert(is_route_advertised(route_info),
                          f"{vlan_name}'s IPv4 subnet is not advertised to the T1 neighbor {nbrname}.")
        if vlan_subnet_ipv6:
            pytest_assert(is_route_advertised(route_info_ipv6),
                          f"{vlan_name}'s IPv6 subnet is not advertised to the T1 neighbor {nbrname}.")
        nbrcount += 1
    if nbrcount == 0:
        pytest.skip("Could not get routing info from any T1 neighbors.")

    # 3. IP-in-IP decapsulation test (IPv4 only; requires VLAN IPv4 address)
    if duthost.facts["asic_type"].lower() == "vs":
        logger.info("Skipping IP-in-IP decapsulation test for the 'vs' ASIC type.")
        return
    if not vlan_has_ipv4:
        logger.info("Skipping IP-in-IP decapsulation test: VLAN has no IPv4 address (IPv6-only topology).")
        return

    cfggen_ns = f" {asic.cli_ns_option}" if asic else ""
    ip_decap_result = duthost.shell(
        f"sonic-cfggen -d{cfggen_ns} -v 'SYSTEM_DEFAULTS.ip_decap.status'",
        module_ignore_errors=True
    )
    ip_decap_status = ip_decap_result.get("stdout", "").strip().lower()
    if ip_decap_status == "disabled":
        pytest.skip("IP-in-IP decapsulation is disabled on this DUT")

    logger.info("Starting the IP-in-IP decapsulation test...")
    # On multi-ASIC DUTs send from and expect on the ports of the VLAN's ASIC only.
    mg_facts = asic_mg_facts if asic is not None else duthost.get_extended_minigraph_facts(tbinfo)
    if mg_facts["minigraph_portchannels"]:
        # Use the first Ethernet port associated with the first portchannel to send test packets to the DUT
        portchannel_info = next(iter(mg_facts["minigraph_portchannels"].values()))
        ptf_src_port = portchannel_info["members"][0]
        ptf_src_port_index = mg_facts["minigraph_ptf_indices"][ptf_src_port]
    else:
        # for topology which has no portchannel, use the first uplink port to send test packets to the DUT
        upstream_intfs = mg_facts['minigraph_interfaces']
        intfs_to_t1 = [_intf['attachto'] for _intf in upstream_intfs]
        ptf_src_port = intfs_to_t1[0]
        ptf_src_port_index = mg_facts["minigraph_ptf_indices"][ptf_src_port]

    ptf_dst_port_indices = list(mg_facts["minigraph_ptf_indices"].values())
    # Test IPv4 in IPv4 decapsulation.
    # Outer IP packet:
    #   src: 1.1.1.1
    #   dst: VLAN interface's IPv4 address
    # Inner IP packet:
    #   src: 2.2.2.2
    #   dst: 3.3.3.3
    # Expectation: The T0 switch (DUT) decapsulates the outer IP packet and sends
    # the inner IP packet to the default gateway (one of the connected T1 switches).
    router_mac = asic.get_router_mac() if asic else duthost.facts["router_mac"]
    inner_pkt = testutils.simple_udp_packet(ip_src="2.2.2.2",
                                            ip_dst="3.3.3.3")
    outer_pkt = testutils.simple_ipv4ip_packet(eth_src=ptfadapter.dataplane.get_mac(0, ptf_src_port_index),
                                               eth_dst=router_mac,
                                               ip_src="1.1.1.1",
                                               ip_dst=vlan_info["ipv4"],
                                               inner_frame=inner_pkt["IP"])
    exp_pkt = inner_pkt.copy()
    exp_pkt = mask.Mask(exp_pkt)
    exp_pkt.set_do_not_care_packet(Ether, "src")
    exp_pkt.set_do_not_care_packet(Ether, "dst")
    exp_pkt.set_do_not_care_packet(IP, "ttl")
    exp_pkt.set_do_not_care_packet(IP, "chksum")
    exp_pkt.set_do_not_care_packet(IP, "tos")
    ptfadapter.dataplane.flush()
    logger.info("Sending the IP-in-IP packet...")
    testutils.send(ptfadapter, ptf_src_port_index, outer_pkt)
    logger.info("IP-in-IP packet sent.")
    testutils.verify_packet_any_port(ptfadapter, exp_pkt, ports=ptf_dst_port_indices, timeout=20)
