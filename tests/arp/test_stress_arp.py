import logging
import time
import pytest
import random
from .arp_utils import MacToInt, IntToMac, fdb_cleanup, BASE_MAC_PREFIX, \
                      clear_dut_arp_cache, get_fdb_dynamic_mac_count
import ptf.testutils as testutils
from tests.common.helpers.assertions import pytest_assert, pytest_require
from scapy.all import Ether, IPv6, ICMPv6ND_NS, ICMPv6NDOptSrcLLAddr, in6_getnsmac, \
                      in6_getnsma, inet_pton, inet_ntop, socket
from ipaddress import ip_address, ip_network
from tests.common.utilities import wait_until, increment_ipv6_addr, is_ipv6_only_topology
from tests.common.errors import RunAnsibleModuleFail


ARP_BASE_IP = "172.16.0.1/16"
ARP_SRC_MAC = "00:00:01:02:03:04"
ENTRIES_NUMBERS = 12000
TEST_CONNTRACK_TIMEOUT = 300
TEST_INCOMPLETE_NEIGHBOR_CNT = 10
ND_SRC_ADDR_PREFIX = "fc02:1000::"

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology('t0'),
    pytest.mark.dualtor_active_standby_toggle_to_enum_tor
]

LOOP_TIMES_LEVEL_MAP = {
    'debug': 1,
    'basic': 10,
    'confident': 50,
    'thorough': 100,
    'diagnose': 200
}


def get_frontend_asics(duthost):
    return duthost.frontend_asics if duthost.is_multi_asic else [duthost.asic_instance()]


def get_crm_resources(duthost, asic, resource, status):
    return duthost.get_crm_resources(asic.namespace).get("main_resources").get(resource).get(status)


def get_asic_fdb_dynamic_mac_count(duthost, asic):
    """
    Count the dynamic test MACs in the FDB of the ASIC. On multi-ASIC DUTs the FDB is kept per ASIC
    namespace, so 'show mac' is run for the namespace of the ASIC.
    """
    if not duthost.is_multi_asic:
        return get_fdb_dynamic_mac_count(duthost)
    res = duthost.command('show mac {}'.format(asic.cli_ns_option))
    return len([line for line in res['stdout_lines']
                if "dynamic" in line.lower() and BASE_MAC_PREFIX in line.lower()])


def asic_fdb_cleanup(duthost, asic):
    """ cleanup FDB of the ASIC """
    if not duthost.is_multi_asic:
        fdb_cleanup(duthost)
    elif get_asic_fdb_dynamic_mac_count(duthost, asic) != 0:
        duthost.command('fdbclear')
        pytest_assert(wait_until(200, 2, 0, lambda: get_asic_fdb_dynamic_mac_count(duthost, asic) == 0),
                      "FDB Table Cleanup failed")


def asic_ns_cmd(asic, cmd):
    """
    Return the shell command cmd to be run in the namespace of the ASIC (unchanged on single-ASIC DUTs)
    """
    return "{}sh -c '{}'".format(asic.ns_arg, cmd) if asic.ns_arg else cmd


@pytest.fixture(scope="function", autouse=True)
def ignore_errors_for_non_selected_dualtor_hosts(
    loganalyzer,
    duthosts,
    enum_rand_one_per_hwsku_frontend_hostname,
    tbinfo
):
    if 'dualtor' in tbinfo['topo']['name']:
        # There is a known issue which causes redundant route entry delete and reports an ERR log.
        # FYI, https://github.com/sonic-net/sonic-swss/issues/2579
        # This error can be safely ignored on standby
        standby_error_patterns = [
            ".*ERR swss#orchagent: :- meta_sai_validate_route_entry: object key SAI_OBJECT_TYPE_ROUTE_ENTRY:{\"dest\":\".*\",\"switch_id\":\"oid:.*\",\"vr\":\"oid:.*\"} doesn't exist",  # noqa: E501
        ]
        for duthost in duthosts:
            if duthost.hostname != enum_rand_one_per_hwsku_frontend_hostname:
                if loganalyzer and duthost.hostname in loganalyzer:
                    loganalyzer[duthost.hostname].ignore_regex.extend(standby_error_patterns)

        # The stress ARP flood overwhelms orchagent/muxorch on dualtor testbeds, causing transient
        # monit check failures while orchagent processes the neighbor/route churn (~18 min recovery).
        # These are expected during stress testing and not indicative of a real problem.
        # Tracked: ADO 37245786
        monit_error_patterns = [
            r".*ERR monit\[\d+\]: 'dualtorNeighborCheck' status failed.*",
            r".*ERR monit\[\d+\]: 'routeCheck' status failed.*",
        ]
        for duthost in duthosts:
            if loganalyzer and duthost.hostname in loganalyzer:
                loganalyzer[duthost.hostname].ignore_regex.extend(monit_error_patterns)
    yield


@pytest.fixture(autouse=True)
def arp_cache_fdb_cleanup(setup_dualtor_mux_ports, duthosts, tbinfo):
    """
    The fixture order guarantees mux state transition before cleanup to prevent misidentified Standby-phase errors.
    """
    is_ipv6_only = is_ipv6_only_topology(tbinfo)
    try:
        for dut in duthosts:
            for asic in get_frontend_asics(dut):
                clear_dut_arp_cache(dut, ns_option=asic.cli_ns_option, is_ipv6=is_ipv6_only)
                asic_fdb_cleanup(dut, asic)
    except RunAnsibleModuleFail as e:
        if 'Failed to send flush request: No such file or directory' in str(e):
            logger.warning("Failed to clear arp cache or cleanup fdb table, file may not exist yet")
        else:
            raise e

    time.sleep(5)

    yield

    # Ensure clean test environment even after failing
    try:
        for dut in duthosts:
            for asic in get_frontend_asics(dut):
                clear_dut_arp_cache(dut, ns_option=asic.cli_ns_option, is_ipv6=is_ipv6_only)
                asic_fdb_cleanup(dut, asic)
    except RunAnsibleModuleFail as e:
        if 'Failed to send flush request: No such file or directory' in str(e):
            logger.warning("Failed to clear arp cache or cleanup fdb table, file may not exist yet")
        else:
            raise e

    time.sleep(10)


def add_arp(ptf_intf_ipv4_addr, intf1_index, ptfadapter):
    ip_num = 0
    for arp_request_ip in ptf_intf_ipv4_addr:
        arp_request_ip = str(arp_request_ip)
        arp_src_mac = IntToMac(MacToInt(ARP_SRC_MAC) + ip_num)
        ip_num += 1
        pkt = testutils.simple_arp_packet(pktlen=60,
                                          eth_dst='ff:ff:ff:ff:ff:ff',
                                          eth_src=arp_src_mac,
                                          vlan_pcp=0,
                                          arp_op=2,
                                          ip_snd=arp_request_ip,
                                          ip_tgt=arp_request_ip,
                                          hw_snd=arp_src_mac,
                                          hw_tgt='ff:ff:ff:ff:ff:ff'
                                          )
        # Add a short delay to avoid packet loss
        time.sleep(0.01)
        testutils.send_packet(ptfadapter, intf1_index, pkt)
    logger.info("Sending {} arp entries".format(ip_num))


def genrate_ipv4_ip():
    ipv4_addr = ip_network(ARP_BASE_IP.encode().decode(), strict=False)
    ptf_intf_ipv4_hosts = ipv4_addr.hosts()
    return list(ptf_intf_ipv4_hosts)


def test_ipv4_arp(duthosts, enum_rand_one_per_hwsku_frontend_hostname, enum_frontend_asic_index,
                  garp_enabled, ip_and_intf_info, intfs_for_test,
                  ptfadapter, get_function_completeness_level):
    """
    Send gratuitous ARP (GARP) packet sfrom the PTF to the DUT

    The DUT should learn the (previously unseen) ARP info from the packet
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    # The test port is on this ASIC; on multi-ASIC DUTs CRM, FDB and neighbors are per ASIC
    asic = duthost.asic_instance(enum_frontend_asic_index)
    normalized_level = get_function_completeness_level
    if normalized_level is None:
        normalized_level = "debug"
    asic_type = duthost.facts['asic_type']
    ipv4_available = get_crm_resources(duthost, asic, "ipv4_neighbor", "available")
    fdb_available = get_crm_resources(duthost, asic, "fdb_entry", "available")
    pytest_assert(ipv4_available > 0 and fdb_available > 0, "Entries have been filled")

    arp_available = min(min(ipv4_available, fdb_available), ENTRIES_NUMBERS)
    # Limit ARP scale based on available NH entries
    asic_type = duthost.facts["asic_type"]
    if 'cisco-8000' in asic_type:
        ipv4_nh_available = get_crm_resources(duthost, asic, "ipv4_nexthop", "available")
        arp_available = min(arp_available, ipv4_nh_available)

    pytest_require(garp_enabled, 'Gratuitous ARP not enabled for this device')
    ptf_intf_ipv4_hosts = genrate_ipv4_ip()
    ptf_intf_ipv4_hosts = ptf_intf_ipv4_hosts[1:arp_available + 1]
    _, _, intf1_index, _, = intfs_for_test

    loop_times = LOOP_TIMES_LEVEL_MAP[normalized_level]

    while loop_times > 0:
        loop_times -= 1
        try:
            add_arp(ptf_intf_ipv4_hosts, intf1_index, ptfadapter)
            if asic_type != 'vs':
                # There is a certain probability of hash collision, we set the percentage as 1% here
                # The entries we add will not exceed 10000, so the number we tolerate is 100
                logger.debug("Expected route number: {}, real route number {}"
                             .format(arp_available, get_asic_fdb_dynamic_mac_count(duthost, asic)))
                pytest_assert(wait_until(40, 1, 0,
                                         lambda: abs(arp_available -
                                                     get_asic_fdb_dynamic_mac_count(duthost, asic)) < 250),
                              "ARP Table Add failed")
        finally:
            try:
                clear_dut_arp_cache(duthost, ns_option=asic.cli_ns_option)
                asic_fdb_cleanup(duthost, asic)
            except RunAnsibleModuleFail as e:
                if 'Failed to send flush request: No such file or directory' in str(e):
                    logger.warning("Failed to clear arp cache, file may not exist yet")
                else:
                    raise e

            time.sleep(5)


def generate_global_addr(mac, prefix=ND_SRC_ADDR_PREFIX):
    parts = mac.split(":")
    parts.insert(3, "ff")
    parts.insert(4, "fe")
    parts[0] = "{:x}".format(int(parts[0], 16) ^ 2)

    ipv6Parts = []
    for i in range(0, len(parts), 2):
        ipv6Parts.append("".join(parts[i:i+2]))
    ipv6 = "{}{}".format(prefix, ":".join(ipv6Parts))
    ipv6 = str(ip_address(ipv6.encode().decode()))
    return ipv6


# generate neighbor solicitation packet for test
def ipv6_packets_for_test(ip_and_intf_info, fake_src_mac, fake_src_addr):
    _, _, src_addr_v6, _, _ = ip_and_intf_info
    fake_src_mac = fake_src_mac

    tgt_addr = increment_ipv6_addr(src_addr_v6)
    multicast_tgt_addr = in6_getnsma(inet_pton(socket.AF_INET6, tgt_addr))
    multicast_tgt_mac = in6_getnsmac(multicast_tgt_addr)

    ns_pkt = Ether(src=fake_src_mac, dst=multicast_tgt_mac)
    ns_pkt /= IPv6(dst=inet_ntop(socket.AF_INET6, multicast_tgt_addr), src=fake_src_addr)
    ns_pkt /= ICMPv6ND_NS(tgt=tgt_addr)
    ns_pkt /= ICMPv6NDOptSrcLLAddr(lladdr=fake_src_mac)

    return ns_pkt


def get_src_addr_prefix(duthost, ip_and_intf_info):
    """
    Return the prefix of the source addresses of the test neighbors: the /64 of the VLAN of the test port on
    multi-ASIC DUTs, where every ASIC has its own VLAN, or ND_SRC_ADDR_PREFIX otherwise
    """
    if not duthost.is_multi_asic:
        return ND_SRC_ADDR_PREFIX
    _, _, ptf_addr_v6, _, _ = ip_and_intf_info
    return str(ip_network("{}/64".format(ptf_addr_v6), strict=False).network_address)


def add_nd(ptfadapter, ip_and_intf_info, ptf_intf_index, nd_available, src_addr_prefix=ND_SRC_ADDR_PREFIX):
    for entry in range(0, nd_available):
        nd_entry_mac = IntToMac(MacToInt(ARP_SRC_MAC) + entry)
        fake_src_addr = generate_global_addr(nd_entry_mac, src_addr_prefix)
        ns_pkt = ipv6_packets_for_test(ip_and_intf_info, nd_entry_mac, fake_src_addr)
        # Add a short delay to avoid packet loss
        time.sleep(0.01)
        testutils.send_packet(ptfadapter, ptf_intf_index, ns_pkt)
    logger.info("Sending {} ipv6 neighbor entries".format(nd_available))


def test_ipv6_nd(duthosts, enum_rand_one_per_hwsku_frontend_hostname, enum_frontend_asic_index,
                 ptfhost, config_facts, tbinfo, ip_and_intf_info,
                 ptfadapter, get_function_completeness_level):
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    asic = duthost.asic_instance(enum_frontend_asic_index)
    is_ipv6_only = is_ipv6_only_topology(tbinfo)
    _, _, ptf_intf_ipv6_addr, _, ptf_intf_index = ip_and_intf_info
    ptf_intf_ipv6_addr = increment_ipv6_addr(ptf_intf_ipv6_addr)
    pytest_require(ptf_intf_ipv6_addr is not None, 'No IPv6 VLAN address configured on device')

    normalized_level = get_function_completeness_level
    if normalized_level is None:
        normalized_level = "debug"
    asic_type = duthost.facts['asic_type']
    loop_times = LOOP_TIMES_LEVEL_MAP[normalized_level]
    ipv6_available = get_crm_resources(duthost, asic, "ipv6_neighbor", "available")
    fdb_available = get_crm_resources(duthost, asic, "fdb_entry", "available")
    pytest_assert(ipv6_available > 0 and fdb_available > 0, "Entries have been filled")

    nd_available = min(min(ipv6_available, fdb_available), ENTRIES_NUMBERS)
    asic_type = duthost.facts["asic_type"]
    if 'cisco-8000' in asic_type:
        ipv6_nh_available = get_crm_resources(duthost, asic, "ipv6_nexthop", "available")
        nd_available = min(nd_available, ipv6_nh_available)
    src_addr_prefix = get_src_addr_prefix(duthost, ip_and_intf_info)
    while loop_times > 0:
        loop_times -= 1
        try:
            add_nd(ptfadapter, ip_and_intf_info, ptf_intf_index, nd_available, src_addr_prefix)
            if asic_type != 'vs':
                # There is a certain probability of hash collision, we set the percentage as 1% here
                # The entries we add will not exceed 10000, so the number we tolerate is 100
                logger.debug("Expected route number: {}, real route number {}"
                             .format(nd_available, get_asic_fdb_dynamic_mac_count(duthost, asic)))
                pytest_assert(wait_until(40, 1, 0,
                                         lambda: abs(nd_available -
                                                     get_asic_fdb_dynamic_mac_count(duthost, asic)) < 250),
                              "Neighbor Table Add failed")
        finally:
            try:
                clear_dut_arp_cache(duthost, ns_option=asic.cli_ns_option, is_ipv6=is_ipv6_only)
                asic_fdb_cleanup(duthost, asic)
            except RunAnsibleModuleFail as e:
                if 'Failed to send flush request: No such file or directory' in str(e):
                    logger.warning("Failed to clear arp cache, file may not exist yet")
                else:
                    raise e
            # Wait for 10 seconds before starting next loop
            time.sleep(10)


def send_ipv6_echo_request(ptfadapter, dut_mac, ip_and_intf_info, ptf_intf_index, nd_available, tgt_cnt,
                           src_addr_prefix=ND_SRC_ADDR_PREFIX):
    for i in range(tgt_cnt):
        entry = random.randrange(0, nd_available)
        nd_entry_mac = IntToMac(MacToInt(ARP_SRC_MAC) + entry)
        fake_src_addr = generate_global_addr(nd_entry_mac, src_addr_prefix)
        _, _, src_addr_v6, _, _ = ip_and_intf_info
        tgt_addr = increment_ipv6_addr(src_addr_v6)
        er_pkt = testutils.simple_icmpv6_packet(eth_dst=dut_mac,
                                                eth_src=nd_entry_mac,
                                                ipv6_src=fake_src_addr,
                                                ipv6_dst=tgt_addr,
                                                icmp_type=128,
                                                )
        identifier = random.randint(10000, 50000)
        er_pkt.load = identifier.to_bytes(2, "big") + b"D" * 40
        testutils.send_packet(ptfadapter, ptf_intf_index, er_pkt)


def test_ipv6_nd_incomplete(duthosts, enum_rand_one_per_hwsku_frontend_hostname, enum_frontend_asic_index,
                            ptfhost, config_facts, tbinfo, ip_and_intf_info,
                            ptfadapter, get_function_completeness_level, proxy_arp_enabled):
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    # The test traffic is received in the namespace of this ASIC on multi-ASIC DUTs, so the conntrack and
    # neighbor state is read there (asic.ns_arg is empty on single-ASIC DUTs)
    asic = duthost.asic_instance(enum_frontend_asic_index)
    ns_arg = asic.ns_arg
    _, _, ptf_intf_ipv6_addr, _, ptf_intf_index = ip_and_intf_info
    ptf_intf_ipv6_addr = increment_ipv6_addr(ptf_intf_ipv6_addr)
    is_ipv6_only = is_ipv6_only_topology(tbinfo)
    pytest_require(proxy_arp_enabled, 'Proxy ARP not enabled for all VLANs')
    pytest_require(ptf_intf_ipv6_addr is not None, 'No IPv6 VLAN address configured on device')

    ipv6_available = get_crm_resources(duthost, asic, "ipv6_neighbor", "available")
    fdb_available = get_crm_resources(duthost, asic, "fdb_entry", "available")
    pytest_assert(ipv6_available > 0 and fdb_available > 0, "Entries have been filled")

    nd_available = min(min(ipv6_available, fdb_available), ENTRIES_NUMBERS)
    tgt_incomplete_neighbor_cnt = min(nd_available, TEST_INCOMPLETE_NEIGHBOR_CNT)

    max_conntrack = int(duthost.command(ns_arg + "cat /proc/sys/net/netfilter/nf_conntrack_max")["stdout"])
    logger.info("nf_conntrack_max: {}".format(max_conntrack))
    # we test a small portion of max_conntrack to see the increase
    tgt_conntrack_cnt = int(max_conntrack * 0.1)

    conntrack_cnt_pre = int(duthost.command(ns_arg + "cat /proc/sys/net/netfilter/nf_conntrack_count")["stdout"])
    logger.info("nf_conntrack_count pre test: {}".format(conntrack_cnt_pre))

    pytest_assert("[UNREPLIED]" not in duthost.command(ns_arg + "sudo conntrack -f ipv6 -L dying")["stdout"],
                  "unreplied icmpv6 requests ended up in the dying list before test is run")

    orig_conntrack_icmpv6_timeout = int(duthost.command(ns_arg + "cat /proc/sys/net/netfilter/"
                                                        "nf_conntrack_icmpv6_timeout")["stdout"])
    logger.info("original nf_conntrack_icmpv6_timeout: {}".format(orig_conntrack_icmpv6_timeout))

    try:
        clear_dut_arp_cache(duthost, ns_option=asic.cli_ns_option, is_ipv6=is_ipv6_only)

        duthost.command(ns_arg + "conntrack -F")

        duthost.shell(asic_ns_cmd(asic, "echo {} > /proc/sys/net/netfilter/nf_conntrack_icmpv6_timeout"
                                  .format(TEST_CONNTRACK_TIMEOUT)))
        logger.info("setting nf_conntrack_icmpv6_timeout to {}".format(TEST_CONNTRACK_TIMEOUT))

        router_mac = asic.get_router_mac() if duthost.is_multi_asic else duthost.facts["router_mac"]
        send_ipv6_echo_request(ptfadapter, router_mac, ip_and_intf_info,
                               ptf_intf_index, tgt_incomplete_neighbor_cnt, tgt_conntrack_cnt,
                               get_src_addr_prefix(duthost, ip_and_intf_info))

        conntrack_cnt_post = int(duthost.command(ns_arg + "cat /proc/sys/net/netfilter/nf_conntrack_count")["stdout"])
        logger.info("nf_conntrack_count post test: {}".format(conntrack_cnt_post))

        pytest_assert((conntrack_cnt_post - conntrack_cnt_pre) < tgt_conntrack_cnt,
                      "{} echo requests cause large increase in conntrack entries".format(tgt_conntrack_cnt))

        pytest_assert("[UNREPLIED]" not in duthost.command(ns_arg + "conntrack -f ipv6 -L dying")["stdout"],
                      "unreplied icmpv6 requests ended up in the dying list")

        logger.info("neighbors in INCOMPLETE state: {}"
                    .format(duthost.command(ns_arg + "ip -6 neigh")["stdout"].count("INCOMPLETE")))

    finally:
        duthost.shell(asic_ns_cmd(asic, "echo {} > /proc/sys/net/netfilter/nf_conntrack_icmpv6_timeout"
                                  .format(orig_conntrack_icmpv6_timeout)))
        logger.info("setting nf_conntrack_icmpv6_timeout back to {}".format(orig_conntrack_icmpv6_timeout))

        duthost.command(ns_arg + "conntrack -F")

        clear_dut_arp_cache(duthost, ns_option=asic.cli_ns_option, is_ipv6=is_ipv6_only)
