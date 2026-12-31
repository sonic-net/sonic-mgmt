"""Check how fast FRR or QUAGGA will send updates to neighbors."""

import ipaddress
import logging
import os
import pytest
import time
import six

from datetime import datetime
from scapy.all import sniff, IP, IPv6
from scapy.contrib import bgp

from tests.bgp.bgp_helpers import (
        capture_bgp_packages_to_file,
        fetch_and_delete_pcap_file,
        is_neighbor_sessions_established,
        check_routes_presence
)
from tests.common.helpers.bgp import BGPNeighbor
from tests.common.utilities import wait_until
from tests.common.utilities import is_ipv6_only_topology

from tests.common.helpers.assertions import pytest_assert
from tests.common.dualtor.dual_tor_common import active_active_ports  # noqa:F401
from tests.common.dualtor.dual_tor_common import active_standby_ports  # noqa:F401
from tests.common.dualtor.dual_tor_utils import validate_active_active_dualtor_setup    # noqa:F401
from tests.common.dualtor.mux_simulator_control import mux_server_url  # noqa:F401
from tests.common.dualtor.mux_simulator_control import toggle_all_simulator_ports_to_enum_rand_one_per_hwsku_frontend_host_m    # noqa:F401 E501
from tests.common.helpers.constants import DEFAULT_NAMESPACE


pytestmark = [
    pytest.mark.topology("any", "t1-multi-asic"),
]

PEER_COUNT = 2
BGP_LOG_TMPL = "/tmp/bgp%d.pcap"
BGP_DOWN_LOG_TMPL = "/tmp/bgp_down.pcap"
# Route-map and prefix-list names used to restrict outbound routes
# to ExaBGP neighbors so the DUT does not flood them with the full
# routing table (see https://github.com/sonic-net/sonic-mgmt/issues/22391)
TEST_ROUTES_PREFIX_LIST = "PL_BGP_UPDATE_TEST"
TEST_ROUTES_ROUTE_MAP = "RM_BGP_UPDATE_TEST"
ANNOUNCED_SUBNETS = [
    "10.10.100.0/27",
    "10.10.100.32/27",
    "10.10.100.64/27",
    "10.10.100.96/27",
    "10.10.100.128/27",
]
ANNOUNCED_SUBNETS_V6 = [
    "fc00:10::/64",
    "fc00:11::/64",
    "fc00:12::/64",
    "fc00:13::/64",
    "fc00:14::/64",
]
NEIGHBOR_ASN0 = 61000
NEIGHBOR_ASN1 = 61001
NEIGHBOR_PORT0 = 11000
NEIGHBOR_PORT1 = 11001
WAIT_TIMEOUT = 120


def _apply_outbound_route_filter(duthost, dut_asn, neighbor_ips, is_v6, namespace=DEFAULT_NAMESPACE,
                                 apply_inbound=False):
    """Apply an outbound route-map to ExaBGP neighbors so the DUT only
    advertises the test prefixes (10.10.100.0/24 or fc00:10::/28) instead
    of the full routing table.  Without this, ExaBGP sessions flap on
    topologies where the test neighbors share routed interfaces with real
    BGP peers (e.g. M0 L3 scenario).

    See: https://github.com/sonic-net/sonic-mgmt/issues/22391
    """
    if is_v6:
        # Cover fc00:10::/64 through fc00:14::/64 (and the whole fc00:10::/28 block)
        prefix_match = "fc00:10::/28 le 64"
    else:
        prefix_match = "10.10.100.0/24 le 32"

    pfx_kw = "ipv6" if is_v6 else "ip"
    vtysh_cmds = [
        "configure terminal",
        "{} prefix-list {} seq 10 permit {}".format(pfx_kw, TEST_ROUTES_PREFIX_LIST, prefix_match),
        "route-map {} permit 10".format(TEST_ROUTES_ROUTE_MAP),
        "match {} address prefix-list {}".format(pfx_kw, TEST_ROUTES_PREFIX_LIST),
        "exit",
        "route-map {} deny 20".format(TEST_ROUTES_ROUTE_MAP),
        "exit",
    ]
    if apply_inbound:
        # On BGP confederation topologies the DUT's inbound policy for the
        # confed peer-group (e.g. AZNGHub) tags routes with the no-export
        # community via the FROM_BGP_PEER_V4/FROM_BGP_PEER_V6 route-maps, which
        # stops the DUT from re-advertising the test routes to the second ExaBGP
        # neighbor. Bind a permissive inbound route-map on these neighbors: it
        # overrides the peer-group inbound policy, so the no-export community is
        # never applied in the first place (the route-map does not strip
        # communities).
        vtysh_cmds.append("route-map {}_IN permit 10".format(TEST_ROUTES_ROUTE_MAP))
        vtysh_cmds.append("exit")
    vtysh_cmds.append("router bgp {}".format(dut_asn))
    vtysh_cmds.append("address-family {} unicast".format("ipv6" if is_v6 else "ipv4"))
    for ip in neighbor_ips:
        vtysh_cmds.append("neighbor {} route-map {} out".format(ip, TEST_ROUTES_ROUTE_MAP))
        if apply_inbound:
            vtysh_cmds.append("neighbor {} route-map {}_IN in".format(ip, TEST_ROUTES_ROUTE_MAP))
    vtysh_cmds.append("exit")  # exit address-family
    vtysh_cmds.append("exit")  # exit router bgp

    cmd = "vtysh {}".format(" ".join("-c '{}'".format(c) for c in vtysh_cmds))
    cmd = duthost.get_vtysh_cmd_for_namespace(cmd, namespace)
    duthost.shell(cmd)

    # Soft-reset outbound so the filter takes effect immediately.
    # Note: FRR vtysh syntax differs between v4 and v6:
    #   v4: clear ip bgp <neighbor> soft out
    #   v6: clear bgp ipv6 <neighbor> soft out  (word order is 'bgp ipv6', not 'ipv6 bgp')
    clear_af = "bgp ipv6" if is_v6 else "ip bgp"
    for ip in neighbor_ips:
        cmd = "vtysh -c 'clear {} {} soft out'".format(clear_af, ip)
        cmd = duthost.get_vtysh_cmd_for_namespace(cmd, namespace)
        duthost.shell(cmd)
        if apply_inbound:
            cmd = "vtysh -c 'clear {} {} soft in'".format(clear_af, ip)
            cmd = duthost.get_vtysh_cmd_for_namespace(cmd, namespace)
            duthost.shell(cmd)


def _remove_outbound_route_filter(duthost, dut_asn, neighbor_ips, is_v6, namespace=DEFAULT_NAMESPACE,
                                  apply_inbound=False):
    """Remove the outbound route-map and prefix-list added by
    _apply_outbound_route_filter."""
    vtysh_cmds = [
        "configure terminal",
        "router bgp {}".format(dut_asn),
        "address-family {} unicast".format("ipv6" if is_v6 else "ipv4"),
    ]
    for ip in neighbor_ips:
        vtysh_cmds.append("no neighbor {} route-map {} out".format(ip, TEST_ROUTES_ROUTE_MAP))
        if apply_inbound:
            vtysh_cmds.append("no neighbor {} route-map {}_IN in".format(ip, TEST_ROUTES_ROUTE_MAP))
    vtysh_cmds.append("exit")  # exit address-family
    vtysh_cmds.append("exit")  # exit router bgp
    vtysh_cmds.append("no route-map {}".format(TEST_ROUTES_ROUTE_MAP))
    if apply_inbound:
        vtysh_cmds.append("no route-map {}_IN".format(TEST_ROUTES_ROUTE_MAP))
    vtysh_cmds.append("no {} prefix-list {}".format("ipv6" if is_v6 else "ip", TEST_ROUTES_PREFIX_LIST))

    cmd = "vtysh {}".format(" ".join("-c '{}'".format(c) for c in vtysh_cmds))
    cmd = duthost.get_vtysh_cmd_for_namespace(cmd, namespace)
    duthost.shell(cmd, module_ignore_errors=True)


@pytest.fixture
def has_suppress_feature(duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """Return True if current SONiC version runs with suppress enabled in FRR."""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    suppress_enabled = (
        "bgp suppress-fib-pending"
        in duthost.shell("show runningconfiguration bgp")["stdout"]
    )
    return suppress_enabled


@pytest.fixture
def common_setup_teardown(
    duthosts,
    enum_rand_one_per_hwsku_frontend_hostname,
    is_dualtor,
    is_quagga,
    ptfhost,
    setup_interfaces,
    tbinfo,
):
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    mg_facts = duthost.get_extended_minigraph_facts(tbinfo)
    conn0, conn1 = setup_interfaces
    conn0_ns = (
        DEFAULT_NAMESPACE
        if "namespace" not in list(conn0.keys())
        else conn0["namespace"]
    )
    conn1_ns = (
        DEFAULT_NAMESPACE
        if "namespace" not in list(conn1.keys())
        else conn1["namespace"]
    )
    pytest_assert(
        conn0_ns == conn1_ns,
        "Test fail for conn0 on {} and conn1 on {} \
                  started on different asics!".format(
            conn0_ns, conn1_ns
        ),
    )

    dut_asn = mg_facts["minigraph_bgp_asn"]
    # DUT local (member) FRR AS used for vtysh 'router bgp'. Under BGP
    # confederation dut_asn is switched to the confederation ASN below for
    # peering, but vtysh configuration must still use the member ASN.
    dut_frr_asn = mg_facts["minigraph_bgp_asn"]
    is_v6_topo = is_ipv6_only_topology(tbinfo)
    confed_asn = duthost.get_bgp_confed_asn()
    is_confed = confed_asn is not None
    use_vtysh = False

    dut_type = ""
    for k, v in list(mg_facts["minigraph_devices"].items()):
        if k == duthost.hostname:
            dut_type = v["type"]

    if dut_type in ["ToRRouter", "SpineRouter", "BackEndToRRouter", "LowerSpineRouter"]:
        neigh_type = "LeafRouter"
    elif dut_type == "UpperSpineRouter" and confed_asn is not None:
        # On confederation-based UT2 topologies the UpperSpineRouter peers with
        # AZNGHub neighbors using the confederation ASN, not the per-DUT ASN.
        neigh_type = "AZNGHub"
        dut_asn = int(confed_asn)
    elif dut_type in ["UpperSpineRouter", "FabricSpineRouter"]:
        neigh_type = "LowerSpineRouter"
        if dut_type == "FabricSpineRouter" and confed_asn is not None:
            # For FT2, we need to use vtysh to configure an external BGP neighbor
            use_vtysh = True
    elif dut_type in ["LowerRegionalHub"]:
        neigh_type = "SpineRouter"  # or "UpperSpineRouter"
        if confed_asn is not None:
            use_vtysh = True
    elif dut_type in ["UpperRegionalHub"]:
        neigh_type = "LowerRegionalHub"
        if confed_asn is not None:
            use_vtysh = True
    elif dut_type in ["LowerMgmtAggregator"]:
        neigh_type = "MgmtSpineRouter"
        if confed_asn is not None:
            use_vtysh = True
    elif dut_type in ["UpperMgmtAggregator"]:
        neigh_type = "LowerMgmtAggregator"
        if confed_asn is not None:
            use_vtysh = True
    else:
        neigh_type = "ToRRouter"

    logging.info(
        "pseudoswitch0 neigh_addr {} ns {} dut_asn {} local_addr {} neigh_type {}".format(
            conn0["neighbor_addr"].split("/")[0],
            conn0_ns,
            dut_asn,
            conn0["local_addr"].split("/")[0],
            neigh_type,
        )
    )
    logging.info(
        "pseudoswitch1 neigh_addr {} ns {} dut_asn {} local_addr {} neigh_type {}".format(
            conn1["neighbor_addr"].split("/")[0],
            conn1_ns,
            dut_asn,
            conn1["local_addr"].split("/")[0],
            neigh_type,
        )
    )
    bgp_neighbors = (
        BGPNeighbor(
            duthost,
            ptfhost,
            "pseudoswitch0",
            conn0["neighbor_addr"].split("/")[0],
            NEIGHBOR_ASN0,
            conn0["local_addr"].split("/")[0],
            dut_asn,
            NEIGHBOR_PORT0,
            neigh_type,
            conn0_ns,
            is_multihop=is_quagga or is_dualtor,
            is_passive=False,
            is_ipv6_only=is_v6_topo,
            confed_asn=confed_asn,
            use_vtysh=use_vtysh
        ),
        BGPNeighbor(
            duthost,
            ptfhost,
            "pseudoswitch1",
            conn1["neighbor_addr"].split("/")[0],
            NEIGHBOR_ASN1,
            conn1["local_addr"].split("/")[0],
            dut_asn,
            NEIGHBOR_PORT1,
            neigh_type,
            conn1_ns,
            is_multihop=is_quagga or is_dualtor,
            is_passive=False,
            is_ipv6_only=is_v6_topo,
            confed_asn=confed_asn,
            use_vtysh=use_vtysh
        ),
    )

    # Clear TSA maintenance mode if active. On platforms with startup_tsa_tsb
    # service enabled, config_reload (from setup_interfaces) restarts swss which
    # triggers TSA with a 15-minute TSB timer. This causes test failures because
    # the DUT only advertises loopback routes while in TSA mode.
    # See: https://github.com/sonic-net/sonic-mgmt/issues/23336
    tsa_status = duthost.shell("TSC", module_ignore_errors=True)['stdout']
    if 'maintenance' in tsa_status.lower():
        logging.info("DUT is in TSA maintenance mode, running TSB to clear it")
        duthost.shell("TSB")
        pytest_assert(
            wait_until(60, 5, 0, lambda: 'maintenance' not in
                       duthost.shell("TSC", module_ignore_errors=True)['stdout'].lower()),
            "DUT did not exit TSA maintenance mode after TSB"
        )

    yield bgp_neighbors, use_vtysh, dut_frr_asn, is_confed


@pytest.fixture
def constants(is_quagga, setup_interfaces, has_suppress_feature, pytestconfig, tbinfo,
              duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    class _C(object):
        """Dummy class to save test constants."""

        pass

    _constants = _C()
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    is_vs_platform = duthost.facts.get("asic_type") == "vs"
    if is_quagga:
        _constants.sleep_interval = 40
        _constants.update_interval_threshold = 20
    else:
        _constants.sleep_interval = 5
        if not has_suppress_feature:
            _constants.update_interval_threshold = 1
        elif is_vs_platform:
            # KVM/VS platforms have higher latency due to virtual
            # switching; use a relaxed threshold to reduce flakiness
            _constants.update_interval_threshold = 5
        else:
            _constants.update_interval_threshold = 2.5

    conn0 = setup_interfaces[0]
    _constants.routes = []
    if is_ipv6_only_topology(tbinfo):
        for subnet in ANNOUNCED_SUBNETS_V6:
            _constants.routes.append(
                {"prefix": subnet, "nexthop": conn0["neighbor_addr"].split("/")[0]}
            )
    else:
        for subnet in ANNOUNCED_SUBNETS:
            _constants.routes.append(
                {"prefix": subnet, "nexthop": conn0["neighbor_addr"].split("/")[0]}
            )

    log_file = pytestconfig.getoption("log_file", None)
    if log_file:
        _constants.log_dir = os.path.dirname(os.path.abspath(log_file))
    else:
        _constants.log_dir = None

    return _constants


def bgp_update_packets(pcap_file, is_v6_topo):
    """Get packets containing BGP UPDATEs, including after other BGP messages."""
    ip_ver = IPv6 if is_v6_topo else IP
    packets = sniff(
        offline=pcap_file,
        lfilter=lambda p: ip_ver in p and bgp.BGPUpdate in p,
    )
    return packets


def match_bgp_update(packet, src_ip, dst_ip, action, route, is_v6_topo):
    """Check every BGP UPDATE in a packet for the requested route and action."""
    ip_ver = IPv6 if is_v6_topo else IP
    if not (packet[ip_ver].src == src_ip and packet[ip_ver].dst == dst_ip):
        return False
    subnet = ipaddress.ip_network(six.u(route["prefix"]))

    # New scapy (version 2.4.5) uses a different way to represent and dissect BGP messages. Below logic is to
    # address the compatibility issue of scapy versions.
    if hasattr(bgp, "BGPNLRI_IPv4") and subnet.version == 4:
        _route = bgp.BGPNLRI_IPv4(prefix=str(subnet))
    elif hasattr(bgp, "BGPNLRI_IPv6") and subnet.version == 6:
        _route = bgp.BGPNLRI_IPv6(prefix=str(subnet))
    else:
        _route = (subnet.prefixlen, str(subnet.network_address))

    layer_index = 1
    while packet.getlayer(bgp.BGPUpdate, nb=layer_index):
        update = packet.getlayer(bgp.BGPUpdate, nb=layer_index)
        if _match_bgp_update_fields(update.fields, action, _route, is_v6_topo):
            return True
        layer_index += 1
    return False


def _match_bgp_update_fields(bgp_fields, action, route, is_v6_topo):
    """Check the route and action in one BGP UPDATE message."""
    if action == "announce":
        if is_v6_topo:
            path_attr_valid = False
            if "path_attr_len" in bgp_fields:
                path_attr_valid = bgp_fields["path_attr_len"] > 0
            if path_attr_valid:
                for attr in bgp_fields.get("path_attr", []):
                    if getattr(attr, 'type_code', None) == 14:  # MP_REACH_NLRI
                        return route in getattr(attr.attribute, 'nlri', [])
            return False
        else:
            # New scapy (version 2.4.5) uses a different way to represent and dissect BGP messages. Below logic is to
            # address the compatibility issue of scapy versions.
            path_attr_valid = False
            if "tp_len" in bgp_fields:
                path_attr_valid = bgp_fields["tp_len"] > 0
            elif "path_attr_len" in bgp_fields:
                path_attr_valid = bgp_fields["path_attr_len"] > 0
            return path_attr_valid and route in bgp_fields.get("nlri", [])
    elif action == "withdraw":
        if is_v6_topo:
            path_attr_valid = False
            if "path_attr_len" in bgp_fields:
                path_attr_valid = bgp_fields["path_attr_len"] > 0
            if path_attr_valid:
                for attr in bgp_fields.get("path_attr", []):
                    if getattr(attr, 'type_code', None) == 15:  # MP_UNREACH_NLRI
                        afi_safi_specific = getattr(attr.attribute, 'afi_safi_specific', None)
                        return route in getattr(afi_safi_specific, 'withdrawn_routes', [])
            return False
        else:
            # New scapy (version 2.4.5) uses a different way to represent and dissect BGP messages. Below logic is to
            # address the compatibility issue of scapy versions.
            withdrawn_len_valid = False
            if "withdrawn_len" in bgp_fields:
                withdrawn_len_valid = bgp_fields["withdrawn_len"] > 0
            elif "withdrawn_routes_len" in bgp_fields:
                withdrawn_len_valid = bgp_fields["withdrawn_routes_len"] > 0

            # New scapy (version 2.4.5) uses a different way to represent and dissect BGP messages. Below logic is to
            # address the compatibility issue of scapy versions.
            withdrawn_route_valid = False
            if "withdrawn" in bgp_fields:
                withdrawn_route_valid = route in bgp_fields["withdrawn"]
            elif "withdrawn_routes" in bgp_fields:
                withdrawn_route_valid = route in bgp_fields["withdrawn_routes"]

            return withdrawn_len_valid and withdrawn_route_valid
    else:
        return False


def test_bgp_update_timer_single_route(
    common_setup_teardown,
    constants,
    duthosts,
    enum_rand_one_per_hwsku_frontend_hostname,
    request,
    toggle_all_simulator_ports_to_enum_rand_one_per_hwsku_frontend_host_m,  # noqa:F811
    validate_active_active_dualtor_setup,  # noqa:F811
    tbinfo
):
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    is_v6_topo = is_ipv6_only_topology(tbinfo)

    (n0, n1), _, dut_frr_asn, is_confed = common_setup_teardown
    try:
        n0.start_session()
        n1.start_session()
        bgp_neighbor_cmd_tmpl = (
            "show bgp ipv6 neighbors {} received-routes"
            if is_v6_topo
            else "show ip bgp neighbors {} received-routes"
        )

        # ensure new sessions are ready
        if not wait_until(
            WAIT_TIMEOUT,
            5,
            20,
            lambda: is_neighbor_sessions_established(duthost, (n0, n1)),
        ):
            pytest.fail("Could not establish bgp sessions")

        # Restrict outbound routes to ExaBGP neighbors to only allow test
        # prefixes, preventing the DUT from flooding them with the full
        # routing table which causes session flapping (issue #22391)
        _apply_outbound_route_filter(
            duthost, dut_frr_asn, [n0.ip, n1.ip], is_v6_topo, n0.namespace,
            apply_inbound=is_confed
        )

        announce_intervals = []
        withdraw_intervals = []
        for i, route in enumerate(constants.routes):
            bgp_pcap = BGP_LOG_TMPL % i
            with capture_bgp_packages_to_file(duthost, "any", bgp_pcap, n0.namespace):
                asichost = duthost.asic_instance_from_namespace(n0.namespace)
                n0.announce_route(route)
                time.sleep(constants.sleep_interval)
                res = asichost.run_vtysh(
                    " -c '{}'".format(bgp_neighbor_cmd_tmpl.format(n0.ip)))
                check_routes_presence(res, route["prefix"])
                res = asichost.run_vtysh(
                    " -c '{}'".format(bgp_neighbor_cmd_tmpl.format(n1.ip)))
                check_routes_presence(res, route["prefix"])
                n0.withdraw_route(route)
                res = asichost.run_vtysh(
                    " -c '{}'".format(bgp_neighbor_cmd_tmpl.format(n0.ip)))
                check_routes_presence(res, route["prefix"])
                res = asichost.run_vtysh(
                    " -c '{}'".format(bgp_neighbor_cmd_tmpl.format(n1.ip)))
                check_routes_presence(res, route["prefix"])
                time.sleep(constants.sleep_interval)

            local_pcap_filename = fetch_and_delete_pcap_file(bgp_pcap, constants.log_dir, duthost, request)
            bgp_updates = bgp_update_packets(local_pcap_filename, is_v6_topo)

            announce_from_n0_to_dut = []
            announce_from_dut_to_n1 = []
            withdraw_from_n0_to_dut = []
            withdraw_from_dut_to_n1 = []
            for bgp_update in bgp_updates:
                if match_bgp_update(bgp_update, n0.ip, n0.peer_ip, "announce", route, is_v6_topo):
                    announce_from_n0_to_dut.append(bgp_update)
                if match_bgp_update(bgp_update, n1.peer_ip, n1.ip, "announce", route, is_v6_topo):
                    announce_from_dut_to_n1.append(bgp_update)
                if match_bgp_update(bgp_update, n0.ip, n0.peer_ip, "withdraw", route, is_v6_topo):
                    withdraw_from_n0_to_dut.append(bgp_update)
                if match_bgp_update(bgp_update, n1.peer_ip, n1.ip, "withdraw", route, is_v6_topo):
                    withdraw_from_dut_to_n1.append(bgp_update)

            err_msg = "no bgp update %s route %s from %s to %s"
            no_update = False
            if not announce_from_n0_to_dut:
                err_msg %= ("announce", route, n0.ip, n0.peer_ip)
                no_update = True
            elif not announce_from_dut_to_n1:
                err_msg %= ("announce", route, n1.peer_ip, n1.ip)
                no_update = True
            elif not withdraw_from_n0_to_dut:
                err_msg %= ("withdraw", route, n0.ip, n0.peer_ip)
                no_update = True
            elif not withdraw_from_dut_to_n1:
                err_msg %= ("withdraw", route, n1.peer_ip, n1.ip)
                no_update = True
            if no_update:
                pytest.fail(err_msg)

            announce_intervals.append(
                announce_from_dut_to_n1[0].time - announce_from_n0_to_dut[0].time
            )
            withdraw_intervals.append(
                withdraw_from_dut_to_n1[0].time - withdraw_from_n0_to_dut[0].time
            )

        logging.debug("announce updates intervals: %s", announce_intervals)
        logging.debug("withdraw updates intervals: %s", withdraw_intervals)

        mi = (len(constants.routes) - 1) // 2
        announce_intervals.sort()
        withdraw_intervals.sort()
        err_msg = "%s updates interval exceeds threshold %d"
        if announce_intervals[mi] >= constants.update_interval_threshold:
            pytest.fail(err_msg % ("announce", constants.update_interval_threshold))
        if withdraw_intervals[mi] >= constants.update_interval_threshold:
            pytest.fail(err_msg % ("withdraw", constants.update_interval_threshold))

    finally:
        # Stop ExaBGP sessions first so they're gone before we re-open the
        # full-table flood window by removing the outbound filter.
        n0.stop_session()
        n1.stop_session()
        _remove_outbound_route_filter(
            duthost, dut_frr_asn, [n0.ip, n1.ip], is_v6_topo, n0.namespace,
            apply_inbound=is_confed
        )
        for route in constants.routes:
            duthost.shell("ip route flush %s" % route["prefix"])


def test_bgp_update_timer_session_down(
    common_setup_teardown,
    constants,
    duthosts,
    enum_rand_one_per_hwsku_frontend_hostname,
    request,
    toggle_all_simulator_ports_to_enum_rand_one_per_hwsku_frontend_host_m,  # noqa:F811
    validate_active_active_dualtor_setup,  # noqa:F811
    tbinfo
):
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    is_v6_topo = is_ipv6_only_topology(tbinfo)

    (n0, n1), use_vtysh, dut_frr_asn, is_confed = common_setup_teardown
    try:
        n0.start_session()
        n1.start_session()

        # ensure new sessions are ready
        if not wait_until(
            WAIT_TIMEOUT,
            5,
            20,
            lambda: is_neighbor_sessions_established(duthost, (n0, n1)),
        ):
            pytest.fail("Could not establish bgp sessions")

        # Restrict outbound routes to ExaBGP neighbors to only allow test
        # prefixes, preventing the DUT from flooding them with the full
        # routing table which causes session flapping (issue #22391)
        _apply_outbound_route_filter(
            duthost, dut_frr_asn, [n0.ip, n1.ip], is_v6_topo, n0.namespace,
            apply_inbound=is_confed
        )

        withdraw_intervals = []
        for _, route in enumerate(constants.routes):
            withdraw_intervals.append(-1)
            n0.announce_route(route)
            time.sleep(constants.sleep_interval)
            dut_route = duthost.get_route(route["prefix"], n0.namespace)
            if not dut_route:
                pytest.fail("announce route %s from n0 to dut failed" % route["prefix"])
        # close bgp session n0, monitor withdraw info from dut to n1
        bgp_pcap = BGP_DOWN_LOG_TMPL

        def _shutdown_bgp_session():
            """Shutdown bgp session on dut."""
            if use_vtysh:
                dut_asn = n0.peer_asn
                neigh_ip = n0.ip
                cmd = (
                    "vtysh "
                    "-c 'configure terminal' "
                    f"-c 'router bgp {dut_asn}' "
                    f"-c 'neighbor {neigh_ip} shutdown' ")
                cmd = duthost.get_vtysh_cmd_for_namespace(cmd, n0.namespace)
            else:
                cmd = "config bgp shutdown neighbor {}".format(n0.name)

            return duthost.shell(cmd)

        with capture_bgp_packages_to_file(duthost, "any", bgp_pcap, n0.namespace):
            result = _shutdown_bgp_session()
            bgp_shutdown_time = datetime.strptime(result['end'], "%Y-%m-%d %H:%M:%S.%f").timestamp()
            time.sleep(constants.sleep_interval)

        local_pcap_filename = fetch_and_delete_pcap_file(bgp_pcap, constants.log_dir, duthost, request)
        bgp_updates = bgp_update_packets(local_pcap_filename, is_v6_topo)

        for bgp_update in bgp_updates:
            logging.debug(
                "bgp update packet, capture time %s, packet details:\n%s",
                bgp_update.time,
                bgp_update.show(dump=True),
            )
            for i, route in enumerate(constants.routes):
                if match_bgp_update(bgp_update, n1.peer_ip, n1.ip, "withdraw", route, is_v6_topo):
                    withdraw_intervals[i] = bgp_update.time - bgp_shutdown_time

        for i, route in enumerate(constants.routes):
            if withdraw_intervals[i] >= constants.update_interval_threshold:
                cmd_dut_time = duthost.shell("date +%s.%6N", module_ignore_errors=True)
                logging.debug(
                    "timer: DUT {} local {}".format(
                        cmd_dut_time.get("stdout", None), time.time()
                    )
                )

                pytest.fail(
                    "withdraw route %s updates interval %d exceeds threshold %d"
                    % (
                        route["prefix"],
                        withdraw_intervals[i],
                        constants.update_interval_threshold,
                    )
                )
            if withdraw_intervals[i] == -1:
                pytest.fail("withdraw updates route %s not found" % (route))

    finally:
        # Stop ExaBGP sessions first so they're gone before we re-open the
        # full-table flood window by removing the outbound filter.
        n0.stop_session()
        n1.stop_session()
        _remove_outbound_route_filter(
            duthost, dut_frr_asn, [n0.ip, n1.ip], is_v6_topo, n0.namespace,
            apply_inbound=is_confed
        )
        for route in constants.routes:
            duthost.shell("ip route flush %s" % route["prefix"])
