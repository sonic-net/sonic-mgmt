import pytest
import ipaddress
import logging
import threading

from tests.common.storage_backend.backend_utils import skip_test_module_over_backend_topologies     # noqa F401
from tests.common.helpers.assertions import pytest_assert, pytest_require
from tests.common.helpers.constants import ISOLATED_T2_TOPO_PREFIX
from tests.common.utilities import wait_until
from tests.common.utilities import find_duthost_on_role
from tests.common.utilities import get_upstream_neigh_type, get_all_upstream_neigh_type
from tests.common.utilities import is_ipv6_only_topology
from tests.common.helpers.syslog_helpers import is_mgmt_vrf_enabled


pytestmark = [
    pytest.mark.topology('any'),
    pytest.mark.device_type('vs')
]

logger = logging.getLogger(__name__)


@pytest.fixture(autouse=True)
def ignore_expected_loganalyzer_exception(loganalyzer, duthosts):

    ignore_errors = [
        r".* ERR syncd#syncd: .*SAI_API_TUNNEL:_brcm_sai_mptnl_tnl_route_event_add:\d+ ecmp table entry lookup "
        "failed with error.*",
        r".* ERR syncd#syncd: .*SAI_API_TUNNEL:_brcm_sai_mptnl_process_route_add_mode_default_and_host:\d+ "
        "_brcm_sai_mptnl_tnl_route_event_add failed with error.*"
    ]

    if loganalyzer:
        for duthost in duthosts:
            loganalyzer[duthost.hostname].ignore_regex.extend(ignore_errors)

    return None


def is_in_neighbor(neigh_types, neigh_name):
    """
    Check if the neighbor name is in the list of neighbor types
    """
    for neigh_type in neigh_types:
        if neigh_type in neigh_name:
            return True
    return False


def get_default_route_upstream_neigh_type(tb):
    if tb["topo"]["name"] in ["t1-isolated-d128", "t1-isolated-d32"]:
        return "T0"
    return get_upstream_neigh_type(tb)


def get_default_route_all_upstream_neigh_type(tb):
    if tb["topo"]["name"] in ["t1-isolated-d128", "t1-isolated-d32"]:
        return ["T0"]
    if tb["topo"]["name"].startswith(ISOLATED_T2_TOPO_PREFIX):
        return get_all_upstream_neigh_type(ISOLATED_T2_TOPO_PREFIX)
    return get_all_upstream_neigh_type(tb["topo"]["type"])


def get_upstream_neigh(tb, device_neigh_metadata, af, nexthops):
    """
    Get the information for upstream neighbors present in the testbed

    returns dict: {"upstream_neigh_name" : (ipv4_intf_ip, ipv6_intf_ip)}
    """
    upstream_neighbors = {}
    neigh_types = get_default_route_all_upstream_neigh_type(tb)
    logging.info("testbed topo {} upstream neigh types {}".format(
        tb['topo']['name'], neigh_types))

    topo_cfg_facts = tb['topo']['properties'].get('configuration', None)
    if topo_cfg_facts is None:
        return upstream_neighbors

    for neigh_name, neigh_cfg in list(topo_cfg_facts.items()):
        if not is_in_neighbor(neigh_types, neigh_name):
            continue
        if 't0-isolated' in tb['topo']['name'] and "PT" not in neigh_name:
            # For t0-isolated topology, PT0 default routes will be preferred over T1 neighbors,
            # so only consider PT neighbors for default route verification
            continue
        interfaces = neigh_cfg.get('interfaces', {})
        ipv4_addr = None
        ipv6_addr = None
        for intf, intf_cfg in list(interfaces.items()):
            if 'Port-Channel' in intf:
                if 'ipv4' in intf_cfg and af in intf_cfg and interfaces[intf]['ipv4'].split('/')[0] in nexthops:
                    ipv4_addr = interfaces[intf]['ipv4'].split('/')[0]
                if 'ipv6' in intf_cfg and af in intf_cfg and interfaces[intf]['ipv6'].split('/')[0].lower() in nexthops:
                    ipv6_addr = interfaces[intf]['ipv6'].split('/')[0]
            elif 'Ethernet' in intf:
                if 'ipv4' in intf_cfg and af in intf_cfg and interfaces[intf]['ipv4'].split('/')[0] in nexthops:
                    ipv4_addr = interfaces[intf]['ipv4']
                if 'ipv6' in intf_cfg and af in intf_cfg and interfaces[intf]['ipv6'].split('/')[0].lower() in nexthops:
                    ipv6_addr = interfaces[intf]['ipv6']
            else:
                continue

        upstream_neighbors.update({neigh_name: (ipv4_addr, ipv6_addr)})
    return upstream_neighbors


def get_uplink_ns(tbinfo, bgp_name_to_ns_mapping, device_neigh_metadata):
    neigh_types = get_default_route_all_upstream_neigh_type(tbinfo)
    asics = set()
    for name, asic in list(bgp_name_to_ns_mapping.items()):
        if not is_in_neighbor(neigh_types, name):
            continue
        if 'T3' in neigh_types and device_neigh_metadata[name]['type'] == 'AZNGHub':
            continue
        asics.add(asic)
    return asics


def verify_default_route_in_app_db(duthost, tbinfo, af, uplink_ns, device_neigh_metadata):
    """
    Verify the nexthops for the default routes match the ip interfaces
    configured on the peer device
    """
    default_route = duthost.get_default_route_from_app_db(af)
    pytest_assert(default_route, "default route not present in APP_DB")
    logging.info("default route from app db {}".format(default_route))

    nexthops = set()
    if uplink_ns:
        # multi-asic case: Now we have all routes on all asics, get the uplink routes only
        for ns in uplink_ns:
            nexthop_list = list(default_route[ns].values())[
                0]['value']['nexthop'].split(',')
            nexthops.update(set(nexthop_list))
    else:
        key = list(default_route.keys())[0]
        nexthop_list = default_route[key].get('value', {}).get('nexthop', None)
        nexthops.update(set(nexthop_list.split(',')))

    pytest_assert(nexthops is not None, "Default route has not nexthops")
    logging.info("nexthops in app_db {}".format(nexthops))

    upstream_neigh = get_upstream_neigh(tbinfo, device_neigh_metadata, af, nexthops)
    pytest_assert(upstream_neigh is not None,
                  "No upstream neighbors in the testbed")
    upstream_neigh = {k: v for k, v in upstream_neigh.items() if any(upstream_neigh.get(k))}

    if af == 'ipv4':
        upstream_neigh_ip = set([upstream_neigh[neigh][0]
                                for neigh in upstream_neigh])
    elif af == 'ipv6':
        upstream_neigh_ip = set([upstream_neigh[neigh][1]
                                for neigh in upstream_neigh])

    logging.info("peer intf ip from tb {}".format(upstream_neigh_ip))
    pytest_assert(len(nexthops) == len(upstream_neigh_ip),
                  "Default route nexthops doesn't match the testbed topology")


def test_default_route_set_src(duthosts, tbinfo):
    """
    check if ipv4 and ipv6 default src address match Loopback0 address

    """
    duthost = find_duthost_on_role(
        duthosts, get_default_route_upstream_neigh_type(tbinfo), tbinfo)
    asichost = duthost.asic_instance(0 if duthost.is_multi_asic else None)

    config_facts = asichost.config_facts(
        host=duthost.hostname, source="running")['ansible_facts']

    ipv6_only = is_ipv6_only_topology(tbinfo)
    logger.info("IPv6-only topology: {}".format(ipv6_only))

    lo_ipv4 = None
    lo_ipv6 = None
    los = config_facts.get("LOOPBACK_INTERFACE", {})
    logger.info("Loopback IPs: {}".format(los))
    for k, v in list(los.items()):
        if k == "Loopback0":
            for ipstr in list(v.keys()):
                ip = ipaddress.ip_interface(ipstr)
                if ip.version == 4:
                    lo_ipv4 = ip
                elif ip.version == 6:
                    lo_ipv6 = ip

    if not ipv6_only:
        pytest_assert(lo_ipv4, "cannot find ipv4 Loopback0 address")
    pytest_assert(lo_ipv6, "cannot find ipv6 Loopback0 address")

    if not ipv6_only:
        rtinfo = asichost.get_ip_route_info(ipaddress.ip_network("0.0.0.0/0"))
        pytest_assert(rtinfo['set_src'],
                      "default route do not have set src. {}".format(rtinfo))
        pytest_assert(rtinfo['set_src'] == lo_ipv4.ip,
                      "default route set src to wrong IP {} != {}".format(rtinfo['set_src'], lo_ipv4.ip))

    rtinfo = asichost.get_ip_route_info(ipaddress.ip_network("::/0"))
    pytest_assert(
        rtinfo['set_src'], "default v6 route do not have set src. {}".format(rtinfo))
    pytest_assert(rtinfo['set_src'] == lo_ipv6.ip,
                  "default v6 route set src to wrong IP {} != {}".format(rtinfo['set_src'], lo_ipv6.ip))


def test_default_ipv6_route_next_hop_global_address(duthosts, tbinfo):
    """
    check if ipv6 default route nexthop address uses global address

    """
    duthost = find_duthost_on_role(
        duthosts, get_default_route_upstream_neigh_type(tbinfo), tbinfo)
    asichost = duthost.asic_instance(0 if duthost.is_multi_asic else None)

    rtinfo = asichost.get_ip_route_info(ipaddress.ip_network("::/0"))
    pytest_assert(len(rtinfo['nexthops']) > 0,
                  "cannot find ipv6 nexthop for default route")
    for nh in rtinfo['nexthops']:
        pytest_assert(not nh[0].is_link_local,
                      "use link local address {} for nexthop".format(nh[0]))


def get_memory_usage(duthost, process_names):
    """Return the total RSS in KiB for each named process running on the DUT."""
    memory_usage = {process_name: 0 for process_name in process_names}
    result = duthost.command(
        "ps -C {} -o comm=,rss=".format(",".join(process_names)),
        module_ignore_errors=True
    )

    pytest_assert(result["rc"] == 0,
                  "Failed to read process memory on DUT {}: {}"
                  .format(duthost.hostname, result.get("stderr", "")))

    for line in result["stdout_lines"]:
        fields = line.split()
        if len(fields) != 2 or fields[0] not in memory_usage:
            continue
        try:
            memory_usage[fields[0]] += int(fields[1])
        except ValueError:
            pytest.fail("Unexpected RSS value from DUT {}: {}".format(duthost.hostname, line))

    missing_processes = [name for name, rss in memory_usage.items() if rss == 0]
    pytest_assert(not missing_processes,
                  "Could not find process(es) {} on DUT {}"
                  .format(", ".join(missing_processes), duthost.hostname))
    return memory_usage


def monitor_memory(duthost, process_names, initial_memory, interval, stop_event, monitor_errors):
    """Monitor DUT process memory and pass any error back to the pytest thread."""
    while not stop_event.is_set():
        try:
            current_memory = get_memory_usage(duthost, process_names)
            for process_name in process_names:
                logging.info("Memory usage on DUT %s for %s: %s KiB",
                             duthost.hostname, process_name, current_memory[process_name])
                if current_memory[process_name] >= 2 * initial_memory[process_name]:
                    monitor_errors.append(
                        "{} memory on DUT {} reached {} KiB; initial memory was {} KiB"
                        .format(process_name, duthost.hostname, current_memory[process_name],
                                initial_memory[process_name])
                    )
                    stop_event.set()
                    return
        except (Exception, pytest.fail.Exception) as error:
            monitor_errors.append(str(error))
            stop_event.set()
            return

        stop_event.wait(interval)


def test_default_route_with_bgp_flap(duthosts, tbinfo):
    """
    Check the default route present in app_db has the correct nexthops ip
    Check the default route is removed when the bgp sessions are shutdown
    When BMP is enabled, check bgpd and openbmpd do not reach twice their initial memory usage

    """

    pytest_require('t1-backend' not in tbinfo['topo']['name'],
                   "Skip this testcase since this topology {} has no default routes"
                   .format(tbinfo['topo']['name']))

    duthost = find_duthost_on_role(
        duthosts, get_default_route_upstream_neigh_type(tbinfo), tbinfo)

    config_facts = duthost.config_facts(
        host=duthost.hostname, source="running")['ansible_facts']
    bgp_neighbors = config_facts.get('BGP_NEIGHBOR', {})

    uplink_ns = None
    # Get uplink namespaces/asics for multi-asic
    if duthost.is_multi_asic:
        bgp_name_to_ns_mapping = duthost.get_bgp_name_to_ns_mapping()
        uplink_ns = get_uplink_ns(
            tbinfo, bgp_name_to_ns_mapping, config_facts['DEVICE_NEIGHBOR_METADATA'])

    ipv6_only = is_ipv6_only_topology(tbinfo)
    af_list = ['ipv6'] if ipv6_only else ['ipv4', 'ipv6']
    logger.info("IPv6-only topology: {}, testing address families: {}".format(ipv6_only, af_list))

    # The BMP memory check applies only when the BMP feature is enabled.
    feature_status, status_ok = duthost.get_feature_status()
    pytest_assert(status_ok, "Failed to read feature status on DUT {}".format(duthost.hostname))
    bmp_enabled = feature_status.get('bmp') == 'enabled'
    monitor_errors = []
    stop_event = None
    bmp_monitor_thread = None
    if bmp_enabled:
        # A short interval takes useful samples during a fast BGP flap.
        bmp_processes = ['openbmpd', 'bgpd']
        initial_memory = get_memory_usage(duthost, bmp_processes)
        stop_event = threading.Event()
        bmp_monitor_thread = threading.Thread(
            target=monitor_memory,
            args=(duthost, bmp_processes, initial_memory, 2, stop_event, monitor_errors),
            daemon=True
        )
    else:
        logger.info("BMP is not enabled on DUT %s; skipping the BMP memory check", duthost.hostname)

    bgp_recovered = False
    if bmp_monitor_thread:
        bmp_monitor_thread.start()
    try:
        # verify the default route is correct in the app db
        for af in af_list:
            verify_default_route_in_app_db(
                duthost, tbinfo, af, uplink_ns, config_facts['DEVICE_NEIGHBOR_METADATA'])

        duthost.command("sudo config bgp shutdown all")
        if not wait_until(120, 2, 0, duthost.is_bgp_state_idle):
            pytest.fail(
                'BGP Shutdown Timeout: BGP sessions not shutdown after 120 seconds')

        # give some more time for default route to be removed
        if not wait_until(120, 2, 0, duthost.is_default_route_removed_from_app_db, uplink_ns):
            pytest.fail(
                'Default route is not removed from APP_DB')
    finally:
        try:
            duthost.command("sudo config bgp startup all")
            bgp_recovered = wait_until(
                300, 10, 0, duthost.check_bgp_session_state, list(bgp_neighbors.keys()))
        finally:
            if bmp_monitor_thread:
                stop_event.set()
                bmp_monitor_thread.join(timeout=10)
                if bmp_monitor_thread.is_alive():
                    monitor_errors.append("DUT process memory monitor did not stop within 10 seconds")

    pytest_assert(bgp_recovered, "not all bgp sessions are up after config reload")
    pytest_assert(not monitor_errors, "DUT process memory check failed: {}".format("; ".join(monitor_errors)))


def test_ipv6_default_route_table_enabled_for_mgmt_interface(duthosts, tbinfo):
    """
    check if ipv6 default route nexthop address uses global address

    """
    duthost = find_duthost_on_role(
        duthosts, get_default_route_upstream_neigh_type(tbinfo), tbinfo)

    # When management-vrf enabled, IPV6 route of management interface will not add to 'default' route table
    if is_mgmt_vrf_enabled(duthost):
        logging.info("Ignore IPV6 default route table test because management-vrf enabled")
        return

    ipv6_rules = duthost.command("ip -6 rule list")["stdout"]
    pytest_assert("32767:\tfrom all lookup default" in ipv6_rules,
                  "IPV6 rules does not include default route table: {}".format(ipv6_rules))
