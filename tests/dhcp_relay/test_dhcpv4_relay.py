import pytest
import random  # noqa: F401
import time    # noqa: F401
import logging
import re      # noqa: F401

from tests.common.fixtures.ptfhost_utils import copy_ptftests_directory   # noqa: F401
from tests.common.fixtures.ptfhost_utils import change_mac_addresses      # noqa: F401
from tests.common.dualtor.mux_simulator_control import toggle_all_simulator_ports_to_rand_selected_tor_m    # noqa: F401
from tests.ptf_runner import ptf_runner
from tests.common.utilities import wait_until
from tests.common.helpers.assertions import pytest_assert
from tests.common.plugins.loganalyzer.loganalyzer import LogAnalyzer, LogAnalyzerError
from tests.common.dhcp_relay_utils import (
        check_dhcpv4_socket_status,
        sonic_dhcpv4_flag_config_and_unconfig,
        sonic_dhcp_relay_config,
        sonic_dhcp_relay_unconfig
)
from tests.common.dhcp_relay_utils import enable_sonic_dhcpv4_relay_agent  # noqa: F401
import json


def _save_interface_ip_entries(duthost, table, interface):
    """Save all CONFIG_DB entries for an interface, including the base entry.

    Uses redis-cli to capture exact key-value pairs so they can be
    restored after VRF operations strip them.
    """
    # Save the base entry (e.g. VLAN_INTERFACE|Vlan1000) and all IP entries
    # Use two queries: one for the base entry, one for IP sub-entries
    base_raw = duthost.shell(
        'redis-cli -n 4 --json HGETALL "{}|{}"'.format(table, interface),
        verbose=False)['stdout'].strip()
    base_fields = json.loads(base_raw) if base_raw else {}

    ip_keys_raw = duthost.shell(
        'redis-cli -n 4 --json keys "{}|{}|*"'.format(table, interface),
        verbose=False)['stdout'].strip()
    ip_keys = json.loads(ip_keys_raw) if ip_keys_raw else []

    saved = {}
    # Always save the base entry
    saved["{}|{}".format(table, interface)] = base_fields
    for key in ip_keys:
        raw = duthost.shell(
            'redis-cli -n 4 --json HGETALL "{}"'.format(key),
            verbose=False)['stdout'].strip()
        fields = json.loads(raw) if raw else {}
        saved[key] = fields
    return saved


def _restore_interface_ip_entries(duthost, saved_entries):
    """Restore CONFIG_DB IP entries using sonic-db-cli.

    Writes back the exact field-value pairs that were saved, preserving
    attributes like the secondary flag. SONiC's intfmgrd automatically
    applies CONFIG_DB changes to the kernel.
    """
    for key, fields in saved_entries.items():
        if not fields or fields == {"NULL": "NULL"}:
            duthost.shell('sonic-db-cli CONFIG_DB HSET "{}" "NULL" "NULL"'.format(key))
        else:
            for field, value in fields.items():
                duthost.shell(
                    'sonic-db-cli CONFIG_DB HSET "{}" "{}" "{}"'.format(key, field, value))


LEGACY_DHCP_SERVER_FIELDS = ["dhcp_servers@", "dhcpv6_servers@"]


def _save_legacy_dhcp_servers(duthost, vlan_iface):
    """Return the legacy DHCP servers set in the VLAN entry."""
    key = "VLAN|{}".format(vlan_iface)
    saved = {}
    for field in LEGACY_DHCP_SERVER_FIELDS:
        value = duthost.shell(
            'sonic-db-cli CONFIG_DB HGET "{}" "{}"'.format(key, field))['stdout'].strip()
        if value:
            saved[field] = value
    return saved


def _remove_legacy_dhcp_servers(duthost, vlan_iface, saved):
    """Remove the legacy DHCP servers saved by _save_legacy_dhcp_servers from the VLAN entry.

    Legacy DHCP servers in the VLAN entry need a VLAN IP of the same family, so
    while they are set the CLI refuses to remove the VLAN's last IP or bind the
    VLAN to a VRF. The SONiC DHCPv4 relay under test does not use them.
    """
    for field in saved:
        duthost.shell('sonic-db-cli CONFIG_DB HDEL "VLAN|{}" "{}"'.format(vlan_iface, field))


def _restore_legacy_dhcp_servers(duthost, vlan_iface, saved):
    """Restore the legacy DHCP servers saved by _save_legacy_dhcp_servers."""
    for field, value in saved.items():
        duthost.shell(
            'sonic-db-cli CONFIG_DB HSET "VLAN|{}" "{}" "{}"'.format(vlan_iface, field, value))


pytestmark = [
    pytest.mark.topology('t0', 'm0'),
    pytest.mark.device_type('vs'),
    pytest.mark.parametrize("relay_agent", ["sonic-relay-agent"])
]

BROADCAST_MAC = 'ff:ff:ff:ff:ff:ff'
DEFAULT_DHCP_CLIENT_PORT = 68
SINGLE_TOR_MODE = 'single'
CLIENT_VRF_NAME = "Vrf01"   # Global macro for Client VRF
MAX_HOP_COUNT = 16
CONFIG_HOP_COUNT = 2
DOWNSTREAM_RELAY_GIADDR = '192.0.2.1'  # RFC 5737 TEST-NET-1; a downstream relay never has a DUT address

logger = logging.getLogger(__name__)


@pytest.fixture
def frr_recovery_after_vrf_unbind(duthosts, rand_one_dut_hostname, loganalyzer):
    """Workaround for an upstream FRR bug exposed by `config vrf del` (which
    implicitly unbinds every member interface from the VRF).

    Failure surface without this fixture
    ------------------------------------
    The implicit unbind sequences `RTM_DELLINK`(VRF) -> `RTM_NEWLINK`(default).
    Zebra reacts to NEWLINK by re-issuing `RTM_NEWROUTE` for BGP-learned
    routes via that interface, but the kernel VRF metadata isn't fully
    resynced yet -> kernel returns ENODEV -> zebra sets ROUTE_ENTRY_FAILED
    (FAILED_INSTALL) on the affected routes in `kernel_route_rib_update_done`
    (zebra/zebra_rib.c ~L2125) with no retry path.

    Two concrete failures result, both seen in CI:
      1. monit's `routeCheck` job (~150 s cycle) runs route_check.py, which
         exits non-zero with "Some routes have failed state in FRR". monit
         logs `ERR monit ... 'routeCheck' status failed (255)`. THIS test's
         loganalyzer scan matches the ERR -> teardown ERROR on this test.
      2. The next pytest module's pre-sanity `check_monit`
         (tests/common/plugins/sanity_check/checks.py) reads `monit summary`,
         sees `routeCheck` Status failed -> pytest ERRORs the next test
         before its body runs.

    Why a full BGP shutdown/startup (and not a soft reset)
    ------------------------------------------------------
    A BGP "soft reset" (`sonic-clear ip[v6] bgp *`, equivalent to vtysh
    `clear ip bgp * soft`) does NOT clear FAILED_INSTALL. A soft reset
    keeps the BGP sessions up and only re-applies route-policies / re-runs
    best-path selection over routes already in the BGP RIB; zebra still
    holds the same RIB entries and considers a FAILED_INSTALL route
    already-processed, so it does not re-attempt the kernel install.
    Empirically routes stayed in FAILED_INSTALL > 120s after a soft reset.

    `config bgp shutdown all` tears down every BGP session, which makes FRR
    flush all BGP-learned RIB entries -- the FAILED_INSTALL flag goes away
    along with the routes. `config bgp startup all` brings the sessions
    back up; peers re-advertise, FRR re-learns the routes and re-installs
    them via dplane against a now-stable kernel state. We then poll
    route_check.py until rc == 0 so we do not return while FRR is still
    reconverging.

    Prior art
    ---------
    `tests/vrf/test_vrf.py` (e.g. `TestVrfCapacity`, `TestVrfWarmRebootBase`)
    falls back to a full `reboot(duthost, localhost)` as its escape hatch
    for VRF teardown leaving the DUT in a bad state. A BGP shutdown/startup
    is the minimum needed to clear FAILED_INSTALL (~30 s vs. several minutes
    for a reboot) and avoids breaking cross-test state assumptions.

    TODO: file an upstream FRR bug for the FAILED_INSTALL no-retry behavior;
    remove this fixture and its usages once that lands.
    """
    duthost = duthosts[rand_one_dut_hostname]
    la = loganalyzer.get(duthost.hostname) if loganalyzer else None

    transient_ignores = [
        r".*ERR monit.*'routeCheck'.*",
        r".*ERR route_check.*Some routes have failed state in FRR.*",
        r".*ERR route_check.*Some routes are not set offloaded in FRR.*",
    ]

    saved_ignore = None
    if la is not None:
        saved_ignore = list(la.ignore_regex)
        la.ignore_regex.extend(transient_ignores)

    yield

    try:
        duthost.shell("sudo config bgp shutdown all", module_ignore_errors=True)
        duthost.shell("sudo config bgp startup all", module_ignore_errors=True)

        def _route_check_ok():
            return duthost.shell(
                "sudo /usr/local/bin/route_check.py",
                module_ignore_errors=True)["rc"] == 0

        if not wait_until(180, 5, 0, _route_check_ok):
            logger.warning(
                "route_check did not converge within 180s after VRF unbind "
                "BGP shutdown/startup; continuing teardown anyway")
    finally:
        if la is not None and saved_ignore is not None:
            la.ignore_regex[:] = saved_ignore


@pytest.fixture(autouse=True)
def ignore_expected_loganalyzer_exceptions(
        rand_one_dut_hostname,
        loganalyzer,
        enable_sonic_dhcpv4_relay_agent   # noqa: F811
):
    """Ignore expected failures logs during test execution."""
    if loganalyzer:
        ignoreRegex = [
            r".*ERR snmp#snmp-subagent.*",
            r".*ERR rsyslogd: omfwd: socket (\d+): error (\d+) sending via udp: Network is (unreachable|down).*",
            r".*ERR rsyslogd: omfwd/udp: socket (\d+): sendto\(\) error: Network is (unreachable|down).*",
            r".*ERR kernel.*e1000.*Reset adapter.*"
        ]
        loganalyzer[rand_one_dut_hostname].ignore_regex.extend(ignoreRegex)

    yield


@pytest.mark.skip_config_dhcpv4_relay_agent
def test_dhcpv4_feature_flag_validation(duthosts, rand_one_dut_hostname, dut_dhcp_relay_data, relay_agent):
    """
    Test to verify DHCPv4 feature flag behavior:
    1. Enable feature flag and verify sonic-dhcpv4 process starts.
    2. Disable feature flag and verify fallback to ISC DHCP process.
    """

    duthost = duthosts[rand_one_dut_hostname]

    # Apply valid relay config and enable feature flag
    sonic_dhcp_relay_config(duthost, dut_dhcp_relay_data, False)
    sonic_dhcpv4_flag_config_and_unconfig(duthost, True)

    # Verify sonic-dhcpv4 socket are active
    pytest_assert(wait_until(40, 5, 0, check_dhcpv4_socket_status, duthost, dut_dhcp_relay_data,
                  "sonic_dhcpv4_socket_check"))

    # Cleanup config and disable feature flag
    sonic_dhcp_relay_unconfig(duthost, dut_dhcp_relay_data)
    sonic_dhcpv4_flag_config_and_unconfig(duthost, False)


@pytest.mark.skip_config_dhcpv4_relay_agent
def test_dhcpv4_relay_disabled_validation(ptfhost, dut_dhcp_relay_data, validate_dut_routes_exist,
                                          testing_config, setup_standby_ports_on_rand_unselected_tor,
                                          rand_unselected_dut,
                                          toggle_all_simulator_ports_to_rand_selected_tor_m,   # noqa: F811
                                          relay_agent):

    """
    Test to verify that when the DHCPv4 feature flag is disabled:
    - The sonic-dhcpv4 process/socket is not running.
    - A DHCP Discover packet does not receive a response.
    """

    testing_mode, duthost = testing_config
    sonic_dhcp_relay_config(duthost, dut_dhcp_relay_data, False)

    try:
        for dhcp_relay in dut_dhcp_relay_data:
            ptf_runner(ptfhost,
                       "ptftests",
                       "dhcp_relay_test.DHCPTest",
                       platform_dir="ptftests",
                       params={"hostname": duthost.hostname,
                               "client_port_index": dhcp_relay['client_iface']['port_idx'],
                               # This port is introduced to test DHCP relay packet received
                               # on other client port
                               "other_client_port": repr(dhcp_relay['other_client_ports']),
                               "client_iface_alias": str(dhcp_relay['client_iface']['alias']),
                               "leaf_port_indices": repr(dhcp_relay['uplink_port_indices']),
                               "num_dhcp_servers": len(dhcp_relay['downlink_vlan_iface']['dhcp_server_addrs']),
                               "server_ip": dhcp_relay['downlink_vlan_iface']['dhcp_server_addrs'],
                               "relay_iface_ip": str(dhcp_relay['downlink_vlan_iface']['addr']),
                               "relay_iface_mac": str(dhcp_relay['downlink_vlan_iface']['mac']),
                               "relay_iface_netmask": str(dhcp_relay['downlink_vlan_iface']['mask']),
                               "dest_mac_address": BROADCAST_MAC,
                               "client_udp_src_port": DEFAULT_DHCP_CLIENT_PORT,
                               "switch_loopback_ip": dhcp_relay['switch_loopback_ip'],
                               "uplink_mac": str(dhcp_relay['uplink_mac']),
                               "host_mac": str(duthost.facts["router_mac"]),
                               "testing_mode": testing_mode,
                               "kvm_support": True,
                               "dhcpv4_disable_flag": True,
                               "relay_agent": "sonic-relay-agent",
                               "downlink_vlan_iface_name": str(dhcp_relay['downlink_vlan_iface']['name'])
                               },
                       log_file=("/tmp/test_dhcpv4_relay_disabled_no_process_no_response.DHCPTest.{}.log"
                                 .format(dhcp_relay['downlink_vlan_iface']['name'])),
                       is_python3=True)

    except LogAnalyzerError as err:
        logger.error("Unable to find expected log in syslog")
        raise err

    finally:
        sonic_dhcp_relay_unconfig(duthost, dut_dhcp_relay_data)


@pytest.mark.parametrize("testcase", ["source_intf", "server_id_override"])
def test_dhcp_relay_option82_suboptions(ptfhost, dut_dhcp_relay_data, validate_dut_routes_exist, testing_config,
                                        setup_standby_ports_on_rand_unselected_tor,
                                        rand_unselected_dut,
                                        toggle_all_simulator_ports_to_rand_selected_tor_m,   # noqa: F811
                                        testcase, relay_agent):

    """
    Test Case: DHCP relay option82

    Purpose:
        Validate DHCP relay functionality when using the default VRF.
        The test runs in multiple modes (source interface injection, server ID override) to verify behavior.

    Key Steps:
        - Configure DHCP relay with appropriate server IPs and test-mode specific parameters.
        - Remove existing relay configurations and reconfigure for this test case.
        - Run PTF test to verify relayed DHCP packet behavior (using Option 82 variations).
        - Validate correct transmission of DHCP Discover/Offer/Request/ACK messages through syslog regex patterns.
        - Clean up relay service to restore original DHCP monitor settings.

    Test Modes:
        - source_intf: Inserts 'source_interface' and 'link_selection' flags in relay config.
        - server_id_override: Enables 'server_id_override' flag to override DHCP server IP in Option 82.

    """

    testing_mode, duthost = testing_config
    link_selection = source_intf = server_id_override = None

    try:
        for dhcp_relay in dut_dhcp_relay_data:
            vlan = str(dhcp_relay['downlink_vlan_iface']['name'])
            dhcp_servers = ",".join(dhcp_relay['downlink_vlan_iface']['dhcp_server_addrs'])
            duthost.shell(f'config dhcpv4_relay del {vlan}')
            loopback_iface = dhcp_relay["loopback_iface"]    # noqa: F841

            # Add test-case specific options
            if testcase == "source_intf":
                duthost.shell(f'config dhcpv4_relay add --dhcpv4-servers {dhcp_servers}'
                              f' --link-selection enable --source-interface {loopback_iface} {vlan}')
                link_selection = True
                source_intf = True
            elif testcase == "server_id_override":
                duthost.shell(f'config dhcpv4_relay add --dhcpv4-servers {dhcp_servers}'
                              f' --server-id-override enable {vlan}')
                server_id_override = True

            # Run the DHCP relay test on the PTF host
            ptf_runner(ptfhost,
                       "ptftests",
                       "dhcp_relay_test.DHCPTest",
                       platform_dir="ptftests",
                       params={"hostname": duthost.hostname,
                               "client_port_index": dhcp_relay['client_iface']['port_idx'],
                               # This port is introduced to test DHCP relay packet received
                               # on other client port
                               "other_client_port": repr(dhcp_relay['other_client_ports']),
                               "client_iface_alias": str(dhcp_relay['client_iface']['alias']),
                               "leaf_port_indices": repr(dhcp_relay['uplink_port_indices']),
                               "num_dhcp_servers": len(dhcp_relay['downlink_vlan_iface']['dhcp_server_addrs']),
                               "server_ip": dhcp_relay['downlink_vlan_iface']['dhcp_server_addrs'],
                               "relay_iface_ip": str(dhcp_relay['downlink_vlan_iface']['addr']),
                               "relay_iface_mac": str(dhcp_relay['downlink_vlan_iface']['mac']),
                               "relay_iface_netmask": str(dhcp_relay['downlink_vlan_iface']['mask']),
                               "dest_mac_address": BROADCAST_MAC,
                               "client_udp_src_port": DEFAULT_DHCP_CLIENT_PORT,
                               "switch_loopback_ip": dhcp_relay['switch_loopback_ip'],
                               "uplink_mac": str(dhcp_relay['uplink_mac']),
                               "host_mac": str(duthost.facts["router_mac"]),
                               "testing_mode": testing_mode,
                               "kvm_support": True,
                               "link_selection": link_selection,
                               "source_interface": source_intf,
                               "source_interface_ip": dhcp_relay['switch_loopback_ip'] if source_intf else None,
                               "server_id_override": server_id_override,
                               "relay_agent": relay_agent,
                               "link_selection_ip": str(dhcp_relay['downlink_vlan_iface']['link_selection_ip']),
                               "downlink_vlan_iface_name": str(dhcp_relay['downlink_vlan_iface']['name'])
                               },
                       log_file=("/tmp/test_dhcp_relay_option82_suboptions.DHCPTest.{}.{}.log"
                                 .format(testcase, vlan)),
                       is_python3=True)
    except LogAnalyzerError as err:
        logger.error("Unable to find expected log in syslog")
        raise err


@pytest.mark.parametrize("test_mode", [
                                    "discard",
                                    "replace",
                                    "append"
                                ])
def test_dhcp_relay_agent_mode(
        ptfhost,
        dut_dhcp_relay_data,
        validate_dut_routes_exist, testing_config,
        setup_standby_ports_on_rand_unselected_tor,
        rand_unselected_dut,
        toggle_all_simulator_ports_to_rand_selected_tor_m,  # noqa: F811
        relay_agent,    # noqa: F811
        test_mode
):

    """
    Test Case: DHCP Relay Agent Mode Functionality on T0 Topology

    Purpose:
        Validate the DHCP relay agent's behavior based on different `agent_relay_mode` settings in CONFIG_DB.
        These modes influence how Option 82 (Relay Agent Information Option) is handled when relaying DHCP packets.

    Relay Modes Tested:
        - "discard": Drops packets containing Option 82.
        - "replace": Replaces existing Option 82 with new data before forwarding.
        - "append": Appends a new Option 82 to packets that already have it.

    Key Actions:
        - Configures the device under test (DUT) with the selected relay mode.
        - Executes a PTF test to simulate DHCP traffic and validate relay behavior.
        - Cleans up after test by restoring DHCP relay state.

    """
    testing_mode, duthost = testing_config

    try:
        for dhcp_relay in dut_dhcp_relay_data:

            vlan = str(dhcp_relay['downlink_vlan_iface']['name'])
            dhcp_servers = ",".join(dhcp_relay['downlink_vlan_iface']['dhcp_server_addrs'])
            duthost.shell(f'config dhcpv4_relay del {vlan}')

            # Update CONFIG_DB
            duthost.shell(f'config dhcpv4_relay add --dhcpv4-servers {dhcp_servers}'
                          f' --agent-relay-mode {test_mode} {vlan}')

            # Run PTF test with current mode
            ptf_runner(
                ptfhost,
                "ptftests",
                "dhcp_relay_test.DHCPTest",
                platform_dir="ptftests",
                params={
                    "hostname": duthost.hostname,
                    "client_port_index": dhcp_relay['client_iface']['port_idx'],
                    "other_client_port": repr(dhcp_relay['other_client_ports']),
                    "client_iface_alias": str(dhcp_relay['client_iface']['alias']),
                    "leaf_port_indices": repr(dhcp_relay['uplink_port_indices']),
                    "num_dhcp_servers": len(dhcp_relay['downlink_vlan_iface']['dhcp_server_addrs']),
                    "server_ip": dhcp_relay['downlink_vlan_iface']['dhcp_server_addrs'],
                    "relay_iface_ip": str(dhcp_relay['downlink_vlan_iface']['addr']),
                    "relay_iface_mac": str(dhcp_relay['downlink_vlan_iface']['mac']),
                    "relay_iface_netmask": str(dhcp_relay['downlink_vlan_iface']['mask']),
                    "dest_mac_address": BROADCAST_MAC,
                    "client_udp_src_port": DEFAULT_DHCP_CLIENT_PORT,
                    "switch_loopback_ip": dhcp_relay['switch_loopback_ip'],
                    "uplink_mac": str(dhcp_relay['uplink_mac']),
                    "host_mac": str(duthost.facts["router_mac"]),
                    "testing_mode": testing_mode,
                    "kvm_support": True,
                    "relay_agent": relay_agent,
                    "agent_relay_mode": test_mode,
                    "downstream_relay_giaddr": DOWNSTREAM_RELAY_GIADDR,
                    "downlink_vlan_iface_name": str(dhcp_relay['downlink_vlan_iface']['name']),
                },
                log_file=("/tmp/test_dhcp_relay_agent_mode.DHCPTest.{}.{}.log"
                          .format(test_mode, vlan)),
                is_python3=True
            )

    except LogAnalyzerError as err:
        logger.error("Unable to find expected log in syslog")
        raise err
    finally:
        # Restore the baseline DHCPV4_RELAY row shape that
        # enable_sonic_dhcpv4_relay_agent set up (dhcpv4_servers only,
        # no agent_relay_mode), by reusing the same helpers.
        sonic_dhcp_relay_unconfig(duthost, dut_dhcp_relay_data)
        sonic_dhcp_relay_config(duthost, dut_dhcp_relay_data)


# (agent_relay_mode, scenario, Option 82 copies expected in each relayed packet; None = nothing relayed)
EXISTING_OPTION82_CASES = [
    # A first-hop request should not carry Option 82; drop it whatever the mode.
    ("discard", "first_hop_option82", None),
    ("replace", "first_hop_option82", None),
    ("forward", "first_hop_option82", None),
    ("append", "first_hop_option82", None),
    # A relayed request without Option 82 follows the mode: discard accepts no downstream relay,
    # forward adds nothing, append and replace add this relay's Option 82.
    ("discard", "chained_no_option82", None),
    ("forward", "chained_no_option82", 0),
    ("append", "chained_no_option82", 1),
    ("replace", "chained_no_option82", 1),
    # replace removes every existing Option 82, not only the first.
    ("replace", "chained_two_option82", 1),
]


@pytest.mark.parametrize("agent_relay_mode,scenario,expected_option82_count", EXISTING_OPTION82_CASES)
def test_dhcp_relay_existing_option82(
        ptfhost,
        dut_dhcp_relay_data,
        validate_dut_routes_exist, testing_config,
        setup_standby_ports_on_rand_unselected_tor,
        rand_unselected_dut,
        toggle_all_simulator_ports_to_rand_selected_tor_m,  # noqa: F811
        relay_agent,    # noqa: F811
        agent_relay_mode, scenario, expected_option82_count
):
    """
    Verify how the relay handles a DISCOVER that already carries Option 82, or that another
    relay forwarded without one.

    - A first-hop request (giaddr 0) carrying Option 82 is dropped in every agent_relay_mode,
      and the drop is logged.
    - A relayed request (giaddr of a downstream relay) without Option 82 is dropped in discard,
      forwarded unchanged in forward, and gets this relay's Option 82 in append and replace.
    - replace leaves exactly one Option 82, this relay's, when the request carries two.
    """
    testing_mode, duthost = testing_config

    try:
        for dhcp_relay in dut_dhcp_relay_data:
            vlan = str(dhcp_relay['downlink_vlan_iface']['name'])
            dhcp_servers = ",".join(dhcp_relay['downlink_vlan_iface']['dhcp_server_addrs'])
            duthost.shell(f'config dhcpv4_relay del {vlan}')
            duthost.shell(f'config dhcpv4_relay add --dhcpv4-servers {dhcp_servers}'
                          f' --agent-relay-mode {agent_relay_mode} {vlan}')
            pytest_assert(wait_until(40, 5, 0, check_dhcpv4_socket_status, duthost, dut_dhcp_relay_data,
                                     "sonic_dhcpv4_socket_check"), "dhcp4relay sockets are not ready")

            drop_log = None
            if scenario == "first_hop_option82":
                drop_log = LogAnalyzer(ansible_host=duthost, marker_prefix="first_hop_option82")
                drop_marker = drop_log.init()
                drop_log.expect_regex = [
                    r".*Dropping first-hop packet with pre-existing Option 82 on {}.*".format(vlan)
                ]

            ptf_runner(
                ptfhost,
                "ptftests",
                "dhcp_relay_test.DHCPExistingOption82Test",
                platform_dir="ptftests",
                params={
                    "hostname": duthost.hostname,
                    "client_port_index": dhcp_relay['client_iface']['port_idx'],
                    "other_client_port": repr(dhcp_relay['other_client_ports']),
                    "client_iface_alias": str(dhcp_relay['client_iface']['alias']),
                    "leaf_port_indices": repr(dhcp_relay['uplink_port_indices']),
                    "num_dhcp_servers": len(dhcp_relay['downlink_vlan_iface']['dhcp_server_addrs']),
                    "server_ip": dhcp_relay['downlink_vlan_iface']['dhcp_server_addrs'],
                    "relay_iface_ip": str(dhcp_relay['downlink_vlan_iface']['addr']),
                    "relay_iface_mac": str(dhcp_relay['downlink_vlan_iface']['mac']),
                    "relay_iface_netmask": str(dhcp_relay['downlink_vlan_iface']['mask']),
                    "dest_mac_address": BROADCAST_MAC,
                    "client_udp_src_port": DEFAULT_DHCP_CLIENT_PORT,
                    "switch_loopback_ip": dhcp_relay['switch_loopback_ip'],
                    "downstream_relay_giaddr": DOWNSTREAM_RELAY_GIADDR,
                    "uplink_mac": str(dhcp_relay['uplink_mac']),
                    "host_mac": str(duthost.facts["router_mac"]),
                    "testing_mode": testing_mode,
                    "kvm_support": True,
                    "relay_agent": relay_agent,
                    "scenario": scenario,
                    "expected_option82_count": expected_option82_count,
                    "downlink_vlan_iface_name": vlan,
                },
                log_file=("/tmp/test_dhcp_relay_existing_option82.{}.{}.{}.log"
                          .format(agent_relay_mode, scenario, vlan)),
                is_python3=True
            )

            if drop_log:
                drop_log.analyze(drop_marker)

    except LogAnalyzerError as err:
        logger.error("Expected first-hop Option 82 drop log was not found")
        raise err
    finally:
        sonic_dhcp_relay_unconfig(duthost, dut_dhcp_relay_data)
        sonic_dhcp_relay_config(duthost, dut_dhcp_relay_data)


@pytest.mark.parametrize("testcase", ["vrf_selection", "source_intf", "server_id_override"])
def test_dhcp_relay_with_non_default_vrf(
        ptfhost,
        dut_dhcp_relay_data,
        validate_dut_routes_exist,
        testing_config,
        setup_standby_ports_on_rand_unselected_tor,
        rand_unselected_dut,
        toggle_all_simulator_ports_to_rand_selected_tor_m,  # noqa: F811
        testcase,
        relay_agent,
        frr_recovery_after_vrf_unbind
):

    """
    Test Case: DHCP Relay with Non-Default VRF on T0 Topology

    Purpose:
        Validate the DHCP relay agent's behavior when configured to operate over a non-default VRF.
        Ensures correct handling of various advanced DHCP features such as VRF selection, source interface,
        and server ID override.

    Testcases:
        - "vrf_selection": Validates that the DHCP relay functions properly when `vrf_selection` is enabled.
        - "source_intf": Verifies correct handling when a specific source interface is used and `link_selection`
          is enabled.
        - "server_id_override": Confirms that the DHCP relay can override the server ID when instructed.

    Key Steps:
        1. Remove IP addresses from involved interfaces.
        2. Create and configure a non-default VRF (`CLIENT_VRF_NAME`).
        3. Bind VLAN and portchannel interfaces to the new VRF.
        4. Re-assign IP addresses and static default routes within the VRF.
        5. Update the CONFIG_DB with test-specific DHCP relay configurations.
        6. Use the PTF test framework to simulate DHCP discover/request flows and validate expected behavior.
        8. Clean up configurations post test (remove VRF, restore IPs, etc.).

    """

    testing_mode, duthost = testing_config
    link_selection = source_intf = server_id_override = None

    for dhcp_relay in dut_dhcp_relay_data:
        vlan_iface = str(dhcp_relay['downlink_vlan_iface']['name'])
        portchannels = dhcp_relay['portchannels_with_ips']
        vlan_ip = "{}/{}".format(dhcp_relay['downlink_vlan_iface']['addr'], dhcp_relay['downlink_vlan_iface']['mask'])

    # Save all interface IP entries before VRF operations strip them
    saved_vlan_ips = _save_interface_ip_entries(duthost, "VLAN_INTERFACE", vlan_iface)
    saved_pc_ips = {}
    for pc in portchannels:
        saved_pc_ips.update(_save_interface_ip_entries(duthost, "PORTCHANNEL_INTERFACE", pc))
    saved_dhcp_servers = _save_legacy_dhcp_servers(duthost, vlan_iface)
    first_params = list(portchannels.values())[0]
    # Setup steps that ran, so the finally block only undoes those
    added_vrfs = []
    route_added = False

    # Pre-initialize Loopback rebind locals so the finally block's existence
    # check still works even if Step 6 itself raises before assigning them.
    loopback_for_src = dut_dhcp_relay_data[0]['loopback_iface']
    loopback_ip_key_prefix = "LOOPBACK_INTERFACE|{}|".format(loopback_for_src)
    saved_loopback_ips = {}

    # The try covers every step from removing the legacy DHCP servers on, so
    # a failure in any of them still restores the saved configuration.
    try:
        _remove_legacy_dhcp_servers(duthost, vlan_iface, saved_dhcp_servers)

        # Step 1: Remove IPs from interfaces
        for pc, params in portchannels.items():
            duthost.shell(f"sudo config interface ip remove {pc} {params['ip']}")

        duthost.shell(f"sudo config interface ip remove {vlan_iface} {vlan_ip}")

        # Step 2: Create VRF
        duthost.shell(f"sudo config vrf add {CLIENT_VRF_NAME}")
        added_vrfs.append(CLIENT_VRF_NAME)

        # Step 3: Bind interfaces to VRF
        for pc in portchannels:
            duthost.shell(f"sudo config interface vrf bind {pc} {CLIENT_VRF_NAME}")

        duthost.shell(f"sudo config interface vrf bind {vlan_iface} {CLIENT_VRF_NAME}")
        # Step 4: Re-add IPs to interfaces
        for pc, params in portchannels.items():
            duthost.shell(f"sudo config interface ip add {pc} {params['ip']}")

        duthost.shell(f"sudo config interface ip add {vlan_iface} {vlan_ip}")
        # Step 5: Add default routes via nexthop in Vrf
        duthost.shell(f"sudo config route add prefix vrf {CLIENT_VRF_NAME} 0.0.0.0/0 nexthop"
                      f" vrf {CLIENT_VRF_NAME} {first_params['nexthop']}")
        route_added = True

        # Step 6: For the "source_intf" testcase only, rebind the
        # source-interface Loopback into CLIENT_VRF_NAME.
        #
        # SONiC orchagent installs the IP2ME (trap-to-CPU) route per-VRF
        # (intfsorch.cpp::addIp2MeRoute is called with
        # vr_id = port.m_vr_id). The "source_intf" testcase passes
        # --source-interface Loopback0 to the relay, so dhcp4relay sets
        # giaddr to the Loopback IP and the server unicasts the OFFER back
        # to that IP. If Loopback0 stays in the default VRF while the
        # ingress interface is in CLIENT_VRF_NAME, platforms whose silicon
        # enforces strict per-VRF IP2ME (for example, Broadcom Helix4) have
        # no matching trap entry in CLIENT_VRF_NAME and silently drop the
        # OFFER. Rebinding the Loopback into CLIENT_VRF_NAME co-locates the
        # trap route with the ingress VRF so the test passes uniformly
        # across platforms. The other testcases (vrf_selection,
        # server_id_override) do not use --source-interface, so no rebind
        # is required.
        if testcase == "source_intf":
            saved_loopback_ips = _save_interface_ip_entries(
                duthost, "LOOPBACK_INTERFACE", loopback_for_src)
            for key in list(saved_loopback_ips.keys()):
                if key.startswith(loopback_ip_key_prefix):
                    ip_with_mask = key.split("|", 2)[2]
                    duthost.shell(
                        f"sudo config interface ip remove {loopback_for_src} {ip_with_mask}",
                        module_ignore_errors=True)
            duthost.shell(
                f"sudo config interface vrf bind {loopback_for_src} {CLIENT_VRF_NAME}")
            _restore_interface_ip_entries(duthost, saved_loopback_ips)

        for dhcp_relay in dut_dhcp_relay_data:
            dhcp_servers = ",".join(dhcp_relay['downlink_vlan_iface']['dhcp_server_addrs'])
            duthost.shell(f'config dhcpv4_relay del {vlan_iface}')
            loopback_iface = dhcp_relay["loopback_iface"]    # noqa: F841

            # Add test-case specific options
            if testcase == "vrf_selection":
                duthost.shell(f'config dhcpv4_relay add --dhcpv4-servers {dhcp_servers}'
                              f' --vrf-selection enable {vlan_iface}')
            elif testcase == "source_intf":
                duthost.shell(f'config dhcpv4_relay add --dhcpv4-servers {dhcp_servers}'
                              f' --vrf-selection enable --source-interface {loopback_iface}'
                              f' --link-selection enable {vlan_iface}')
                link_selection = True
                source_intf = True
            elif testcase == "server_id_override":
                duthost.shell(f'config dhcpv4_relay add --dhcpv4-servers {dhcp_servers}'
                              f' --vrf-selection enable --server-id-override enable {vlan_iface}')
                server_id_override = True

            # Run the DHCP relay test on the PTF host
            ptf_runner(ptfhost,
                       "ptftests",
                       "dhcp_relay_test.DHCPTest",
                       platform_dir="ptftests",
                       params={"hostname": duthost.hostname,
                               "client_port_index": dhcp_relay['client_iface']['port_idx'],
                               # This port is introduced to test DHCP relay packet received
                               # on other client port
                               "other_client_port": repr(dhcp_relay['other_client_ports']),
                               "client_iface_alias": str(dhcp_relay['client_iface']['alias']),
                               "leaf_port_indices": repr(dhcp_relay['uplink_port_indices']),
                               "num_dhcp_servers": len(dhcp_relay['downlink_vlan_iface']['dhcp_server_addrs']),
                               "server_ip": dhcp_relay['downlink_vlan_iface']['dhcp_server_addrs'],
                               "relay_iface_ip": str(dhcp_relay['downlink_vlan_iface']['addr']),
                               "relay_iface_mac": str(dhcp_relay['downlink_vlan_iface']['mac']),
                               "relay_iface_netmask": str(dhcp_relay['downlink_vlan_iface']['mask']),
                               "dest_mac_address": BROADCAST_MAC,
                               "client_udp_src_port": DEFAULT_DHCP_CLIENT_PORT,
                               "switch_loopback_ip": dhcp_relay['switch_loopback_ip'],
                               "uplink_mac": str(dhcp_relay['uplink_mac']),
                               "host_mac": str(duthost.facts["router_mac"]),
                               "testing_mode": testing_mode,
                               "kvm_support": True,
                               "link_selection": link_selection,
                               "source_interface": source_intf,
                               "source_interface_ip": dhcp_relay['switch_loopback_ip'] if source_intf else None,
                               "server_id_override": server_id_override,
                               "vrf_selection": True,
                               "relay_agent": relay_agent,
                               "client_vrf": CLIENT_VRF_NAME,
                               "portchannels_ip_list": dhcp_relay['portchannels_ip_list'],
                               "link_selection_ip": str(dhcp_relay['downlink_vlan_iface']['link_selection_ip']),
                               "downlink_vlan_iface_name": str(dhcp_relay['downlink_vlan_iface']['name'])
                               },
                       log_file=("/tmp/test_dhcp_relay_with_non_default_vrf.DHCPTest.{}.{}.log"
                                 .format(testcase, vlan_iface)),
                       is_python3=True)
    except LogAnalyzerError as err:
        logger.error("Unable to find expected log in syslog")
        raise err

    finally:
        duthost.shell(f"config dhcpv4_relay del {vlan_iface}", module_ignore_errors=True)

        # Unbind the source-interface Loopback from CLIENT_VRF_NAME before
        # deleting the VRF so it has no remaining member interfaces.
        # Only needed when we rebound it (source_intf testcase).
        if saved_loopback_ips:
            loopback_ip_key_prefix = "LOOPBACK_INTERFACE|{}|".format(loopback_for_src)
            for key in list(saved_loopback_ips.keys()):
                if key.startswith(loopback_ip_key_prefix):
                    ip_with_mask = key.split("|", 2)[2]
                    duthost.shell(
                        f"sudo config interface ip remove {loopback_for_src} {ip_with_mask}",
                        module_ignore_errors=True)
            duthost.shell(
                f"sudo config interface vrf unbind {loopback_for_src}",
                module_ignore_errors=True)

        # VRF config cleanup
        if route_added:
            duthost.shell(f"sudo config route del prefix vrf {CLIENT_VRF_NAME} 0.0.0.0/0 nexthop"
                          f" vrf {CLIENT_VRF_NAME} {first_params['nexthop']}")
        for vrf in added_vrfs:
            duthost.shell(f"sudo config vrf del {vrf}")

        # Restore all interface CONFIG_DB entries (base entry, IPs, and attributes).
        # "config interface vrf bind" strips ALL IPs (secondary IPv4, IPv6, etc.),
        # not just the primary. A simple "config interface ip add" only restores
        # the primary IPv4, permanently losing secondary IPs and IPv6 addresses.
        # Instead, we save and restore the exact CONFIG_DB entries via redis-cli,
        # preserving all attributes (e.g. the secondary flag). intfmgrd then
        # automatically applies the restored entries to the kernel.
        _restore_interface_ip_entries(duthost, saved_loopback_ips)
        _restore_interface_ip_entries(duthost, saved_vlan_ips)
        _restore_interface_ip_entries(duthost, saved_pc_ips)
        # After the VLAN IPs they need
        _restore_legacy_dhcp_servers(duthost, vlan_iface, saved_dhcp_servers)
        duthost.shell("sudo config save -y")


def test_dhcp_relay_with_different_non_default_vrf(
        ptfhost,
        dut_dhcp_relay_data,
        validate_dut_routes_exist,
        testing_config,
        setup_standby_ports_on_rand_unselected_tor,
        rand_unselected_dut,
        toggle_all_simulator_ports_to_rand_selected_tor_m,   # noqa: F811
        relay_agent,
        frr_recovery_after_vrf_unbind
):
    """
    Test Case: test_dhcp_relay_with_different_non_default_vrf

    Objective:
        Verify that the DHCP relay agent correctly relays DHCPv4 packets when the client-facing interface
        (VLAN interface) and the server-facing interfaces (PortChannels) are bound to different, non-default VRFs.

    Test Steps:
        1. Remove existing IPs from VLAN and PortChannel interfaces.
        2. Create two separate VRFs: one for the client and one for the server.
        3. Bind VLAN interface to CLIENT_VRF_NAME and PortChannels to SERVER_VRF_NAME.
        4. Reassign IPs back to the interfaces.
        5. Add default routes in SERVER_VRF_NAME for DHCP server reachability.
        6. Rebind the source-interface Loopback into SERVER_VRF_NAME so the IP2ME
           (CPU-trap) route for the Loopback IP lives in the same VRF that the
           OFFER ingresses on (required on platforms that enforce strict per-VRF
           IP2ME, e.g. Broadcom Helix4).
        7. Configure DHCP relay with vrf_selection and link_selection enabled.
        8. Run the DHCP relay test from the PTF host.
        9. Optionally validate DHCP relay logs using loganalyzer.
        10. Cleanup: remove routes and VRF bindings, restore original config
            (including unbinding the Loopback from SERVER_VRF_NAME).

    Expected Results:
        - DHCP Discover, Offer, Request, and ACK messages are relayed successfully across different VRFs.
        - Relay behavior matches the expected counters/logs (if enabled).

    """

    SERVER_VRF_NAME = "Vrf03"

    testing_mode, duthost = testing_config

    for dhcp_relay in dut_dhcp_relay_data:
        vlan_iface = str(dhcp_relay['downlink_vlan_iface']['name'])
        portchannels = dhcp_relay['portchannels_with_ips']
        vlan_ip = "{}/{}".format(dhcp_relay['downlink_vlan_iface']['addr'], dhcp_relay['downlink_vlan_iface']['mask'])

    # Save all interface IP entries before VRF operations strip them
    saved_vlan_ips = _save_interface_ip_entries(duthost, "VLAN_INTERFACE", vlan_iface)
    saved_pc_ips = {}
    for pc in portchannels:
        saved_pc_ips.update(_save_interface_ip_entries(duthost, "PORTCHANNEL_INTERFACE", pc))
    saved_dhcp_servers = _save_legacy_dhcp_servers(duthost, vlan_iface)
    first_params = list(portchannels.values())[0]
    # Setup steps that ran, so the finally block only undoes those
    added_vrfs = []
    route_added = False

    # Pre-initialize Loopback rebind locals so the finally block's existence
    # check still works even if Step 6 itself raises before assigning them.
    loopback_for_src = dut_dhcp_relay_data[0]['loopback_iface']
    loopback_ip_key_prefix = "LOOPBACK_INTERFACE|{}|".format(loopback_for_src)
    saved_loopback_ips = {}

    # The try covers every step from removing the legacy DHCP servers on, so
    # a failure in any of them still restores the saved configuration.
    try:
        _remove_legacy_dhcp_servers(duthost, vlan_iface, saved_dhcp_servers)

        # Step 1: Remove IPs from interfaces
        for pc, params in portchannels.items():
            duthost.shell(f"sudo config interface ip remove {pc} {params['ip']}")

        duthost.shell(f"sudo config interface ip remove {vlan_iface} {vlan_ip}")

        # Step 2: Create VRF
        duthost.shell(f"sudo config vrf add {CLIENT_VRF_NAME}")
        added_vrfs.append(CLIENT_VRF_NAME)
        duthost.shell(f"sudo config vrf add {SERVER_VRF_NAME}")
        added_vrfs.append(SERVER_VRF_NAME)

        # Step 3: Bind interfaces to VRF
        for pc in portchannels:
            duthost.shell(f"sudo config interface vrf bind {pc} {SERVER_VRF_NAME}")

        duthost.shell(f"sudo config interface vrf bind {vlan_iface} {CLIENT_VRF_NAME}")
        # Step 4: Re-add IPs to interfaces
        for pc, params in portchannels.items():
            duthost.shell(f"sudo config interface ip add {pc} {params['ip']}")

        duthost.shell(f"sudo config interface ip add {vlan_iface} {vlan_ip}")
        # Step 5: Add default routes via nexthop in Vrf
        duthost.shell(f"sudo config route add prefix vrf {SERVER_VRF_NAME} 0.0.0.0/0 nexthop"
                      f" vrf {SERVER_VRF_NAME} {first_params['nexthop']}")
        route_added = True

        # Step 6: Rebind the source-interface Loopback into SERVER_VRF_NAME for
        # the duration of the test. This test passes --source-interface
        # Loopback0, so dhcp4relay sets giaddr to the Loopback IP and a real
        # DHCP server unicasts the OFFER back to that IP (this is exactly what
        # PTF mocks once source_interface=True / link_selection=True are passed
        # below). The OFFER ingresses on the server-facing PortChannel uplinks,
        # which are bound to SERVER_VRF_NAME. If Loopback0 stays in the default
        # VRF, platforms whose silicon enforces strict per-VRF IP2ME handling
        # (for example, Broadcom Helix4) have no matching trap entry in
        # SERVER_VRF_NAME and silently drop the OFFER. Rebinding the Loopback
        # into SERVER_VRF_NAME co-locates the trap route with the OFFER ingress
        # VRF so the test passes uniformly across platforms.
        saved_loopback_ips = _save_interface_ip_entries(
            duthost, "LOOPBACK_INTERFACE", loopback_for_src)
        for key in list(saved_loopback_ips.keys()):
            if key.startswith(loopback_ip_key_prefix):
                ip_with_mask = key.split("|", 2)[2]
                duthost.shell(
                    f"sudo config interface ip remove {loopback_for_src} {ip_with_mask}",
                    module_ignore_errors=True)
        duthost.shell(
            f"sudo config interface vrf bind {loopback_for_src} {SERVER_VRF_NAME}")
        _restore_interface_ip_entries(duthost, saved_loopback_ips)

        for dhcp_relay in dut_dhcp_relay_data:
            dhcp_servers = ",".join(dhcp_relay['downlink_vlan_iface']['dhcp_server_addrs'])
            loopback_iface = dhcp_relay["loopback_iface"]    # noqa: F841
            duthost.shell(f'config dhcpv4_relay del {vlan_iface}')

            duthost.shell(f'config dhcpv4_relay add --dhcpv4-servers {dhcp_servers}'
                          f' --server-vrf {SERVER_VRF_NAME} --vrf-selection enable'
                          f' --source-interface {loopback_iface} --link-selection enable'
                          f' --server-id-override enable {vlan_iface}')

            # Run the DHCP relay test on the PTF host
            ptf_runner(ptfhost,
                       "ptftests",
                       "dhcp_relay_test.DHCPTest",
                       platform_dir="ptftests",
                       params={"hostname": duthost.hostname,
                               "client_port_index": dhcp_relay['client_iface']['port_idx'],
                               "other_client_port": repr(dhcp_relay['other_client_ports']),
                               "client_iface_alias": str(dhcp_relay['client_iface']['alias']),
                               "leaf_port_indices": repr(dhcp_relay['uplink_port_indices']),
                               "num_dhcp_servers": len(dhcp_relay['downlink_vlan_iface']['dhcp_server_addrs']),
                               "server_ip": dhcp_relay['downlink_vlan_iface']['dhcp_server_addrs'],
                               "relay_iface_ip": str(dhcp_relay['downlink_vlan_iface']['addr']),
                               "relay_iface_mac": str(dhcp_relay['downlink_vlan_iface']['mac']),
                               "relay_iface_netmask": str(dhcp_relay['downlink_vlan_iface']['mask']),
                               "dest_mac_address": BROADCAST_MAC,
                               "client_udp_src_port": DEFAULT_DHCP_CLIENT_PORT,
                               "switch_loopback_ip": dhcp_relay['switch_loopback_ip'],
                               "uplink_mac": str(dhcp_relay['uplink_mac']),
                               "host_mac": str(duthost.facts["router_mac"]),
                               "testing_mode": testing_mode,
                               "kvm_support": True,
                               "relay_agent": relay_agent,
                               "client_vrf": CLIENT_VRF_NAME,
                               "link_selection_ip": str(dhcp_relay['downlink_vlan_iface']['link_selection_ip']),
                               "server_vrf": True,
                               # Tell PTF to mock a real DHCP server that honors giaddr.
                               # Without these flags, create_dhcp_offer_packet() falls into
                               # the elif branch and unicasts the OFFER to relay_iface_ip
                               # (Vlan IP, in CLIENT_VRF) instead of switch_loopback_ip
                               # (Loopback IP). Since this test's data plane crosses VRFs,
                               # targeting the Vlan IP from the SERVER_VRF ingress means
                               # the OFFER never matches any IP2ME entry on platforms that
                               # enforce strict per-VRF IP2ME (e.g. Broadcom Helix4).
                               "source_interface": True,
                               "source_interface_ip": dhcp_relay['switch_loopback_ip'],
                               "link_selection": True,
                               "portchannels_ip_list": dhcp_relay['portchannels_ip_list'],
                               "downlink_vlan_iface_name": str(dhcp_relay['downlink_vlan_iface']['name'])},
                       log_file=("/tmp/test_dhcp_relay_with_different_non_default_vrf.DHCPTest.{}.log"
                                 .format(vlan_iface)),
                       is_python3=True)

    except LogAnalyzerError as err:
        logger.error("Unable to find expected log in syslog")
        raise err

    finally:
        duthost.shell(f"config dhcpv4_relay del {vlan_iface}", module_ignore_errors=True)

        # Unbind the source-interface Loopback from SERVER_VRF_NAME before
        # deleting the VRF so it has no remaining member interfaces. Restore
        # the saved CONFIG_DB entries so all original Loopback IP attributes
        # (IPv4, IPv6, secondary flag, etc.) come back.
        if saved_loopback_ips:
            for key in list(saved_loopback_ips.keys()):
                if key.startswith(loopback_ip_key_prefix):
                    ip_with_mask = key.split("|", 2)[2]
                    duthost.shell(
                        f"sudo config interface ip remove {loopback_for_src} {ip_with_mask}",
                        module_ignore_errors=True)
            duthost.shell(
                f"sudo config interface vrf unbind {loopback_for_src}",
                module_ignore_errors=True)
            _restore_interface_ip_entries(duthost, saved_loopback_ips)

        # VRF config cleanup
        if route_added:
            duthost.shell(f"sudo config route del prefix vrf {SERVER_VRF_NAME} 0.0.0.0/0 nexthop"
                          f" vrf {SERVER_VRF_NAME} {first_params['nexthop']}")

        for vrf in added_vrfs:
            duthost.shell(f"sudo config vrf del {vrf}")

        # Restore all interface CONFIG_DB entries (base entry, IPs, and attributes).
        # "config interface vrf bind" strips ALL IPs (secondary IPv4, IPv6, etc.),
        # not just the primary. A simple "config interface ip add" only restores
        # the primary IPv4, permanently losing secondary IPs and IPv6 addresses.
        # Instead, we save and restore the exact CONFIG_DB entries via redis-cli,
        # preserving all attributes (e.g. the secondary flag). intfmgrd then
        # automatically applies the restored entries to the kernel.
        _restore_interface_ip_entries(duthost, saved_vlan_ips)
        _restore_interface_ip_entries(duthost, saved_pc_ips)
        # After the VLAN IPs they need
        _restore_legacy_dhcp_servers(duthost, vlan_iface, saved_dhcp_servers)
        duthost.shell("sudo config save -y")


@pytest.mark.parametrize("max_hop_count", [CONFIG_HOP_COUNT, MAX_HOP_COUNT])
def test_dhcp_max_hop_count(ptfhost, dut_dhcp_relay_data, validate_dut_routes_exist, testing_config,
                            setup_standby_ports_on_rand_unselected_tor,
                            rand_unselected_dut,
                            toggle_all_simulator_ports_to_rand_selected_tor_m, relay_agent,    # noqa: F811
                            max_hop_count):

    testing_mode, duthost = testing_config

    try:
        for dhcp_relay in dut_dhcp_relay_data:

            vlan = str(dhcp_relay['downlink_vlan_iface']['name'])
            dhcp_servers = ",".join(dhcp_relay['downlink_vlan_iface']['dhcp_server_addrs'])
            duthost.shell(f'config dhcpv4_relay del {vlan}')

            # Update CONFIG_DB
            duthost.shell(f'config dhcpv4_relay add --dhcpv4-servers {dhcp_servers}'
                          f' --agent-relay-mode append --max-hop-count {max_hop_count} {vlan}')

            # Run PTF test with current mode
            ptf_runner(
                ptfhost,
                "ptftests",
                "dhcp_relay_test.DHCPTest",
                platform_dir="ptftests",
                params={
                    "hostname": duthost.hostname,
                    "client_port_index": dhcp_relay['client_iface']['port_idx'],
                    "other_client_port": repr(dhcp_relay['other_client_ports']),
                    "client_iface_alias": str(dhcp_relay['client_iface']['alias']),
                    "leaf_port_indices": repr(dhcp_relay['uplink_port_indices']),
                    "num_dhcp_servers": len(dhcp_relay['downlink_vlan_iface']['dhcp_server_addrs']),
                    "server_ip": dhcp_relay['downlink_vlan_iface']['dhcp_server_addrs'],
                    "relay_iface_ip": str(dhcp_relay['downlink_vlan_iface']['addr']),
                    "relay_iface_mac": str(dhcp_relay['downlink_vlan_iface']['mac']),
                    "relay_iface_netmask": str(dhcp_relay['downlink_vlan_iface']['mask']),
                    "dest_mac_address": BROADCAST_MAC,
                    "client_udp_src_port": DEFAULT_DHCP_CLIENT_PORT,
                    "switch_loopback_ip": dhcp_relay['switch_loopback_ip'],
                    "uplink_mac": str(dhcp_relay['uplink_mac']),
                    "host_mac": str(duthost.facts["router_mac"]),
                    "testing_mode": testing_mode,
                    "kvm_support": True,
                    "relay_agent": relay_agent,
                    "agent_relay_mode": "append",
                    "max_hop_count": max_hop_count,
                    "downstream_relay_giaddr": DOWNSTREAM_RELAY_GIADDR,
                    "downlink_vlan_iface_name": str(dhcp_relay['downlink_vlan_iface']['name']),
                },
                log_file=("/tmp/test_dhcp_max_hop_count.DHCPTest.{}.{}.log"
                          .format(max_hop_count, vlan)),
                is_python3=True
            )

    except LogAnalyzerError as err:
        logger.error("Unable to find expected log in syslog")
        raise err
    finally:
        # Restore the baseline DHCPV4_RELAY row shape that
        # enable_sonic_dhcpv4_relay_agent set up (dhcpv4_servers only,
        # no agent_relay_mode / max_hop_count), by reusing the same helpers.
        sonic_dhcp_relay_unconfig(duthost, dut_dhcp_relay_data)
        sonic_dhcp_relay_config(duthost, dut_dhcp_relay_data)
