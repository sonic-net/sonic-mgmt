"""
DHCPv4 relay negative tests (dhcp4relay). Pytest module: test_dhcp_relay_negative.py.

- Hop count exceeded: DISCOVER with hops=255; no relay to servers + syslog.
- Server OFFER with Option 82 but no circuit ID: no relay to client + syslog.
- Discard / relay-from-relay: DISCOVER with giaddr + Option 82; no relay + syslog
  (requires agent_relay_mode discard — default when not append/replace).
- Bad IP/UDP checksums: corrupted DISCOVER; no relay + syslog (untagged L2, eth len 14).
- Unknown giaddr from server: OFFER with giaddr 99.99.99.99, no Option 82; no relay + syslog.
- Malformed Option 82 TLV: OFFER with truncated sub-option length; no relay + syslog
  (decode_tlv logs with tag DHCPV4_INFO; older images spell relay as realy).
- Malformed client frame — l2_only: L2-only DISCOVER; kernel BPF drop — no syslog; PTF no relay.
- Malformed client frame — partial_udp: shortened IPv4 tot_len + partial UDP; Invalid UDP syslog.
- Malformed client frame — l2_runt: pytest.skip (PTF cannot inject true <14 B L2; see PTF doc §7).

Naming (sync with PTF module dhcp_relay_negative_test.py): all pytest entry points use prefix
test_dhcp_relay_negative_*; PTF ptf_runner uses dhcp_relay_negative_test.<Class>.

Malformed client frame: class DHCPRelayMalformedClientFrameTest; param malformed_client_frame =
l2_only | partial_udp; tests test_dhcp_relay_negative_malformed_client_frame_l2_runt |
_l2_only | _partial_udp.

PTF: ansible/roles/test/files/ptftests/py3/dhcp_relay_negative_test.py
"""

import logging
import shlex

import pytest

from tests.common.dhcp_relay_utils import enable_sonic_dhcpv4_relay_agent  # noqa F401
from tests.common.fixtures.ptfhost_utils import copy_ptftests_directory  # noqa F401
from tests.common.dualtor.mux_simulator_control import toggle_all_simulator_ports_to_rand_selected_tor_m  # noqa F401
from tests.ptf_runner import ptf_runner
from tests.common.helpers.assertions import pytest_assert
from tests.common.plugins.loganalyzer.loganalyzer import LogAnalyzer, LogAnalyzerError
from tests.common.utilities import skip_release

from tests.dhcp_relay.test_dhcp_relay import (
    BROADCAST_MAC,
    DEFAULT_DHCP_CLIENT_PORT,
    DUAL_TOR_MODE,
    check_interface_status,
)

pytestmark = [
    pytest.mark.topology("t0", "m0"),
    pytest.mark.device_type("vs"),
    pytest.mark.parametrize("relay_agent", ["sonic-relay-agent"]),
]

logger = logging.getLogger(__name__)

_EXPECT_HOP_DROP_SYSLOG = (
    r".*\[DHCPV4_RELAY\].*Dropping packet: hop count .* exceeds max allowed.*"
)

_EXPECT_MISSING_CIRCUIT_SYSLOG = (
    r".*\[DHCPV4_RELAY\].*(?:Circuit id sub-option is missing|"
    r"Missing Circuit id sub-option or malformed sub-option) in relay agent option from server.*"
)

# dhcp4relay.cpp from_client() syslogs at LOG_INFO when agent_relay_mode == discard:
#   "[DHCPV4_RELAY] agent relay mode is discard, dropping the packet %s", ...
_EXPECT_DISCARD_RELAY_FROM_RELAY_SYSLOG = (
    r".*\[DHCPV4_RELAY\].*agent relay mode is discard, dropping the packet.*"
)

_EXPECT_BAD_IP_CHKSUM_SYSLOG = (
    r".*\[DHCPV4_RELAY\].*Checksum failed for IP packet from interface.*"
)

# Accept the legacy tag typo as well as the corrected tag.
_EXPECT_BAD_UDP_CHKSUM_SYSLOG = (
    r".*\[DHCPV4_(?:RELAY|REALY)\].*UDP checksum validation is failing.*"
)

_EXPECT_UNKNOWN_GIADDR_SYSLOG = (
    r".*\[DHCPV4_RELAY\].*Failed to find interface attached to address.*"
)

# Accept the legacy spelling as well as the corrected decode_tlv() message.
_EXPECT_MALFORMED_OPT82_TLV_SYSLOG = (
    r".*\[DHCPV4_INFO\].*Failed to decode (?:relay|realy) agent sub-option.*exceeded total option len.*"
)

_EXPECT_MALFORMED_CLIENT_PARTIAL_UDP_SYSLOG = (
    r".*\[DHCPV4_RELAY\].*Invalid UDP packet from interface.*"
)


@pytest.fixture(autouse=True)
def setup_negative_relay(loganalyzer, rand_one_dut_hostname, relay_agent,
                         enable_sonic_dhcpv4_relay_agent, testing_config, dut_dhcp_relay_data):  # noqa F811
    """Use the SONiC relay and allow only the deliberate error messages during teardown."""
    _, duthost = testing_config
    pytest_assert(dut_dhcp_relay_data, "No DHCP relay VLANs were found")
    pytest_assert(
        check_interface_status(duthost, relay_agent),
        "dhcp4relay does not appear to be listening",
    )
    if loganalyzer:
        loganalyzer[rand_one_dut_hostname].ignore_regex.extend([
            _EXPECT_HOP_DROP_SYSLOG,
            _EXPECT_MISSING_CIRCUIT_SYSLOG,
            _EXPECT_DISCARD_RELAY_FROM_RELAY_SYSLOG,
            _EXPECT_BAD_IP_CHKSUM_SYSLOG,
            _EXPECT_BAD_UDP_CHKSUM_SYSLOG,
            _EXPECT_UNKNOWN_GIADDR_SYSLOG,
            _EXPECT_MALFORMED_OPT82_TLV_SYSLOG,
            _EXPECT_MALFORMED_CLIENT_PARTIAL_UDP_SYSLOG,
        ])


@pytest.fixture
def dhcp4relay_info_logging(testing_config, setup_negative_relay):
    """The discard message is INFO; restore the daemon's previous level afterwards."""
    _, duthost = testing_config
    cmd = 'sonic-db-cli CONFIG_DB {} "LOGGER|dhcp4relay" LOGLEVEL'
    previous = duthost.command(cmd.format("HGET"))["stdout"].strip()
    try:
        duthost.command(cmd.format("HSET") + " INFO")
        yield
    finally:
        # Deleting the field does not reset an already-running logger's threshold.
        duthost.command(cmd.format("HSET") + " " + shlex.quote(previous or "NOTICE"))
        if not previous:
            duthost.command(cmd.format("HDEL"))


def _dhcp_relay_negative_ptf_params(duthost, dhcp_relay, testing_mode):
    """Shared PTF test params for dhcp_relay_negative_test module."""
    return {
        "hostname": duthost.hostname,
        "relay_agent": "sonic-relay-agent",
        "host_mac": str(duthost.facts["router_mac"]),
        "kvm_support": True,
        "client_port_index": dhcp_relay["client_iface"]["port_idx"],
        "other_client_port": repr(dhcp_relay["other_client_ports"]),
        "client_iface_alias": str(dhcp_relay["client_iface"]["alias"]),
        "leaf_port_indices": repr(dhcp_relay["uplink_port_indices"]),
        "num_dhcp_servers": len(
            dhcp_relay["downlink_vlan_iface"]["dhcp_server_addrs"]
        ),
        "server_ip": dhcp_relay["downlink_vlan_iface"]["dhcp_server_addrs"],
        "relay_iface_ip": str(dhcp_relay["downlink_vlan_iface"]["addr"]),
        "relay_iface_mac": str(dhcp_relay["downlink_vlan_iface"]["mac"]),
        "relay_iface_netmask": str(dhcp_relay["downlink_vlan_iface"]["mask"]),
        "dest_mac_address": BROADCAST_MAC,
        "client_udp_src_port": DEFAULT_DHCP_CLIENT_PORT,
        "switch_loopback_ip": dhcp_relay["switch_loopback_ip"],
        "uplink_mac": str(dhcp_relay["uplink_mac"]),
        "testing_mode": testing_mode,
        "downlink_vlan_iface_name": str(
            dhcp_relay["downlink_vlan_iface"]["name"]
        ),
    }


def test_dhcp_relay_negative_hop_limit_exceeded(
    ptfhost,
    dut_dhcp_relay_data,
    validate_dut_routes_exist,
    testing_config,
    setup_standby_ports_on_rand_unselected_tor,  # noqa F811
    rand_unselected_dut,  # noqa F811
    toggle_all_simulator_ports_to_rand_selected_tor_m,  # noqa F811
):
    """
    Inject DISCOVER with hops=255 from the VLAN client PTF port; assert no relayed
    traffic on server-facing PTF ports and that DUT syslog records the drop.
    """
    testing_mode, duthost = testing_config

    if testing_mode == DUAL_TOR_MODE:
        skip_release(duthost, ["201811", "201911"])

    loganalyzer = LogAnalyzer(ansible_host=duthost, marker_prefix="dhcp_relay_negative_hop_limit")
    loganalyzer.expect_regex = [_EXPECT_HOP_DROP_SYSLOG]

    try:
        for dhcp_relay in dut_dhcp_relay_data:
            marker = loganalyzer.init()
            params = _dhcp_relay_negative_ptf_params(duthost, dhcp_relay, testing_mode)
            params.update({"bootp_hops": 255, "relay_wait_sec": 3})
            ptf_runner(
                ptfhost,
                "ptftests",
                "dhcp_relay_negative_test.DHCPRelayHopLimitTest",
                platform_dir="ptftests",
                params=params,
                log_file=("/tmp/dhcp_relay_negative_hop_limit.{}.log"
                          .format(dhcp_relay["downlink_vlan_iface"]["name"])),
                is_python3=True,
            )
            loganalyzer.analyze(marker)
    except LogAnalyzerError as err:
        logger.error("Syslog did not contain expected dhcp4relay hop-limit drop message")
        raise err


def test_dhcp_relay_negative_server_offer_missing_circuit_id(
    ptfhost,
    dut_dhcp_relay_data,
    validate_dut_routes_exist,
    testing_config,
    setup_standby_ports_on_rand_unselected_tor,  # noqa F811
    rand_unselected_dut,  # noqa F811
    toggle_all_simulator_ports_to_rand_selected_tor_m,  # noqa F811
):
    """
    Inject OFFER with Option 82 containing only remote-ID; assert no relay to client
    and syslog records the error.
    """
    testing_mode, duthost = testing_config

    if testing_mode == DUAL_TOR_MODE:
        skip_release(duthost, ["201811", "201911"])

    loganalyzer = LogAnalyzer(
        ansible_host=duthost, marker_prefix="dhcp_relay_negative_missing_circuit_id"
    )
    loganalyzer.expect_regex = [_EXPECT_MISSING_CIRCUIT_SYSLOG]

    try:
        for dhcp_relay in dut_dhcp_relay_data:
            marker = loganalyzer.init()
            params = _dhcp_relay_negative_ptf_params(duthost, dhcp_relay, testing_mode)
            params.update({"offer_wait_sec": 3})
            ptf_runner(
                ptfhost,
                "ptftests",
                "dhcp_relay_negative_test.DHCPRelayMissingCircuitIdTest",
                platform_dir="ptftests",
                params=params,
                log_file=("/tmp/dhcp_relay_negative_missing_circuit_id.{}.log"
                          .format(dhcp_relay["downlink_vlan_iface"]["name"])),
                is_python3=True,
            )
            loganalyzer.analyze(marker)
    except LogAnalyzerError as err:
        logger.error(
            "Syslog did not contain expected dhcp4relay missing-circuit-id message"
        )
        raise err


def test_dhcp_relay_negative_unknown_giaddr_from_server(
    ptfhost,
    dut_dhcp_relay_data,
    validate_dut_routes_exist,
    testing_config,
    setup_standby_ports_on_rand_unselected_tor,  # noqa F811
    rand_unselected_dut,  # noqa F811
    toggle_all_simulator_ports_to_rand_selected_tor_m,  # noqa F811
):
    """
    Server OFFER with giaddr not on DUT (99.99.99.99) and no Option 82; assert no relay
    to client and syslog from to_client() giaddr resolution.
    """
    testing_mode, duthost = testing_config

    if testing_mode == DUAL_TOR_MODE:
        skip_release(duthost, ["201811", "201911"])

    loganalyzer = LogAnalyzer(
        ansible_host=duthost, marker_prefix="dhcp_relay_negative_unknown_giaddr"
    )
    loganalyzer.expect_regex = [_EXPECT_UNKNOWN_GIADDR_SYSLOG]

    try:
        for dhcp_relay in dut_dhcp_relay_data:
            marker = loganalyzer.init()
            params = _dhcp_relay_negative_ptf_params(duthost, dhcp_relay, testing_mode)
            params.update(
                {
                    "offer_wait_sec": 3,
                    "bogus_server_giaddr": "99.99.99.99",
                }
            )
            ptf_runner(
                ptfhost,
                "ptftests",
                "dhcp_relay_negative_test.DHCPRelayUnknownGiaddrFromServerTest",
                platform_dir="ptftests",
                params=params,
                log_file=("/tmp/dhcp_relay_negative_unknown_giaddr.{}.log"
                          .format(dhcp_relay["downlink_vlan_iface"]["name"])),
                is_python3=True,
            )
            loganalyzer.analyze(marker)
    except LogAnalyzerError as err:
        logger.error(
            "Syslog did not contain expected dhcp4relay unknown-giaddr message"
        )
        raise err


def test_dhcp_relay_negative_malformed_option82_tlv(
    ptfhost,
    dut_dhcp_relay_data,
    validate_dut_routes_exist,
    testing_config,
    setup_standby_ports_on_rand_unselected_tor,  # noqa F811
    rand_unselected_dut,  # noqa F811
    toggle_all_simulator_ports_to_rand_selected_tor_m,  # noqa F811
):
    """
    Server OFFER: Option 82 sub-option length larger than option payload (decode_tlv path).
    """
    testing_mode, duthost = testing_config

    if testing_mode == DUAL_TOR_MODE:
        skip_release(duthost, ["201811", "201911"])

    loganalyzer = LogAnalyzer(
        ansible_host=duthost, marker_prefix="dhcp_relay_negative_malformed_opt82_tlv"
    )
    loganalyzer.expect_regex = [_EXPECT_MALFORMED_OPT82_TLV_SYSLOG, _EXPECT_MISSING_CIRCUIT_SYSLOG]

    try:
        for dhcp_relay in dut_dhcp_relay_data:
            marker = loganalyzer.init()
            params = _dhcp_relay_negative_ptf_params(duthost, dhcp_relay, testing_mode)
            params.update(
                {
                    "offer_wait_sec": 3,
                    "malformed_opt82_declared_len": 10,
                }
            )
            ptf_runner(
                ptfhost,
                "ptftests",
                "dhcp_relay_negative_test.DHCPRelayMalformedOption82TlvTest",
                platform_dir="ptftests",
                params=params,
                log_file=("/tmp/dhcp_relay_negative_malformed_opt82_tlv.{}.log"
                          .format(dhcp_relay["downlink_vlan_iface"]["name"])),
                is_python3=True,
            )
            loganalyzer.analyze(marker)
    except LogAnalyzerError as err:
        logger.error(
            "Syslog did not contain expected dhcp4relay malformed Option 82 TLV message"
        )
        raise err


def test_dhcp_relay_negative_discard_relay_from_relay(
    ptfhost,
    dut_dhcp_relay_data,
    validate_dut_routes_exist,
    testing_config,
    setup_standby_ports_on_rand_unselected_tor,  # noqa F811
    rand_unselected_dut,  # noqa F811
    toggle_all_simulator_ports_to_rand_selected_tor_m,  # noqa F811
    dhcp4relay_info_logging,
):
    """
    Inject DISCOVER with non-zero giaddr and Option 82 (prior relay). With
    agent_relay_mode discard (default), assert no relay to servers and syslog.
    Requires the default discard relay policy.
    """
    testing_mode, duthost = testing_config

    if testing_mode == DUAL_TOR_MODE:
        skip_release(duthost, ["201811", "201911"])

    loganalyzer = LogAnalyzer(
        ansible_host=duthost, marker_prefix="dhcp_relay_negative_discard_relay_from_relay"
    )
    loganalyzer.expect_regex = [_EXPECT_DISCARD_RELAY_FROM_RELAY_SYSLOG]

    try:
        for dhcp_relay in dut_dhcp_relay_data:
            marker = loganalyzer.init()
            params = _dhcp_relay_negative_ptf_params(duthost, dhcp_relay, testing_mode)
            params.update({"relay_wait_sec": 3, "relay_from_relay_hops": 1})
            ptf_runner(
                ptfhost,
                "ptftests",
                "dhcp_relay_negative_test.DHCPRelayDiscardRelayFromRelayTest",
                platform_dir="ptftests",
                params=params,
                log_file=("/tmp/dhcp_relay_negative_discard_relay_from_relay.{}.log"
                          .format(dhcp_relay["downlink_vlan_iface"]["name"])),
                is_python3=True,
            )
            loganalyzer.analyze(marker)
    except LogAnalyzerError as err:
        logger.error(
            "Syslog did not contain expected dhcp4relay discard relay-from-relay message"
        )
        raise err


def test_dhcp_relay_negative_bad_ip_checksum(
    ptfhost,
    dut_dhcp_relay_data,
    validate_dut_routes_exist,
    testing_config,
    setup_standby_ports_on_rand_unselected_tor,  # noqa F811
    rand_unselected_dut,  # noqa F811
    toggle_all_simulator_ports_to_rand_selected_tor_m,  # noqa F811
):
    """DISCOVER with invalid IPv4 header checksum; no relay + syslog."""
    testing_mode, duthost = testing_config

    if testing_mode == DUAL_TOR_MODE:
        skip_release(duthost, ["201811", "201911"])

    loganalyzer = LogAnalyzer(
        ansible_host=duthost, marker_prefix="dhcp_relay_negative_bad_ip_checksum"
    )
    loganalyzer.expect_regex = [_EXPECT_BAD_IP_CHKSUM_SYSLOG]

    try:
        for dhcp_relay in dut_dhcp_relay_data:
            marker = loganalyzer.init()
            params = _dhcp_relay_negative_ptf_params(duthost, dhcp_relay, testing_mode)
            params.update(
                {
                    "relay_wait_sec": 3,
                    "bad_checksum_layer": "ip",
                    "eth_header_len": 14,
                }
            )
            ptf_runner(
                ptfhost,
                "ptftests",
                "dhcp_relay_negative_test.DHCPRelayBadChecksumTest",
                platform_dir="ptftests",
                params=params,
                log_file=("/tmp/dhcp_relay_negative_bad_checksum_ip.{}.log"
                          .format(dhcp_relay["downlink_vlan_iface"]["name"])),
                is_python3=True,
            )
            loganalyzer.analyze(marker)
    except LogAnalyzerError as err:
        logger.error(
            "Syslog did not contain expected dhcp4relay bad IP checksum message"
        )
        raise err


def test_dhcp_relay_negative_bad_udp_checksum(
    ptfhost,
    dut_dhcp_relay_data,
    validate_dut_routes_exist,
    testing_config,
    setup_standby_ports_on_rand_unselected_tor,  # noqa F811
    rand_unselected_dut,  # noqa F811
    toggle_all_simulator_ports_to_rand_selected_tor_m,  # noqa F811
):
    """DISCOVER with invalid UDP checksum (IPv4 header valid); no relay + syslog."""
    testing_mode, duthost = testing_config

    if testing_mode == DUAL_TOR_MODE:
        skip_release(duthost, ["201811", "201911"])

    loganalyzer = LogAnalyzer(
        ansible_host=duthost, marker_prefix="dhcp_relay_negative_bad_udp_checksum"
    )
    loganalyzer.expect_regex = [_EXPECT_BAD_UDP_CHKSUM_SYSLOG]

    try:
        for dhcp_relay in dut_dhcp_relay_data:
            marker = loganalyzer.init()
            params = _dhcp_relay_negative_ptf_params(duthost, dhcp_relay, testing_mode)
            params.update(
                {
                    "relay_wait_sec": 3,
                    "bad_checksum_layer": "udp",
                    "eth_header_len": 14,
                }
            )
            ptf_runner(
                ptfhost,
                "ptftests",
                "dhcp_relay_negative_test.DHCPRelayBadChecksumTest",
                platform_dir="ptftests",
                params=params,
                log_file=("/tmp/dhcp_relay_negative_bad_checksum_udp.{}.log"
                          .format(dhcp_relay["downlink_vlan_iface"]["name"])),
                is_python3=True,
            )
            loganalyzer.analyze(marker)
    except LogAnalyzerError as err:
        logger.error(
            "Syslog did not contain expected dhcp4relay bad UDP checksum message"
        )
        raise err


@pytest.mark.skip(reason="Linux PTF cannot inject a true Ethernet frame shorter than 14 bytes")
def test_dhcp_relay_negative_malformed_client_frame_l2_runt():
    """True L2 runt (<14 B) would trigger Invalid Ethernet in dhcp4relay; not injectable on Linux PTF."""
    pytest.skip(
        "Linux PTF TAP rejects Ethernet frames shorter than ~60 B (OSError EINVAL). "
        "Padding to 60 B yields a parsable EthLayer, so dhcp4relay logs Invalid IP, not "
        "Invalid Ethernet. Cover malformed paths via test_dhcp_relay_negative_malformed_client_frame_l2_only "
        "and test_dhcp_relay_negative_malformed_client_frame_partial_udp."
    )


def test_dhcp_relay_negative_malformed_client_frame_l2_only(
    ptfhost,
    dut_dhcp_relay_data,
    validate_dut_routes_exist,
    testing_config,
    setup_standby_ports_on_rand_unselected_tor,  # noqa F811
    rand_unselected_dut,  # noqa F811
    toggle_all_simulator_ports_to_rand_selected_tor_m,  # noqa F811
):
    """
    L2-only frame (no IPv4 at BPF offsets). dhcp4relay uses SO_ATTACH_FILTER (UDP/67) in
    dhcp4relay.cpp; the kernel drops the packet — no Invalid IP syslog. PTF still verifies
    no spurious relay to servers.
    """
    testing_mode, duthost = testing_config

    if testing_mode == DUAL_TOR_MODE:
        skip_release(duthost, ["201811", "201911"])

    for dhcp_relay in dut_dhcp_relay_data:
        params = _dhcp_relay_negative_ptf_params(duthost, dhcp_relay, testing_mode)
        params.update(
            {
                "relay_wait_sec": 3,
                "malformed_client_frame": "l2_only",
                "eth_header_len": 14,
            }
        )
        ptf_runner(
            ptfhost,
            "ptftests",
            "dhcp_relay_negative_test.DHCPRelayMalformedClientFrameTest",
            platform_dir="ptftests",
            params=params,
            log_file=("/tmp/dhcp_relay_negative_malformed_client_l2_only.{}.log"
                      .format(dhcp_relay["downlink_vlan_iface"]["name"])),
            is_python3=True,
        )


def test_dhcp_relay_negative_malformed_client_frame_partial_udp(
    ptfhost,
    dut_dhcp_relay_data,
    validate_dut_routes_exist,
    testing_config,
    setup_standby_ports_on_rand_unselected_tor,  # noqa F811
    rand_unselected_dut,  # noqa F811
    toggle_all_simulator_ports_to_rand_selected_tor_m,  # noqa F811
):
    """Partial UDP (IPv4 tot_len ends after sport/dport); no relay + Invalid UDP syslog."""
    testing_mode, duthost = testing_config

    if testing_mode == DUAL_TOR_MODE:
        skip_release(duthost, ["201811", "201911"])

    loganalyzer = LogAnalyzer(
        ansible_host=duthost, marker_prefix="dhcp_relay_negative_malformed_partial_udp"
    )
    loganalyzer.expect_regex = [_EXPECT_MALFORMED_CLIENT_PARTIAL_UDP_SYSLOG]

    try:
        for dhcp_relay in dut_dhcp_relay_data:
            marker = loganalyzer.init()
            params = _dhcp_relay_negative_ptf_params(duthost, dhcp_relay, testing_mode)
            params.update(
                {
                    "relay_wait_sec": 3,
                    "malformed_client_frame": "partial_udp",
                    "eth_header_len": 14,
                }
            )
            ptf_runner(
                ptfhost,
                "ptftests",
                "dhcp_relay_negative_test.DHCPRelayMalformedClientFrameTest",
                platform_dir="ptftests",
                params=params,
                log_file=("/tmp/dhcp_relay_negative_malformed_client_partial_udp.{}.log"
                          .format(dhcp_relay["downlink_vlan_iface"]["name"])),
                is_python3=True,
            )
            loganalyzer.analyze(marker)
    except LogAnalyzerError as err:
        logger.error(
            "Syslog did not contain expected dhcp4relay Invalid UDP (malformed partial_udp) message"
        )
        raise err
