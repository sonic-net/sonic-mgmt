#! /usr/bin/env python3

import logging
import time

import ptf.testutils as testutils
import pytest
from event_utils import (
    create_dhcp_discover_packet,
    find_test_client_port_and_mac,
    find_test_vlan,
)
from run_events_test import run_test

from tests.common.dhcp_relay_utils import (
    configure_isc_dhcpv4_relay,
    dhcpv4_relay_agent_installed,
    preserve_dhcpv4_relay_config,
    restart_dhcp_service,
    wait_dhcp_relay_ready,
)
from tests.common.helpers.assertions import pytest_assert as py_assert
from tests.common.utilities import is_ipv6_only_topology

logger = logging.getLogger(__name__)
tag = "sonic-events-dhcp-relay"


def test_event(duthost, tbinfo, gnxi_path, ptfhost, ptfadapter, data_dir, validate_yang):
    if (
        duthost.dut_basic_facts()["ansible_facts"]["dut_basic_facts"].get("is_smartswitch")
        and duthost.facts.get("router_type") == "leafrouter"
    ):
        pytest.skip("Skipping dhcp_relay events for smartswitch t1 topologies")
    features_states, succeeded = duthost.get_feature_status()
    if not succeeded or features_states["dhcp_relay"] != "enabled":
        pytest.skip("dhcp_relay is not enabled, skipping dhcp_relay events")
    device_metadata = duthost.config_facts(host=duthost.hostname, source="running")["ansible_facts"]["DEVICE_METADATA"]
    switch_role = device_metadata["localhost"].get("type", "")
    if switch_role == "BmcMgmtToRRouter":
        pytest.skip("Skipping dhcp_relay events for mx topologies")
    if is_ipv6_only_topology(tbinfo):
        pytest.skip("Skipping dhcp_relay events for IPv6-only topologies")
    logger.info("Beginning to test dhcp-relay events")
    # These IPv4 event triggers depend on ISC's per-VLAN process and discard log.
    if dhcpv4_relay_agent_installed(duthost, "isc"):
        with preserve_dhcpv4_relay_config(duthost):
            configure_isc_dhcpv4_relay(duthost)
            for trigger, event in (
                (trigger_dhcp_relay_discard, "discard"),
                (trigger_dhcp_relay_disparity, "disparity"),
            ):
                run_test(
                    duthost,
                    tbinfo,
                    gnxi_path,
                    ptfhost,
                    data_dir,
                    validate_yang,
                    trigger,
                    f"dhcp_relay_{event}.json",
                    f"sonic-events-dhcp-relay:dhcp-relay-{event}",
                    tag,
                    False,
                    30,
                    ptfadapter,
                )
    else:
        logger.info("Skipping ISC-specific IPv4 relay event triggers")
    run_test(
        duthost,
        tbinfo,
        gnxi_path,
        ptfhost,
        data_dir,
        validate_yang,
        trigger_dhcp_relay_bind_failure,
        "dhcp_relay_bind_failure.json",
        "sonic-events-dhcp-relay:dhcp-relay-bind-failure",
        tag,
        False,
        30,
    )


def trigger_dhcp_relay_discard(duthost, tbinfo, ptfadapter=None):
    send_dhcp_discover_packets(duthost, tbinfo, ptfadapter)


def trigger_dhcp_relay_disparity(duthost, tbinfo, ptfadapter=None):
    """11 packets because dhcpmon process will store up to 10 unhealthy status events
    https://github.com/sonic-net/sonic-dhcpmon/blob/master/src/dhcp_mon.cpp#L94
    static int dhcp_unhealthy_max_count = 10;
    Sending at interval of 18 seconds because dhcpmon process will check health at that interval
    static int window_interval_sec = 18;
    """
    send_dhcp_discover_packets(duthost, tbinfo, ptfadapter, 11, 18)


def trigger_dhcp_relay_bind_failure(duthost, tbinfo):
    # Flush ipv6 vlan address and restart dhc6relay process
    wait_dhcp_relay_ready(duthost, ["v6"])

    # Get Vlan with IPv6 address configured
    dhcp_test_info = find_test_vlan(duthost, ipv6=True)
    py_assert(len(dhcp_test_info) != 0, "Unable to find vlan for test")

    vlan = dhcp_test_info["vlan"]
    dhcp6_relay_process = dhcp_test_info["dhcp6relay_process"]
    ipv6_global_unique_ip = dhcp_test_info["ipv6_address"]

    try:
        # Flush ipv6 address from vlan
        duthost.shell("ip -6 address del {} dev {}".format(ipv6_global_unique_ip, vlan))

        # Restart dhcrelay process
        duthost.shell("docker exec dhcp_relay supervisorctl restart {}".format(dhcp6_relay_process))
        # Wait dhcp6relay to hit bind failure, dhcp6relay would try 6 times with interval 5s, hence wait 35s to hit
        # bind failure
        time.sleep(35)

    finally:
        # Add back ipv6 address to vlan
        duthost.shell("ip address add {} dev {}".format(ipv6_global_unique_ip, vlan))

        # After bind failure test, dhcp6relay would exit because fail to bind. It's critical process of dhcp_relay,
        # hence maybe in that time dhcp_relay container has crashed, we need to restart whole dhcp_relay service to
        # recover
        restart_dhcp_service(duthost, ["v6"])


def send_dhcp_discover_packets(duthost, tbinfo, ptfadapter, packets_to_send=5, interval=1):
    wait_dhcp_relay_ready(duthost, ["isc"])

    # Get Vlan with IPv4 address configured
    dhcp_test_info = find_test_vlan(duthost)
    py_assert(len(dhcp_test_info) != 0, "Unable to find vlan for test")

    vlan = dhcp_test_info["vlan"]
    dhcrelay_process = dhcp_test_info["dhcrelay_process"]
    ipv4_ip = dhcp_test_info["ipv4_address"]
    member_interfaces = dhcp_test_info["member_interface"]

    try:
        # Flush ipv4 address from vlan
        duthost.shell("ip -4 address flush dev {}".format(vlan))

        # Restart dhcrelay process
        duthost.shell("docker exec dhcp_relay supervisorctl restart {}".format(dhcrelay_process))
        wait_dhcp_relay_ready(duthost, ["isc"])

        # Send packets

        # results contains up to 5 tuples of member interfaces from vlan (port, mac address)
        results = find_test_client_port_and_mac(ptfadapter, duthost, member_interfaces, 5)

        for i in range(packets_to_send):
            result = results[i % len(results)]
            port = result[0]
            client_mac = result[1]
            packet = create_dhcp_discover_packet(client_mac)
            testutils.send_packet(ptfadapter, port, packet)
            time.sleep(interval)

    finally:
        # Add back ipv4 address to vlan
        duthost.shell("ip address add {} dev {}".format(ipv4_ip, vlan))

        # Restart dhcrelay process
        duthost.shell("docker exec dhcp_relay supervisorctl restart {}".format(dhcrelay_process))
