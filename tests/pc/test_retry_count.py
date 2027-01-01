import pytest

import time
import logging
import tempfile

from tests.common.helpers.assertions import pytest_assert
from tests.common.config_reload import config_reload
from tests.common.utilities import wait_until
from scapy.all import Packet, ByteField, ShortField, MACField, XStrFixedLenField, ConditionalField, MultipleTypeField
from scapy.all import split_layers, bind_layers, rdpcap
from tests.pc.test_lag_2 import config_and_delete_multip_process
import scapy.contrib.lacp
import scapy.layers.l2

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology("t0", "t1", "t0-sonic")
]


class LACPRetryCount(Packet):
    name = "LACPRetryCount"
    fields_desc = [
        ByteField("version", 0xf1),
        ByteField("actor_type", 1),
        ByteField("actor_length", 20),
        ShortField("actor_system_priority", 0),
        MACField("actor_system", None),
        ShortField("actor_key", 0),
        ShortField("actor_port_priority", 0),
        ShortField("actor_port_number", 0),
        ByteField("actor_state", 0),
        XStrFixedLenField("actor_reserved", "", 3),
        ByteField("partner_type", 2),
        ByteField("partner_length", 20),
        ShortField("partner_system_priority", 0),
        MACField("partner_system", None),
        ShortField("partner_key", 0),
        ShortField("partner_port_priority", 0),
        ShortField("partner_port_number", 0),
        ByteField("partner_state", 0),
        XStrFixedLenField("partner_reserved", "", 3),
        ByteField("collector_type", 3),
        ByteField("collector_length", 16),
        ShortField("collector_max_delay", 0),
        XStrFixedLenField("collector_reserved", "", 12),
        ConditionalField(ByteField("actor_retry_count_type", 0x80), lambda pkt: pkt.version == 0xf1),
        ConditionalField(ByteField("actor_retry_count_length", 4), lambda pkt: pkt.version == 0xf1),
        ConditionalField(ByteField("actor_retry_count", 0), lambda pkt: pkt.version == 0xf1),
        ConditionalField(XStrFixedLenField("actor_retry_count_reserved", "", 1), lambda pkt: pkt.version == 0xf1),
        ConditionalField(ByteField("partner_retry_count_type", 0x81), lambda pkt: pkt.version == 0xf1),
        ConditionalField(ByteField("partner_retry_count_length", 4), lambda pkt: pkt.version == 0xf1),
        ConditionalField(ByteField("partner_retry_count", 0), lambda pkt: pkt.version == 0xf1),
        ConditionalField(XStrFixedLenField("partner_retry_count_reserved", "", 1), lambda pkt: pkt.version == 0xf1),
        ByteField("terminator_type", 0),
        ByteField("terminator_length", 0),
        MultipleTypeField([(XStrFixedLenField("reserved", "", 42), lambda pkt: pkt.version == 0xf1)],
                          XStrFixedLenField("reserved", "", 50)),
    ]


def verify_retry_count(hosts, expected_retry_count):
    for host in hosts:
        cfg_facts = host.config_facts(host=host.hostname, source="running")["ansible_facts"]
        port_channels = cfg_facts["PORTCHANNEL"].keys()
        for port_channel in port_channels:
            port_channel_status = host.get_port_channel_status(port_channel)
            for _, status in list(port_channel_status["ports"].items()):
                if status["runner"]["partner_retry_count"] != expected_retry_count:
                    return False

    return True


@pytest.fixture(scope="function")
def higher_retry_count_on_peers(request, duthost, nbrhosts):
    if request.config.getoption("neighbor_type") not in ("sonic", "csonic"):
        pytest.skip("Only supported with SONiC neighbor")

    testcase = None
    if hasattr(request, 'param'):
        testcase = request.param
    elif hasattr(request.node, "callspec"):
        testcase = request.node.callspec.params.get("testcase", None)
    elif hasattr(request.cls, "testcase"):
        testcase = request.cls.testcase

    if testcase == "multi_process":
        config_and_delete_multip_process(duthost, True)

    featureCheckResult = nbrhosts[list(nbrhosts.keys())[0]]['host'].command(
            "sudo config portchannel retry-count get PortChannel1", module_ignore_errors=True)
    if featureCheckResult["rc"] != 0:
        pytest.skip("SONiC neighbor isn't running supported version of SONiC")

    for nbr in list(nbrhosts.keys()):
        nbrhosts[nbr]['host'].command("sudo config portchannel retry-count set PortChannel1 5")

    # Wait for retry count info to be updated
    pytest_assert(wait_until(5, 1, 0, verify_retry_count, [duthost], 5),
                  "Retry count on DUT has not been changed to 5.")

    yield

    for nbr in list(nbrhosts.keys()):
        nbrhosts[nbr]['host'].command("sudo config portchannel retry-count set PortChannel1 3")

    # Wait for retry count info to be updated
    pytest_assert(wait_until(90, 5, 0, verify_retry_count, [duthost], 3),
                  "Retry count on DUT has not been changed to 3.")

    if testcase == "multi_process":
        config_and_delete_multip_process(duthost, False)


@pytest.fixture(scope="function")
def higher_retry_count_on_dut(request, duthost, nbrhosts):
    if request.config.getoption("neighbor_type") not in ("sonic", "csonic"):
        pytest.skip("Only supported with SONiC neighbor")

    testcase = None
    if hasattr(request, 'param'):
        testcase = request.param
    elif hasattr(request.node, "callspec"):
        testcase = request.node.callspec.params.get("testcase", None)
    elif hasattr(request.cls, "testcase"):
        testcase = request.cls.testcase

    if testcase == "multi_process":
        config_and_delete_multip_process(duthost, True)

    # The neighbors must also support the retry count feature, since the test reads it back from them.
    featureCheckResult = nbrhosts[list(nbrhosts.keys())[0]]['host'].command(
            "sudo config portchannel retry-count get PortChannel1", module_ignore_errors=True)
    if featureCheckResult["rc"] != 0:
        pytest.skip("SONiC neighbor isn't running supported version of SONiC")

    cfg_facts = duthost.config_facts(host=duthost.hostname, source="running")["ansible_facts"]

    featureCheckResult = duthost.command("sudo config portchannel retry-count get {}".format(
        list(cfg_facts["PORTCHANNEL"].keys())[0]), module_ignore_errors=True)
    if featureCheckResult["rc"] != 0:
        pytest.skip("SONiC DUT isn't running supported version of SONiC")

    for port_channel in list(cfg_facts["PORTCHANNEL"].keys()):
        duthost.command("sudo config portchannel retry-count set {} 5".format(port_channel))

    # Wait for retry count info to be updated
    pytest_assert(wait_until(5, 1, 0, verify_retry_count, [nbrhosts[nbr]['host'] for nbr in nbrhosts], 5),
                  "Retry count on neighbors has not been changed to 5.")

    yield

    for port_channel in list(cfg_facts["PORTCHANNEL"].keys()):
        duthost.command("sudo config portchannel retry-count set {} 3".format(port_channel))

    # Wait for retry count info to be updated
    pytest_assert(wait_until(90, 5, 0, verify_retry_count, [nbrhosts[nbr]['host'] for nbr in nbrhosts], 3),
                  "Retry count on neighbors has not been changed to 3.")

    if testcase == "multi_process":
        config_and_delete_multip_process(duthost, False)

@pytest.fixture(scope="function")
def config_reload_on_cleanup(request, nbrhosts, duthost, loganalyzer):
    if request.config.getoption("enable_macsec"):
        pytest.skip("Skip for now, since config reload will disable macsec for future test cases")

    yield

    for nbr in list(nbrhosts.keys()):
        nbrhosts[nbr]['host'].command("sudo config reload -y")
    config_reload(duthost, safe_reload=True, ignore_loganalyzer=loganalyzer)


def log_lacpdu_packets(duthost, save_path):
    """Capture LACPDU packets to file."""
    # Support for LINUX_SLL2 was added in Scapy 2.5.0. We're using 2.4.5 currently.
    start_pcap = "tcpdump -i any -y LINUX_SLL -w %s ether proto 0x8809" % (save_path)
    stop_pcap = "sudo pkill -f '{}'".format(start_pcap)
    start_pcap = "sudo nohup {} &".format(start_pcap)
    duthost.shell(start_pcap)

    time.sleep(30)

    duthost.shell(stop_pcap, module_ignore_errors=True)


@pytest.fixture(scope="function")
def scapy_lacp_layer():
    split_layers(scapy.contrib.lacp.SlowProtocol, scapy.contrib.lacp.LACP, subtype=1)
    bind_layers(scapy.contrib.lacp.SlowProtocol, LACPRetryCount, subtype=1)
    bind_layers(scapy.layers.l2.CookedLinux, scapy.contrib.lacp.SlowProtocol, proto=0x8809)

    yield

    split_layers(scapy.layers.l2.CookedLinux, scapy.contrib.lacp.SlowProtocol, proto=0x8809)
    split_layers(scapy.contrib.lacp.SlowProtocol, LACPRetryCount, subtype=1)
    bind_layers(scapy.contrib.lacp.SlowProtocol, scapy.contrib.lacp.LACP, subtype=1)


def check_lacpdu_packet_version(duthost):
    cfg_facts = duthost.config_facts(host=duthost.hostname, source="running")["ansible_facts"]
    port_channels = cfg_facts["PORTCHANNEL"].keys()
    log_lacpdu_packets(duthost, "lacpdu.pcap")
    lacpduPackets = None
    with tempfile.NamedTemporaryFile() as tmp_pcap:
        duthost.fetch(src="lacpdu.pcap", dest=tmp_pcap.name, flat=True)
        lacpduPackets = rdpcap(tmp_pcap.name)
    for port_channel in port_channels:
        port_channel_status = duthost.get_port_channel_status(port_channel)
        for port, status in list(port_channel_status["ports"].items()):
            sendVersionVerified = False
            receiveVersionVerified = False
            actorInfo = status["runner"]["actor_lacpdu_info"]
            partnerInfo = status["runner"]["partner_lacpdu_info"]
            for pkt in lacpduPackets:
                if pkt["LACPRetryCount"].version == 0xf1:
                    if pkt["LACPRetryCount"].actor_system == actorInfo["system"] \
                            and pkt["LACPRetryCount"].actor_port_number == actorInfo["port"] \
                            and pkt["LACPRetryCount"].partner_system == partnerInfo["system"] \
                            and pkt["LACPRetryCount"].partner_port_number == partnerInfo["port"]:
                        sendVersionVerified = True
                    elif pkt["LACPRetryCount"].actor_system == partnerInfo["system"] \
                            and pkt["LACPRetryCount"].actor_port_number == partnerInfo["port"] \
                            and pkt["LACPRetryCount"].partner_system == actorInfo["system"] \
                            and pkt["LACPRetryCount"].partner_port_number == actorInfo["port"]:
                        receiveVersionVerified = True
            pytest_assert(sendVersionVerified, "unable to verify that LACPDU packets sent were the right version")
            pytest_assert(receiveVersionVerified,
                          "unable to verify that LACPDU packets received were the right version")


@pytest.fixture(scope="function")
def disable_retry_count_on_peer(duthost, nbrhosts, higher_retry_count_on_peers, collect_techsupport_all_nbrs):
    for nbr in list(nbrhosts.keys()):
        nbrhosts[nbr]['host'].command("teamdctl PortChannel1 state item set runner.enable_retry_count_feature false")

    yield

    for nbr in list(nbrhosts.keys()):
        nbrhosts[nbr]['host'].command("teamdctl PortChannel1 state item set runner.enable_retry_count_feature true")


@pytest.fixture(scope="function")
def disable_retry_count_on_dut(duthost, nbrhosts, higher_retry_count_on_dut, collect_techsupport_all_nbrs):
    cfg_facts = duthost.config_facts(host=duthost.hostname, source="running")["ansible_facts"]
    for port_channel in list(cfg_facts["PORTCHANNEL"].keys()):
        duthost.command("teamdctl {} state item set runner.enable_retry_count_feature false".format(port_channel))

    yield

    for port_channel in list(cfg_facts["PORTCHANNEL"].keys()):
        duthost.command("teamdctl {} state item set runner.enable_retry_count_feature true".format(port_channel))


@pytest.mark.parametrize("testcase", ["unified", "multi_process"])
class TestNeighborRetryCount:
    def test_peer_retry_count(self, duthost, nbrhosts, higher_retry_count_on_peers, testcase):
        """
        Test that DUT sees new retry count when peers update retry count.
        """
        for nbr in list(nbrhosts.keys()):
            port_channel_status = nbrhosts[nbr]['host'].get_port_channel_status("PortChannel1")
            pytest_assert(port_channel_status["runner"]["retry_count"] == 5,
                          "retry count on neighbor is incorrect; expected 5, but is {}"
                          .format(port_channel_status["runner"]["retry_count"]))

        cfg_facts = duthost.config_facts(host=duthost.hostname, source="running")["ansible_facts"]
        port_channels = cfg_facts["PORTCHANNEL"].keys()
        for port_channel in port_channels:
            port_channel_status = duthost.get_port_channel_status(port_channel)
            number_of_lag_member = len(cfg_facts["PORTCHANNEL_MEMBER"][port_channel])
            pytest_assert("ports" in port_channel_status and number_of_lag_member == len(port_channel_status["ports"]),
                          "get port status error")
            for _, status in list(port_channel_status["ports"].items()):
                pytest_assert(status["runner"]["selected"], "lag member is not up")
                pytest_assert(status["runner"]["partner_retry_count"] == 5,
                              "partner retry count is incorrect; expected 5, but is {}"
                              .format(status["runner"]["partner_retry_count"]))

    def test_peer_retry_count_packet_version(self, duthost, nbrhosts, higher_retry_count_on_peers, scapy_lacp_layer, testcase):
        """
        Test that peers and DUT use new LACPDU version when peers use a non-standard retry count
        """
        check_lacpdu_packet_version(duthost)

    def test_kill_team_lag_up(self, duthost, nbrhosts, higher_retry_count_on_peers, config_reload_on_cleanup, testcase):
        """
        Test that the lag remains up for 150 seconds after killing teamd on the peer
        """

        # Do this dance of keeping track of a "start" timestamp and determining how long
        # we need to wait. The reason for this is because in the PR testing infra, it appears
        # that issuing a command on a neighbor VM takes 3-4 seconds to complete (the execution
        # itself on the device is a second or less, but the total time it takes to copy the
        # script onto the device and then execute it is 3-4 seconds.
        #
        # The LAGs are configured to stay up for 150 seconds (with the retry count set to 5),
        # and we want to pause early enough to be able to check the state of the LAGs.
        # Therefore, give ourselves 45 seconds to check the state of the LAGs, minus the time
        # we spent sending the pkill commands.
        start_timestamp = int(time.monotonic())

        for nbr in list(nbrhosts.keys()):
            nbrhosts[nbr]['host'].command("sudo pkill -USR1 -x teamd")

        # Give ourselves 45 seconds to check before the LAG goes down.
        time.sleep(150 - 45 - (int(time.monotonic()) - start_timestamp))

        cfg_facts = duthost.config_facts(host=duthost.hostname, source="running")["ansible_facts"]
        port_channels = cfg_facts["PORTCHANNEL"].keys()
        for port_channel in port_channels:
            port_channel_status = duthost.get_port_channel_status(port_channel)
            for _, status in list(port_channel_status["ports"].items()):
                pytest_assert(status["runner"]["selected"], "lag member is not up")
                pytest_assert(status["runner"]["partner_retry_count"] == 5,
                              "partner retry count is incorrect; expected 5, but is {}"
                              .format(status["runner"]["partner_retry_count"]))

        # Wait 50 seconds to verify that the LAG did go down (total of 155 seconds since killing teamd).
        time.sleep(50)

        cfg_facts = duthost.config_facts(host=duthost.hostname, source="running")["ansible_facts"]
        port_channels = cfg_facts["PORTCHANNEL"].keys()
        for port_channel in port_channels:
            port_channel_status = duthost.get_port_channel_status(port_channel)
            for _, status in list(port_channel_status["ports"].items()):
                pytest_assert(not status["runner"]["selected"], "lag member is still up")


@pytest.mark.parametrize("testcase", ["unified", "multi_process"])
def test_peer_retry_count_disabled(duthost, nbrhosts, higher_retry_count_on_peers, disable_retry_count_on_peer,
                                   collect_techsupport_all_nbrs, testcase):
    """
    Test that peers reset the retry count to 3 when the feature is disabled
    """

    # Wait 90 seconds for retry count to get updated on the DUT
    pytest_assert(wait_until(90, 5, 0, verify_retry_count, [duthost], 3),
                  "Retry count on one or more neighbors has not been reset to 3.")

    for nbr in list(nbrhosts.keys()):
        processRc = nbrhosts[nbr]['host'].command("sudo config portchannel retry-count get PortChannel1",
                                                  module_ignore_errors=True)
        pytest_assert(processRc["failed"], "Expected failure for getting retry count, but instead it succeeded")

@pytest.mark.parametrize("testcase", ["unified", "multi_process"])
class TestDutRetryCount:
    def test_retry_count(self, duthost, nbrhosts, higher_retry_count_on_dut, testcase):
        """
        Test that peers see new retry count when DUT updates retry count.
        """
        cfg_facts = duthost.config_facts(host=duthost.hostname, source="running")["ansible_facts"]
        port_channels = cfg_facts["PORTCHANNEL"].keys()
        for port_channel in port_channels:
            port_channel_status = duthost.get_port_channel_status(port_channel)
            pytest_assert(port_channel_status["runner"]["retry_count"] == 5,
                          "retry count on DUT is incorrect; expected 5, but is {}"
                          .format(port_channel_status["runner"]["retry_count"]))

        for nbr in list(nbrhosts.keys()):
            port_channel_status = nbrhosts[nbr]['host'].get_port_channel_status("PortChannel1")
            for _, status in list(port_channel_status["ports"].items()):
                pytest_assert(status["runner"]["selected"], "lag member is not up")
                pytest_assert(status["runner"]["partner_retry_count"] == 5,
                              "partner retry count is incorrect; expected 5, but is {}"
                              .format(status["runner"]["partner_retry_count"]))

    def test_retry_count_packet_version(self, duthost, nbrhosts, higher_retry_count_on_dut, scapy_lacp_layer, testcase):
        """
        Test that peers and DUT use new LACPDU version when DUT uses a non-standard retry count
        """
        check_lacpdu_packet_version(duthost)

    def test_kill_team_peer_lag_up(self, duthost, nbrhosts, higher_retry_count_on_dut, config_reload_on_cleanup, testcase):
        """
        Test that the lag remains up for 150 seconds after killing teamd on the DUT
        """
        duthost.command("docker exec teamd pkill -USR1 -x teamd")

        # Give ourselves 15 seconds to check before the LAG goes down.
        time.sleep(135)

        for nbr in list(nbrhosts.keys()):
            port_channel_status = nbrhosts[nbr]['host'].get_port_channel_status("PortChannel1")
            for _, status in list(port_channel_status["ports"].items()):
                pytest_assert(status["runner"]["selected"], "lag member is not up")
                pytest_assert(status["runner"]["partner_retry_count"] == 5,
                              "partner retry count is incorrect; expected 5, but is {}"
                              .format(status["runner"]["partner_retry_count"]))

        # Wait 20 seconds (total of 155 seconds) to verify that the LAG did go down.
        time.sleep(20)

        for nbr in list(nbrhosts.keys()):
            port_channel_status = nbrhosts[nbr]['host'].get_port_channel_status("PortChannel1")
            for _, status in list(port_channel_status["ports"].items()):
                pytest_assert(not status["runner"]["selected"], "lag member is still up")

@pytest.mark.parametrize("testcase", ["unified", "multi_process"])
def test_dut_retry_count_disabled(duthost, nbrhosts, higher_retry_count_on_dut, disable_retry_count_on_dut,
                                  collect_techsupport_all_nbrs, testcase):
    """
    Test that DUT resets the retry count to 3 when the feature is disabled
    """

    pytest_assert(wait_until(90, 5, 0, verify_retry_count, [nbrhosts[nbr]['host'] for nbr in nbrhosts], 3),
                  "Retry count on neighbors has not been reset to 3.")

    cfg_facts = duthost.config_facts(host=duthost.hostname, source="running")["ansible_facts"]
    port_channels = cfg_facts["PORTCHANNEL"].keys()
    for port_channel in port_channels:
        processRc = duthost.command("sudo config portchannel retry-count get {}".format(port_channel),
                                    module_ignore_errors=True)
        pytest_assert(processRc["failed"], "Expected failure for getting retry count, but instead it succeeded")
