from time import sleep
import pytest
import logging
import re
import scapy.all as scapy
import ptf.testutils as testutils
from collections import Counter

from tests.common.utilities import wait_until, ping_ip
from tests.common.devices.eos import EosHost
from tests.common.macsec.macsec_helper import create_pkt, create_exp_pkt, check_macsec_pkt, \
                           get_ipnetns_prefix, clear_macsec_counters, get_macsec_counters
from tests.common.macsec.macsec_platform_helper import get_portchannel, find_portchannel_from_member

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.macsec_required,
    pytest.mark.topology("t0", "t2", "lrh", "urh", "t0-sonic"),
]


class TestDataPlane():
    BATCH_COUNT = 10

    def test_server_to_neighbor(self, duthost, ctrl_links, downstream_links,
                                upstream_links, ptfadapter, wait_mka_establish):
        ptfadapter.dataplane.set_qlen(TestDataPlane.BATCH_COUNT * 100)

        if len(downstream_links) == 0:
            pytest.skip("No downstream links")

        down_link = list(downstream_links.values())[0]
        dut_macaddress = duthost.get_dut_iface_mac(list(ctrl_links.keys())[0])

        setattr(ptfadapter, "force_reload_macsec", True)

        for portchannel in list(get_portchannel(duthost).values()):
            members = portchannel["members"]

            if not members:
                continue

            is_protected_link = members[0] in ctrl_links
            peer_ports = []
            ptf_injected_ports = []
            for port_name in members:
                if is_protected_link:
                    assert port_name in ctrl_links
                    peer_ports.append(
                        int(re.search(r"(\d+)", ctrl_links[port_name]["port"]).group(1)))
                    ptf_injected_ports.append(
                        upstream_links[port_name]["ptf_port_id"])
                else:
                    assert port_name not in ctrl_links
            if not is_protected_link:
                continue

            up_link = upstream_links[members[0]]
            up_host_name = up_link["name"]
            up_host_ip = up_link["local_ipv4_addr"]
            payload = "{} -> {}".format(down_link["name"], up_host_name)
            logging.info(payload)
            # Source mac address is not useful in this test case and we use an arbitrary mac address as the source
            pkt = create_pkt(
                "00:01:02:03:04:05", dut_macaddress, "1.2.3.4", up_host_ip, bytes(payload, encoding='utf8'))
            exp_pkt = create_exp_pkt(pkt, pkt[scapy.IP].ttl - 1)

            fail_message = ""
            for port_name in members:
                up_link = upstream_links[port_name]
                testutils.send_packet(
                    ptfadapter, down_link["ptf_port_id"], pkt, TestDataPlane.BATCH_COUNT)
                result = check_macsec_pkt(test=ptfadapter,
                                          ptf_port_id=up_link["ptf_port_id"],  exp_pkt=exp_pkt, timeout=30)
                if result is None:
                    return
                fail_message += result
            pytest.fail(fail_message)

    def test_dut_to_neighbor(self, duthost, ctrl_links, upstream_links, wait_mka_establish):
        for up_port, up_link in list(upstream_links.items()):
            dst_ip = up_link["local_ipv4_addr"]
            assert wait_until(
                60, 5, 0, ping_ip, duthost, dst_ip,
                count=4, cmd_prefix=get_ipnetns_prefix(duthost, up_port)
            ), "Ping from DUT to upstream neighbor {} on port {} failed after retries".format(dst_ip, up_port)

    def test_neighbor_to_neighbor(self, duthost, ctrl_links, upstream_links, wait_mka_establish):
        portchannels = list(get_portchannel(duthost).values())
        for i in range(len(portchannels)):
            assert portchannels[i]["members"]
            if portchannels[i]["members"][0] not in upstream_links:
                continue
            requester = upstream_links[portchannels[i]["members"][0]]
            # Set DUT as the gateway of requester
            if isinstance(requester["host"], EosHost):
                requester["host"].eos_config(lines=["ip route 0.0.0.0/0 {}".format(
                    requester["peer_ipv4_addr"])], module_ignore_errors=True)
            else:
                requester["host"].shell("ip route add 0.0.0.0/0 via {}".format(
                    requester["peer_ipv4_addr"]), module_ignore_errors=True)
            for j in range(i + 1, len(portchannels)):
                if portchannels[i]["members"][0] not in ctrl_links and portchannels[j]["members"][0] not in ctrl_links:
                    continue
                if portchannels[j]["members"][0] not in upstream_links:
                    continue
                responser = upstream_links[portchannels[j]["members"][0]]
                # Set DUT as the gateway of responser
                if isinstance(responser["host"], EosHost):
                    responser["host"].eos_config(lines=["ip route 0.0.0.0/0 {}".format(
                        responser["peer_ipv4_addr"])], module_ignore_errors=True)
                else:
                    responser["host"].shell("ip route add 0.0.0.0/0 via {}".format(
                        responser["peer_ipv4_addr"]), module_ignore_errors=True)
                # Ping from requester to responser
                assert not requester["host"].shell(
                    "ping -c 6 -v {}".format(responser["local_ipv4_addr"]))["failed"]
                if isinstance(responser["host"], EosHost):
                    responser["host"].eos_config(lines=["no ip route 0.0.0.0/0 {}".format(
                        responser["peer_ipv4_addr"])], module_ignore_errors=True)
                else:
                    responser["host"].shell("ip route del 0.0.0.0/0 via {}".format(
                        responser["peer_ipv4_addr"]), module_ignore_errors=True)
            if isinstance(requester["host"], EosHost):
                requester["host"].eos_config(lines=["no ip route 0.0.0.0/0 {}".format(
                    requester["peer_ipv4_addr"])], module_ignore_errors=True)
            else:
                requester["host"].shell("ip route del 0.0.0.0/0 via {}".format(
                    requester["peer_ipv4_addr"]), module_ignore_errors=True)

    def _get_counters(self, duthost, up_ports):
        egress_counters = Counter()
        ingress_counters = Counter()
        for up_port in up_ports:

            egress_dict, ingress_dict = get_macsec_counters(duthost, up_port)

            egress_counters += Counter(egress_dict)
            ingress_counters += Counter(ingress_dict)

        return (egress_counters, ingress_counters)

    def test_counters(self, duthost, ctrl_links, upstream_links, rekey_period, wait_mka_establish):
        if rekey_period:
            pytest.skip("Counter increase is not guaranteed in case rekey is happening")
        EGRESS_SA_COUNTERS = (
                'SAI_MACSEC_SA_STAT_OCTETS_ENCRYPTED',
                'SAI_MACSEC_SA_STAT_OUT_PKTS_ENCRYPTED',
                )
        INGRESS_SA_COUNTERS = (
                'SAI_MACSEC_SA_STAT_OCTETS_ENCRYPTED',
                'SAI_MACSEC_SA_STAT_IN_PKTS_OK',
                )
        PKT_NUM = 5
        PKT_OCTET = 1024

        # Select some one macsec link
        assert len(ctrl_links) > 0, "No controlled MACsec links found for this DUT/topology"
        port_name = list(ctrl_links)[0]
        nbr_ip_addr = upstream_links[port_name]['local_ipv4_addr']
        pc = find_portchannel_from_member(port_name, get_portchannel(duthost))
        if pc:
            assert pc["status"] == "Up"
            up_ports = pc["members"]
        else:
            up_ports = [port_name]

        # get start counter
        egress_start_counters, ingress_start_counters = self._get_counters(duthost, up_ports)

        # Launch traffic
        ret = duthost.command(
            "{} ping -c {} -s {} {}".format(get_ipnetns_prefix(duthost, port_name), PKT_NUM, PKT_OCTET, nbr_ip_addr))
        assert not ret['failed']

        # macsecorch polls the SA OCTETS/PKTS group every 10s and CURRENT_XPN
        # every 1s, so a fixed 10s sleep can snapshot stats that still predate
        # the tail of the burst and read a short delta. Wait for the counters
        # to catch up instead of assuming one poll period is enough.
        xpn = 'SAI_MACSEC_SA_ATTR_CURRENT_XPN'
        octets_modelled = duthost.facts["asic_type"] != "vs"

        def _counters_caught_up():
            egress, ingress = self._get_counters(duthost, up_ports)
            if (egress[xpn] - egress_start_counters[xpn] < PKT_NUM
                    or ingress[xpn] - ingress_start_counters[xpn] < PKT_NUM):
                return False
            if not octets_modelled:
                return True
            return (all(egress[c] - egress_start_counters[c] >= PKT_NUM * PKT_OCTET
                        for c in EGRESS_SA_COUNTERS if 'OCTETS' in c)
                    and all(ingress[c] - ingress_start_counters[c] >= PKT_NUM * PKT_OCTET
                            for c in INGRESS_SA_COUNTERS if 'OCTETS' in c))

        wait_until(60, 5, 0, _counters_caught_up)

        # get end counter
        egress_end_counters, ingress_end_counters = self._get_counters(duthost, up_ports)

        i = xpn
        assert egress_end_counters[i] - egress_start_counters[i] >= PKT_NUM
        assert ingress_end_counters[i] - ingress_start_counters[i] >= PKT_NUM

        if duthost.facts["asic_type"] == "vs":
            # vsonic only has xpn counter
            return

        for i in EGRESS_SA_COUNTERS:
            if 'OCTETS' in i:
                assert egress_end_counters[i] - egress_start_counters[i] >= PKT_NUM * PKT_OCTET
            else:
                assert egress_end_counters[i] - egress_start_counters[i] >= PKT_NUM

        for i in INGRESS_SA_COUNTERS:
            if 'OCTETS' in i:
                assert ingress_end_counters[i] - ingress_start_counters[i] >= PKT_NUM * PKT_OCTET
            else:
                assert ingress_end_counters[i] - ingress_start_counters[i] >= PKT_NUM

    def test_clear_counters(self, duthost, ctrl_links, upstream_links, rekey_period, wait_mka_establish):
        if rekey_period:
            pytest.skip("Counter increase is not guaranteed in case rekey is happening")

        PKT_NUM = 5
        PKT_OCTET = 1024

        # Select some one macsec link
        assert len(ctrl_links) > 0, "No controlled MACsec links found for this DUT/topology"
        port_name = list(ctrl_links)[0]
        nbr_ip_addr = upstream_links[port_name]['local_ipv4_addr']
        pc = find_portchannel_from_member(port_name, get_portchannel(duthost))
        if pc:
            assert pc["status"] == "Up"
            up_ports = pc["members"]
        else:
            up_ports = [port_name]

        # Launch some traffic
        ret = duthost.command(
            "{} ping -c {} -s {} {}".format(get_ipnetns_prefix(duthost, port_name), PKT_NUM, PKT_OCTET, nbr_ip_addr))
        assert not ret['failed']
        sleep(10)   # wait 10s for polling counters

        egress_end_counters, ingress_end_counters = self._get_counters(duthost, up_ports)

        clear_macsec_counters(duthost)

        egress_cleared_counters, ingress_cleared_counters = self._get_counters(duthost, up_ports)

        for counter in egress_end_counters:
            if counter.startswith('SAI_MACSEC_SA_STAT'):
                if egress_end_counters[counter] != 0:
                    assert egress_cleared_counters[counter] < egress_end_counters[counter]
            else:
                # Non stats should not reset
                assert egress_cleared_counters[counter] >= egress_end_counters[counter]

        for counter in ingress_end_counters:
            if counter.startswith('SAI_MACSEC_SA_STAT'):
                if ingress_end_counters[counter] != 0:
                    assert ingress_cleared_counters[counter] < ingress_end_counters[counter]
            else:
                # Non stats should not reset
                assert ingress_cleared_counters[counter] >= ingress_end_counters[counter]
