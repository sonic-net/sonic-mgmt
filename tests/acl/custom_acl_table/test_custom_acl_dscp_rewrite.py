import copy
import ipaddress
import json
import logging
from pathlib import Path

import pytest
import ptf.packet as scapy
import ptf.testutils as testutils
from ptf.mask import Mask

from tests.common.config_reload import config_reload
from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import get_egress_queue_pkt_count_all_prio, wait_until


pytestmark = [
    pytest.mark.topology("t0"),
    pytest.mark.disable_loganalyzer,
    pytest.mark.dualtor_active_standby_toggle_to_enum_tor_manual_mode,
]

BACKUP_PATH = "/tmp/custom_acl_dscp_original.json"
QUEUE_PACKET_COUNT = 500
logger = logging.getLogger(__name__)
with Path(__file__).with_name("custom_acl_dscp_rewrite.json").open() as config_file:
    ACL_CONFIG = json.load(config_file)


@pytest.fixture(scope="module", params=[False, True], ids=["dscp_only", "dscp_and_tc"])
def set_tc(request):
    return request.param


@pytest.fixture(scope="module", params=[
    ("ingress", "ipv4"), ("ingress", "ipv6"),
    ("egress", "ipv4"), ("egress", "ipv6"),
])
def supported_dscp_stage(request, duthosts, enum_dut_hostname, set_tc):
    """Skip unsupported DSCP rewrite stages before configuring the test ACL."""
    dut = duthosts[enum_dut_hostname]
    if dut.is_multi_asic:
        pytest.skip("Direct ACL DSCP validation requires a single-ASIC T0 DUT")
    stage, family = request.param
    actions = dut.shell(
        'sonic-db-cli STATE_DB hget "ACL_STAGE_CAPABILITY_TABLE|{}" action_list'.format(stage.upper())
    )["stdout"].strip().split(",")
    if "DSCP_ACTION" not in actions:
        pytest.skip("{} does not support SET_DSCP at {}".format(dut.hostname, stage))
    if set_tc and "TC_ACTION" not in actions:
        pytest.skip("{} does not support TC_ACTION at {}".format(dut.hostname, stage))
    return stage, family, set_tc


def _port_qos_map(config, port, field, table):
    bindings = dict(config["PORT_QOS_MAP"].get("global", {}))
    for ports, values in config["PORT_QOS_MAP"].items():
        if port in ports.split(","):
            bindings.update(values)
    name = bindings.get(field, "").strip("[]").split("|")[-1]
    return config[table].get(name, {})


def _probe_direct_dscp_support(dut, config):
    """Distinguish direct rewriting from the legacy underlay capability."""
    table_name = next(iter(config["ACL_TABLE"])) + "_PROBE"
    table = copy.deepcopy(next(iter(config["ACL_TABLE"].values())))
    table_type = copy.deepcopy(config["ACL_TABLE_TYPE"][table["type"]])
    table_type["ACTIONS"] = [action for action in table_type["ACTIONS"] if action != "TC_ACTION"]
    table["type"] = table_name
    rule_name = table_name + "|PROBE"
    rule = copy.deepcopy(next(iter(config["ACL_RULE"].values())))
    rule.pop("TC_ACTION", None)
    rule.pop("PACKET_ACTION", None)
    probe = {
        "ACL_TABLE_TYPE": {table_name: table_type},
        "ACL_TABLE": {table_name: table},
        "ACL_RULE": {rule_name: rule},
    }
    keys = ["ACL_RULE|" + rule_name, "ACL_TABLE|" + table_name, "ACL_TABLE_TYPE|" + table_name]
    pytest_assert(
        dut.shell('sonic-db-cli CONFIG_DB exists {}'.format(
            " ".join('"{}"'.format(key) for key in keys)
        ))["stdout"].strip() == "0",
        "Direct DSCP probe ACL keys already exist",
    )
    try:
        dut.shell("sonic-cfggen -a '{}' -w".format(json.dumps(probe)))
        if not wait_until(90, 5, 0, lambda: dut.shell(
            'sonic-db-cli STATE_DB hget "ACL_RULE_TABLE|{}" status'.format(rule_name)
        )["stdout"].strip() == "Active"):
            pytest.skip("{} does not activate a direct DSCP rewrite probe at {}".format(dut.hostname, table["stage"]))
        logger.info("%s direct DSCP rewrite probe active at %s", dut.hostname, table["stage"])
    finally:
        for key in keys:
            dut.shell('sonic-db-cli CONFIG_DB del "{}"'.format(key))


@pytest.fixture(scope="module")
def dscp_context(supported_dscp_stage, duthosts, enum_dut_hostname, tbinfo,
                 config_active_active_dualtor_active_standby_module):
    dut = duthosts[enum_dut_hostname]
    stage, family, set_tc = supported_dscp_stage
    config = copy.deepcopy(ACL_CONFIG)
    table = next(iter(config["ACL_TABLE"].values()))
    rules = config["ACL_RULE"]

    facts = dut.get_extended_minigraph_facts(tbinfo)
    if not facts["minigraph_vlans"]:
        pytest.skip("This test requires a downstream VLAN")
    vlan_name, vlan = next(iter(facts["minigraph_vlans"].items()))
    source_port = vlan["members"][0]
    uplinks = [
        member for channel in facts["minigraph_portchannels"].values()
        for member in channel["members"]
    ]
    if not uplinks or source_port not in facts["minigraph_ptf_indices"]:
        pytest.skip("This test requires a downstream physical port and routed uplink portchannels")
    qos_config = {}
    if set_tc:
        for name in ("PORT_QOS_MAP", "DSCP_TO_TC_MAP", "TC_TO_QUEUE_MAP"):
            qos_config[name] = json.loads(dut.shell("sonic-cfggen -d --var-json {}".format(name))["stdout"])
        dscp_to_tc = _port_qos_map(qos_config, source_port, "dscp_to_tc_map", "DSCP_TO_TC_MAP")
        for rule in rules.values():
            if rule["DSCP_ACTION"] not in dscp_to_tc:
                pytest.skip("No ingress DSCP-to-TC mapping for rewritten DSCP")
            rule["TC_ACTION"] = dscp_to_tc[rule["DSCP_ACTION"]]
        for port in uplinks:
            tc_to_queue = _port_qos_map(qos_config, port, "tc_to_queue_map", "TC_TO_QUEUE_MAP")
            if any(rule["TC_ACTION"] not in tc_to_queue
                   or dscp_to_tc.get(rule["DSCP"]) not in tc_to_queue for rule in rules.values()):
                pytest.skip("No egress TC-to-queue mapping for test traffic")
    else:
        next(iter(config["ACL_TABLE_TYPE"].values()))["ACTIONS"].remove("TC_ACTION")
    version = 4 if family == "ipv4" else 6
    vlan_interfaces = [
        interface for interface in facts["minigraph_vlan_interfaces"]
        if interface["attachto"] == vlan_name
        and ipaddress.ip_address(str(interface["addr"])).version == version
    ]
    destinations = list(dict.fromkeys(
        str(interface["peer_addr"]) for interface in facts["minigraph_portchannel_interfaces"]
        if ipaddress.ip_address(str(interface["peer_addr"])).version == version
    ))
    rewritten_dscps = list(dict.fromkeys(rule["DSCP_ACTION"] for rule in rules.values()))
    if not vlan_interfaces or len(destinations) < len(rewritten_dscps) + 1:
        pytest.skip("This test requires a VLAN address and four upstream peer addresses for {}".format(family))
    vlan_interface = ipaddress.ip_interface(
        "{}/{}".format(vlan_interfaces[0]["addr"], vlan_interfaces[0]["prefixlen"])
    )
    sources = [vlan_interface.ip + offset for offset in (2, 3)]
    if any(address not in vlan_interface.network or address == vlan_interface.network.broadcast_address
           for address in sources):
        pytest.skip("The VLAN subnet does not have enough source addresses")
    source_match = "SRC_IP" if family == "ipv4" else "SRC_IPV6"
    destination_match = "DST_IP" if family == "ipv4" else "DST_IPV6"
    prefix_length = 32 if family == "ipv4" else 128
    if family == "ipv6":
        match_fields = {"SRC_IP": source_match, "DST_IP": destination_match}
        table_type = config["ACL_TABLE_TYPE"][table["type"]]
        table_type["MATCHES"] = [match_fields.get(field, field) for field in table_type["MATCHES"]]
    table["stage"] = stage
    table["ports"] = [source_port] if stage == "ingress" else list(facts["minigraph_portchannels"])
    for rule in rules.values():
        index = rewritten_dscps.index(rule["DSCP_ACTION"])
        rule[source_match] = "{}/{}".format(sources[0], prefix_length)
        rule[destination_match] = "{}/{}".format(destinations[index], prefix_length)

    dut.shell("test ! -e {0} && cp /etc/sonic/config_db.json {0}".format(BACKUP_PATH))
    try:
        if dut.shell('sonic-db-cli CONFIG_DB exists "ACL_TABLE|DATAACL"')["stdout"].strip() == "1":
            dut.shell("config acl remove table DATAACL")
        _probe_direct_dscp_support(dut, config)
        dut.shell("sonic-cfggen -a '{}' -w".format(json.dumps(config)))
        dut.shell("config save -y")
        # Exercise SWSS action handling independently of the companion YANG schema update.
        config_reload(dut, wait_for_bgp=True, yang_validate=False)

        pytest_assert(
            wait_until(90, 5, 0, lambda: all(
                dut.shell(
                    'sonic-db-cli STATE_DB hget "ACL_RULE_TABLE|{}" status'.format(rule_name)
                )["stdout"].strip() == "Active" for rule_name in rules
            )),
            "DSCP rewrite rules did not become active",
        )
        if config_active_active_dualtor_active_standby_module:
            peer = next(host for host in duthosts if host.hostname != dut.hostname)
            config_active_active_dualtor_active_standby_module(dut, peer, [source_port], unconditionally=True)
        yield {
            "family": family,
            "rules": rules,
            "sources": [str(address) for address in sources],
            "destinations": {
                name: rule[destination_match].split("/")[0] for name, rule in rules.items()
            },
            "unmatched_destination": destinations[len(rewritten_dscps)],
            "source_port": facts["minigraph_ptf_indices"][source_port],
            "uplinks": [facts["minigraph_ptf_indices"][port] for port in uplinks],
            "uplink_names": {
                facts["minigraph_ptf_indices"][port]: port for port in uplinks
            },
            "dut": dut,
            "qos_config": qos_config,
            "set_tc": set_tc,
            "ingress_port": source_port,
            "router_mac": dut.get_dut_iface_mac(vlan_name)
            if "dualtor" in tbinfo["topo"]["name"] else dut.facts["router_mac"],
        }
    finally:
        dut.shell("cp {} /etc/sonic/config_db.json".format(BACKUP_PATH))
        config_reload(dut, wait_for_bgp=True, yang_validate=False)
        if config_active_active_dualtor_active_standby_module:
            for host in duthosts:
                host.shell("config mux mode auto {}".format(source_port))
        dut.file(path=BACKUP_PATH, state="absent")


@pytest.mark.parametrize("rule_name", list(ACL_CONFIG["ACL_RULE"]), ids=lambda name: name.split("|")[1])
def test_custom_acl_dscp_rewrite(dscp_context, ptfadapter, rule_name):
    """Verify DSCP rewrite, optional TC queue selection, independent misses, and ECN preservation."""
    context = dscp_context
    family = context["family"]
    rule = context["rules"][rule_name]
    original_dscp = int(rule["DSCP"])
    rewritten_dscp = int(rule["DSCP_ACTION"])
    for mismatch in ["source", "destination", "dscp", None]:
        source = context["sources"][1 if mismatch == "source" else 0]
        destination = context["unmatched_destination"] if mismatch == "destination" \
            else context["destinations"][rule_name]
        input_dscp = original_dscp ^ 1 if mismatch == "dscp" else original_dscp
        for ecn in [0, 3]:
            input_tos = (input_dscp << 2) | ecn
            output_tos = ((rewritten_dscp if mismatch is None else input_dscp) << 2) | ecn
            if family == "ipv4":
                packet = testutils.simple_tcp_packet(
                    eth_dst=context["router_mac"], ip_src=source,
                    ip_dst=destination, ip_tos=input_tos, ip_ttl=64,
                )
                expected = packet.copy()
                expected[scapy.IP].tos = output_tos
                expected[scapy.IP].ttl = 63
                del expected[scapy.IP].chksum
            else:
                packet = testutils.simple_tcpv6_packet(
                    eth_dst=context["router_mac"], ipv6_src=source,
                    ipv6_dst=destination, ipv6_tc=input_tos, ipv6_hlim=64,
                )
                expected = packet.copy()
                expected[scapy.IPv6].tc = output_tos
                expected[scapy.IPv6].hlim = 63
            masked = Mask(expected)
            masked.set_do_not_care_scapy(scapy.Ether, "src")
            masked.set_do_not_care_scapy(scapy.Ether, "dst")
            ptfadapter.dataplane.flush()
            testutils.send(ptfadapter, context["source_port"], packet)
            egress_index, _ = testutils.verify_packet_any_port(
                ptfadapter, masked, context["uplinks"], timeout=5
            )

    if context["set_tc"]:
        dut = context["dut"]
        port = context["uplink_names"][context["uplinks"][egress_index]]
        tc_to_queue = _port_qos_map(context["qos_config"], port, "tc_to_queue_map", "TC_TO_QUEUE_MAP")
        dscp_to_tc = _port_qos_map(
            context["qos_config"], context["ingress_port"], "dscp_to_tc_map", "DSCP_TO_TC_MAP"
        )
        expected_queue = int(tc_to_queue[rule["TC_ACTION"]])
        original_queue = int(tc_to_queue[dscp_to_tc[rule["DSCP"]]])

        def queue_counters_ready():
            stats = json.loads(dut.shell("queuestat -jp {}".format(port))["stdout"]).get(port, {})
            return all(stats.get("UC{}".format(queue), {}).get("totalpacket") not in (None, "N/A")
                       for queue in {expected_queue, original_queue})

        pytest_assert(wait_until(30, 2, 0, queue_counters_ready), "Queue packet counters are unavailable")
        before = get_egress_queue_pkt_count_all_prio(dut, port)
        ptfadapter.dataplane.flush()
        testutils.send(ptfadapter, context["source_port"], packet, count=QUEUE_PACKET_COUNT)
        received = testutils.dp_poll(ptfadapter, exp_pkt=masked, timeout=5)
        pytest_assert(isinstance(received, ptfadapter.dataplane.PollSuccess)
                      and received.port == context["uplinks"][egress_index],
                      "Queue test burst did not use the expected egress port")

        def queue_updated():
            return get_egress_queue_pkt_count_all_prio(dut, port)[expected_queue] - before[expected_queue] \
                >= QUEUE_PACKET_COUNT

        pytest_assert(wait_until(30, 2, 0, queue_updated), "Rewritten DSCP queue did not count the test burst")
        after = get_egress_queue_pkt_count_all_prio(dut, port)
        deltas = [current - previous for current, previous in zip(after, before)]
        logger.info(
            "%s %s DSCP %s->%s TC %s expected queue %s original queue %s sent %s deltas %s",
            dut.hostname, port, original_dscp, rewritten_dscp, rule["TC_ACTION"],
            expected_queue, original_queue, QUEUE_PACKET_COUNT, deltas,
        )
        pytest_assert(
            QUEUE_PACKET_COUNT <= deltas[expected_queue] <= QUEUE_PACKET_COUNT * 1.05,
            "Unexpected rewritten DSCP queue count: {}".format(deltas),
        )
        if original_queue != expected_queue:
            pytest_assert(
                deltas[original_queue] < QUEUE_PACKET_COUNT * 0.05,
                "Test burst remained in the original DSCP queue: {}".format(deltas),
            )
