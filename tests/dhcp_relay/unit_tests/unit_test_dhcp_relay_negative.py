"""Offline regression checks using the real Scapy/PTF packet builders and masks.

Run from the repository root in an environment with pytest, Scapy and PTF::

    python3 -m pytest -q --noconftest --confcutdir=tests/dhcp_relay/unit_tests \
        tests/dhcp_relay/unit_tests/unit_test_dhcp_relay_negative.py

Only hardware-facing sends, receives and DUT commands are simulated.
"""
import ast
import binascii
import copy
import importlib.util
import inspect
import logging
from pathlib import Path
import re
import shlex
import struct
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import ptf
import ptf.packet as scapy

REPO = Path(__file__).resolve().parents[3]
PTF_DIR = REPO / 'ansible/roles/test/files/ptftests/py3'


def _load_ptf_module():
    # The packet module imports its existing DHCPTest base by its bare PTF name.
    original_path = sys.path[:]
    try:
        sys.path.insert(0, str(PTF_DIR))
        spec = importlib.util.spec_from_file_location('negative_packets_under_test',
                                                      PTF_DIR / 'dhcp_relay_negative_test.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path[:] = original_path


negative = _load_ptf_module()

PARAMS = {
    'hostname': 'dut', 'other_client_port': '[1]', 'leaf_port_indices': '[2, 3]',
    'num_dhcp_servers': 1, 'server_ip': ['192.0.2.10'], 'relay_iface_ip': '192.168.0.1',
    'relay_iface_mac': '00:aa:bb:cc:dd:ee', 'client_iface_alias': 'etp1', 'client_port_index': 0,
    'switch_loopback_ip': '10.1.0.32', 'relay_agent': 'sonic-relay-agent',
    'uplink_mac': '00:aa:bb:cc:dd:ee', 'host_mac': '00:aa:bb:cc:dd:ee', 'testing_mode': 'single',
    'downlink_vlan_iface_name': 'Vlan1000', 'relay_iface_netmask': '255.255.255.0',
    'dest_mac_address': 'ff:ff:ff:ff:ff:ff', 'client_udp_src_port': 68, 'kvm_support': True,
}


def make_case(monkeypatch, cls=negative.DHCPRelayHopLimitTest, **overrides):
    params = dict(PARAMS, **overrides)
    monkeypatch.setattr(negative.random, 'getrandbits', lambda bits: 0x12345678)
    monkeypatch.setattr(negative.testutils, 'test_params_get', lambda: params)
    monkeypatch.setitem(ptf.config, 'log_dir', None)
    dp = SimpleNamespace(flush=Mock(), get_mac=lambda dev, port: '00:11:22:33:44:{:02x}'.format(port))
    monkeypatch.setattr(ptf, 'dataplane_instance', dp)
    monkeypatch.setattr(negative.testutils, 'send_packet', Mock())
    monkeypatch.setattr(negative.testutils, 'count_matched_packets_all_ports', Mock(return_value=1))
    case = cls()
    case.setUp()
    return case


def forwarded(case, reply=False):
    return (scapy.Ether(src=case.uplink_mac, dst=case.BROADCAST_MAC) / scapy.IP(src='203.0.113.5', dst='192.0.2.10') /
            scapy.UDP(sport=67, dport=68 if reply else 67) /
            scapy.BOOTP(op=2 if reply else 1, xid=case.transaction_id, hops=255,
                        giaddr='99.99.99.99',
                        chaddr=binascii.unhexlify(case.client_mac.replace(':', ''))) /
            scapy.DHCP(options=[('message-type', 'offer' if reply else 'discover'),
                                (82, b'wrongly-forwarded'), 'end']))


@pytest.mark.parametrize('cls', [negative.DHCPRelayHopLimitTest, negative.DHCPRelayMissingCircuitIdTest,
                                 negative.DHCPRelayUnknownGiaddrFromServerTest,
                                 negative.DHCPRelayMalformedOption82TlvTest,
                                 negative.DHCPRelayDiscardRelayFromRelayTest,
                                 negative.DHCPRelayBadChecksumTest, negative.DHCPRelayMalformedClientFrameTest])
def test_ptf_setup_runs_positive_control_with_separate_transaction(monkeypatch, cls):
    case = make_case(monkeypatch, cls)
    control = negative.testutils.send_packet.call_args.args[2]
    assert control[scapy.BOOTP].xid != case.transaction_id
    assert case.host_mac == PARAMS['host_mac']
    assert case.relay_agent == 'sonic-relay-agent'
    expected = negative.testutils.count_matched_packets_all_ports.call_args.args[1]
    assert not expected.pkt_match(bytes(forwarded(case, case.server_reply)))
    negative.testutils.count_matched_packets_all_ports.assert_called_once()


@pytest.mark.parametrize('reply', [False, True])
def test_negative_masks_catch_changed_relay_headers_options_and_lengths(monkeypatch, reply):
    case = make_case(monkeypatch)
    mask = case._masked_relayed_offer() if reply else case._masked_relayed_discover()
    pkt = forwarded(case, reply)
    for packet in [pkt, pkt/scapy.PADDING(b'padding'*30)]:
        assert mask.pkt_match(bytes(packet))
    pkt[scapy.BOOTP].xid += 1
    assert not mask.pkt_match(bytes(pkt))
    pkt[scapy.BOOTP].xid -= 1
    pkt[scapy.BOOTP].chaddr = bytes.fromhex('aabbccddeeff')
    assert not mask.pkt_match(bytes(pkt))


PROBE_CASES = [
    (negative.DHCPRelayHopLimitTest, {}),
    (negative.DHCPRelayMissingCircuitIdTest, {}),
    (negative.DHCPRelayUnknownGiaddrFromServerTest, {}),
    (negative.DHCPRelayMalformedOption82TlvTest, {}),
    (negative.DHCPRelayDiscardRelayFromRelayTest, {}),
    (negative.DHCPRelayBadChecksumTest, {'bad_checksum_layer': 'ip'}),
    (negative.DHCPRelayBadChecksumTest, {'bad_checksum_layer': 'udp'}),
    (negative.DHCPRelayMalformedClientFrameTest, {'malformed_client_frame': 'l2_only'}),
    (negative.DHCPRelayMalformedClientFrameTest, {'malformed_client_frame': 'partial_udp'}),
]


@pytest.mark.parametrize('cls,overrides', PROBE_CASES)
def test_all_negative_probe_paths_fail_when_packet_is_forwarded(monkeypatch, cls, overrides):
    case = make_case(monkeypatch, cls, **overrides)
    # Model a broken DUT that forwards the transaction after arbitrary rewrites.

    def count(test, mask, ports, **kwargs):
        assert kwargs['timeout'] == 3
        return int(mask.pkt_match(bytes(forwarded(case, case.server_reply))))
    monkeypatch.setattr(negative.testutils, 'count_matched_packets_all_ports', count)
    with pytest.raises(AssertionError, match='Expected no relayed'):
        case.runTest()


@pytest.mark.parametrize('reply', [False, True])
def test_positive_control_fails_on_a_dead_path(monkeypatch, reply):
    cls = negative.DHCPRelayMissingCircuitIdTest if reply else negative.DHCPRelayHopLimitTest
    case = make_case(monkeypatch, cls)
    monkeypatch.setattr(negative.testutils, 'count_matched_packets_all_ports', lambda *a, **k: 0)
    with pytest.raises(AssertionError, match='Valid DHCP control'):
        case._verify_forwarding()


def test_checksum_probes_preserve_bytes_and_corrupt_only_target_checksum(monkeypatch):
    case = make_case(monkeypatch, negative.DHCPRelayBadChecksumTest)
    monkeypatch.setattr(case, '_verify_forwarding', Mock())
    for layer in ['ip', 'udp']:
        original = case._discover_wire_bytes()
        case.test_params['bad_checksum_layer'] = layer
        monkeypatch.setattr(negative.testutils, 'count_matched_packets_all_ports', lambda *a, **k: 0)
        case.runTest()
        wire = negative.testutils.send_packet.call_args.args[2]
        assert isinstance(wire, bytes)
        offset = 24 if layer == 'ip' else 40
        changed = {i for i, (a, b) in enumerate(zip(original, wire)) if a != b}
        assert changed <= {offset, offset+1} and changed
        if layer == 'udp':
            assert struct.unpack_from('!H', wire, 40)[0] != 0
    # Complementing an original 0xffff must not accidentally disable UDP validation.
    struct.pack_into('!H', original, 40, 0xffff)
    assert struct.unpack_from('!H', case._corrupt_udp_checksum(original, 14), 40)[0] == 1


def test_partial_udp_has_valid_ip_checksum_and_four_byte_payload(monkeypatch):
    case = make_case(monkeypatch, negative.DHCPRelayMalformedClientFrameTest,
                     malformed_client_frame='partial_udp')
    monkeypatch.setattr(case, '_verify_forwarding', Mock())
    monkeypatch.setattr(negative.testutils, 'count_matched_packets_all_ports', lambda *a, **k: 0)
    case.runTest()
    wire = negative.testutils.send_packet.call_args.args[2]
    assert isinstance(wire, bytes) and len(wire) == 60
    assert struct.unpack_from('!H', wire, 16)[0] == 24
    ip = scapy.IP(wire[14:34])
    csum = ip.chksum
    ip.chksum = None
    assert scapy.IP(bytes(ip)).chksum == csum
    assert struct.unpack_from('!H', wire, 36)[0] == 67


@pytest.mark.parametrize('cls,builder,option', [
    (negative.DHCPRelayMissingCircuitIdTest, 'create_dhcp_offer_option82_no_circuit_id', 'missing'),
    (negative.DHCPRelayUnknownGiaddrFromServerTest, 'create_dhcp_offer_unknown_giaddr', 'unknown'),
    (negative.DHCPRelayMalformedOption82TlvTest, 'create_dhcp_offer_malformed_option82_tlv', 'malformed'),
])
def test_offer_builders_have_valid_checksums_and_intended_negative_fields(monkeypatch, cls, builder, option):
    case = make_case(monkeypatch, cls)
    pkt = scapy.Ether(bytes(getattr(case, builder)()))
    ip_csum, udp_csum = pkt[scapy.IP].chksum, pkt[scapy.UDP].chksum
    pkt[scapy.IP].chksum = None
    pkt[scapy.UDP].chksum = None
    rebuilt = scapy.Ether(bytes(pkt))
    assert (rebuilt[scapy.IP].chksum, rebuilt[scapy.UDP].chksum) == (ip_csum, udp_csum)
    assert pkt[scapy.BOOTP].xid == case.transaction_id
    opts = dict(o for o in pkt[scapy.DHCP].options if isinstance(o, tuple))
    if option == 'unknown':
        assert pkt[scapy.BOOTP].giaddr == '99.99.99.99'
        assert 'relay_agent_information' not in opts
    else:
        opt = opts['relay_agent_information']
        assert opt[0] == (2 if option == 'missing' else 1)
        if option == 'malformed':
            assert opt[1] > len(opt)-2


# Compile driver definitions without importing the hardware/Ansible plugin tree.
def driver_definitions():
    tree = ast.parse((REPO/'tests/dhcp_relay/test_dhcp_relay_negative.py').read_text())
    nodes = []
    for node in tree.body:
        if (isinstance(node, ast.Assign) and
                any(isinstance(t, ast.Name) and t.id.startswith('_EXPECT') for t in node.targets)):
            nodes.append(node)
        if isinstance(node, ast.FunctionDef):
            node = copy.deepcopy(node)
            node.decorator_list = []
            nodes.append(node)

    def assertion(value, message=''):
        assert value, message
    env = {'shlex': shlex, 'pytest': pytest, 'pytest_assert': assertion, 'logger': logging.getLogger('driver'),
           'BROADCAST_MAC': 'ff:ff:ff:ff:ff:ff', 'DEFAULT_DHCP_CLIENT_PORT': 68, 'DUAL_TOR_MODE': 'dual'}
    module = ast.fix_missing_locations(ast.Module(body=nodes, type_ignores=[]))
    exec(compile(module, '<driver definitions>', 'exec'), env)
    return env


def test_driver_parameters_satisfy_current_ptf_setup(monkeypatch):
    env = driver_definitions()
    host = SimpleNamespace(hostname='dut', facts={'router_mac': PARAMS['host_mac']})
    data = {'client_iface': {'port_idx': 0, 'alias': 'etp1'}, 'other_client_ports': [1],
            'uplink_port_indices': [2, 3], 'uplink_mac': PARAMS['uplink_mac'], 'switch_loopback_ip': '10.1.0.32',
            'downlink_vlan_iface': {'name': 'Vlan1000', 'addr': '192.168.0.1', 'mask': '255.255.255.0',
                                    'mac': PARAMS['relay_iface_mac'], 'dhcp_server_addrs': ['192.0.2.10']}}
    params = env['_dhcp_relay_negative_ptf_params'](host, data, 'single')
    case = make_case(monkeypatch, **params)
    assert case.relay_agent == 'sonic-relay-agent'
    assert case.host_mac == PARAMS['host_mac']


@pytest.mark.parametrize('name,message', [
    ('_EXPECT_MISSING_CIRCUIT_SYSLOG',
     '[DHCPV4_RELAY] Circuit id sub-option is missing in relay agent option from server'),
    ('_EXPECT_MISSING_CIRCUIT_SYSLOG',
     '[DHCPV4_RELAY] Missing Circuit id sub-option or malformed sub-option in relay agent option from server'),
    ('_EXPECT_BAD_UDP_CHKSUM_SYSLOG', '[DHCPV4_RELAY] UDP checksum validation is failing'),
    ('_EXPECT_BAD_UDP_CHKSUM_SYSLOG', '[DHCPV4_REALY] UDP checksum validation is failing'),
    ('_EXPECT_MALFORMED_OPT82_TLV_SYSLOG',
     '[DHCPV4_INFO] Failed to decode relay agent sub-option 1 exceeded total option len'),
    ('_EXPECT_MALFORMED_OPT82_TLV_SYSLOG',
     '[DHCPV4_INFO] Failed to decode realy agent sub-option 1 exceeded total option len'),
])
def test_log_patterns_accept_legacy_and_current_diagnostics(name, message):
    env = driver_definitions()
    assert re.search(env[name], message)
    assert not re.search(env[name], '[DHCPV4_RELAY] Unexpected relay failure')


@pytest.mark.parametrize('previous', ['NOTICE', 'DEBUG', ''])
@pytest.mark.parametrize('setup_failure', [False, True])
def test_logging_level_restores_after_failure(previous, setup_failure):
    env = driver_definitions()
    fields = {'LOGLEVEL': previous} if previous else {}
    original = fields.copy()

    def command(cmd):
        _, database, action, key, field, *value = shlex.split(cmd)
        assert database == 'CONFIG_DB' and key == 'LOGGER|dhcp4relay'
        if action == 'HGET':
            return {'stdout': fields.get(field, '')}
        if action == 'HSET':
            fields[field] = value[0]
            if setup_failure and value[0] == 'INFO':
                raise RuntimeError('setup failed after applying log level')
        elif action == 'HDEL':
            fields.pop(field, None)
        else:
            raise AssertionError(cmd)
        return {'stdout': ''}

    host = SimpleNamespace(command=command)
    gen = env['dhcp4relay_info_logging'](('single', host), None)
    if setup_failure:
        with pytest.raises(RuntimeError, match='setup failed'):
            next(gen)
    else:
        next(gen)
        assert fields['LOGLEVEL'] == 'INFO'
        with pytest.raises(RuntimeError, match='probe failed'):
            gen.throw(RuntimeError('probe failed'))
    assert fields == original


def test_setup_selects_sonic_relay_and_keeps_unrelated_errors_visible():
    env = driver_definitions()
    called = []
    env['check_interface_status'] = lambda host, agent: called.append(agent) or True
    la = SimpleNamespace(ignore_regex=[])
    env['setup_negative_relay']({'dut': la}, 'dut', 'sonic-relay-agent', None, ('single', object()), [object()])
    assert called == ['sonic-relay-agent']
    assert all(not re.search(pattern, '[DHCPV4_RELAY] Unexpected failure') for pattern in la.ignore_regex)
    with pytest.raises(AssertionError, match='No DHCP relay VLANs'):
        env['setup_negative_relay'](None, 'dut', 'sonic-relay-agent', None, ('single', object()), [])


DRIVER_LOG_CASES = [
    'hop_limit_exceeded', 'server_offer_missing_circuit_id', 'unknown_giaddr_from_server',
    'malformed_option82_tlv', 'discard_relay_from_relay', 'bad_ip_checksum', 'bad_udp_checksum',
    'malformed_client_frame_partial_udp',
]


@pytest.mark.parametrize('suffix', DRIVER_LOG_CASES)
def test_driver_validates_expected_diagnostic_for_each_vlan(suffix):
    env = driver_definitions()
    analyzers = []

    class Analyzer:
        def __init__(self, **kwargs):
            self.markers = []
            self.analyzed = []
            analyzers.append(self)

        def init(self):
            marker = 'marker-'+str(len(self.markers))
            self.markers.append(marker)
            return marker

        def analyze(self, marker): self.analyzed.append(marker)
    env['LogAnalyzer'] = Analyzer
    env['LogAnalyzerError'] = RuntimeError
    env['check_interface_status'] = lambda host, agent: agent == 'sonic-relay-agent'
    env['_dhcp_relay_negative_ptf_params'] = lambda *args: {}
    env['ptf_runner'] = Mock()
    env['skip_release'] = lambda *args: None
    fn = env['test_dhcp_relay_negative_'+suffix]
    args = {name: None for name in inspect.signature(fn).parameters}
    args['testing_config'] = ('single', object())
    args['dut_dhcp_relay_data'] = [{'downlink_vlan_iface': {'name': 'Vlan1000'}},
                                   {'downlink_vlan_iface': {'name': 'Vlan2000'}}]
    fn(**args)
    assert len(analyzers) == 1
    assert analyzers[0].markers == ['marker-0', 'marker-1']
    assert analyzers[0].analyzed == ['marker-0', 'marker-1']
    assert env['ptf_runner'].call_count == 2


@pytest.mark.parametrize('cls,overrides', PROBE_CASES)
@pytest.mark.parametrize('relay_survives', [False, True])
def test_each_probe_checks_that_relay_survives(monkeypatch, cls, overrides, relay_survives):
    case = make_case(monkeypatch, cls, **overrides)
    probe_id = case.transaction_id
    count = Mock(side_effect=[0, int(relay_survives)])
    monkeypatch.setattr(negative.testutils, 'count_matched_packets_all_ports', count)
    if relay_survives:
        case.runTest()
    else:
        with pytest.raises(AssertionError, match='Valid DHCP control packet was not relayed'):
            case.runTest()
    assert count.call_count == 2
    recovery = negative.testutils.send_packet.call_args.args[2]
    assert recovery[scapy.BOOTP].xid == (probe_id + 1) & 0xFFFFFFFF


def test_recovery_transaction_wraps_without_reusing_probe(monkeypatch):
    case = make_case(monkeypatch)
    case.transaction_id = 0xFFFFFFFF
    monkeypatch.setattr(negative.testutils, 'count_matched_packets_all_ports', Mock(side_effect=[0, 1]))
    case.runTest()
    recovery = negative.testutils.send_packet.call_args.args[2]
    assert recovery[scapy.BOOTP].xid == 0
