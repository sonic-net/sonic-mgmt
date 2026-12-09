"""Exercise ARP-update address selection and ping commands without a testbed."""

import ast
import logging
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_interface, ip_network
from pathlib import Path
from unittest.mock import Mock, call

import pytest


@pytest.fixture
def arp_update():
    namespace = {
        "pytest": pytest, "logger": logging.getLogger(__name__),
        "ip_address": ip_address, "ip_interface": ip_interface, "ip_network": ip_network,
        "IPv4Network": IPv4Network, "IPv6Network": IPv6Network,
        "get_dut_mac": Mock(return_value="00:11:22:33:44:55"),
        "fdb_has_mac": Mock(return_value=True),
        "wait_until": lambda timeout, interval, delay, predicate, *args: predicate(*args),
    }

    def assert_condition(condition, message):
        assert condition, message

    namespace["pt_assert"] = assert_condition
    arp_dir = Path(__file__).resolve().parents[2] / "arp"
    definitions = {
        "arp_utils.py": {"get_vlan_ip_for_subnet", "get_vlan_ipv4_for_subnet",
                         "get_vlan_last_ipv4", "get_vlan_ipv6"},
        "test_arp_update.py": {"ptf_interface_info", "dut_interface_info",
                               "ptf_with_ip_config", "test_dut_ping_learns_mac"},
    }
    for filename, names in definitions.items():
        path = arp_dir / filename
        tree = ast.parse(path.read_text(encoding="utf-8"))
        tree.body = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
        exec(compile(tree, str(path), "exec"), namespace)
    return namespace


@pytest.mark.parametrize("ipv4,ipv6,version,prefix", [
    ("10.0.0.3", None, 4, 27),
    ("10.0.0.3", "2001:db8:1::3", 4, 27),
    (None, "2001:db8:1::3", 6, 80),
])
def test_fixture_to_ping_uses_matching_subnet_and_address_family(arp_update, ipv4, ipv6, version, prefix):
    """Keep IPv4 working and configure IPv6 with its actual prefix, not /64."""
    adapter = Mock()
    adapter.dataplane.get_mac.return_value = b"00:00:01:02:03:04"
    ptf_info = arp_update["ptf_interface_info"].__wrapped__(
        (ip_address(ipv4) if ipv4 else None, None, ip_address(ipv6) if ipv6 else None, "eth0", 0), adapter)
    addresses = {}
    if ipv4:
        addresses["10.0.0.1/27"] = {}
    if ipv6:
        addresses["2001:db8:1::1/80"] = {}
    config = {"VLAN_INTERFACE": {"Vlan2000": {"2001:db8:2::1/64": {}}, "Vlan1000": addresses}}
    dut = Mock()
    dut_info = arp_update["dut_interface_info"].__wrapped__(dut, config, {}, ptf_info)
    assert dut_info["vlan_name"] == "Vlan1000"
    target = "10.0.0.1" if version == 4 else "2001:db8:1::1"
    assert str(dut_info[f"ipv{version}"]) == target

    ptfhost = Mock()
    ptfhost.shell.side_effect = [{}, {"rc": 0, "stdout": ""}, {"stdout": "00:11:22:33:44:55"}, {}]
    setup = arp_update["ptf_with_ip_config"].__wrapped__(ptf_info, dut_info, ptfhost)
    assert next(setup) is ptf_info
    arp_update["test_dut_ping_learns_mac"](ptf_info, dut_info, None, ptfhost)
    with pytest.raises(StopIteration):
        next(setup)

    address = ipv4 if version == 4 else ipv6
    dad_option = " nodad" if version == 6 else ""
    assert ptfhost.shell.call_args_list == [
        call(f"ip addr add {address}/{prefix} dev eth0{dad_option}"),
        call(f"ping -{version} -c 3 -I eth0 {target}", module_ignore_errors=True),
        call(f"ip -{version} neigh show {target} dev eth0"),
        call(f"ip addr del {address}/{prefix} dev eth0"),
    ]
    arp_update["fdb_has_mac"].assert_called_once_with(dut, ptf_info["mac"])


@pytest.mark.parametrize("ipv6,message", [
    (None, "No IPv4 or IPv6 address available"),
    ("2001:db8:2::3", "No VLAN IPv6 subnet matches"),
])
def test_missing_matching_address_fails_before_ptf_configuration(arp_update, ipv6, message):
    """Reject missing addresses and IPv6 addresses outside the DUT VLAN subnet."""
    config = {"VLAN_INTERFACE": {"Vlan1000": {"2001:db8:1::1/80": {}}}}
    with pytest.raises(AssertionError, match=message):
        arp_update["dut_interface_info"].__wrapped__(
            Mock(), config, {}, {"ip": None, "ipv6": ipv6})
