"""Focused regression tests for converged Sentinel route ownership."""

from pathlib import Path
import sys
from unittest.mock import Mock, patch


_TESTS_DIR = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_TESTS_DIR))
sys.path.insert(0, str(_TESTS_DIR / "bgp"))

from bgp import test_bgp_sentinel as sentinel  # noqa: E402


def test_converged_routes_are_owned_by_next_hop_and_metric():
    ptfhost = Mock()
    ptfhost.shell.return_value = {"rc": 0}

    with patch.object(sentinel.time, "sleep"):
        assert sentinel.add_route_to_dut_lo(
            ptfhost,
            {"upstream": {"ipv4": "10.10.247.32", "ipv6": "fc0a::120"}},
            "10.1.0.32",
            "fc00:1::32",
            ptf_bp_v6="fc0a::121",
            ptf_bp_v4="10.10.247.33",
            use_converged_backplane=True,
        ) == ("10.10.247.32", "fc0a::120")

    commands = [call.args[0] for call in ptfhost.shell.call_args_list]
    assert "ip route add 10.1.0.32 via 10.10.247.32 src 10.10.247.33 metric 50" in commands
    assert "ip -6 route add fc00:1::32/128 via fc0a::120 src fc0a::121 metric 50" in commands


def test_failed_route_install_is_not_reported_as_ready():
    ptfhost = Mock()
    ptfhost.shell.return_value = {"rc": 2}

    with patch.object(sentinel.time, "sleep"):
        assert sentinel.add_route_to_dut_lo(
            ptfhost,
            {"upstream": {"ipv6": "fc0a::120"}},
            "10.1.0.32",
            "fc00:1::32",
            is_ipv6_only=True,
            ptf_bp_v6="fc0a::121",
            use_converged_backplane=True,
        ) == (None, None)

    ptfhost.shell.assert_called_once_with(
        "ip -6 route add fc00:1::32/128 via fc0a::120 src fc0a::121 metric 50",
        module_ignore_errors=True,
    )


def test_converged_fixture_proves_routes_before_starting_exabgp():
    duthost = Mock()
    ptfhost = Mock(mgmt_ip="10.250.0.1")
    events = []
    ptfhost.exabgp.side_effect = lambda **_kwargs: events.append("exabgp")
    tbinfo = {
        "topo": {
            "properties": {
                "topo_is_multi_vrf": True,
                "configuration_properties": {"common": {"dut_asn": 65100}},
            }
        }
    }
    setup = (
        "10.1.0.32", "fc00:1::32",
        {"upstream": {"ipv4": "10.10.247.32", "ipv6": "fc0a::120"}},
        "10.10.247.33", "fc0a::121", "BGPSentinel",
    )

    def add_routes(*_args, **_kwargs):
        events.append("routes")
        return "10.10.247.32", "fc0a::120"

    with patch.object(sentinel, "is_ipv6_only_topology", return_value=False), \
            patch.object(sentinel, "is_bgp_sentinel_supported", return_value=True), \
            patch.object(sentinel, "cleanup_leftovers_exbgp_instances"), \
            patch.object(sentinel, "add_route_to_dut_lo", side_effect=add_routes), \
            patch.object(sentinel, "wait_tcp_connection", return_value=True):
        fixture = sentinel.ptf_setup_teardown.__wrapped__(setup, duthost, ptfhost, tbinfo)
        assert next(fixture)[:4] == (
            "10.1.0.32", "fc00:1::32", "10.10.247.32", "fc0a::120")
        try:
            next(fixture)
        except StopIteration:
            pass

    assert events[0] == "routes"
    assert events[1:] == ["exabgp", "exabgp"]


def test_failed_converged_probe_removes_only_the_test_route():
    ptfhost = Mock()
    ptfhost.shell.side_effect = [
        {"rc": 0},
        {"rc": 1},
        {"rc": 0},
    ]

    with patch.object(sentinel.time, "sleep"):
        assert sentinel.add_route_to_dut_lo(
            ptfhost,
            {"upstream": {"ipv6": "fc0a::120"}},
            "10.1.0.32",
            "fc00:1::32",
            is_ipv6_only=True,
            ptf_bp_v6="fc0a::121",
            use_converged_backplane=True,
        ) == (None, None)

    commands = [call.args[0] for call in ptfhost.shell.call_args_list]
    assert commands[-1] == "ip -6 route del fc00:1::32/128 via fc0a::120 metric 50"
    assert "ip -6 route del fc00:1::32/128" not in commands
