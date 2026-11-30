import json

import pytest
from scapy.layers.dns import DNS, DNSRR

from tests.ip.files import ipv6_dns_query
from tests.ip.ipv6_dns import DEFAULT_ANSWERS, lab_declares_ipv6_dns, validate_profile, verify_ipv6_dns


class ResolverDut:
    hostname = "frontend"

    def __init__(self, mode):
        self.mode = mode

    def command(self, argv, module_ignore_errors=False):
        if argv == ["readlink", "/proc/self/ns/net"]:
            return {"stdout": "net:[42]"}
        assert argv[:3] == ["docker", "exec", "workload"] and argv[-1] == "net:[42]"
        name, wire = argv[-4:-2]
        query = DNS(bytes.fromhex(wire))
        rrset = DNSRR(rrname=name, rdata=DEFAULT_ANSWERS[0]) / DNSRR(rrname=name, rdata=DEFAULT_ANSWERS[1])
        reply = DNS(id=query.id, qr=1, qd=query.qd, an=rrset, ancount=2)
        if self.mode == "other transaction":
            reply.id ^= 1
        outcomes = [{"error": "timed out"}]
        if self.mode != "timeout":
            outcomes.append({"wire": bytes(reply).hex()})
        observed = {"native": DEFAULT_ANSWERS, "replies": outcomes}
        return {"rc": 0, "stdout": json.dumps(observed), "stderr": ""}


@pytest.mark.parametrize("mode,reason", [("timeout", "timed out"), ("other transaction", "did not match")])
def test_native_success_cannot_mask_failed_ipv6_transaction(mode, reason):
    with pytest.raises(AssertionError, match=reason):
        verify_ipv6_dns(ResolverDut(mode), {"container": "workload"})


def test_one_correct_ipv6_answer_is_sufficient_after_timeout():
    verify_ipv6_dns(ResolverDut("valid"), {"container": "workload"})


def test_container_private_eth0_cannot_stand_in_for_linecard_management(monkeypatch):
    monkeypatch.setattr(ipv6_dns_query.os, "readlink", lambda _: "net:[43]")
    with pytest.raises(ValueError, match="management network namespace"):
        ipv6_dns_query.probe("probe.test.", b"", "eth0", "net:[42]")


def test_dual_stack_linecard_cannot_pass_as_ipv6_only(monkeypatch):
    addresses = [{"family": "inet6", "scope": "global", "local": "2001:db8::1"},
                 {"family": "inet", "scope": "global", "local": "192.0.2.1"}]
    monkeypatch.setattr(ipv6_dns_query, "ip_json", lambda *args: [{"addr_info": addresses}])
    with pytest.raises(ValueError, match="still has IPv4 management"):
        ipv6_dns_query.probe("probe.test.", b"", "eth0")


def test_incomplete_custom_record_is_rejected_before_conversion():
    with pytest.raises(AssertionError, match="both name and answers"):
        validate_profile({"name": "probe.test."})


def test_ipv6_profile_applies_only_to_an_ipv6_only_deployment():
    inventory = {"dns_servers": ["192.0.2.53"], "dns_servers_ipv6": ["2001:db8::53"]}
    assert lab_declares_ipv6_dns(inventory, native_ipv6=True)
    assert not lab_declares_ipv6_dns(inventory, native_ipv6=False)


def test_native_profile_falls_back_only_when_override_is_absent():
    inventory = {"dns_servers": ["2001:db8::53"]}
    assert lab_declares_ipv6_dns(inventory, native_ipv6=True)
    assert not lab_declares_ipv6_dns(dict(inventory, dns_servers_ipv6=[]), native_ipv6=True)
