import json
import struct
from ipaddress import IPv4Address, ip_address
from pathlib import Path
from secrets import randbelow

from scapy.layers.dns import DNS, DNSQR


PROBE = Path(__file__).with_name("files") / "ipv6_dns_query.py"
# RFC 7050: the record type is A; the resolver transport must be IPv6.
DEFAULT_NAME = "ipv4only.arpa."
DEFAULT_ANSWERS = ("192.0.0.170", "192.0.0.171")


def lab_declares_ipv6_dns(inventory, native_ipv6):
    servers = inventory.get("dns_servers", [])
    if native_ipv6:
        # Match deploy-mg's dns_servers_ipv6 | default(dns_servers).
        servers = inventory.get("dns_servers_ipv6", servers)
    return any(ip_address(addr).version == 6 for addr in servers)


def reply_error(wire, query, expected):
    name = query.qd[0].qname.lower()
    try:
        reply = DNS(bytes.fromhex(wire))
        if (reply.id != query.id or not reply.qr or reply.opcode != 0 or
                reply.qdcount != 1 or reply.qd[0].qname.lower() != name or
                reply.qd[0].qtype != 1 or reply.qd[0].qclass != 1):
            return "reply did not match the DNS question"
        if reply.rcode or reply.tc:
            return f"DNS rcode={reply.rcode}, truncated={reply.tc}"
        records = (reply.an[i] for i in range(reply.ancount))
        answers = {rr.rdata for rr in records if rr.type == 1 and rr.rclass == 1 and rr.rrname.lower() == name}
    except (AttributeError, IndexError, struct.error) as error:
        return f"malformed DNS reply: {error}"
    if answers != expected:
        return f"unexpected A RRset: {sorted(answers)}"
    return None


def validate_profile(profile):
    assert isinstance(profile, dict), "ipv6_dns_probe must be a mapping"
    assert set(profile) <= {"name", "answers", "container", "interface"}, "unknown ipv6_dns_probe field"
    for key in ("name", "container", "interface"):
        if key in profile:
            assert isinstance(profile[key], str) and profile[key].strip("."), f"invalid {key} in ipv6_dns_probe"
    assert ("name" in profile) == ("answers" in profile), "supply both name and answers for a custom record"
    if "answers" in profile:
        assert isinstance(profile["answers"], list) and profile["answers"], "expected a nonempty A RRset"
        for addr in profile["answers"]:
            IPv4Address(addr)


def verify_ipv6_dns(dut, profile):
    """Check native name resolution and an independent management-IPv6 DNS exchange."""
    name = profile.get("name", DEFAULT_NAME).rstrip(".") + "."
    expected = {str(IPv4Address(a)) for a in profile.get("answers", DEFAULT_ANSWERS)}
    container = profile.get("container")
    context = f"{dut.hostname}/{container or 'host'}"
    query = DNS(id=randbelow(65536), rd=1, qd=DNSQR(qname=name, qtype="A"))
    argv = ["python3", "-c", PROBE.read_text(), name, bytes(query).hex(), profile.get("interface", "eth0")]
    if container:
        dut_netns = dut.command(argv=["readlink", "/proc/self/ns/net"])["stdout"].strip()
        argv = ["docker", "exec", container, *argv, dut_netns]
    result = dut.command(argv=argv, module_ignore_errors=True)
    assert result["rc"] == 0, f"{context}: {result['stderr']}"
    observed = json.loads(result["stdout"])
    errors = [r["error"] if "error" in r else reply_error(r["wire"], query, expected)
              for r in observed["replies"]]
    native = observed.get("native", [])
    assert set(native) == expected and None in errors, (
        f"{context}: native={observed.get('native_error', native)}, IPv6 resolver outcomes={errors}"
    )
