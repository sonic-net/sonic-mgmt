import pytest
import ipaddress
import logging
import re

from tests.common.helpers.snmp_helpers import format_snmp_cli_target, resolve_snmp_host
from tests.common.utilities import wait_until

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology("any"),
]

# Requirement example:
# snmpwalk -v2c -c public 192.168.1.1 1.3.6.1.2.1.4.34.1.5.1
IP_NET_TO_NETMASK_OID = "1.3.6.1.2.1.4.34.1.5.1"

# Left-hand side example:
# iso.3.6.1.2.1.4.34.1.5.1.4.<ip> = OID: iso.3.6.1.2.1.4.32.1.5.<ifIndex>.1.4.<netip>.<prefix>
LHS_PREFIX = "iso.3.6.1.2.1.4.34.1.5.1.4."
RHS_REGEX = re.compile(r"^iso\.3\.6\.1\.2\.1\.4\.32\.1\.5\.(\d+)\.1\.4\.(\d+\.\d+\.\d+\.\d+)\.(\d+)$")

# Interfaces reported by the snmp-subagent, with their SONiC ifIndex base (see sonic_py_common.port_util).
# Anything else (Loopback*, docker0, lo, subinterfaces) has no SONiC ifIndex, so the subagent emits no row
# for it and these tests exclude it on purpose.
IFINDEX_BASE = {
    "Ethernet": 1,
    "PortChannel": 1000,
    "Vlan": 2000,
    "Ethernet-BP": 9000,
    "eth": 10000,
    "Ethernet-IB": 11000,
    "Ethernet-Rec": 12000,
}


def _get_dut_mgmt_ip(duthost):
    """
    Best-effort way to get DUT management IP from pytest-ansible host vars.
    (Matches the user's manual command which walks against the DUT mgmt IP, not localhost.)
    """
    host = duthost.host.options["inventory_manager"].get_host(duthost.hostname)
    mgmt_ip = host.vars.get("ansible_host")
    assert mgmt_ip, f"Unable to determine DUT mgmt IP for {duthost.hostname} (ansible_host is empty)"
    return format_snmp_cli_target(resolve_snmp_host(duthost, mgmt_ip))


def snmpwalk(duthost, community, oid):
    """
    Run snmpwalk against the DUT mgmt IP (not localhost) so it matches the requirement/result.
    Also assert on return code so we don't silently convert failures into empty output.
    """
    dut_ip = _get_dut_mgmt_ip(duthost)
    cmd = f"docker exec snmp snmpwalk -v2c -c {community} {dut_ip} {oid}"
    res = duthost.shell(cmd, module_ignore_errors=True)

    assert res["rc"] == 0, (
        f"snmpwalk failed rc={res['rc']} cmd={cmd} "
        f"stdout={res.get('stdout', '')} stderr={res.get('stderr', '')}"
    )
    return res["stdout_lines"]


def _get_sonic_ifindex(ifname):
    """
    Return the SONiC ifIndex of an interface, or None if SONiC does not assign one.
    """
    m = re.match(r"^(\D+)(\d+)$", ifname)
    if not m or m.group(1) not in IFINDEX_BASE:
        return None
    return IFINDEX_BASE[m.group(1)] + int(m.group(2))


def _get_expected_rows(duthost):
    """
    Build {ip: {(ifIndex, network, prefix), ...}} from APPL_DB INTF_TABLE in every ASIC namespace, plus eth0.
    An IP maps to a set because it can repeat across namespaces or VRFs.
    """
    addresses = []

    # Fabric ASICs on a supervisor have no routed interfaces, and their namespaces may be down
    if not duthost.is_supervisor_node():
        for asic in duthost.asics:
            for key in asic.run_sonic_db_cli_cmd('APPL_DB KEYS "INTF_TABLE:*"')["stdout_lines"]:
                # INTF_TABLE:<ifname> or INTF_TABLE:<ifname>:<ip>/<prefix>; IPv6 addresses contain ':'
                fields = key.strip().split(":", 2)
                if len(fields) == 3:
                    addresses.append((fields[1], fields[2]))

    for entry in duthost.shell("ip -o -4 addr show dev eth0 | awk '{print $4}'")["stdout_lines"]:
        addresses.append(("eth0", entry))

    expected = {}
    excluded = set()
    for ifname, address in addresses:
        interface = ipaddress.ip_interface(address)
        if interface.version != 4:
            continue
        ifindex = _get_sonic_ifindex(ifname)
        if ifindex is None:
            excluded.add(ifname)
            continue
        row = (ifindex, str(interface.network.network_address), interface.network.prefixlen)
        expected.setdefault(str(interface.ip), set()).add(row)

    logger.info("Expected rows: %s; excluded interfaces: %s", expected, sorted(excluded))
    return expected


def _get_snmp_rows(duthost, community):
    """
    Walk the MIB and return {ip: (ifIndex, network, prefix)}.
    """
    rows = {}
    for line in snmpwalk(duthost, community, IP_NET_TO_NETMASK_OID):
        lhs, _, rhs = line.strip().partition(" = OID: ")
        m = RHS_REGEX.match(rhs)
        assert lhs.startswith(LHS_PREFIX) and m, f"Unexpected snmpwalk line: {line}"
        rows[lhs[len(LHS_PREFIX):]] = (int(m.group(1)), m.group(2), int(m.group(3)))
    return rows


def _find_mismatches(expected, actual):
    """
    Describe every expected IP whose row is missing or wrong.
    """
    return [
        f"{ip}: expected (ifIndex, network, prefix) in {sorted(rows)}, got {actual.get(ip, 'no row')}"
        for ip, rows in sorted(expected.items())
        if actual.get(ip) not in rows
    ]


def test_ipNetToNetMask_exists(duthosts, enum_rand_one_per_hwsku_hostname, creds_all_duts):
    """
    Verify ipNetToNetMask MIB is present and walkable
    """
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    output = snmpwalk(duthost, creds_all_duts[duthost.hostname]["snmp_rocommunity"], IP_NET_TO_NETMASK_OID)

    assert output, "ipNetToNetMask SNMP walk returned no output"

    # In the requirement/result, each line contains "= OID:"
    for line in output:
        assert "= OID:" in line, f"Unexpected snmpwalk line (expected OID value): {line}"


def test_ipNetToNetMask_oid_format(duthosts, enum_rand_one_per_hwsku_hostname, creds_all_duts):
    """
    Validate returned OID format (based on actual output):

    LHS:
      iso.3.6.1.2.1.4.34.1.5.1.4.<ip> = OID: ...

    RHS:
      OID: iso.3.6.1.2.1.4.32.1.5.<ifIndex>.1.4.<netip>.<prefix>

    We validate:
      - LHS IP is valid IPv4
      - RHS ends with a prefix length between 0..32
    """
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    output = snmpwalk(duthost, creds_all_duts[duthost.hostname]["snmp_rocommunity"], IP_NET_TO_NETMASK_OID)

    oid_regex = re.compile(
        r"^iso\.3\.6\.1\.2\.1\.4\.34\.1\.5\.1\.4\.(\d+\.\d+\.\d+\.\d+)\s+=\s+OID:\s+iso\.(.+)$"
    )

    for line in output:
        m = oid_regex.match(line.strip())
        assert m, f"OID format mismatch: {line}"

        ip = m.group(1)
        returned_oid_tail = m.group(2)  # everything after "iso."
        returned_oid = "iso." + returned_oid_tail

        # Basic sanity: IP must be valid
        ipaddress.ip_address(ip)

        # Returned OID must include prefix length at the end
        prefix = int(returned_oid.split(".")[-1])
        assert 0 <= prefix <= 32, f"Invalid prefix length {prefix} in returned OID: {returned_oid}"


def test_ipNetToNetMask_matches_interface_config(duthosts, enum_rand_one_per_hwsku_hostname, creds_all_duts):
    """
    Every IPv4 address on an interface with a SONiC ifIndex must have a row with the right ifIndex,
    network address and prefix length.

    Stock net-snmp serves the same table with kernel ifIndexes, so the ifIndex check is what proves that
    the rows come from the snmp-subagent (sonic-net/sonic-snmpagent#355).
    """
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    community = creds_all_duts[duthost.hostname]["snmp_rocommunity"]

    expected = _get_expected_rows(duthost)
    if not expected and duthost.is_ipv6_only_mgmt():
        pytest.skip("IPv6-only management and no IPv4 address on any interface with a SONiC ifIndex")
    assert expected, "Found no IPv4 address to verify on any interface with a SONiC ifIndex"

    # The subagent refreshes its data every 5 seconds, so give it time to catch up
    wait_until(60, 5, 0, lambda: not _find_mismatches(expected, _get_snmp_rows(duthost, community)))

    # Walk once more so that a failed walk or an unexpected line is reported as itself
    mismatches = _find_mismatches(expected, _get_snmp_rows(duthost, community))
    assert not mismatches, (
        f"{len(mismatches)} of {len(expected)} expected rows are missing or wrong:\n" + "\n".join(mismatches)
    )
