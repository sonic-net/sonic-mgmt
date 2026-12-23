"""IPv6 ND RA dataplane tests.

Configures ND RA through ``config interface ipv6 nd`` on a routed L3 interface
and checks on-wire ICMPv6 RA fields. CONFIG_DB changes reach zebra via frrcfgd,
so the module enables the FRR management framework if needed. The saved config
is backed up and restored with a config reload at the end of the module.
"""

import ipaddress
import logging
import time

import pytest
import ptf.testutils as testutils
from scapy.layers.inet6 import (
    ICMPv6ND_RA,
    ICMPv6ND_RS,
    ICMPv6NDOptAdvInterval,
    ICMPv6NDOptMTU,
    ICMPv6NDOptPrefixInfo,
    IPv6,
)
from scapy.layers.l2 import Ether
from scapy.packet import NoPayload, Padding

from tests.common.config_reload import config_reload
from tests.common.errors import RunAnsibleModuleFail
from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import (
    backup_config,
    restore_config,
    wait_until,
)

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology("t0", "t1", "m0", "mx", "m1", "t2"),
]

RA_INTERVAL_SEC = 3
CAPTURE_TIMEOUT_SEC = RA_INTERVAL_SEC + 2
# Longer than RA_INTERVAL_SEC so a periodic RA of any lifetime would be seen.
SUPPRESS_CAPTURE_SEC = RA_INTERVAL_SEC + 2
SUPPRESS_DRAIN_SEC = 2
SOLICITED_RA_TIMEOUT_SEC = 2
# The solicitation test needs periodic RAs far apart so only the RS can trigger
# one inside the capture window, and time to drain the RAs sent when enabling.
SOLICITED_RA_INTERVAL_SEC = 30
STARTUP_RA_DRAIN_SEC = 4
# Window right after enabling RAs: long enough for frrcfgd to apply the change
# and for zebra's fast-retransmit burst, but shorter than the periodic interval.
FAST_RETRANS_CAPTURE_SEC = 10
# Time for frrcfgd to program zebra after a CONFIG_DB change.
FRR_APPLY_SEC = 3

# VLAN RAs are flooded to every member, so a few member ports are enough.
VLAN_CAPTURE_PORTS = 2

CONFIG_DB = "/etc/sonic/config_db.json"
CONFIG_DB_ASIC = "/etc/sonic/config_db{}.json"
CONFIG_DB_BACKUP_SUFFIX = "_before_nd_test"

# Manual prefixes that are not used by minigraph addressing.
PREFIX_DEFAULT = ipaddress.IPv6Network("2001:db8:aaaa::/64")
PREFIX_FLAGS = ipaddress.IPv6Network("2001:db8:bbbb::/64")
PREFIX_NOADV = ipaddress.IPv6Network("2001:db8:cccc::/64")

ALL_ROUTERS_MAC = "33:33:00:00:00:02"
ALL_ROUTERS_IP6 = "ff02::2"

# RFC 4191 Default Router Preference in the RA prf field.
PRF_MEDIUM = 0
PRF_HIGH = 1
PRF_LOW = 3

FRR_DEFAULT_VALID_LIFETIME = 2592000
FRR_DEFAULT_PREFERRED_LIFETIME = 604800
FRR_DEFAULT_HOP_LIMIT = 64
# zebra sends this many RAs 1 s apart when RAs get enabled with fast retransmit on.
FRR_NUM_FAST_REXMITS = 4
# Without ra-lifetime, zebra advertises MAX(1, 3 x RA interval) seconds.
FRR_LIFETIME_INTERVAL_FACTOR = 3

# ``config interface ipv6 nd`` subcommand -> ``show ipv6 nd interfaces`` column
# (lowercased by show_and_parse). This is also the reset order: clearing
# ra-lifetime before the interval keeps the lifetime >= interval CLI check happy.
ND_SCALAR_COLUMNS = (
    ("suppress-ra", "suppress ra"),
    ("ra-lifetime", "ra lifetime (s)"),
    ("ra-interval", "ra interval (s)"),
    ("ra-interval-msec", "ra interval (ms)"),
    ("managed-config-flag", "managed flag"),
    ("other-config-flag", "other flag"),
    ("ra-hop-limit", "ra hop limit"),
    ("reachable-time", "reachable time (ms)"),
    ("ra-retrans-interval", "retrans interval (ms)"),
    ("ra-router-preference", "router preference"),
    ("ra-mtu", "mtu"),
    ("ra-adv-interval-option", "adv interval option"),
    ("ra-fast-retrans", "fast retrans"),
)

# ``config interface ipv6 nd prefix add`` option -> ``show ipv6 nd prefix`` column.
ND_PREFIX_VALUE_OPTIONS = {
    "--valid-lifetime": "valid lifetime (s)",
    "--preferred-lifetime": "preferred lifetime (s)",
}
ND_PREFIX_FLAG_OPTIONS = {
    "--no-advertise": "no advertise",
    "--router-address": "router address",
    "--off-link": "off-link",
    "--no-autoconfig": "no autoconfig",
}


def _select_routed_ipv6_interface(duthost, tbinfo):
    """Pick a routed IPv6 Ethernet or PortChannel that is visible on PTF."""
    mg_facts = duthost.get_extended_minigraph_facts(tbinfo)
    ptf_indices = mg_facts["minigraph_ptf_indices"]
    neighbors = mg_facts.get("minigraph_neighbors", {})
    portchannels = mg_facts.get("minigraph_portchannels", {})

    candidates = []

    for pc_intf in mg_facts.get("minigraph_portchannel_interfaces", []):
        if ipaddress.ip_address(pc_intf["addr"]).version != 6:
            continue
        pc_name = pc_intf["attachto"]
        if duthost.is_backend_portchannel(pc_name, mg_facts):
            continue
        members = [m for m in portchannels.get(pc_name, {}).get("members", [])
                   if m in ptf_indices]
        if not members:
            continue
        candidates.append({
            "ifname": pc_name,
            "members": members,
            "addr": pc_intf["addr"],
            "prefixlen": pc_intf["prefixlen"],
        })

    for intf in mg_facts.get("minigraph_interfaces", []):
        if ipaddress.ip_address(intf["addr"]).version != 6:
            continue
        name = intf["attachto"]
        if name not in ptf_indices:
            continue
        if duthost.is_backend_port(name, mg_facts):
            continue
        candidates.append({
            "ifname": name,
            "members": [name],
            "addr": intf["addr"],
            "prefixlen": intf["prefixlen"],
        })

    if not candidates:
        pytest.skip("No routed IPv6 Ethernet/PortChannel with PTF connectivity")

    chosen = candidates[0]
    phy = chosen["members"][0]
    namespace = neighbors.get(phy, {}).get("namespace") or ""
    covering = ipaddress.IPv6Network(
        "{}/{}".format(chosen["addr"], chosen["prefixlen"]), strict=False)

    return {
        "ifname": chosen["ifname"],
        "members": chosen["members"],
        "ptf_indices": [ptf_indices[m] for m in chosen["members"]],
        "namespace": namespace,
        "ipv6_addr": chosen["addr"],
        "ipv6_prefix": covering,
    }


def _iface_mac(asichost, ifname):
    """Read the interface MAC in the namespace already selected for this interface."""
    try:
        stdout = asichost.command(
            "cat /sys/class/net/{}/address".format(ifname))["stdout"]
    except RunAnsibleModuleFail:
        return ""
    return stdout.strip()


def _link_local(asichost, ifname):
    """Return the interface link-local IPv6 address from ``ip -6 addr show``."""
    stdout = asichost.command("ip -6 addr show dev {}".format(ifname))["stdout"]
    link_local = None
    for line in stdout.splitlines():
        if "inet6" not in line or "scope link" not in line:
            continue
        tokens = line.split()
        try:
            link_local = tokens[tokens.index("inet6") + 1].split("/")[0].split("%")[0]
            break
        except (ValueError, IndexError):
            continue
    pytest_assert(link_local, "No IPv6 link-local address on {}".format(ifname))
    return link_local


def _config_nd(asichost, commands, ignore_errors=False):
    """Run ``config interface ipv6 nd <command>`` for each command, in order.

    Without ``ignore_errors`` the chain stops at the first failing command.
    """
    if not commands:
        return None
    base = " ".join(filter(None, [
        "sudo config interface", asichost.cli_ns_option, "ipv6 nd"]))
    separator = "; " if ignore_errors else " && "
    cmd = separator.join("{} {}".format(base, command) for command in commands)
    return asichost.sonichost.shell(cmd, module_ignore_errors=ignore_errors)


def _show_nd(asichost, what, ifname):
    cmd = " ".join(filter(None, [
        "show ipv6 nd", what, ifname, asichost.cli_ns_option]))
    return [row for row in asichost.sonichost.show_and_parse(cmd)
            if row.get("interface") == ifname]


def _show_nd_scalars(asichost, ifname):
    """Return the ``show ipv6 nd interfaces`` row for ifname, or {} if no ND fields are set."""
    rows = _show_nd(asichost, "interfaces", ifname)
    return rows[0] if rows else {}


def _show_nd_prefixes(asichost, ifname):
    """Return ``show ipv6 nd prefix`` rows for ifname, keyed by prefix."""
    return {row["prefix"]: row for row in _show_nd(asichost, "prefix", ifname)}


def _show_value(value):
    """CONFIG_DB (and so ``show ipv6 nd``) stores enable/disable as true/false."""
    return {"enable": "true", "disable": "false"}.get(value, str(value))


def _expected_prefix_columns(options):
    options = [str(option) for option in options]
    expected = {}
    for idx, option in enumerate(options):
        if option in ND_PREFIX_VALUE_OPTIONS:
            expected[ND_PREFIX_VALUE_OPTIONS[option]] = options[idx + 1]
        elif option in ND_PREFIX_FLAG_OPTIONS:
            expected[ND_PREFIX_FLAG_OPTIONS[option]] = "true"
    return expected


def _apply_nd(ctx, scalars=None, prefixes=None):
    """Configure ND with the config CLI, verify it with ``show ipv6 nd``, then
    give frrcfgd time to program zebra.

    ``scalars`` maps a subcommand to its value, e.g. {"ra-mtu": 1500}.
    ``prefixes`` maps a prefix to its ``prefix add`` options, e.g.
    {PREFIX_NOADV: ["--no-advertise"]}. Prefixes are added before the scalars,
    so an ordered ``scalars`` ending in suppress-ra disable enables RAs last.
    """
    ifname = ctx["ifname"]
    scalars = scalars or {}
    prefixes = prefixes or {}

    commands = [" ".join(["prefix add", ifname, str(prefix)] + [str(o) for o in options])
                for prefix, options in prefixes.items()]
    commands += ["{} {} {}".format(subcommand, ifname, value)
                 for subcommand, value in scalars.items()]
    _config_nd(ctx["asichost"], commands)
    _assert_show_nd(ctx, scalars, prefixes)
    time.sleep(FRR_APPLY_SEC)


def _assert_show_nd(ctx, scalars=None, prefixes=None):
    """Check ``show ipv6 nd`` reports the settings given in ``_apply_nd`` form."""
    asichost = ctx["asichost"]
    ifname = ctx["ifname"]
    scalars = scalars or {}
    prefixes = prefixes or {}
    columns = dict(ND_SCALAR_COLUMNS)

    shown = _show_nd_scalars(asichost, ifname)
    for subcommand, value in scalars.items():
        column = columns[subcommand]
        pytest_assert(
            shown.get(column) == _show_value(value),
            "show ipv6 nd interfaces {}: '{}' expected {}, got {}".format(
                ifname, column, _show_value(value), shown))

    shown_prefixes = _show_nd_prefixes(asichost, ifname)
    for prefix, options in prefixes.items():
        row = shown_prefixes.get(str(prefix))
        pytest_assert(row is not None, "show ipv6 nd prefix {}: {} missing, got {}".format(
            ifname, prefix, list(shown_prefixes)))
        for column, value in _expected_prefix_columns(options).items():
            pytest_assert(
                row.get(column) == value,
                "show ipv6 nd prefix {}: {} '{}' expected {}, got {}".format(
                    ifname, prefix, column, value, row))


def _clear_nd(ctx, subcommands):
    """Clear scalar settings (subcommand without a value) and verify with show."""
    asichost = ctx["asichost"]
    ifname = ctx["ifname"]
    columns = dict(ND_SCALAR_COLUMNS)
    _config_nd(asichost, ["{} {}".format(subcommand, ifname) for subcommand in subcommands])
    shown = _show_nd_scalars(asichost, ifname)
    for subcommand in subcommands:
        pytest_assert(
            not shown.get(columns[subcommand]),
            "show ipv6 nd interfaces {}: '{}' not cleared: {}".format(
                ifname, columns[subcommand], shown))
    time.sleep(FRR_APPLY_SEC)


def _del_nd_prefix(ctx, prefix):
    asichost = ctx["asichost"]
    ifname = ctx["ifname"]
    _config_nd(asichost, ["prefix del {} {}".format(ifname, prefix)])
    shown_prefixes = _show_nd_prefixes(asichost, ifname)
    pytest_assert(
        str(prefix) not in shown_prefixes,
        "show ipv6 nd prefix {}: {} still configured".format(ifname, prefix))
    time.sleep(FRR_APPLY_SEC)


def _reset_nd(asichost, ifname):
    """Clear every ND field and prefix that ``show ipv6 nd`` reports for ifname."""
    shown = _show_nd_scalars(asichost, ifname)
    prefixes = list(_show_nd_prefixes(asichost, ifname))
    commands = ["prefix del {} {}".format(ifname, prefix) for prefix in prefixes]
    commands += ["{} {}".format(subcommand, ifname)
                 for subcommand, column in ND_SCALAR_COLUMNS if shown.get(column)]
    if not commands:
        return
    _config_nd(asichost, commands, ignore_errors=True)
    remaining = _show_nd_scalars(asichost, ifname)
    remaining_prefixes = list(_show_nd_prefixes(asichost, ifname))
    pytest_assert(
        not remaining and not remaining_prefixes,
        "ND config on {} not cleared: {} {}".format(ifname, remaining, remaining_prefixes))
    time.sleep(FRR_APPLY_SEC)


def _ra_settings(scalars=None, ra_interval=RA_INTERVAL_SEC):
    """Return the RA interval plus ``scalars``, with suppress-ra disable last so
    the first (fast-retransmit) RAs already carry the full configuration.

    ra-interval is left out when ``scalars`` sets ra-interval-msec, since the
    CLI clears one when the other is set.
    """
    scalars = scalars or {}
    settings = {} if "ra-interval-msec" in scalars else {"ra-interval": ra_interval}
    settings.update(scalars)
    settings["suppress-ra"] = "disable"
    return settings


def _enable_ra(ctx, scalars=None, prefixes=None, ra_interval=RA_INTERVAL_SEC):
    _apply_nd(ctx, _ra_settings(scalars, ra_interval), prefixes)


def _nd_options(ra):
    layer = ra.payload
    while layer and not isinstance(layer, (NoPayload, Padding)):
        yield layer
        layer = layer.payload


def _pio_network(opt):
    prefix = opt.prefix
    if isinstance(prefix, ipaddress.IPv6Network):
        return prefix
    prefix = str(prefix)
    if "/" in prefix:
        return ipaddress.IPv6Network(prefix, strict=False)
    return ipaddress.IPv6Network("{}/{}".format(prefix, opt.prefixlen))


def _parse_ra(pkt):
    ra = pkt[ICMPv6ND_RA]
    prefixes = []
    mtu = None
    advint = None
    for opt in _nd_options(ra):
        if isinstance(opt, ICMPv6NDOptPrefixInfo):
            prefixes.append({
                "prefix": _pio_network(opt),
                "L": int(opt.L),
                "A": int(opt.A),
                "R": int(opt.R),
                "valid": int(opt.validlifetime),
                "preferred": int(opt.preferredlifetime),
            })
        elif isinstance(opt, ICMPv6NDOptMTU):
            mtu = int(opt.mtu)
        elif isinstance(opt, ICMPv6NDOptAdvInterval):
            advint = int(getattr(opt, "advint", 0))
    return {
        "M": int(ra.M),
        "O": int(ra.O),
        "chlim": int(ra.chlim),
        "prf": int(ra.prf),
        "routerlifetime": int(ra.routerlifetime),
        "reachabletime": int(ra.reachabletime),
        "retranstimer": int(ra.retranstimer),
        "prefixes": prefixes,
        "mtu": mtu,
        "advint": advint,
        "src": pkt[IPv6].src,
    }


def _capture_ras(ptfadapter, ptf_ports, dut_mac, timeout, link_local=None,
                 min_count=None, flush=True):
    """Sniff ICMPv6 RAs sourced from the DUT on the given PTF ports.

    ``flush`` drops packets already queued. The solicited-RA test flushes
    before sending the RS and then skips this flush so that response is kept.

    ``port_number`` is what other PTF polls pass so the adapter can map the
    port to its server. The 0.5s budget is shared across the selected ports so
    one sweep still fits in the original poll interval.
    """
    ptf_ports = list(ptf_ports)
    dut_mac = dut_mac.lower()
    captured = []
    if flush:
        ptfadapter.dataplane.flush()
    deadline = time.time() + timeout
    while time.time() < deadline and ptf_ports:
        poll_timeout = min(deadline - time.time(), 0.5) / len(ptf_ports)
        for port in ptf_ports:
            result = testutils.dp_poll(
                ptfadapter, port_number=port, timeout=poll_timeout)
            if not isinstance(result, ptfadapter.dataplane.PollSuccess):
                continue
            try:
                pkt = Ether(result.packet)
            except Exception:
                continue
            if IPv6 not in pkt or ICMPv6ND_RA not in pkt:
                continue
            if pkt[Ether].src.lower() != dut_mac:
                continue
            if link_local and pkt[IPv6].src.split("%")[0] != link_local:
                continue
            captured.append(_parse_ra(pkt))
            if min_count and len(captured) >= min_count:
                logger.info("Captured %d RA(s) from %s", len(captured), dut_mac)
                return captured
    logger.info("Captured %d RA(s) from %s", len(captured), dut_mac)
    return captured


def _wait_for_ras(ptfadapter, ctx, timeout=CAPTURE_TIMEOUT_SEC, min_count=1):
    ras = _capture_ras(
        ptfadapter, ctx["ptf_indices"], ctx["dut_mac"], timeout,
        link_local=ctx["link_local"], min_count=min_count)
    pytest_assert(
        len(ras) >= min_count,
        "Expected at least {} RA(s) from {} on {}, got {}".format(
            min_count, ctx["ifname"], ctx["ptf_indices"], len(ras)))
    return ras


def _find_prefix(ras, prefix):
    prefix = ipaddress.IPv6Network(prefix)
    matches = []
    for ra in ras:
        for entry in ra["prefixes"]:
            if entry["prefix"] == prefix:
                matches.append(entry)
    return matches


def _assert_prefix_absent(ras, prefix):
    matches = _find_prefix(ras, prefix)
    pytest_assert(
        not matches,
        "Prefix {} should not be advertised, found {}".format(prefix, matches))


def _assert_prefix_present(ras, prefix, **fields):
    matches = _find_prefix(ras, prefix)
    pytest_assert(matches, "Prefix {} missing from RA PIOs {}".format(
        prefix, [p for ra in ras for p in ra["prefixes"]]))
    entry = matches[0]
    for key, expected in fields.items():
        pytest_assert(
            entry[key] == expected,
            "Prefix {} field {} expected {}, got {}".format(
                prefix, key, expected, entry[key]))
    return entry


def _enable_frr_mgmt_framework(duthost, asichost):
    """Set frr_mgmt_framework_config and restart bgp, which only reads it at
    container start to choose frrcfgd over bgpcfgd.

    BGP convergence is not checked: frrcfgd renders bgpd from BGP_GLOBALS,
    which minigraph does not generate, so BGP may stay down while the
    framework is enabled. The ND tests do not depend on BGP.
    """
    asichost.sonichost.shell(
        'sudo {} CONFIG_DB HSET "DEVICE_METADATA|localhost" frr_mgmt_framework_config true'.format(
            asichost.sonic_db_cli))
    asichost.reset_service("bgp")
    asichost.restart_service("bgp")
    pytest_assert(wait_until(100, 10, 10, duthost.is_service_fully_started_per_asic_or_host, "bgp"),
                  "BGP not started.")


@pytest.fixture(scope="module")
def nd_ra_ctx(duthosts, enum_rand_one_per_hwsku_frontend_hostname, tbinfo):
    """Module test context. Backs up the saved config and restores it with a
    config reload at the end, which also reverts frr_mgmt_framework_config
    and any ND config the tests cleared or left behind."""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    ctx = _select_routed_ipv6_interface(duthost, tbinfo)
    ctx["duthost"] = duthost
    ctx["asichost"] = duthost.asic_instance_from_namespace(ctx["namespace"])
    ctx["dut_mac"] = _iface_mac(ctx["asichost"], ctx["ifname"])
    ctx["link_local"] = _link_local(ctx["asichost"], ctx["ifname"])
    pytest_assert(ctx["dut_mac"], "Failed to read MAC of {}".format(ctx["ifname"]))
    logger.info(
        "ND RA test interface %s members=%s ptf=%s ns=%s lladdr=%s prefix=%s",
        ctx["ifname"], ctx["members"], ctx["ptf_indices"],
        ctx["namespace"] or "default", ctx["link_local"], ctx["ipv6_prefix"])

    configs = [CONFIG_DB]
    if duthost.is_multi_asic:
        configs += [CONFIG_DB_ASIC.format(asic.asic_index) for asic in duthost.asics]
    for config in configs:
        backup_config(duthost, config, config + CONFIG_DB_BACKUP_SUFFIX)

    ctx["frr_mgmt_preenabled"] = duthost.get_frr_mgmt_framework_config()
    try:
        if not ctx["frr_mgmt_preenabled"]:
            logger.info("Enabling frr_mgmt_framework_config for ND RA tests")
            _enable_frr_mgmt_framework(duthost, ctx["asichost"])
        yield ctx
    finally:
        for config in configs:
            restore_config(duthost, config, config + CONFIG_DB_BACKUP_SUFFIX)
        config_reload(duthost, safe_reload=True, check_intf_up_ports=True, wait_for_bgp=True)


@pytest.fixture(autouse=True)
def restore_nd_defaults(nd_ra_ctx):
    _reset_nd(nd_ra_ctx["asichost"], nd_ra_ctx["ifname"])
    yield
    _reset_nd(nd_ra_ctx["asichost"], nd_ra_ctx["ifname"])


def _select_vlan_interface(duthost, tbinfo):
    """Pick an IPv6 VLAN interface and the PTF indices of a few of its members."""
    mg_facts = duthost.get_extended_minigraph_facts(tbinfo)
    ptf_indices = mg_facts["minigraph_ptf_indices"]
    vlans = mg_facts.get("minigraph_vlans", {})
    selected = None
    for vlan_intf in mg_facts.get("minigraph_vlan_interfaces", []):
        if ipaddress.ip_address(vlan_intf["addr"]).version != 6:
            continue
        name = vlan_intf["attachto"]
        members = [m for m in vlans.get(name, {}).get("members", []) if m in ptf_indices]
        if members:
            selected = (name, [ptf_indices[m] for m in members[:VLAN_CAPTURE_PORTS]])
            break
    if selected is None:
        pytest.skip("No IPv6 VLAN interface with PTF-facing members")
    return selected


@pytest.fixture
def vlan_nd_ctx(nd_ra_ctx, tbinfo):
    """ND test context for a VLAN interface (SVI), with radvd stopped while it runs."""
    duthost = nd_ra_ctx["duthost"]
    if duthost.is_multi_asic or "dualtor" in tbinfo["topo"]["name"]:
        pytest.skip("VLAN ND RA test runs on single-ASIC, non-dual-ToR topologies")
    asichost = nd_ra_ctx["asichost"]
    ifname, ptf_indices = _select_vlan_interface(duthost, tbinfo)
    ctx = {
        "duthost": duthost,
        "asichost": asichost,
        "ifname": ifname,
        "ptf_indices": ptf_indices,
        "dut_mac": _iface_mac(asichost, ifname),
        "link_local": _link_local(asichost, ifname),
    }
    pytest_assert(ctx["dut_mac"], "Failed to read MAC of {}".format(ifname))

    # radvd and zebra must not both send RAs on the same interface.
    radv = asichost.get_docker_name("radv")
    radvd_running = duthost.is_service_running("radvd", radv)
    if radvd_running:
        duthost.command("docker exec {} supervisorctl stop radvd".format(radv))
    try:
        _reset_nd(asichost, ifname)
        yield ctx
    finally:
        try:
            _reset_nd(asichost, ifname)
        finally:
            if radvd_running:
                duthost.command("docker exec {} supervisorctl start radvd".format(radv))


def test_ipv6_nd_ra_suppressed(ptfadapter, nd_ra_ctx):
    """suppress-ra enable must prevent zebra from transmitting RAs."""
    _apply_nd(nd_ra_ctx, {
        "ra-interval": RA_INTERVAL_SEC,
        "suppress-ra": "enable",
    })
    _assert_no_ras(ptfadapter, nd_ra_ctx, "while suppress-ra is enabled")


def test_ipv6_nd_ra_header_fields(ptfadapter, nd_ra_ctx):
    """RA header scalars set via config CLI must appear on the wire."""
    hop_limit = 32
    lifetime = 900
    reachable = 30000
    retrans = 1000
    _enable_ra(nd_ra_ctx, {
        "managed-config-flag": "enable",
        "other-config-flag": "enable",
        "ra-lifetime": lifetime,
        "ra-hop-limit": hop_limit,
        "reachable-time": reachable,
        "ra-retrans-interval": retrans,
        "ra-router-preference": "high",
    })
    ras = _wait_for_ras(ptfadapter, nd_ra_ctx)
    ra = ras[0]
    pytest_assert(ra["M"] == 1, "Managed (M) flag not set: {}".format(ra))
    pytest_assert(ra["O"] == 1, "Other (O) flag not set: {}".format(ra))
    pytest_assert(ra["chlim"] == hop_limit,
                  "Hop limit {} != {}: {}".format(ra["chlim"], hop_limit, ra))
    pytest_assert(ra["routerlifetime"] == lifetime,
                  "Router lifetime {} != {}: {}".format(
                      ra["routerlifetime"], lifetime, ra))
    pytest_assert(ra["reachabletime"] == reachable,
                  "Reachable time {} != {}: {}".format(
                      ra["reachabletime"], reachable, ra))
    pytest_assert(ra["retranstimer"] == retrans,
                  "Retrans timer {} != {}: {}".format(
                      ra["retranstimer"], retrans, ra))
    pytest_assert(ra["prf"] == PRF_HIGH,
                  "Router preference {} != high({}): {}".format(
                      ra["prf"], PRF_HIGH, ra))


def test_ipv6_nd_ra_mtu_and_adv_interval_option(ptfadapter, nd_ra_ctx):
    """MTU and Advertisement Interval options must be present when enabled."""
    mtu = 1500
    _enable_ra(nd_ra_ctx, {
        "ra-mtu": mtu,
        "ra-adv-interval-option": "enable",
    })
    ras = _wait_for_ras(ptfadapter, nd_ra_ctx)
    ra = ras[0]
    pytest_assert(ra["mtu"] == mtu,
                  "MTU option {} != {}: {}".format(ra["mtu"], mtu, ra))
    pytest_assert(
        ra["advint"] == RA_INTERVAL_SEC * 1000,
        "AdvInterval option {} != {} ms: {}".format(
            ra["advint"], RA_INTERVAL_SEC * 1000, ra))


def test_ipv6_nd_ra_lifetime_zero(ptfadapter, nd_ra_ctx):
    """ra-lifetime 0 advertises that this router is not a default router."""
    _enable_ra(nd_ra_ctx, {"ra-lifetime": 0})
    ras = _wait_for_ras(ptfadapter, nd_ra_ctx)
    pytest_assert(
        ras[0]["routerlifetime"] == 0,
        "Router lifetime should be 0: {}".format(ras[0]))


def test_ipv6_nd_ra_solicited(ptfadapter, nd_ra_ctx, ptfhosts):
    """A Router Solicitation must elicit a solicited RA with configured flags."""
    ptf_idx = nd_ra_ctx["ptf_indices"][0]
    device = ptfadapter.dataplane.port_to_device(ptf_idx)
    ptfhost = ptfhosts[device]
    ptf_mac = ptfadapter.dataplane.get_mac(device, ptf_idx)
    if isinstance(ptf_mac, bytes):
        ptf_mac = ptf_mac.decode("utf-8")
    ptf_ll = "fe80::250:56ff:fe00:1"
    iface = "eth{}".format(ptf_idx)
    ptfhost.shell("sysctl -w net.ipv6.conf.{}.disable_ipv6=0".format(iface),
                  module_ignore_errors=True)
    existing = ptfhost.shell(
        "ip -6 -o addr show dev {} scope link".format(iface),
        module_ignore_errors=True)
    added_ll = False
    if ptf_ll not in existing.get("stdout", ""):
        ptfhost.shell("ip -6 addr add {}/64 dev {}".format(ptf_ll, iface),
                      module_ignore_errors=True)
        added_ll = True

    try:
        _enable_ra(nd_ra_ctx, {
            "ra-fast-retrans": "disable",
            "managed-config-flag": "enable",
            "other-config-flag": "disable",
            "ra-router-preference": "low",
        }, ra_interval=SOLICITED_RA_INTERVAL_SEC)
        # Drain the RAs sent when advertisements were enabled. The next periodic
        # RA is SOLICITED_RA_INTERVAL_SEC away, beyond the capture window below.
        _capture_ras(
            ptfadapter, nd_ra_ctx["ptf_indices"], nd_ra_ctx["dut_mac"],
            STARTUP_RA_DRAIN_SEC, link_local=nd_ra_ctx["link_local"])

        rs = (
            Ether(dst=ALL_ROUTERS_MAC, src=ptf_mac) /
            IPv6(dst=ALL_ROUTERS_IP6, src=ptf_ll, hlim=255) /
            ICMPv6ND_RS()
        )
        ptfadapter.dataplane.flush()
        testutils.send(ptfadapter, ptf_idx, rs)
        ras = _capture_ras(
            ptfadapter, nd_ra_ctx["ptf_indices"], nd_ra_ctx["dut_mac"],
            SOLICITED_RA_TIMEOUT_SEC, link_local=nd_ra_ctx["link_local"],
            flush=False)
        pytest_assert(ras, "No solicited RA received after RS")
        pytest_assert(ras[0]["M"] == 1,
                      "Solicited RA missing M flag: {}".format(ras[0]))
        pytest_assert(ras[0]["O"] == 0,
                      "Solicited RA unexpected O flag: {}".format(ras[0]))
        pytest_assert(ras[0]["prf"] == PRF_LOW,
                      "Solicited RA preference {} != low: {}".format(
                          ras[0]["prf"], ras[0]))
    finally:
        if added_ll:
            ptfhost.shell("ip -6 addr del {}/64 dev {}".format(ptf_ll, iface),
                          module_ignore_errors=True)


def test_ipv6_nd_prefix_defaults(ptfadapter, nd_ra_ctx):
    """A keys-only prefix is advertised with FRR PIO defaults (on-link, SLAAC)."""
    _enable_ra(nd_ra_ctx, prefixes={PREFIX_DEFAULT: []})
    ras = _wait_for_ras(ptfadapter, nd_ra_ctx)
    _assert_prefix_present(
        ras, PREFIX_DEFAULT,
        L=1, A=1, R=0,
        valid=FRR_DEFAULT_VALID_LIFETIME,
        preferred=FRR_DEFAULT_PREFERRED_LIFETIME,
    )


def test_ipv6_nd_prefix_lifetimes_and_flags(ptfadapter, nd_ra_ctx):
    """Prefix lifetimes and off-link / no-autoconfig / router-address flags."""
    valid = 3600
    preferred = 1800
    _enable_ra(nd_ra_ctx, prefixes={
        PREFIX_FLAGS: ["--valid-lifetime", valid, "--preferred-lifetime", preferred,
                       "--router-address", "--off-link", "--no-autoconfig"],
    })
    ras = _wait_for_ras(ptfadapter, nd_ra_ctx)
    _assert_prefix_present(
        ras, PREFIX_FLAGS,
        L=0, A=0, R=1,
        valid=valid, preferred=preferred,
    )


def test_ipv6_nd_prefix_no_advertise(ptfadapter, nd_ra_ctx):
    """no-advertise must omit that prefix from the PIO list."""
    _enable_ra(nd_ra_ctx, prefixes={
        PREFIX_DEFAULT: [],
        PREFIX_NOADV: ["--no-advertise"],
    })
    ras = _wait_for_ras(ptfadapter, nd_ra_ctx)
    _assert_prefix_present(ras, PREFIX_DEFAULT, L=1, A=1, R=0)
    _assert_prefix_absent(ras, PREFIX_NOADV)


def test_ipv6_nd_prefix_no_advertise_interface_prefix(ptfadapter, nd_ra_ctx):
    """no-advertise on the interface covering prefix suppresses the auto PIO."""
    auto_prefix = nd_ra_ctx["ipv6_prefix"]
    _enable_ra(nd_ra_ctx, prefixes={
        PREFIX_DEFAULT: [],
        auto_prefix: ["--no-advertise"],
    })
    ras = _wait_for_ras(ptfadapter, nd_ra_ctx)
    _assert_prefix_present(ras, PREFIX_DEFAULT)
    _assert_prefix_absent(ras, auto_prefix)


def test_ipv6_nd_prefix_mixed(ptfadapter, nd_ra_ctx):
    """One RA carries several prefixes with independent attributes."""
    _enable_ra(nd_ra_ctx, prefixes={
        PREFIX_DEFAULT: [],
        PREFIX_FLAGS: ["--valid-lifetime", 7200, "--preferred-lifetime", 3600,
                       "--off-link", "--no-autoconfig"],
        PREFIX_NOADV: ["--no-advertise"],
    })
    ras = _wait_for_ras(ptfadapter, nd_ra_ctx)
    _assert_prefix_present(
        ras, PREFIX_DEFAULT, L=1, A=1, R=0,
        valid=FRR_DEFAULT_VALID_LIFETIME,
        preferred=FRR_DEFAULT_PREFERRED_LIFETIME,
    )
    _assert_prefix_present(
        ras, PREFIX_FLAGS, L=0, A=0, R=0, valid=7200, preferred=3600)
    _assert_prefix_absent(ras, PREFIX_NOADV)


def test_ipv6_nd_prefix_removed(ptfadapter, nd_ra_ctx):
    """Deleting one prefix unconfigures only that PIO; others stay advertised."""
    _enable_ra(nd_ra_ctx, prefixes={PREFIX_DEFAULT: [], PREFIX_FLAGS: []})
    ras = _wait_for_ras(ptfadapter, nd_ra_ctx)
    _assert_prefix_present(ras, PREFIX_DEFAULT)
    _assert_prefix_present(ras, PREFIX_FLAGS)

    _del_nd_prefix(nd_ra_ctx, PREFIX_DEFAULT)
    ras = _wait_for_ras(ptfadapter, nd_ra_ctx)
    _assert_prefix_absent(ras, PREFIX_DEFAULT)
    _assert_prefix_present(ras, PREFIX_FLAGS)


def _assert_no_ras(ptfadapter, ctx, reason):
    # zebra sends one final RA with router lifetime 0 when RAs get suppressed;
    # it goes out during the transition and is flushed before the capture.
    time.sleep(SUPPRESS_DRAIN_SEC)
    ras = _capture_ras(
        ptfadapter, ctx["ptf_indices"], ctx["dut_mac"],
        SUPPRESS_CAPTURE_SEC, link_local=ctx["link_local"])
    pytest_assert(ras == [], "RAs were sent {}: {}".format(reason, ras))


def _count_ras_after_enable(ptfadapter, ctx, commands):
    """Run ND commands that end by unsuppressing RAs and count the RAs sent in
    the FAST_RETRANS_CAPTURE_SEC window that follows."""
    # Flush before configuring, not in the capture: the first RA can go out
    # before the config CLI returns.
    ptfadapter.dataplane.flush()
    _config_nd(ctx["asichost"], commands)
    ras = _capture_ras(
        ptfadapter, ctx["ptf_indices"], ctx["dut_mac"], FAST_RETRANS_CAPTURE_SEC,
        link_local=ctx["link_local"], flush=False)
    return len(ras)


def test_ipv6_nd_ra_fast_retrans(ptfadapter, nd_ra_ctx):
    """With ra-fast-retrans disabled, enabling RAs sends a single RA before the
    periodic interval; clearing it restores the default (enabled), and the
    next enable sends a burst of RAs 1 s apart."""
    ifname = nd_ra_ctx["ifname"]
    count = _count_ras_after_enable(ptfadapter, nd_ra_ctx, [
        "ra-interval {} {}".format(ifname, SOLICITED_RA_INTERVAL_SEC),
        "ra-fast-retrans {} disable".format(ifname),
        "suppress-ra {} disable".format(ifname),
    ])
    _assert_show_nd(nd_ra_ctx, {"ra-fast-retrans": "disable"})
    pytest_assert(1 <= count <= 2,
                  "Expected 1-2 RAs within {}s with fast retransmit disabled, got {}".format(
                      FAST_RETRANS_CAPTURE_SEC, count))

    _apply_nd(nd_ra_ctx, {"suppress-ra": "enable"})
    _clear_nd(nd_ra_ctx, ["ra-fast-retrans"])
    count = _count_ras_after_enable(ptfadapter, nd_ra_ctx, [
        "suppress-ra {} disable".format(ifname),
    ])
    pytest_assert(count >= FRR_NUM_FAST_REXMITS,
                  "Expected at least {} RAs within {}s with fast retransmit enabled, got {}".format(
                      FRR_NUM_FAST_REXMITS, FAST_RETRANS_CAPTURE_SEC, count))


def test_ipv6_nd_ra_lifetime_default_and_cleared(ptfadapter, nd_ra_ctx):
    """Without ra-lifetime the router lifetime is derived from the RA interval;
    a configured value overrides it and clearing it restores the derived value."""
    derived = max(1, FRR_LIFETIME_INTERVAL_FACTOR * RA_INTERVAL_SEC)
    lifetime = 900
    _enable_ra(nd_ra_ctx)
    ra = _wait_for_ras(ptfadapter, nd_ra_ctx)[0]
    pytest_assert(ra["routerlifetime"] == derived,
                  "Default router lifetime {} != {}: {}".format(
                      ra["routerlifetime"], derived, ra))

    _apply_nd(nd_ra_ctx, {"ra-lifetime": lifetime})
    ra = _wait_for_ras(ptfadapter, nd_ra_ctx)[0]
    pytest_assert(ra["routerlifetime"] == lifetime,
                  "Router lifetime {} != {}: {}".format(ra["routerlifetime"], lifetime, ra))

    _clear_nd(nd_ra_ctx, ["ra-lifetime"])
    ra = _wait_for_ras(ptfadapter, nd_ra_ctx)[0]
    pytest_assert(ra["routerlifetime"] == derived,
                  "Router lifetime after clear {} != {}: {}".format(
                      ra["routerlifetime"], derived, ra))


def test_ipv6_nd_ra_suppressed_by_default(ptfadapter, nd_ra_ctx):
    """With nd_suppress_ra unset, the default (suppress) keeps RAs off."""
    _apply_nd(nd_ra_ctx, {"ra-interval": RA_INTERVAL_SEC})
    shown = _show_nd_scalars(nd_ra_ctx["asichost"], nd_ra_ctx["ifname"])
    pytest_assert(not shown.get("suppress ra"),
                  "suppress-ra unexpectedly configured: {}".format(shown))
    _assert_no_ras(ptfadapter, nd_ra_ctx, "with suppress-ra unset")


def test_ipv6_nd_ra_suppress_at_runtime(ptfadapter, nd_ra_ctx):
    """Setting suppress-ra enable while RAs are being sent stops them."""
    _enable_ra(nd_ra_ctx)
    _wait_for_ras(ptfadapter, nd_ra_ctx)
    _apply_nd(nd_ra_ctx, {"suppress-ra": "enable"})
    _assert_no_ras(ptfadapter, nd_ra_ctx, "after suppress-ra enable")


def test_ipv6_nd_ra_settings_cleared(ptfadapter, nd_ra_ctx):
    """Clearing settings restores FRR defaults on the wire, and clearing
    suppress-ra falls back to the default (suppress) and stops RAs."""
    hop_limit = 32
    reachable = 30000
    retrans = 1000
    mtu = 1500
    settings = {
        "managed-config-flag": "enable",
        "other-config-flag": "enable",
        "ra-hop-limit": hop_limit,
        "reachable-time": reachable,
        "ra-retrans-interval": retrans,
        "ra-router-preference": "high",
        "ra-mtu": mtu,
        "ra-adv-interval-option": "enable",
    }
    _enable_ra(nd_ra_ctx, settings)
    ra = _wait_for_ras(ptfadapter, nd_ra_ctx)[0]
    configured = {"M": 1, "O": 1, "chlim": hop_limit, "reachabletime": reachable,
                  "retranstimer": retrans, "prf": PRF_HIGH, "mtu": mtu,
                  "advint": RA_INTERVAL_SEC * 1000}
    for field, expected in configured.items():
        pytest_assert(ra[field] == expected,
                      "Before clear: {} expected {}, got {}".format(field, expected, ra))

    _clear_nd(nd_ra_ctx, list(settings))
    ra = _wait_for_ras(ptfadapter, nd_ra_ctx)[0]
    defaults = {"M": 0, "O": 0, "chlim": FRR_DEFAULT_HOP_LIMIT, "reachabletime": 0,
                "retranstimer": 0, "prf": PRF_MEDIUM, "mtu": None, "advint": None}
    for field, expected in defaults.items():
        pytest_assert(ra[field] == expected,
                      "After clear: {} expected {}, got {}".format(field, expected, ra))

    _clear_nd(nd_ra_ctx, ["suppress-ra"])
    _assert_no_ras(ptfadapter, nd_ra_ctx, "after clearing suppress-ra")


def test_ipv6_nd_ra_interval_msec(ptfadapter, nd_ra_ctx):
    """ra-interval-msec drives the Advertisement Interval option value."""
    interval_msec = 1500
    _enable_ra(nd_ra_ctx, {
        "ra-interval-msec": interval_msec,
        "ra-adv-interval-option": "enable",
    })
    shown = _show_nd_scalars(nd_ra_ctx["asichost"], nd_ra_ctx["ifname"])
    pytest_assert(not shown.get("ra interval (s)"),
                  "ra-interval should be unset with ra-interval-msec: {}".format(shown))
    ras = _wait_for_ras(ptfadapter, nd_ra_ctx)
    pytest_assert(ras[0]["advint"] == interval_msec,
                  "AdvInterval option {} != {} ms: {}".format(
                      ras[0]["advint"], interval_msec, ras[0]))


def test_ipv6_nd_ra_router_preference_medium(ptfadapter, nd_ra_ctx):
    """Changing router preference from high to medium is reflected in the RA."""
    _enable_ra(nd_ra_ctx, {"ra-router-preference": "high"})
    ra = _wait_for_ras(ptfadapter, nd_ra_ctx)[0]
    pytest_assert(ra["prf"] == PRF_HIGH, "Router preference not high: {}".format(ra))

    _apply_nd(nd_ra_ctx, {"ra-router-preference": "medium"})
    ra = _wait_for_ras(ptfadapter, nd_ra_ctx)[0]
    pytest_assert(ra["prf"] == PRF_MEDIUM, "Router preference not medium: {}".format(ra))


def test_ipv6_nd_ra_values_updated(ptfadapter, nd_ra_ctx):
    """Changing configured values in place updates the next RA."""
    _enable_ra(nd_ra_ctx, {
        "managed-config-flag": "enable",
        "ra-hop-limit": 32,
        "ra-lifetime": 900,
    })
    ra = _wait_for_ras(ptfadapter, nd_ra_ctx)[0]
    pytest_assert((ra["M"], ra["chlim"], ra["routerlifetime"]) == (1, 32, 900),
                  "Initial RA values wrong: {}".format(ra))

    _apply_nd(nd_ra_ctx, {
        "managed-config-flag": "disable",
        "ra-hop-limit": 100,
        "ra-lifetime": 1500,
    })
    ra = _wait_for_ras(ptfadapter, nd_ra_ctx)[0]
    pytest_assert((ra["M"], ra["chlim"], ra["routerlifetime"]) == (0, 100, 1500),
                  "Updated RA values wrong: {}".format(ra))


def test_ipv6_nd_prefix_updated(ptfadapter, nd_ra_ctx):
    """Changing lifetimes and flags of an advertised prefix updates its PIO."""
    _enable_ra(nd_ra_ctx, prefixes={
        PREFIX_FLAGS: ["--valid-lifetime", 3600, "--preferred-lifetime", 1800],
    })
    ras = _wait_for_ras(ptfadapter, nd_ra_ctx)
    _assert_prefix_present(ras, PREFIX_FLAGS, L=1, A=1, R=0, valid=3600, preferred=1800)

    _apply_nd(nd_ra_ctx, prefixes={
        PREFIX_FLAGS: ["--valid-lifetime", 7200, "--preferred-lifetime", 3600,
                       "--router-address", "--off-link"],
    })
    ras = _wait_for_ras(ptfadapter, nd_ra_ctx)
    _assert_prefix_present(ras, PREFIX_FLAGS, L=0, A=1, R=1, valid=7200, preferred=3600)


def test_ipv6_nd_prefix_no_advertise_toggle(ptfadapter, nd_ra_ctx):
    """A prefix can be switched to no-advertise and back in place."""
    _enable_ra(nd_ra_ctx, prefixes={PREFIX_FLAGS: []})
    _assert_prefix_present(_wait_for_ras(ptfadapter, nd_ra_ctx), PREFIX_FLAGS)

    _apply_nd(nd_ra_ctx, prefixes={PREFIX_FLAGS: ["--no-advertise"]})
    _assert_prefix_absent(_wait_for_ras(ptfadapter, nd_ra_ctx), PREFIX_FLAGS)

    # prefix add without options drops no-advertise and keeps a keys-only row.
    _apply_nd(nd_ra_ctx, prefixes={PREFIX_FLAGS: []})
    row = _show_nd_prefixes(nd_ra_ctx["asichost"], nd_ra_ctx["ifname"])[str(PREFIX_FLAGS)]
    pytest_assert(not row.get("no advertise"), "no-advertise still set: {}".format(row))
    _assert_prefix_present(
        _wait_for_ras(ptfadapter, nd_ra_ctx), PREFIX_FLAGS, L=1, A=1, R=0,
        valid=FRR_DEFAULT_VALID_LIFETIME, preferred=FRR_DEFAULT_PREFERRED_LIFETIME)


def test_ipv6_nd_vlan_interface(ptfadapter, vlan_nd_ctx):
    """RA settings and prefixes on a VLAN interface (SVI) reach its member ports."""
    hop_limit = 32
    _enable_ra(vlan_nd_ctx, {
        "managed-config-flag": "enable",
        "ra-hop-limit": hop_limit,
        "ra-router-preference": "high",
    }, prefixes={
        PREFIX_DEFAULT: [],
        PREFIX_NOADV: ["--no-advertise"],
    })
    ras = _wait_for_ras(ptfadapter, vlan_nd_ctx)
    ra = ras[0]
    pytest_assert(ra["M"] == 1, "Managed (M) flag not set: {}".format(ra))
    pytest_assert(ra["chlim"] == hop_limit,
                  "Hop limit {} != {}: {}".format(ra["chlim"], hop_limit, ra))
    pytest_assert(ra["prf"] == PRF_HIGH,
                  "Router preference {} != high({}): {}".format(ra["prf"], PRF_HIGH, ra))
    _assert_prefix_present(ras, PREFIX_DEFAULT, L=1, A=1, R=0)
    _assert_prefix_absent(ras, PREFIX_NOADV)

    _apply_nd(vlan_nd_ctx, {"suppress-ra": "enable"})
    _assert_no_ras(ptfadapter, vlan_nd_ctx, "on the VLAN after suppress-ra enable")


def test_ipv6_nd_config_persists_after_reload(ptfadapter, nd_ra_ctx):
    """Saved ND settings survive config reload and still shape the RAs."""
    hop_limit = 48
    lifetime = 1200
    mtu = 1500
    valid = 3600
    preferred = 1800
    scalars = _ra_settings({
        "managed-config-flag": "enable",
        "ra-hop-limit": hop_limit,
        "ra-lifetime": lifetime,
        "ra-router-preference": "high",
        "ra-mtu": mtu,
    })
    prefixes = {
        PREFIX_DEFAULT: [],
        PREFIX_FLAGS: ["--valid-lifetime", valid, "--preferred-lifetime", preferred,
                       "--router-address", "--off-link", "--no-autoconfig"],
        PREFIX_NOADV: ["--no-advertise"],
    }

    def _check_ras():
        ras = _wait_for_ras(ptfadapter, nd_ra_ctx)
        ra = ras[0]
        pytest_assert(ra["M"] == 1, "Managed (M) flag not set: {}".format(ra))
        pytest_assert(ra["chlim"] == hop_limit,
                      "Hop limit {} != {}: {}".format(ra["chlim"], hop_limit, ra))
        pytest_assert(ra["routerlifetime"] == lifetime,
                      "Router lifetime {} != {}: {}".format(
                          ra["routerlifetime"], lifetime, ra))
        pytest_assert(ra["prf"] == PRF_HIGH,
                      "Router preference {} != high({}): {}".format(
                          ra["prf"], PRF_HIGH, ra))
        pytest_assert(ra["mtu"] == mtu,
                      "MTU option {} != {}: {}".format(ra["mtu"], mtu, ra))
        _assert_prefix_present(
            ras, PREFIX_DEFAULT, L=1, A=1, R=0,
            valid=FRR_DEFAULT_VALID_LIFETIME,
            preferred=FRR_DEFAULT_PREFERRED_LIFETIME,
        )
        _assert_prefix_present(
            ras, PREFIX_FLAGS, L=0, A=0, R=1, valid=valid, preferred=preferred)
        _assert_prefix_absent(ras, PREFIX_NOADV)

    _apply_nd(nd_ra_ctx, scalars, prefixes)
    _check_ras()

    duthost = nd_ra_ctx["duthost"]
    duthost.shell("sudo config save -y")
    # BGP is expected up only if the framework was already enabled (see _enable_frr_mgmt_framework).
    config_reload(duthost, safe_reload=True, check_intf_up_ports=True,
                  wait_for_bgp=nd_ra_ctx["frr_mgmt_preenabled"])

    _assert_show_nd(nd_ra_ctx, scalars, prefixes)
    time.sleep(FRR_APPLY_SEC)
    _check_ras()
