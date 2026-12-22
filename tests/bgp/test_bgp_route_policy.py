"""Verify BGP route policy loaded via CONFIG_DB into frrcfgd, with four upstream EOS VMs as BGP peers."""
import ast
import json
import logging
import os
import re
import shlex
from contextlib import contextmanager
from ipaddress import ip_address, ip_interface
import pytest
from natsort import natsorted
from tests.common.config_reload import config_reload
from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.bgp_routing import route_present_on_host
from tests.common.utilities import backup_config, get_upstream_neigh_type, restore_config, wait_until

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology("t0", "t1", "m0"),
    pytest.mark.disable_loganalyzer,
]

# Files on the DUT, and the policy this test loads.
CONFIG_DB = "/etc/sonic/config_db.json"
CONFIG_DB_BACKUP = CONFIG_DB + ".rpl_test"
CONFIG_FRAGMENT_PATH = "/tmp/rpl_config.json"
ROUTE_POLICY_FILE = os.path.join(os.path.dirname(__file__), "bgp_route_policy_config.json")

# Timeouts in seconds. The settle poll waits for two FRR config reads, one interval apart, to match.
RENDER_TIMEOUT_SEC = 300
RELOAD_TIMEOUT_SEC = 420
SETTLE_TIMEOUT_SEC = 60
SETTLE_INTERVAL_SEC = 3

# Test sessions run on a second IPv6 subnet of each upstream link; the existing session is left alone.
IBGP_PEER_1, IBGP_PEER_2, EBGP_PEER_1, EBGP_PEER_2 = "fc00:99::2", "fc00:98::2", "fc00:97::2", "fc00:96::2"

# Prefixes the VMs advertise and the policy checks.
DEFAULT_PREFIX = "::/0"
AGGREGATE_PREFIX, AGGREGATE_SUMMARY = "fc00:1::/64", "fc00:1::/48"
TIMED_PREFIX, COMMUNITY_PREFIX = "fc02:7000::/64", "fc02:8000::/64"
METRIC_PREFIX, PREPEND_PREFIX, SHARED_PREFIX = "fc02:2000::/64", "fc02:beef::/64", "fc03:dead::/64"
STATIC_PREFIX, EXTENDED_COMMUNITY_PREFIX = "fc04:feed::/64", "fc07:7777::/64"
LOOPBACK_PREFIX, LINK_PREFIX = "fc00:b10c::32/128", str(ip_interface(IBGP_PEER_1 + "/64").network)
EXTRA_PREFIXES = tuple("fc05:{}::/64".format(index) for index in range(1, 6))
ADVERTISED_PREFIXES = (
    ("DEFAULT", DEFAULT_PREFIX), ("AGGREGATE", AGGREGATE_PREFIX), ("TIMED", TIMED_PREFIX),
    ("COMMUNITY", COMMUNITY_PREFIX), ("METRIC", METRIC_PREFIX), ("PREPEND", PREPEND_PREFIX))

# Each VM keeps its existing session. Filter these prefixes there so the DUT learns them on the test session only.
FILTERED_ON_EXISTING_SESSION = tuple(prefix for _, prefix in ADVERTISED_PREFIXES) + EXTRA_PREFIXES + (
    AGGREGATE_SUMMARY, SHARED_PREFIX, STATIC_PREFIX, LOOPBACK_PREFIX, LINK_PREFIX, EXTENDED_COMMUNITY_PREFIX)

# CONFIG_DB keys and FRR output patterns.
IBGP_PEER_GROUP_KEY = "BGP_PEER_GROUP_AF|default|IBGP-V6|ipv6_unicast"
NEIGHBOR_IPV6_KEY = "BGP_NEIGHBOR_AF|default|{}|ipv6_unicast"
BGP_GLOBALS_KEY = "BGP_GLOBALS|default"
BGP_IPV6_GLOBALS_KEY = "BGP_GLOBALS_AF|default|ipv6_unicast"
LOCAL_PREFERENCE_PATTERN = r'"localPreference": {}\b'


def config_db_command(duthost, action, key, *fields, **values):
    """Read or update one CONFIG_DB key through sonic-db-cli."""
    quoted = shlex.quote(str(key))
    if action in ("hgetall", "keys"):
        command = "CONFIG_DB {} {}".format(action.upper(), quoted)
    elif action == "hset":
        parts = " ".join("{name} {value}".format(name=shlex.quote(str(name)), value=shlex.quote(str(value)))
                         for name, value in values.items())
        command = "CONFIG_DB -- HSET {key} {parts}".format(key=quoted, parts=parts)
    elif action == "hdel":
        command = "CONFIG_DB -- HDEL {key} {fields}".format(
            key=quoted, fields=" ".join(shlex.quote(str(field)) for field in fields))
    elif action == "del":
        command = "CONFIG_DB -- DEL {}".format(quoted)
    else:
        pytest.fail("unexpected CONFIG_DB action {}".format(action))
    out = (duthost.shell("sonic-db-cli {}".format(command), module_ignore_errors=True).get("stdout") or "").strip()
    if action == "hgetall":
        if not out:
            return {}
        if out.startswith("{") and out.endswith("}"):
            try:
                parsed = ast.literal_eval(out)
                if isinstance(parsed, dict):
                    return {str(name): str(value) for name, value in parsed.items()}
            except (ValueError, SyntaxError):
                pass  # hgetall output is not a dict literal; parse it as alternating lines below
        lines = out.split("\n")
        return {lines[index]: lines[index + 1] for index in range(0, len(lines), 2) if index + 1 < len(lines)}
    if action == "keys":
        if not out:
            return []
        if out.startswith("[") and out.endswith("]"):
            try:
                parsed = ast.literal_eval(out)
                if isinstance(parsed, list):
                    return [str(item) for item in parsed]
            except (ValueError, SyntaxError):
                pass  # keys output is not a list literal; split it into lines below
        return out.split("\n")
    return out


def wait_for(condition, message, timeout=40):
    """Fail the test unless the condition becomes true within the timeout."""
    pytest_assert(wait_until(timeout, 3, 2, condition), message)


def read_frr(duthost, command):
    """Read FRR state. The command has to be a show command, because vtysh never configures anything here."""
    pytest_assert(command.startswith("show "), "vtysh is only used to read FRR state: {}".format(command))
    result = duthost.shell("vtysh -c {}".format(shlex.quote(command)), module_ignore_errors=True)
    # After a bgp restart vtysh cannot connect yet. A normal exception is retried by wait_until.
    if result["rc"] != 0 and "failed to connect" in result.get("stderr", ""):
        raise RuntimeError("vtysh failed for '{}': {}".format(command, result["stderr"]))
    pytest_assert(result["rc"] == 0, "vtysh failed for '{}': {}".format(command, result["stderr"]))
    return result["stdout"]


def write_config_entry(duthost, key, fields):
    """Write fields into one CONFIG_DB entry, given as TABLE|entry, with sonic-cfggen --write-to-db."""
    table, _, entry = key.partition("|")
    duthost.copy(content=json.dumps({table: {entry: fields}}, indent=2), dest=CONFIG_FRAGMENT_PATH)
    try:
        duthost.asic_instance().write_to_config_db(CONFIG_FRAGMENT_PATH)
    finally:
        duthost.shell("rm -f {}".format(shlex.quote(CONFIG_FRAGMENT_PATH)), module_ignore_errors=True)


def refresh_routes(duthost, *bgp_peers):
    """Make each VM re-send its routes and ask the DUT to re-send its own, so the DUT policy is evaluated again."""
    if bgp_peers:
        # The first read waits one interval, so a render that starts after the write is part of the comparison.
        reads = []

        def settled():
            reads.append(read_frr(duthost, "show running-config"))
            return len(reads) > 1 and reads[-1] == reads[-2]

        pytest_assert(wait_until(SETTLE_TIMEOUT_SEC, SETTLE_INTERVAL_SEC, SETTLE_INTERVAL_SEC, settled),
                      "FRR running config kept changing after a CONFIG_DB write")
    for peer in bgp_peers:
        base = "clear ip bgp {}".format(peer["dut_addr"])
        # "soft in" re-runs the DUT's inbound policy on the VM's routes; "soft" re-sends the DUT's routes outbound.
        peer["host"].eos_command(commands=[base + " soft in", base + " soft"])


@contextmanager
def change_config_field(duthost, key, fields=None, unset=(), refresh=()):
    """Change fields of one CONFIG_DB entry for the block, then put the original values back."""
    saved = config_db_command(duthost, "hgetall", key)
    touched = set(fields or {}) | set(unset)
    # List fields are stored as 'name@', so both spellings are removed.
    drop = list(touched) + [name + "@" for name in touched]
    try:
        # The edit is inside the try, so a failure while writing or refreshing still restores the saved fields.
        config_db_command(duthost, "hdel", key, *drop)
        if fields:
            write_config_entry(duthost, key, fields)
        refresh_routes(duthost, *refresh)
        yield
    finally:
        config_db_command(duthost, "hdel", key, *drop)
        restore = {name: value for name, value in saved.items() if name.rstrip("@") in touched}
        if restore:
            config_db_command(duthost, "hset", key, **restore)
        refresh_routes(duthost, *refresh)


@contextmanager
def change_route_map(duthost, name, seq, refresh=()):
    """Yield replace(action, **fields) for one ROUTE_MAP sequence; the original sequence is restored on exit."""
    key = "ROUTE_MAP|{}|{}".format(name, seq)
    saved = config_db_command(duthost, "hgetall", key)

    def replace(action, **fields):
        # replace() writes the whole sequence. A field the caller omits is removed until the block exits.
        config_db_command(duthost, "del", key)
        write_config_entry(duthost, key, dict(fields, route_operation=action))
        refresh_routes(duthost, *refresh)

    try:
        yield replace
    finally:
        config_db_command(duthost, "del", key)
        if saved:
            config_db_command(duthost, "hset", key, **saved)
        refresh_routes(duthost, *refresh)


def routes_from_neighbor(duthost, neighbor, out=False):
    """Return the prefixes the DUT accepted from (or, with out, advertises to) one neighbor."""
    kind = "advertised-routes" if out else "routes"
    text = read_frr(duthost, "show bgp ipv6 unicast neighbors {} {} json".format(neighbor, kind))
    try:
        return json.loads(text).get("advertisedRoutes" if out else "routes", {})
    except ValueError:
        return {}


def paths_for_prefix(duthost, prefix, peer=None):
    """Return the FRR paths of a prefix, optionally only those learned from one neighbor."""
    found = duthost.get_route(prefix).get("paths", [])
    return [path for path in found if peer is None or path.get("peer", {}).get("peerId", "").lower() == peer]


def path_contains(duthost, prefix, *items, **kwargs):
    """Return True when a path of the prefix (from kwargs peer, with kwargs metric) contains every item."""
    metric = kwargs.get("metric")
    return any(all(item in json.dumps(path) for item in items) and metric in (None, path.get("metric"))
               for path in paths_for_prefix(duthost, prefix, kwargs.get("peer")))


def eos_has_route(peer, prefix, *patterns):
    """Return True when the VM peer holds the prefix and every regex matches its route JSON."""
    text = json.dumps(peer["host"].get_route(prefix))
    return '"bgpRoutePaths": [{' in text and all(re.search(pattern, text) for pattern in patterns)


def running_config_lines(duthost):
    """Return the FRR running-config lines, sorted so route-map order does not matter."""
    skip = ("Building configuration", "Current configuration", "Last configuration change")
    lines = (line.strip() for line in read_frr(duthost, "show running-config").replace("\r", "").splitlines())
    return sorted(line for line in lines if line and line != "!" and not line.startswith(skip))


def comparable_config_line(line):
    """Normalize an FRR line so word order and 'seq N' do not matter when comparing."""
    words = line.split()
    if "seq" in words:
        index = words.index("seq")
        del words[index:index + 2]
    return " ".join(sorted(words))


def required_config_lines(data):
    """Return {(route-map header, line): text} that FRR must show for every field loaded from the policy JSON."""
    wanted = {}

    def need(*lines, **kwargs):
        header = kwargs.get("header", "")
        for line in lines:
            key = (comparable_config_line(header), comparable_config_line(line))
            wanted[key] = "{} {}".format(header, line).strip()

    def covered(table, entry, handled):
        extra = sorted(set(entry) - set(handled))
        pytest_assert(not extra, "{} fields {} have no FRR check".format(table, extra))

    def af_lines(name, entry, activate=True):
        lines = ["neighbor {} activate".format(name)] if activate and entry.get("admin_status") == "true" else []
        lines += ["neighbor {} next-hop-self".format(name)] if entry.get("nhself") == "true" else []
        lines += ["neighbor {} route-map {} in".format(name, rmap) for rmap in entry.get("route_map_in", [])]
        lines += ["neighbor {} route-map {} out".format(name, rmap) for rmap in entry.get("route_map_out", [])]
        if "max_prefix_limit" in entry:
            extra = " restart " + entry["max_prefix_restart_interval"] if "max_prefix_restart_interval" in entry\
                else " warning-only" if entry.get("max_prefix_warning_only") == "true" else ""
            lines.append("neighbor {} maximum-prefix {}{}".format(name, entry["max_prefix_limit"], extra))
        if entry.get("allow_as_in") == "true":
            lines.append("neighbor {} allowas-in {}".format(name, entry["allow_as_count"]))
        return lines

    # send_community is the FRR default, so it has no running-config line; test_send_community covers it.
    af_fields = ("admin_status", "send_community", "nhself", "route_map_in", "route_map_out", "max_prefix_limit",
                 "max_prefix_restart_interval", "max_prefix_warning_only", "allow_as_in", "allow_as_count")
    modes = {key: entry["mode"] for key, entry in data["PREFIX_SET"].items()}
    ip_word = {"IPv4": "ip", "IPv6": "ipv6"}
    grouped = {key.split("|")[1] for key, entry in data["BGP_NEIGHBOR"].items() if "peer_group_name" in entry}

    for entry in data["BGP_GLOBALS"].values():
        need("router bgp " + entry["local_asn"], "bgp router-id " + entry["router_id"],
             "bgp listen limit " + entry["max_dynamic_neighbors"])
        if entry["always_compare_med"] == "true":
            need("bgp always-compare-med")
        covered("BGP_GLOBALS", entry, ("local_asn", "router_id", "always_compare_med", "max_dynamic_neighbors"))
    for entry in data["BGP_GLOBALS_AF"].values():
        need("maximum-paths " + entry["max_ebgp_paths"], "maximum-paths ibgp " + entry["max_ibgp_paths"])
        covered("BGP_GLOBALS_AF", entry, ("max_ebgp_paths", "max_ibgp_paths"))
    for key, entry in data["BGP_PEER_GROUP"].items():
        name = key.split("|")[1]
        need("neighbor {} peer-group".format(name), "neighbor {} remote-as {}".format(name, entry["peer_type"]))
        if "keepalive" in entry:
            need("neighbor {} timers {} {}".format(name, entry["keepalive"], entry["holdtime"]))
        covered("BGP_PEER_GROUP", entry, ("peer_type", "keepalive", "holdtime"))
    for key, entry in data["BGP_GLOBALS_LISTEN_PREFIX"].items():
        need("bgp listen range {} peer-group {}".format(key.split("|")[1], entry["peer_group"]))
        covered("BGP_GLOBALS_LISTEN_PREFIX", entry, ("peer_group",))
    for key, entry in data["BGP_NEIGHBOR"].items():
        ip = key.split("|")[1]
        if "peer_group_name" in entry:
            need("neighbor {} peer-group {}".format(ip, entry["peer_group_name"]))
        if "asn" in entry:
            need("neighbor {} remote-as {}".format(ip, entry["asn"]))
        if entry.get("bfd") == "true":
            need("neighbor {} bfd".format(ip))
        covered("BGP_NEIGHBOR", entry, ("peer_group_name", "asn", "bfd"))
    for key, entry in data["BGP_PEER_GROUP_AF"].items():
        need(*af_lines(key.split("|")[1], entry))
        covered("BGP_PEER_GROUP_AF", entry, af_fields)
    for key, entry in data["BGP_NEIGHBOR_AF"].items():
        ip = key.split("|")[1]
        need(*af_lines(ip, entry, activate=ip not in grouped))
        covered("BGP_NEIGHBOR_AF", entry, af_fields)
    for key, entry in data["BGP_GLOBALS_AF_AGGREGATE_ADDR"].items():
        need("aggregate-address {} route-map {}".format(key.split("|")[2], entry["policy"][0]))
        covered("BGP_GLOBALS_AF_AGGREGATE_ADDR", entry, ("policy",))
    for key, entry in data["ROUTE_REDISTRIBUTE"].items():
        need(*["redistribute {} route-map {}".format(key.split("|")[1], rmap) for rmap in entry["route_map"]])
        covered("ROUTE_REDISTRIBUTE", entry, ("route_map",))
    for key, entry in data["PREFIX"].items():
        name, seq, prefix, mask = key.split("|")
        pytest_assert(mask == "exact" and entry["action"] == "permit", "only exact permit prefixes are checked")
        need("{} prefix-list {} seq {} permit {}".format(ip_word[modes[name]], name, seq, prefix))
    for table, word, prefix in (("COMMUNITY_SET", "community", ""), ("EXTENDED_COMMUNITY_SET", "extcommunity", "rt ")):
        for name, entry in data[table].items():
            pytest_assert(entry["match_action"] == "ANY", "only match-any community sets are checked")
            covered(table, entry, ("set_type", "match_action", "community_member"))
            need(*["bgp {}-list {} {} permit {}".format(
                word, entry["set_type"].lower(), name, member.replace("route-target:", prefix))
                for member in entry["community_member"]])

    metric_sign = {"METRIC_SET_VALUE": "", "METRIC_ADD_VALUE": "+"}
    for key, entry in data["ROUTE_MAP"].items():
        name, seq = key.split("|")
        header = "route-map {} {} {}".format(name, entry["route_operation"], seq)
        need("", header=header)
        if "match_prefix_set" in entry:
            need("match {} address prefix-list {}".format(
                ip_word[modes[entry["match_prefix_set"]]], entry["match_prefix_set"]), header=header)
        if "match_community" in entry:
            need("match community " + entry["match_community"], header=header)
        if "match_ext_community" in entry:
            need("match extcommunity " + entry["match_ext_community"], header=header)
        if "set_asn_list" in entry:
            need("set as-path prepend " + " ".join(entry["set_asn_list"].split(",")), header=header)
        if "set_metric" in entry:
            need("set metric {}{}".format(metric_sign[entry["set_metric_action"]], entry["set_metric"]), header=header)
        if "set_community_inline" in entry:
            need("set community " + " ".join(entry["set_community_inline"]), header=header)
        if "set_ext_community_inline" in entry:
            need("set extcommunity rt " + " ".join(item.split(":", 1)[1] for item in entry["set_ext_community_inline"]),
                 header=header)
        if "set_local_pref" in entry:
            need("set local-preference " + entry["set_local_pref"], header=header)
        covered("ROUTE_MAP", entry, ("route_operation", "match_prefix_set", "match_community", "match_ext_community",
                                     "set_asn_list", "set_metric_action", "set_metric", "set_community_inline",
                                     "set_ext_community_inline", "set_local_pref"))
    return wanted


def apply_eos_commands(host, lines, ignore_errors=False):
    """Push EOS config lines in one session; a rejected line fails the test unless ignore_errors is set."""
    result = host.eos_command(commands=["configure"] + list(lines) + ["end"], module_ignore_errors=ignore_errors)
    text = "\n".join(result.get("stdout") or [])
    if not ignore_errors and re.search(r"^%", text, re.M):
        pytest.fail("EOS rejected {}: {}".format(lines, text[:500]))


@pytest.fixture(scope="module")
def minigraph_facts(duthost, tbinfo):
    """Return the DUT minigraph facts."""
    return duthost.get_extended_minigraph_facts(tbinfo)


@pytest.fixture(scope="module")
def dut_as_number(minigraph_facts):
    """Return the DUT BGP ASN."""
    return str(minigraph_facts["minigraph_bgp_asn"])


@pytest.fixture(scope="module")
def router_id(minigraph_facts):
    """Return the DUT IPv4 loopback, used as the BGP router-id."""
    return next(row["addr"] for row in minigraph_facts["minigraph_lo_interfaces"] if ":" not in row["addr"])


@pytest.fixture(scope="module")
def upstream_neighbors(nbrhosts, tbinfo, minigraph_facts):
    """Return four upstream EOS VMs with their link data, ordered by router-id."""
    role = get_upstream_neigh_type(tbinfo)
    if role is None:
        pytest.skip("no upstream neighbor role is defined for topology {}".format(tbinfo["topo"]["type"]))
    sessions = {row["name"]: row for row in minigraph_facts["minigraph_bgp"] if ":" in row["addr"]}
    names = natsorted(
        name for name, item in nbrhosts.items()
        if name.upper().endswith(role) and name in sessions and hasattr(item.get("host"), "eos_command"))
    if len(names) < 4:
        pytest.skip("need four {} EOS VMs with IPv6 links, found {}".format(role, names))
    links = minigraph_facts["minigraph_interfaces"] + minigraph_facts["minigraph_portchannel_interfaces"]
    vms = []
    for name in names[:4]:
        conf, session = nbrhosts[name]["conf"], sessions[name]
        lag, existing_network = next(
            (intf, ip_interface(row["ipv6"]).network) for intf, row in conf["interfaces"].items()
            if "ipv6" in row and ip_interface(row["ipv6"]).ip == ip_address(session["addr"]))
        vms.append({
            "vm": name, "host": nbrhosts[name]["host"], "existing_dut_address": str(ip_address(session["peer_addr"])),
            "existing_peer_address": str(ip_address(session["addr"])), "existing_network": existing_network,
            "dut_interface": next(link["attachto"] for link in links
                                  if ip_address(link["addr"]) == ip_address(session["peer_addr"])),
            "eos_interface": lag, "asn": str(conf["bgp"]["asn"]),
            "eos_router_id": ip_interface(conf["interfaces"]["Loopback0"]["ipv4"]).ip,
        })
    return sorted(vms, key=lambda vm: vm["eos_router_id"])


@pytest.fixture(scope="module")
def bgp_peers(upstream_neighbors, dut_as_number):
    """Assign the four VMs their test roles. ebgp2 has the lower router-id, so it wins when MED is not compared."""
    third_neighbor = upstream_neighbors[3]
    pytest_assert(third_neighbor["asn"] != dut_as_number, "{} has the DUT ASN".format(third_neighbor["vm"]))
    chosen = {ip_interface(addr + "/64").network for addr in (IBGP_PEER_1, IBGP_PEER_2, EBGP_PEER_1, EBGP_PEER_2)}
    overlap = sorted(str(net) for net in chosen
                     if any(net.overlaps(vm["existing_network"]) for vm in upstream_neighbors))
    pytest_assert(not overlap, "test subnets overlap the topology links: {}".format(overlap))
    taken = {dut_as_number} | {vm["asn"] for vm in upstream_neighbors}
    external_as_number = next(str(asn) for asn in range(64803, 64900) if str(asn) not in taken)

    def entry(seq, tag, *statements):
        return seq, ["match ipv6 address prefix-list RPL-P-" + tag] + list(statements)

    def community(value):
        return "set community {}:{}".format(dut_as_number, value)

    prepend, permit_rest = "set as-path prepend " + dut_as_number, ["description permit remaining prefixes"]
    tag_maps = [
        entry("10", "DEFAULT", "set metric 111", community(555)),
        entry("20", "AGGREGATE", "set metric 111", community(555)),
        entry("30", "TIMED", community(200)),
        entry("40", "COMMUNITY", community(100), "set extcommunity rt {}:1".format(dut_as_number)),
        entry("50", "METRIC", "set metric 100"),
        entry("60", "PREPEND", prepend),
    ]
    prepend_and_metric = (("PREPEND", PREPEND_PREFIX), ("METRIC", METRIC_PREFIX))
    prepend_and_metric_maps = [
        entry("10", "PREPEND", prepend), entry("20", "METRIC", "set metric 100"), ("30", permit_rest)]
    prepend_maps = [entry("10", "PREPEND", prepend), ("20", permit_rest)]
    all_prefixes = tuple(prefix for _, prefix in ADVERTISED_PREFIXES)

    # name, vm, address, local-as, advertised prefixes, out route-map, prefix-lists, out route-map sequences
    roles = (
        ("ibgp1", upstream_neighbors[0], IBGP_PEER_1, dut_as_number, all_prefixes, "RPL-TAG-OUT",
         ADVERTISED_PREFIXES, tag_maps),
        ("ibgp2", upstream_neighbors[1], IBGP_PEER_2, dut_as_number, all_prefixes, "RPL-TAG-OUT",
         prepend_and_metric, prepend_and_metric_maps),
        ("ebgp1", upstream_neighbors[3], EBGP_PEER_1, None, (SHARED_PREFIX,), "", (), []),
        ("ebgp2", upstream_neighbors[2], EBGP_PEER_2, external_as_number, (SHARED_PREFIX, PREPEND_PREFIX),
         "RPL-OUT", prepend_and_metric[:1], prepend_maps),
    )
    return {
        name: dict(vm, name=name, ip=ip, dut_addr=str(ip_address(ip) - 1), local_as=local_as,
                   prefixes=prefixes,
                   outbound_map=outbound_map, prefix_lists=prefix_lists, route_maps=route_maps)
        for name, vm, ip, local_as, prefixes, outbound_map, prefix_lists, route_maps in roles
    }


@pytest.fixture(scope="module")
def restore_config_db(duthost):
    """Back up config_db.json and, on teardown, load it back so the DUT ends as it started."""
    if duthost.is_multi_asic:
        pytest.skip("the VM peers support single-ASIC DUTs only")
    backup_config(duthost, CONFIG_DB, CONFIG_DB_BACKUP)
    yield
    errors = []
    duthost.shell("rm -f {}".format(shlex.quote(CONFIG_FRAGMENT_PATH)), module_ignore_errors=True)
    try:
        restore_config(duthost, CONFIG_DB, CONFIG_DB_BACKUP)
        config_reload(duthost, config_source="config_db", wait=RELOAD_TIMEOUT_SEC, safe_reload=True,
                      check_intf_up_ports=True, wait_for_bgp=True, yang_validate=True)
    except Exception as err:
        logger.exception("restoring config_db.json failed")
        errors.append(str(err))
    pytest_assert(not errors, "teardown failed: {}".format(errors))


@pytest.fixture(scope="module")
def enable_frr_mgmt_framework(duthost, restore_config_db, upstream_neighbors, dut_as_number, router_id):
    """Set frr_mgmt_framework_config only when it is not already true, and give frrcfgd the existing neighbors."""
    enabled = duthost.get_frr_mgmt_framework_config()
    if not enabled:
        config_db_command(duthost, "hset", BGP_GLOBALS_KEY,
                          local_asn=dut_as_number, router_id=router_id, ebgp_requires_policy="false")
        config_db_command(duthost, "hset", "DEVICE_METADATA|localhost", frr_mgmt_framework_config="true")
    # frrcfgd addresses a neighbor as vrf|ip. Rewrite a key that has no vrf, then restart bgp so it applies.
    # The module teardown reloads the original config_db and turns the flag back off when this test turned it on.
    moved = False
    for key in (name.strip() for name in config_db_command(duthost, "keys", "BGP_NEIGHBOR|*")):
        if key.count("|") != 1:
            continue
        ip = key.split("|", 1)[1]
        row = config_db_command(duthost, "hgetall", key)
        config_db_command(duthost, "del", key)
        config_db_command(duthost, "hset", "BGP_NEIGHBOR|default|" + ip, **row)
        config_db_command(duthost, "hset", "BGP_NEIGHBOR_AF|default|{}|{}".format(
            ip, "ipv6_unicast" if ":" in ip else "ipv4_unicast"), admin_status="true")
        moved = True
    if not enabled or moved:
        duthost.shell("sudo systemctl restart bgp")
    wait_for(lambda: "router bgp" in read_frr(duthost, "show running-config"),
             "frrcfgd did not render the BGP config", RENDER_TIMEOUT_SEC)
    for vm in upstream_neighbors:
        wait_for(lambda ip=vm["existing_peer_address"]: duthost.get_bgp_neighbor_info(ip)["bgpState"] == "Established",
                 "{} did not re-establish after frrcfgd was enabled".format(vm["vm"]), 180)


@pytest.fixture(scope="module")
def rendered_config(duthost, enable_frr_mgmt_framework, bgp_peers, dut_as_number, router_id):
    """Add the test addresses, load the policy JSON into CONFIG_DB, wait until FRR shows all of it, and return it."""
    for peer in bgp_peers.values():
        duthost.shell("sudo config interface ip add {} {}".format(
            shlex.quote(peer["dut_interface"]), shlex.quote(peer["dut_addr"] + "/64")))
    wait_for(lambda: all(peer["dut_addr"] in duthost.shell("ip -6 addr")["stdout"] for peer in bgp_peers.values()),
             "the test IPv6 addresses were not added", 60)
    subs = {
        "ASN": dut_as_number, "RID": router_id,
        "IBGP1": IBGP_PEER_1, "IBGP2": IBGP_PEER_2, "EBGP1": EBGP_PEER_1, "EBGP2": EBGP_PEER_2,
        "EBGP1_ASN": bgp_peers["ebgp1"]["asn"], "EBGP2_ASN": bgp_peers["ebgp2"]["local_as"],
        "PFX_AGG": AGGREGATE_PREFIX, "PFX_AGG_SUM": AGGREGATE_SUMMARY, "PFX_LOOP": LOOPBACK_PREFIX,
    }
    with open(ROUTE_POLICY_FILE) as handle:
        payload = handle.read()
    for name, value in subs.items():
        payload = payload.replace("{{" + name + "}}", value)
    data = json.loads(payload)
    wanted = required_config_lines(data)

    # frrcfgd drops a listen range whose peer-group is not in FRR yet, so the range is loaded last.

    listen = {"BGP_GLOBALS_LISTEN_PREFIX": data.pop("BGP_GLOBALS_LISTEN_PREFIX")}
    for part in (data, listen):
        duthost.copy(content=json.dumps(part, indent=2), dest=CONFIG_FRAGMENT_PATH)
        try:
            duthost.asic_instance().write_to_config_db(CONFIG_FRAGMENT_PATH)
        finally:
            duthost.shell("rm -f {}".format(shlex.quote(CONFIG_FRAGMENT_PATH)), module_ignore_errors=True)
        wait_for(lambda: "neighbor DYNAMIC_PEERS peer-group" in read_frr(duthost, "show running-config"),
                 "frrcfgd did not create the DYNAMIC_PEERS peer-group", RENDER_TIMEOUT_SEC)

    def missing():
        shown, header = set(), ""
        for raw in read_frr(duthost, "show running-config").replace("\r", "").splitlines():
            line = raw.strip()
            if not line or line == "!":
                continue
            if raw[0] != " ":
                header = raw if raw.startswith("route-map ") else ""
                shown.add((comparable_config_line(raw), ""))
            elif header:
                shown.add((comparable_config_line(header), comparable_config_line(line)))
            shown.add(("", comparable_config_line(line)))
        return sorted(text for pair, text in wanted.items() if pair not in shown)

    pytest_assert(wait_until(RENDER_TIMEOUT_SEC, 5, 5, lambda: not missing()),
                  "frrcfgd did not render: {}".format(missing()))
    duthost.shell("sudo config save -y")
    return running_config_lines(duthost)


@pytest.fixture(scope="module", autouse=True)
def eos_sessions(duthost, rendered_config, bgp_peers, dut_as_number):
    """Bring up the four VM sessions, and remove the VM config on teardown."""
    try:
        for peer in bgp_peers.values():
            dut_address = peer["dut_addr"]
            lines = ["ipv6 prefix-list RPL-HIDE-TEST"]
            hidden = FILTERED_ON_EXISTING_SESSION
            lines += ["seq {} permit {}".format((index + 1) * 5, prefix) for index, prefix in enumerate(hidden)]
            lines += ["exit", "route-map RPL-HIDE-OUT deny 10", "match ipv6 address prefix-list RPL-HIDE-TEST", "exit",
                      "route-map RPL-HIDE-OUT permit 20", "exit",
                      "interface {}".format(peer["eos_interface"]), "ipv6 address {}/64".format(peer["ip"]), "exit"]
            lines += ["ipv6 route {} Null0".format(prefix) for prefix in peer["prefixes"]]
            for tag, prefix in peer["prefix_lists"]:
                lines += ["ipv6 prefix-list RPL-P-" + tag, "seq 5 permit {}".format(prefix), "exit"]
            for seq, statements in peer["route_maps"]:
                lines += ["route-map {} permit {}".format(peer["outbound_map"], seq)] + statements + ["exit"]
            lines += ["router bgp {}".format(peer["asn"]),
                      "neighbor {} remote-as {}".format(dut_address, dut_as_number)]
            if peer["local_as"]:
                lines.append("neighbor {} local-as {} no-prepend replace-as".format(dut_address, peer["local_as"]))
            lines += ["neighbor {} send-community standard extended".format(dut_address), "address-family ipv6",
                      "neighbor {} activate".format(dut_address),
                      "neighbor {} route-map RPL-HIDE-OUT out".format(peer["existing_dut_address"])]
            if peer["outbound_map"]:
                lines.append("neighbor {} route-map {} out".format(dut_address, peer["outbound_map"]))
            lines += ["network {}".format(prefix) for prefix in peer["prefixes"]] + ["exit", "exit"]
            apply_eos_commands(peer["host"], lines)
        for peer in bgp_peers.values():
            wait_for(lambda ip=peer["ip"]: duthost.get_bgp_neighbor_info(ip)["bgpState"] == "Established",
                     "{} ({}) did not establish".format(peer["name"], peer["vm"]), 180)
        refresh_routes(duthost, *bgp_peers.values())
        wait_for(lambda: {path["peer"]["peerId"].lower()
                          for path in paths_for_prefix(duthost, SHARED_PREFIX)} == {EBGP_PEER_1, EBGP_PEER_2},
                 "{} is not learned from exactly the two eBGP test peers".format(SHARED_PREFIX), 90)
        yield
    finally:
        errors = []
        for peer in bgp_peers.values():
            prefixes = list(peer["prefixes"]) + list(EXTRA_PREFIXES)
            lines = ["interface {}".format(peer["eos_interface"]), "no ipv6 address {}/64".format(peer["ip"]), "exit",
                     "router bgp {}".format(peer["asn"]), "address-family ipv6"]
            lines += ["no network {}".format(prefix) for prefix in prefixes]
            lines += ["no neighbor {} route-map RPL-HIDE-OUT out".format(peer["existing_dut_address"]),
                      "exit", "no neighbor {}".format(peer["dut_addr"]), "exit"]
            lines += ["no route-map " + name for name in ("RPL-TAG-OUT", "RPL-OUT", "RPL-MED-OUT", "RPL-HIDE-OUT")]
            lines += ["no ipv6 prefix-list RPL-P-" + tag for tag, _ in ADVERTISED_PREFIXES]
            lines += ["no ipv6 prefix-list RPL-HIDE-TEST"]
            lines += ["no ipv6 route {} Null0".format(prefix) for prefix in prefixes]
            try:
                apply_eos_commands(peer["host"], lines)
            except Exception as err:
                logger.exception("removing the config on %s failed", peer["vm"])
                errors.append("{}: {}".format(peer["vm"], err))
        pytest_assert(not errors, "could not remove the VM config: {}".format(errors))


@pytest.fixture
def loopback_address(duthost, router_id):
    """Add the test /128 on the DUT loopback so connected redistribution has a prefix to match."""
    keys = [key.strip() for key in config_db_command(duthost, "keys", "LOOPBACK_INTERFACE|*")]
    name = next(key.split("|")[1] for key in keys
                if key.count("|") == 2 and key.split("|")[2].split("/")[0] == router_id)
    add = "sudo config interface ip add {} {}".format(shlex.quote(name), shlex.quote(LOOPBACK_PREFIX))
    remove = "sudo config interface ip remove {} {}".format(shlex.quote(name), shlex.quote(LOOPBACK_PREFIX))
    duthost.shell(add)
    try:
        yield
    finally:
        result = duthost.shell(remove, module_ignore_errors=True)
        pytest_assert(result["rc"] == 0, "could not remove the loopback address: {}".format(result["stderr"]))


@pytest.fixture
def ebgp_metrics(duthost, bgp_peers):
    """Give ebgp1 MED 50 and ebgp2 MED 100 on the shared prefix, so the DUT has to choose between them."""
    ebgp1, ebgp2 = bgp_peers["ebgp1"], bgp_peers["ebgp2"]
    try:
        apply_eos_commands(ebgp1["host"], [
            "route-map RPL-MED-OUT permit 10", "set metric 50", "exit",
            "router bgp {}".format(ebgp1["asn"]), "address-family ipv6",
            "neighbor {} route-map RPL-MED-OUT out".format(ebgp1["dut_addr"]), "exit", "exit",
        ])
        apply_eos_commands(ebgp2["host"], ["route-map RPL-OUT permit 20", "set metric 100", "exit"])
        refresh_routes(duthost, ebgp1, ebgp2)
        yield
    finally:
        apply_eos_commands(ebgp1["host"], [
            "router bgp {}".format(ebgp1["asn"]), "address-family ipv6",
            "no neighbor {} route-map RPL-MED-OUT out".format(ebgp1["dut_addr"]), "exit", "exit",
            "no route-map RPL-MED-OUT",
        ], ignore_errors=True)
        apply_eos_commands(ebgp2["host"], ["route-map RPL-OUT permit 20", "no set metric", "exit"], ignore_errors=True)
        refresh_routes(duthost, ebgp1, ebgp2)


def test_send_community(duthost, bgp_peers, dut_as_number):
    """IBGP-V6 send-community both delivers the outbound community, and send-community none withdraws it."""
    ibgp1, community = bgp_peers["ibgp1"], '"{}:777"'.format(dut_as_number)

    wait_for(lambda: eos_has_route(ibgp1, SHARED_PREFIX, community),
             "send-community both did not deliver the community")
    with change_config_field(duthost, IBGP_PEER_GROUP_KEY, {"send_community": "none"}, refresh=(ibgp1,)):
        wait_for(lambda: not eos_has_route(ibgp1, SHARED_PREFIX, community),
                 "the community was still delivered after send-community none")
    wait_for(lambda: eos_has_route(ibgp1, SHARED_PREFIX, community),
             "send-community both did not restore the community")


def test_local_preference_and_next_hop(duthost, bgp_peers, dut_as_number):
    """IBGP-OUT sets local-preference 250, and next-hop-self rewrites the nexthop."""
    ibgp1, community = bgp_peers["ibgp1"], '"{}:777"'.format(dut_as_number)

    def next_hop():
        route = routes_from_neighbor(duthost, IBGP_PEER_1, out=True).get(SHARED_PREFIX, {})
        return (route.get("nextHopGlobal") or route.get("nextHop") or "").lower()

    def local_pref(value):
        return lambda: eos_has_route(ibgp1, SHARED_PREFIX, LOCAL_PREFERENCE_PATTERN.format(value))

    dut_hops = ("::", ibgp1["dut_addr"].lower())
    wait_for(local_pref(250), "IBGP-OUT did not set local-preference 250")
    wait_for(lambda: next_hop() in dut_hops, "next-hop-self did not advertise the DUT nexthop")
    pytest_assert("Invoked" in read_frr(duthost, "show route-map IBGP-OUT"), "IBGP-OUT not invoked")
    with change_config_field(duthost, IBGP_PEER_GROUP_KEY, {"nhself": "false"}, refresh=(ibgp1,)):
        wait_for(lambda: next_hop() in (EBGP_PEER_1, EBGP_PEER_2), "removing next-hop-self left the DUT as the nexthop")
    wait_for(local_pref(250), "next-hop-self did not restore local-preference")
    wait_for(lambda: next_hop() in dut_hops, "next-hop-self did not return the DUT nexthop")
    with change_config_field(duthost, IBGP_PEER_GROUP_KEY, unset=["route_map_out"], refresh=(ibgp1,)):
        wait_for(lambda: local_pref(100)() and not eos_has_route(ibgp1, SHARED_PREFIX, community),
                 "unbinding IBGP-OUT left local-preference 250 or the community")
    wait_for(local_pref(250), "rebinding IBGP-OUT did not restore local-preference")


def test_inbound_route_map(duthost, bgp_peers, dut_as_number):
    """BR-IN-V6 matches ::/0 and applies additive MED, absolute MED, and communities."""
    ibgp1, ibgp2 = bgp_peers["ibgp1"], bgp_peers["ibgp2"]
    prepend, own, tagged = " ".join([dut_as_number] * 4), dut_as_number + ":555", dut_as_number + ":100"
    permit = {"match_prefix_set": "DEFAULT-ONLY-V6", "set_asn_list": ",".join([dut_as_number] * 4),
              "set_metric_action": "METRIC_ADD_VALUE", "set_metric": "4000",
              "set_community_inline": [tagged, "no-export", "additive"]}

    def default(peer, *items, **kwargs):
        return path_contains(duthost, DEFAULT_PREFIX, *items, peer=peer, **kwargs)

    with change_config_field(duthost, IBGP_PEER_GROUP_KEY, {"route_map_in": ["BR-IN-V6"]}, refresh=(ibgp1, ibgp2)), \
            change_route_map(duthost, "BR-IN-V6", "10", refresh=(ibgp1,)) as replace:
        wait_for(lambda: default(IBGP_PEER_1, prepend, own, tagged, "no-export", metric=4111)
                 and default(IBGP_PEER_2, metric=4000) and not default(IBGP_PEER_2, own),
                 "BR-IN did not stamp both iBGP paths")
        wait_for(lambda: len(routes_from_neighbor(duthost, IBGP_PEER_1)) == 1,
                 "the prefix-list accepted more than ::/0", 30)

        # Each row: route-map fields, the expected state of the ibgp1 path, failure message.
        rewrites = (
            (dict(permit, set_metric_action="METRIC_SET_VALUE"), lambda: default(IBGP_PEER_1, metric=4000),
             "absolute MED left 4111 in place"),
            (permit, lambda: default(IBGP_PEER_1, metric=4111), "additive MED did not return 4111"),
            (dict(permit, set_community_inline=[tagged, "no-export"]),
             lambda: default(IBGP_PEER_1, tagged) and not default(IBGP_PEER_1, own), "replacement community kept 555"),
            (permit, lambda: default(IBGP_PEER_1, own), "additive community did not keep 555"),
        )
        for fields, check, message in rewrites:
            replace("permit", **fields)
            wait_for(check, message)

        replace("deny", match_prefix_set="DEFAULT-ONLY-V6")
        wait_for(lambda: not routes_from_neighbor(duthost, IBGP_PEER_1), "the deny map still accepted a prefix", 30)


def test_inbound_drain_policy(duthost, bgp_peers, dut_as_number):
    """Drain inbound maps filter and restamp routes, and allowas-in accepts the local ASN."""
    ibgp1, ibgp2 = bgp_peers["ibgp1"], bgp_peers["ibgp2"]
    # DRAIN-BR-IN-V6: sequences 10-30 restamp ibgp1, and deny 40 drops the unmatched prefixes.
    with change_config_field(duthost, NEIGHBOR_IPV6_KEY.format(IBGP_PEER_1), {"route_map_in": ["DRAIN-BR-IN-V6"]},
                             refresh=(ibgp1,)):
        sequences = (
            (DEFAULT_PREFIX, 6111, (" ".join([dut_as_number] * 4),),
             "drain seq 10 did not add 6000 and keep the prepend"),
            (AGGREGATE_PREFIX, 2111, (dut_as_number + ":555", "no-export"),
             "drain seq 20 lost community 555 or no-export"),
            (TIMED_PREFIX, None, (dut_as_number + ":200", "no-export"), "drain seq 30 lost community 200"),
        )
        for prefix, metric, items, message in sequences:
            wait_for(lambda: path_contains(duthost, prefix, *items, peer=IBGP_PEER_1, metric=metric), message)
        wait_for(lambda: {DEFAULT_PREFIX, AGGREGATE_PREFIX, TIMED_PREFIX} <= set(
                     routes_from_neighbor(duthost, IBGP_PEER_1))
                 and COMMUNITY_PREFIX not in routes_from_neighbor(duthost, IBGP_PEER_1),
                 "the trailing deny kept an unmatched prefix", 30)
        with change_route_map(duthost, "DRAIN-BR-IN-V6", "40", refresh=(ibgp1,)) as replace:
            replace("permit")
            wait_for(lambda: COMMUNITY_PREFIX in routes_from_neighbor(duthost, IBGP_PEER_1),
                     "permit on the last sequence did not admit the remaining prefix", 30)

    # DRAIN-BGP-IN-V6: add 2000 on ibgp2, then deny every route from that peer.
    with change_config_field(duthost, NEIGHBOR_IPV6_KEY.format(IBGP_PEER_2), {"route_map_in": ["DRAIN-BGP-IN-V6"]},
                             refresh=(ibgp2,)):
        wait_for(lambda: path_contains(duthost, PREPEND_PREFIX, peer=IBGP_PEER_2, metric=2000),
                 "DRAIN-BGP-IN did not add 2000")
        with change_route_map(duthost, "DRAIN-BGP-IN-V6", "10", refresh=(ibgp2,)) as replace:
            replace("deny")
            wait_for(lambda: not routes_from_neighbor(duthost, IBGP_PEER_2),
                     "DRAIN-BGP-IN deny still accepted routes", 30)

    # DRAIN-BGP-OUT-V6 replaces IBGP-OUT outbound. The deny is read from the DUT advertisement, because
    # the VM also learns the prefix over its existing session.
    with change_config_field(duthost, IBGP_PEER_GROUP_KEY, {"route_map_out": ["DRAIN-BGP-OUT-V6"]}, refresh=(ibgp1,)):
        wait_for(lambda: eos_has_route(ibgp1, SHARED_PREFIX, r'"med": 2000\b'), "DRAIN-BGP-OUT did not add 2000")
        pytest_assert(not eos_has_route(ibgp1, SHARED_PREFIX, LOCAL_PREFERENCE_PATTERN.format(250)),
                      "DRAIN-BGP-OUT kept the IBGP-OUT local-pref")
        with change_route_map(duthost, "DRAIN-BGP-OUT-V6", "10", refresh=(ibgp1,)) as replace:
            replace("deny")
            wait_for(lambda: SHARED_PREFIX not in routes_from_neighbor(duthost, IBGP_PEER_1, out=True),
                     "DRAIN-BGP-OUT deny still advertised the route", 30)

    # ibgp2 prepends the DUT ASN on the beef path, so it is accepted only while allowas-in is set.
    wait_for(lambda: PREPEND_PREFIX in routes_from_neighbor(duthost, IBGP_PEER_2),
             "allowas-in did not accept the path with the local ASN")
    with change_config_field(duthost, IBGP_PEER_GROUP_KEY, {"allow_as_in": "false"}, refresh=(ibgp2,)):
        wait_for(lambda: PREPEND_PREFIX not in routes_from_neighbor(duthost, IBGP_PEER_2),
                 "the path with the local ASN stayed after allowas-in was removed")
    wait_for(lambda: PREPEND_PREFIX in routes_from_neighbor(duthost, IBGP_PEER_2),
             "restoring allowas-in did not accept the path again")


def test_outbound_drain_policy(duthost, bgp_peers, dut_as_number, loopback_address):
    """DRAIN-BR-OUT advertises only the community-matched connected prefix."""
    ibgp2 = bgp_peers["ibgp2"]
    wait_for(lambda: path_contains(duthost, LOOPBACK_PREFIX, dut_as_number + ":100"),
             "CONNECTED-TO-BGP did not tag the loopback")
    with change_config_field(duthost, NEIGHBOR_IPV6_KEY.format(IBGP_PEER_2), {"route_map_out": ["DRAIN-BR-OUT-V6"]},
                             refresh=(ibgp2,)):
        wait_for(lambda: routes_from_neighbor(
                     duthost, IBGP_PEER_2, out=True).get(LOOPBACK_PREFIX, {}).get("metric") == 2000,
                 "DRAIN-BR-OUT did not advertise {} at metric 2000".format(LOOPBACK_PREFIX))
        pytest_assert(SHARED_PREFIX not in routes_from_neighbor(duthost, IBGP_PEER_2, out=True),
                      "DRAIN-BR-OUT trailing deny advertised a non-CS route")
    wait_for(lambda: {LOOPBACK_PREFIX, SHARED_PREFIX} <= set(routes_from_neighbor(duthost, IBGP_PEER_2, out=True)),
             "removing DRAIN-BR-OUT did not restore the CS and non-CS routes")


def test_static_redistribution(duthost, bgp_peers, dut_as_number):
    """STATIC-TO-BGP redistributes a matching static route and withdraws it on deny."""
    community, ibgp1 = dut_as_number + ":999", bgp_peers["ibgp1"]
    match = {"match_prefix_set": "STATIC-TEST"}
    static_key, prefix_key = "STATIC_ROUTE|" + STATIC_PREFIX, "PREFIX|STATIC-TEST|5|{}|exact".format(STATIC_PREFIX)
    rib = "show ipv6 route {}".format(STATIC_PREFIX)
    write_config_entry(duthost, "PREFIX_SET|STATIC-TEST", {"mode": "IPv6"})
    write_config_entry(duthost, prefix_key, {"action": "permit"})
    try:
        with change_route_map(duthost, "STATIC-TO-BGP", "10") as replace:
            replace("permit", set_community_inline=[community], **match)
            write_config_entry(duthost, static_key, {"blackhole": "true"})
            wait_for(lambda: path_contains(duthost, STATIC_PREFIX, community),
                     "static redistribution did not stamp 999")
            wait_for(lambda: route_present_on_host(ibgp1["host"], STATIC_PREFIX),
                     "peer did not install the redistributed static")
            pytest_assert("blackhole" in read_frr(duthost, rib).lower(), "static route is missing from the RIB")
            replace("deny", **match)
            wait_for(lambda: not paths_for_prefix(duthost, STATIC_PREFIX),
                     "the deny map did not withdraw the static from BGP")
            pytest_assert("blackhole" in read_frr(duthost, rib).lower(),
                          "the deny map removed the static from the RIB")
            wait_for(lambda: not route_present_on_host(ibgp1["host"], STATIC_PREFIX),
                     "peer still has the denied static")
    finally:
        for gone in (static_key, prefix_key, "PREFIX_SET|STATIC-TEST"):
            config_db_command(duthost, "del", gone)


def test_aggregate_attribute_map(duthost, bgp_peers, dut_as_number):
    """An aggregate attribute-map stamps the summary, and a deny map suppresses it."""
    community = dut_as_number + ":888"
    stamp = {"set_community_inline": [community], "set_metric_action": "METRIC_SET_VALUE", "set_metric": "50"}
    aggregate = "BGP_GLOBALS_AF_AGGREGATE_ADDR|default|ipv6_unicast|" + AGGREGATE_SUMMARY
    saved_aggregate = config_db_command(duthost, "hgetall", aggregate)

    def set_aggregate(policy_map):
        config_db_command(duthost, "del", aggregate)
        write_config_entry(duthost, aggregate, {"policy": [policy_map]})

    with change_route_map(duthost, "AGG-ATTR", "10") as replace:
        try:
            replace("permit", **stamp)
            set_aggregate("AGG-ATTR")
            wait_for(lambda: path_contains(duthost, AGGREGATE_SUMMARY, community, metric=50),
                     "aggregate {} was not stamped".format(AGGREGATE_SUMMARY), 50)
            pytest_assert(paths_for_prefix(duthost, AGGREGATE_PREFIX), "the component left the table")
            refresh_routes(duthost, bgp_peers["ebgp2"])
            wait_for(lambda: eos_has_route(bgp_peers["ebgp2"], AGGREGATE_SUMMARY, '"{}"'.format(community)),
                     "ebgp2 did not receive the stamped aggregate")

            replace("deny")
            config_db_command(duthost, "del", aggregate)
            wait_for(lambda: not paths_for_prefix(duthost, AGGREGATE_SUMMARY),
                     "aggregate {} was not withdrawn before the deny reinstall".format(AGGREGATE_SUMMARY))
            set_aggregate("AGG-ATTR")
            pytest_assert(not wait_until(25, 3, 2, lambda: bool(paths_for_prefix(duthost, AGGREGATE_SUMMARY)))
                          and paths_for_prefix(duthost, AGGREGATE_PREFIX),
                          "deny attribute-map still originated " + AGGREGATE_SUMMARY)

            replace("permit", **stamp)
            set_aggregate("AGG-ATTR")
            wait_for(lambda: path_contains(duthost, AGGREGATE_SUMMARY, community, metric=50),
                     "permit did not restore {}".format(AGGREGATE_SUMMARY))
        finally:
            config_db_command(duthost, "del", aggregate)
            if saved_aggregate:
                config_db_command(duthost, "hset", aggregate, **saved_aggregate)


def test_connected_prefix_list(duthost, bgp_peers, dut_as_number, loopback_address):
    """CS-PFX-V6 selects which connected prefix CONNECTED-TO-BGP advertises."""
    community, prefix_key = dut_as_number + ":100", "PREFIX|CS-PFX-V6|5|{}|exact"

    def swap_prefix(old, new):
        config_db_command(duthost, "del", prefix_key.format(old))
        write_config_entry(duthost, prefix_key.format(new), {"action": "permit"})

    with change_route_map(duthost, "CONNECTED-TO-BGP", "20") as replace:
        try:
            wait_for(lambda: path_contains(duthost, LOOPBACK_PREFIX, community),
                     "the prefix-list did not tag the loopback")
            swap_prefix(LOOPBACK_PREFIX, LINK_PREFIX)
            wait_for(lambda: not paths_for_prefix(duthost, LOOPBACK_PREFIX),
                     "the loopback was advertised after the prefix-list change")
            wait_for(lambda: path_contains(duthost, LINK_PREFIX, community),
                     "the link prefix was not tagged after the change")
            wait_for(lambda: eos_has_route(bgp_peers["ebgp2"], LINK_PREFIX, '"{}"'.format(community)),
                     "ebgp2 did not see the swapped prefix")
            replace("deny", match_prefix_set="CS-PFX-V6")
            wait_for(lambda: not paths_for_prefix(duthost, LINK_PREFIX),
                     "the deny map still advertised the connected prefix")
        finally:
            swap_prefix(LINK_PREFIX, LOOPBACK_PREFIX)


def test_extended_community(duthost, bgp_peers, dut_as_number):
    """EXT-SET stamps a route-target, and EXT-MATCH accepts only that route."""
    ibgp1, ebgp2 = bgp_peers["ibgp1"], bgp_peers["ebgp2"]
    route_target = r"(RT|Route-Target-AS):{}:1(?!\d)".format(dut_as_number)
    static_key = "STATIC_ROUTE|" + EXTENDED_COMMUNITY_PREFIX
    write_config_entry(duthost, static_key, {"blackhole": "true"})
    try:
        with change_config_field(duthost, NEIGHBOR_IPV6_KEY.format(EBGP_PEER_2), {"route_map_out": ["EXT-SET-V6"]},
                                 refresh=(ebgp2,)):
            wait_for(lambda: eos_has_route(ebgp2, EXTENDED_COMMUNITY_PREFIX, route_target),
                     "ebgp2 did not see the route-target")
        wait_for(lambda: not eos_has_route(ebgp2, EXTENDED_COMMUNITY_PREFIX, route_target),
                 "the route-target stayed after EXT-SET was unbound")
        with change_config_field(duthost, NEIGHBOR_IPV6_KEY.format(IBGP_PEER_1), {"route_map_in": ["EXT-MATCH-V6"]},
                                 refresh=(ibgp1,)):
            wait_for(lambda: COMMUNITY_PREFIX in routes_from_neighbor(duthost, IBGP_PEER_1)
                     and not {METRIC_PREFIX, TIMED_PREFIX} & set(routes_from_neighbor(duthost, IBGP_PEER_1)),
                     "the extended-community match did not keep only the RT route")
    finally:
        config_db_command(duthost, "del", static_key)


def test_always_compare_med(duthost, bgp_peers, ebgp_metrics):
    """always-compare-med picks the lower MED across ASNs; otherwise the lower router-id wins."""
    ebgp1, ebgp2 = bgp_peers["ebgp1"], bgp_peers["ebgp2"]

    def best():
        return [path["peer"]["peerId"].lower() for path in paths_for_prefix(duthost, SHARED_PREFIX)
                if path.get("bestpath", {}).get("overall")
                and path["peer"]["peerId"].lower() in (EBGP_PEER_1, EBGP_PEER_2)]

    wait_for(lambda: best() == [EBGP_PEER_1] and path_contains(duthost, SHARED_PREFIX, metric=50),
             "always-compare-med did not select ebgp1's lower MED")
    with change_config_field(duthost, BGP_GLOBALS_KEY,
                             {"always_compare_med": "false", "external_compare_router_id": "true"},
                             refresh=(ebgp1, ebgp2)):
        wait_for(lambda: best() == [EBGP_PEER_2], "without always-compare-med the lower router-id did not win")


def test_maximum_paths(duthost, bgp_peers):
    """maximum-paths installs equal iBGP paths, and eBGP multipath also needs multipath-relax."""
    ibgp1, ibgp2, ebgp1, ebgp2 = (bgp_peers[name] for name in ("ibgp1", "ibgp2", "ebgp1", "ebgp2"))

    def multipath(prefix):
        return any(path.get("multipath") for path in paths_for_prefix(duthost, prefix))

    wait_for(lambda: multipath(METRIC_PREFIX), "maximum-paths ibgp 4 did not install both iBGP paths")
    with change_config_field(duthost, BGP_IPV6_GLOBALS_KEY, {"max_ibgp_paths": "1"}, refresh=(ibgp1, ibgp2)):
        wait_for(lambda: not multipath(METRIC_PREFIX), "maximum-paths ibgp 1 still installed both iBGP paths")
    wait_for(lambda: multipath(METRIC_PREFIX), "restoring maximum-paths ibgp 4 did not install both iBGP paths")

    # multipath-relax is not part of the loaded policy, so it is removed again when the block exits.
    with change_config_field(duthost, BGP_GLOBALS_KEY, {"load_balance_mp_relax": "true"}, refresh=(ebgp1, ebgp2)):
        wait_for(lambda: multipath(SHARED_PREFIX), "maximum-paths 4 did not install both eBGP paths")
        with change_config_field(duthost, BGP_IPV6_GLOBALS_KEY, {"max_ebgp_paths": "1"}, refresh=(ebgp1, ebgp2)):
            wait_for(lambda: not multipath(SHARED_PREFIX), "maximum-paths 1 still installed both eBGP paths")


def test_maximum_prefix_restart(duthost, bgp_peers):
    """The 11th prefix resets IBGP-V6; the restart interval is 15 minutes, so the neighbor is re-created."""
    def established():
        return duthost.get_bgp_neighbor_info(IBGP_PEER_1)["bgpState"] == "Established"

    ibgp1 = bgp_peers["ibgp1"]
    neighbor, neighbor_af = "BGP_NEIGHBOR|default|" + IBGP_PEER_1, NEIGHBOR_IPV6_KEY.format(IBGP_PEER_1)
    saved = {key: config_db_command(duthost, "hgetall", key) for key in (neighbor, neighbor_af)}
    static = ["ipv6 route {} Null0".format(prefix) for prefix in EXTRA_PREFIXES]
    bgp = ["router bgp " + ibgp1["asn"], "address-family ipv6"]
    apply_eos_commands(ibgp1["host"], static + bgp + ["network " + prefix for prefix in EXTRA_PREFIXES]
                       + ["exit", "exit", "route-map RPL-TAG-OUT permit 100", "exit"])
    try:
        wait_for(lambda: not established(), "the 11th prefix did not reset IBGP-V6", 60)
        show = read_frr(duthost, "show bgp neighbors {}".format(IBGP_PEER_1))
    finally:
        apply_eos_commands(ibgp1["host"], bgp + ["no network " + prefix for prefix in EXTRA_PREFIXES]
                           + ["exit", "exit", "no route-map RPL-TAG-OUT permit 100"]
                           + ["no " + line for line in static], ignore_errors=True)
    for needle, message in (("Maximum prefixes allowed 10", "the prefix limit was not 10"),
                            ("restart interval 15 min", "the restart interval was not 15 minutes"),
                            ("exceeded the max", "FRR did not record the prefix-limit reset")):
        pytest_assert(needle in show, "{}: {}".format(message, show[-400:]))

    for gone in (neighbor_af, neighbor):
        config_db_command(duthost, "del", gone)
    try:
        wait_for(lambda: IBGP_PEER_1 not in read_frr(duthost, "show running-config"),
                 "frrcfgd did not remove the neighbor")
    finally:
        config_db_command(duthost, "hset", neighbor, **saved[neighbor])
        config_db_command(duthost, "hset", neighbor_af, **saved[neighbor_af])
    wait_for(established, "the session did not return after the prefix-limit reset", 120)
    wait_for(lambda: DEFAULT_PREFIX in routes_from_neighbor(duthost, IBGP_PEER_1),
             "ibgp1 did not advertise its prefixes again")


def test_policy_survives_reload(duthost, rendered_config):
    """The saved policy comes back through config reload as an identical FRR running config."""
    after = []

    def matched():
        after[:] = running_config_lines(duthost)
        return after == rendered_config

    duthost.shell("sudo config save -y")
    # The comparison is the rendered FRR config. The module teardown validates the restored config.
    config_reload(duthost, config_source="config_db", wait=RELOAD_TIMEOUT_SEC, safe_reload=True,
                  check_intf_up_ports=True, yang_validate=False)
    pytest_assert(wait_until(RELOAD_TIMEOUT_SEC, 10, 0, matched),
                  "FRR running config changed across the reload: lost {}, added {}".format(
                      sorted(set(rendered_config) - set(after)), sorted(set(after) - set(rendered_config))))
