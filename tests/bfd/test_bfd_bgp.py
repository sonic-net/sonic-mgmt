"""Verify BFD over existing BGP sessions, including detection, failover, and persistence across reload."""
import ast
import json
import logging
import re
import shlex
import time
from contextlib import contextmanager
from ipaddress import ip_address
import pytest
from tests.common.config_reload import config_reload
from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import backup_config, get_running_config, restore_config, wait_until

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology("t0", "t1", "m0"),
    pytest.mark.disable_loganalyzer,
]

HOLD = 180
RESET = 15
BFD_CONTROL_PORT = 3784
PREFIX_V4 = "203.0.113.0/24"
PREFIX_V6 = "2001:db8:bfd::/64"
CONFIG_DB_PATH = "/etc/sonic/config_db.json"
CONFIG_DB_BACKUP = CONFIG_DB_PATH + ".before_bfd_bgp"
FRAGMENT = "/tmp/bfd_bgp_config.json"
METADATA = "DEVICE_METADATA|localhost"
DEFAULT_TIMERS = {"mult": 5, "rx": 400, "tx": 500, "peer_rx": 400, "peer_tx": 500}
TIMER_PROFILES = {
    "fast": {"mult": 4, "rx": 200, "tx": 100, "peer_rx": 300, "peer_tx": 100},
    "slow": {"mult": 5, "rx": 700, "tx": 100, "peer_rx": 900, "peer_tx": 100},
}
DETECT_BFD_LOSS = r"""
start=$(date +%s.%N)
echo "start $start"
set -- $DROPS
while [ $# -ge 2 ]; do
  sudo "$1" -I INPUT 1 -p udp -s "$2" --dport __BFD_PORT__ -j DROP
  shift 2
done
end=$(( $(date +%s) + LIMIT ))
while [ -n "$IPS" ] && [ "$(date +%s)" -lt "$end" ]; do
  brief=$(vtysh -c 'show bfd peers brief')
  now=$(date +%s.%N)
  left=
  for ip in $IPS; do
    if echo "$brief" | awk -v ip="$ip" \
        'BEGIN {IGNORECASE = 1} $3 == ip && $4 != "up" {found = 1} END {exit !found}'; then
      echo "$ip $now"
    else
      left="$left $ip"
    fi
  done
  IPS=$left
  sleep 0.05
done
""".replace("__BFD_PORT__", str(BFD_CONTROL_PORT))


class BgpSession(object):
    """One BGP session used by the test."""

    def __init__(self, role, af, peer, local, interface, host, asn):
        self.role = role
        self.af = af
        self.peer = peer
        self.local = local
        self.interface = interface
        self.host = host
        self.asn = asn
        self.vm_interface = None
        self.vrf = "default"
        self.prefix = PREFIX_V4 if af == "ipv4" else PREFIX_V6

    @property
    def ipv4(self):
        return self.af == "ipv4"


def config_db_command(duthost, action, key, *fields, **values):
    """Read or update one CONFIG_DB key."""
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


def wait_for(condition, message, timeout):
    """Fail the test unless the condition becomes true within the timeout."""
    pytest_assert(wait_until(timeout, 5, 0, condition), message)


def frr_show(duthost, command):
    """Return the output of an FRR show command."""
    pytest_assert(command.startswith("show "), "vtysh is only used to read FRR state: {}".format(command))
    return duthost.shell("vtysh -c {}".format(shlex.quote(command)), module_ignore_errors=True).get("stdout", "")


def write_config_db(duthost, tables):
    """Write a CONFIG_DB fragment."""
    duthost.copy(content=json.dumps(tables), dest=FRAGMENT)
    duthost.asic_instance().write_to_config_db(FRAGMENT)


def require_ip_address(value):
    """Return the value when it is an IP address."""
    text = str(value)
    ip_address(text)
    return text


def require_interface_name(name):
    """Return the name when it is a valid interface or VRF name."""
    text = str(name)
    pytest_assert(re.fullmatch(r"[A-Za-z][A-Za-z0-9./_-]{0,31}", text),
                  "unexpected interface name {}".format(text))
    return text


def require_asn(value):
    """Return the value when it is an ASN."""
    text = str(value)
    pytest_assert(re.fullmatch(r"\d{1,10}", text), "unexpected ASN {}".format(text))
    return text


def bgp_neighbor_info(duthost, peer):
    """Return the BGP neighbor record, or an empty mapping when it is unavailable."""
    try:
        return duthost.get_bgp_neighbor_info(require_ip_address(peer))
    except Exception:
        return {}


def bfd_bgp_sessions_up(duthost, sessions, timers):
    """Return true when primary BFD is up with the given timers and backup has no BFD session."""
    found = {}
    try:
        peers = json.loads(frr_show(duthost, "show bfd peers json") or "{}")
    except ValueError:
        peers = {}
    if isinstance(peers, list):
        for peer in peers:
            address = str(peer.get("peer") or "")
            current = found.get(address)
            if current is None or (current.get("status") != "up" and peer.get("status") == "up"):
                found[address] = peer
    want = (timers["mult"], timers["rx"], timers["tx"], timers["peer_rx"], timers["peer_tx"])
    fields = ("detect-multiplier", "receive-interval", "transmit-interval",
              "remote-receive-interval", "remote-transmit-interval")
    for session in sessions:
        if bgp_neighbor_info(duthost, session.peer).get("bgpState") != "Established":
            return False
        peer = found.get(session.peer)
        if session.role == "primary":
            got = tuple((peer or {}).get(field) for field in fields)
            if not peer or peer.get("status") != "up" or peer.get("multihop") is not False or got != want:
                return False
        elif peer:
            return False
    return True


def remove_bfd_packet_drops(duthost, sessions):
    """Remove BFD control-packet drops for these peers."""
    commands = []
    for session in sessions:
        tool = "iptables" if session.ipv4 else "ip6tables"
        commands.append(
            "while sudo {tool} -D INPUT -p udp -s {ip} --dport {port} -j DROP 2>/dev/null; do :; done".format(
                tool=tool, ip=shlex.quote(require_ip_address(session.peer)), port=BFD_CONTROL_PORT))
    if commands:
        duthost.shell("; ".join(commands), module_ignore_errors=True)


@contextmanager
def drop_bfd_packets(duthost, sessions):
    """Drop BFD control packets from these peers for the duration of the block."""
    commands = []
    for session in sessions:
        tool = "iptables" if session.ipv4 else "ip6tables"
        ip = shlex.quote(require_ip_address(session.peer))
        commands.append("sudo {tool} -C INPUT -p udp -s {ip} --dport {port} -j DROP 2>/dev/null || "
                        "sudo {tool} -I INPUT 1 -p udp -s {ip} --dport {port} -j DROP".format(
                            tool=tool, ip=ip, port=BFD_CONTROL_PORT))
    duthost.shell("; ".join(commands))
    try:
        yield
    finally:
        remove_bfd_packet_drops(duthost, sessions)


def select_established_vm_peers(duthost, nbrhosts):
    """Select two established VM neighbors that have both IPv4 and IPv6 sessions."""

    def interfaces_by_address(config):
        """Map a local address to the first L3 interface that owns it."""
        found = {}
        tables = ("INTERFACE", "PORTCHANNEL_INTERFACE", "VLAN_INTERFACE", "VLAN_SUB_INTERFACE")
        for table in tables:
            for key, value in (config.get(table) or {}).items():
                parent = str(key).split("|")[0]
                if "/" in parent:
                    continue
                texts = [str(key)]
                if isinstance(value, dict):
                    texts.extend(str(child) for child in value)
                for text in texts:
                    address = text.split("|")[-1].split("/")[0].lower()
                    found.setdefault(address, parent)
        return found

    def dual_stack_peers():
        """Group established EOS neighbors that have a device interface."""
        config = get_running_config(duthost)
        live = {str(addr).lower(): info for addr, info in duthost.get_bgp_neighbors().items()}
        interfaces = interfaces_by_address(config)
        rows = config.get("BGP_NEIGHBOR") or {}
        first = next(iter(rows.values()), None)
        if isinstance(first, dict) and "asn" not in first and "default" in rows:
            rows = rows["default"]
        grouped = {}
        for ip, row in rows.items():
            if not isinstance(row, dict):
                continue
            try:
                peer = require_ip_address(str(ip).split("|")[-1])
            except ValueError:
                continue
            neighbor = live.get(peer.lower(), {})
            name = str(row.get("name") or neighbor.get("description") or "")
            host = nbrhosts.get(name, {}).get("host")
            if host is None or not hasattr(host, "eos_config"):
                continue
            if str(neighbor.get("state", "")).lower() != "established":
                continue
            local = str(row.get("local_addr") or "").split("/")[0]
            interface = interfaces.get(require_ip_address(local).lower()) if local else None
            if not interface:
                continue
            af = "ipv6" if ":" in peer else "ipv4"
            asn = require_asn(row.get("asn"))
            slot = grouped.setdefault(name, {"host": host, "asn": asn})
            slot[af] = BgpSession(
                "backup", af, peer, require_ip_address(local), require_interface_name(interface), host, asn)
        pairs = [(name, info) for name, info in sorted(grouped.items()) if "ipv4" in info and "ipv6" in info]
        return pairs, grouped

    # Sessions may take time to return to Established after a reload.
    deadline = time.time() + 300
    while True:
        pairs, grouped = dual_stack_peers()
        if len(pairs) >= 2:
            break
        if time.time() >= deadline:
            pytest.skip("need two established EOS VM neighbors with IPv4 and IPv6; found {}".format(sorted(grouped)))
        logger.info("BGP sessions are not established yet: %s", sorted(grouped))
        time.sleep(15)
    sessions, vms = [], []
    for role, (name, info) in zip(("primary", "backup"), pairs[:2]):
        chosen = [info[af] for af in ("ipv4", "ipv6")]
        for session in chosen:
            session.role = role
        sessions.extend(chosen)
        vms.append({"name": name, "host": info["host"], "asn": info["asn"], "role": role,
                    "sessions": chosen, "changed": False, "saved": {"timers": {}, "bfd": {}}})
    logger.info("BFD primary VM %s, backup VM %s", vms[0]["name"], vms[1]["name"])
    return sessions, vms


def enable_frr_mgmt_framework(duthost, sessions):
    """Enable the FRR management framework when it is off, then confirm its daemons are running."""
    enabled = config_db_command(duthost, "hgetall", METADATA).get("frr_mgmt_framework_config") == "true"
    if not enabled:
        config_db_command(duthost, "hset", METADATA, frr_mgmt_framework_config="true")
        duthost.shell("sudo systemctl restart bgp")
    names = duthost.get_bgp_docker_names()
    check = " && ".join(
        "sudo docker exec {} sh -c 'supervisorctl status frrcfgd | grep -q RUNNING && pidof bfdd'".format(
            shlex.quote(name)) for name in names) if names else "false"
    wait_for(lambda: duthost.shell(check, module_ignore_errors=True)["rc"] == 0,
             "frrcfgd and bfdd are not running", 120)
    if not enabled:
        wait_for(lambda: all(bgp_neighbor_info(duthost, session.peer).get("bgpState") == "Established"
                             for session in sessions),
                 "BGP sessions did not return after enabling the FRR management framework", 180)


def configure_bfd_on_bgp_sessions(duthost, sessions, vms, timers=DEFAULT_TIMERS):
    """Configure BFD on the BGP sessions and wait for them to converge."""
    def eos_show_text(host, command):
        try:
            result = host.eos_command(commands=[command])
        except Exception as err:
            logger.warning("EOS command failed (%s): %s", command, err)
            return ""
        stdout = result.get("stdout") or [""]
        return stdout[0] if isinstance(stdout, list) else str(stdout)

    def vm_interface_for(host, peer):
        """Return the VM interface that owns this peer address."""
        want = peer.lower()
        base = "show ipv6 interface brief" if ":" in want else "show ip interface brief"
        commands = [base + " vrf all", base] if getattr(host, "bgp_vrf", None) else [base]
        for command in commands:
            current = None
            for raw in eos_show_text(host, command).splitlines():
                line = raw.strip()
                if not line or line.lower().startswith("interface"):
                    continue
                token = line.split()[0].split("[")[0]
                if token[0].isalpha() and ":" not in token:
                    current = token
                    short = token.lower()
                    for full, abbrev in (("Ethernet", "et"), ("Port-Channel", "po"),
                                         ("Loopback", "lo"), ("Management", "ma")):
                        if short.startswith(abbrev) and short[len(abbrev):].isdigit():
                            current = full + short[len(abbrev):]
                            break
                if current and any(part.split("/")[0].lower() == want for part in line.replace(",", " ").split()):
                    return require_interface_name(current)
        return pytest.fail("VM has no interface for {}".format(peer))

    def bfd_peer_rows():
        rows = {}
        for session in sessions:
            if session.role != "primary":
                continue
            key = "{}|{}|{}|null".format(session.peer, require_interface_name(session.interface),
                                         require_interface_name(session.vrf))
            rows[key] = {"enabled": "true", "detection-multiplier": str(timers["mult"]),
                         "required-minimum-receive": str(timers["rx"]),
                         "desired-minimum-tx-interval": str(timers["tx"])}
        return {"BFD_PEER_SINGLE_HOP": rows}

    remove_bfd_packet_drops(duthost, [session for session in sessions if session.role == "primary"])
    if vms[0]["changed"]:
        write_config_db(duthost, bfd_peer_rows())
        line = "bfd interval {peer_tx} min-rx {peer_rx} multiplier {mult}".format(**timers)
        for vm in vms:
            if vm["role"] != "primary":
                continue
            for name in sorted(set(session.vm_interface for session in vm["sessions"])):
                vm["host"].config(lines=[line], parents="interface {}".format(require_interface_name(name)))
        wait_for(lambda: bfd_bgp_sessions_up(duthost, sessions, timers), "BGP/BFD did not converge", 90)
        return

    sequences = {}
    for name, preference in (("BFD-PRIMARY-IN", "200"), ("BFD-BACKUP-IN", "50")):
        sequences["{}|10".format(name)] = {"route_operation": "permit", "match_prefix_set": "BFD-V4",
                                            "set_local_pref": preference, "set_local_preference": preference}
        sequences["{}|20".format(name)] = {"route_operation": "permit", "match_prefix_set": "BFD-V6",
                                            "set_local_pref": preference, "set_local_preference": preference}
        sequences["{}|30".format(name)] = {"route_operation": "permit"}
    write_config_db(duthost, {
        "PREFIX_SET": {"BFD-V4": {"mode": "IPv4"}, "BFD-V6": {"mode": "IPv6"}},
        "PREFIX": {"BFD-V4|10|{}|exact".format(PREFIX_V4): {"action": "permit"},
                   "BFD-V6|10|{}|exact".format(PREFIX_V6): {"action": "permit"}},
        "ROUTE_MAP": sequences,
        "ROUTE_MAP_SET": {"BFD-PRIMARY-IN": {"NULL": "NULL"}, "BFD-BACKUP-IN": {"NULL": "NULL"}},
    })
    for session in sessions:
        family = "ipv6_unicast" if ":" in session.peer else "ipv4_unicast"
        key = None
        for candidate in ("BGP_NEIGHBOR|default|" + session.peer, "BGP_NEIGHBOR|" + session.peer):
            if config_db_command(duthost, "hgetall", candidate):
                key = candidate
                break
        if key is None:
            pytest.fail("CONFIG_DB has no BGP_NEIGHBOR row for {}".format(session.peer))
        body = key.split("|", 1)[1]
        vrf, separator, _ = body.partition("|")
        session.vrf = require_interface_name(vrf) if separator else "default"
        table, _, entry = key.partition("|")
        fields = {"keepalive": "60", "holdtime": str(HOLD)}
        if session.role == "primary":
            fields["bfd"] = "true"
        else:
            config_db_command(duthost, "hdel", key, "bfd")
        write_config_db(duthost, {table: {entry: fields}})
        af_key = None
        for candidate in ("BGP_NEIGHBOR_AF|default|{}|{}".format(session.peer, family),
                          "BGP_NEIGHBOR_AF|{}|{}".format(session.peer, family)):
            if config_db_command(duthost, "hgetall", candidate):
                af_key = candidate
                break
        if af_key is None:
            pytest.fail("CONFIG_DB has no BGP_NEIGHBOR_AF row for {}".format(session.peer))
        af_table, _, af_entry = af_key.partition("|")
        route_map = "BFD-PRIMARY-IN" if session.role == "primary" else "BFD-BACKUP-IN"
        write_config_db(duthost, {af_table: {af_entry: {"route_map_in": [route_map]}}})
    write_config_db(duthost, bfd_peer_rows())

    for vm in vms:
        host = vm["host"]
        for session in vm["sessions"]:
            session.vm_interface = vm_interface_for(host, session.peer)
        for session in vm["sessions"]:
            local = session.local
            saved = ""
            timers_cmd = "show running-config | include neighbor {} timers".format(local)
            for line in eos_show_text(host, timers_cmd).splitlines():
                if line.strip().startswith("neighbor {}".format(local)):
                    saved = line.strip()
            vm["saved"]["timers"][session.local] = saved
        if vm["role"] == "primary":
            for name in set(session.vm_interface for session in vm["sessions"]):
                saved = ""
                show = "show running-config interfaces {} | include bfd interval".format(require_interface_name(name))
                for line in eos_show_text(host, show).splitlines():
                    if "bfd interval" in line:
                        saved = line.strip()
                vm["saved"]["bfd"][name] = saved
        vm["changed"] = True
        asn = require_asn(vm["asn"])
        if vm["role"] == "primary":
            shut = any(line.strip() == "agent Bfd shutdown"
                       for line in eos_show_text(host, "show running-config | include agent Bfd").splitlines())
            vm["saved"]["agent"] = shut
            if shut:
                host.config(lines=["no agent Bfd shutdown"])
            line = "bfd interval {peer_tx} min-rx {peer_rx} multiplier {mult}".format(**timers)
            for name in sorted(set(session.vm_interface for session in vm["sessions"])):
                host.config(lines=[line], parents="interface {}".format(require_interface_name(name)))
        vrf = getattr(host, "bgp_vrf", None)
        if vrf:
            vrf = str(vrf)
            pytest_assert(re.fullmatch(r"[A-Za-z0-9._-]{1,32}", vrf), "unexpected VRF {}".format(vrf))
            routes = ["ip route vrf {} {} Null0".format(vrf, PREFIX_V4),
                      "ipv6 route vrf {} {} Null0".format(vrf, PREFIX_V6)]
        else:
            routes = ["ip route {} Null0".format(PREFIX_V4), "ipv6 route {} Null0".format(PREFIX_V6)]
        host.config(lines=routes)
        lines = ["neighbor {} timers 60 {}".format(session.local, HOLD) for session in vm["sessions"]]
        if vm["role"] == "primary":
            lines.extend("neighbor {} bfd".format(session.local) for session in vm["sessions"])
        host.config(lines=lines, parents="router bgp {}".format(asn))
        host.config(lines=["network " + PREFIX_V4], parents=["router bgp {}".format(asn), "address-family ipv4"])
        host.config(lines=["network " + PREFIX_V6], parents=["router bgp {}".format(asn), "address-family ipv6"])
    primary = [session.peer for session in sessions if session.role == "primary"]
    wait_for(lambda: all(bgp_neighbor_info(duthost, peer).get("bgpState") == "Established" for peer in primary),
             "primary BGP did not return after enabling BFD", 180)
    wait_for(lambda: bfd_bgp_sessions_up(duthost, sessions, timers), "BFD sessions did not come up", 120)


def restore_original_config(duthost, sessions, vms, accept_rules):
    """Remove the test configuration from the VMs and restore the original device configuration."""
    errors = []
    for vm in vms:
        if not vm["changed"]:
            continue
        try:
            host, asn = vm["host"], vm["asn"]
            host.config(lines=["no network " + PREFIX_V4],
                        parents=["router bgp {}".format(asn), "address-family ipv4"])
            host.config(lines=["no network " + PREFIX_V6],
                        parents=["router bgp {}".format(asn), "address-family ipv6"])
            lines = []
            for session in vm["sessions"]:
                lines.append(vm["saved"]["timers"].get(session.local) or "no neighbor {} timers".format(session.local))
                if vm["role"] == "primary":
                    lines.append("no neighbor {} bfd".format(session.local))
            host.config(lines=lines, parents="router bgp {}".format(asn))
            vrf = getattr(host, "bgp_vrf", None)
            if vrf:
                vrf = str(vrf)
                pytest_assert(re.fullmatch(r"[A-Za-z0-9._-]{1,32}", vrf), "unexpected VRF {}".format(vrf))
                routes = ["no ip route vrf {} {} Null0".format(vrf, PREFIX_V4),
                          "no ipv6 route vrf {} {} Null0".format(vrf, PREFIX_V6)]
            else:
                routes = ["no ip route {} Null0".format(PREFIX_V4), "no ipv6 route {} Null0".format(PREFIX_V6)]
            host.config(lines=routes)
            for name, original in vm["saved"]["bfd"].items():
                host.config(lines=[original or "no bfd interval"],
                            parents="interface {}".format(name))
            if vm["saved"].get("agent"):
                host.config(lines=["agent Bfd shutdown"])
        except Exception as err:
            errors.append("{}: {}".format(vm["name"], err))
    remove_bfd_packet_drops(duthost, [session for session in sessions if session.role == "primary"])
    for port, was_present in accept_rules.items():
        pytest_assert(port == BFD_CONTROL_PORT, "unexpected BFD port {}".format(port))
        if was_present:
            duthost.shell("sudo iptables -C INPUT -p udp --dport {port} -j ACCEPT 2>/dev/null || "
                          "sudo iptables -I INPUT 1 -p udp --dport {port} -j ACCEPT".format(port=port),
                          module_ignore_errors=True)
        else:
            duthost.shell("while sudo iptables -D INPUT -p udp --dport {} -j ACCEPT 2>/dev/null; do :; done".format(
                port), module_ignore_errors=True)
    duthost.shell("rm -f {}".format(shlex.quote(FRAGMENT)), module_ignore_errors=True)
    try:
        if duthost.stat(path=CONFIG_DB_BACKUP)["stat"]["exists"]:
            restore_config(duthost, CONFIG_DB_PATH, CONFIG_DB_BACKUP)
            config_reload(duthost, config_source="config_db", safe_reload=True, check_intf_up_ports=True,
                          wait_for_bgp=True, yang_validate=True)
    except Exception as err:
        errors.append(str(err))
    pytest_assert(not errors, "teardown failed: {}".format(errors))


@pytest.fixture(scope="module")
def vm_bfd_sessions(duthost, nbrhosts):
    """Set up BFD on two existing BGP peers and restore the original configuration afterward."""
    if duthost.is_multi_asic:
        pytest.skip("multi-asic is not supported")
    sessions, vms = select_established_vm_peers(duthost, nbrhosts)
    accept_rules = {}
    backup_config(duthost, CONFIG_DB_PATH, CONFIG_DB_BACKUP)

    def move_bgp_neighbors_for_frr_template():
        """Move bare neighbor rows to the key shape frrcfgd renders, when the framework is off."""
        if config_db_command(duthost, "hgetall", METADATA).get("frr_mgmt_framework_config") == "true":
            return
        summary = frr_show(duthost, "show bgp summary")
        asn_match = re.search(r"local AS number (\d+)", summary)
        router_match = re.search(r"BGP router identifier ([0-9.]+)", summary)
        pytest_assert(asn_match and router_match, "FRR has no local ASN or router-id")
        config_db_command(duthost, "hset", "BGP_GLOBALS|default",
                          local_asn=asn_match.group(1), router_id=router_match.group(1),
                          ebgp_requires_policy="false")
        for key in list(config_db_command(duthost, "keys", "BGP_NEIGHBOR|*")):
            parts = str(key).split("|")
            if len(parts) != 2:
                continue
            peer = parts[1]
            fields = config_db_command(duthost, "hgetall", key)
            if fields:
                config_db_command(duthost, "hset", "BGP_NEIGHBOR|default|" + peer, **fields)
            config_db_command(duthost, "del", key)
            family = "ipv6_unicast" if ":" in peer else "ipv4_unicast"
            af_key = "BGP_NEIGHBOR_AF|default|{}|{}".format(peer, family)
            if not config_db_command(duthost, "hgetall", af_key):
                config_db_command(duthost, "hset", af_key, admin_status="up")

    try:
        move_bgp_neighbors_for_frr_template()
        enable_frr_mgmt_framework(duthost, sessions)
        present = duthost.shell(
            "sudo iptables -C INPUT -p udp --dport {} -j ACCEPT".format(BFD_CONTROL_PORT),
            module_ignore_errors=True)["rc"] == 0
        accept_rules[BFD_CONTROL_PORT] = present
        if not present:
            duthost.shell("sudo iptables -I INPUT 1 -p udp --dport {} -j ACCEPT".format(BFD_CONTROL_PORT))
        configure_bfd_on_bgp_sessions(duthost, sessions, vms)
        yield {"primary": [session for session in sessions if session.role == "primary"],
               "backup": [session for session in sessions if session.role == "backup"],
               "sessions": sessions, "vms": vms, "accept_rules": accept_rules}
    finally:
        restore_original_config(duthost, sessions, vms, accept_rules)


@pytest.fixture(autouse=True)
def restore_default_bfd_timers(duthost, vm_bfd_sessions):
    """Restore the default BFD timers after each test."""
    yield
    if bfd_bgp_sessions_up(duthost, vm_bfd_sessions["sessions"], DEFAULT_TIMERS):
        return
    configure_bfd_on_bgp_sessions(duthost, vm_bfd_sessions["sessions"], vm_bfd_sessions["vms"])


def test_single_hop_bfd(duthost, vm_bfd_sessions):
    """Verify that primary BFD is a single-hop session and the backup has no BFD session."""
    primary, backup = vm_bfd_sessions["primary"], vm_bfd_sessions["backup"]
    try:
        rows = json.loads(frr_show(duthost, "show bfd peers json") or "{}")
    except ValueError:
        rows = {}
    peers = {}
    if isinstance(rows, list):
        for row in rows:
            address = str(row.get("peer") or "")
            current = peers.get(address)
            if current is None or (current.get("status") != "up" and row.get("status") == "up"):
                peers[address] = row
    for session in primary:
        peer = peers.get(session.peer, {})
        pytest_assert(peer.get("status") == "up" and peer.get("multihop") is False
                      and peer.get("interface") == session.interface,
                      "{} BFD is not an up single-hop session on {}: {}".format(session.af, session.interface, peer))
        bfd_info = bgp_neighbor_info(duthost, session.peer).get("peerBfdInfo", {})
        pytest_assert(bfd_info.get("type") == "single hop" and bfd_info.get("status") == "Up",
                      "{} BGP does not report single-hop BFD up: {}".format(session.af, bfd_info))
    for session in backup:
        pytest_assert(session.peer not in peers, "{} backup neighbor has a BFD session".format(session.af))

    def counters():
        try:
            data = json.loads(frr_show(duthost, "show bfd peers counters json") or "{}")
        except ValueError:
            data = {}
        return {row.get("peer"): row for row in data} if isinstance(data, list) else {}

    before = counters()
    fields = ("control-packet-input", "control-packet-output")
    for session in primary:
        row = before.get(session.peer, {})
        pytest_assert(all(field in row for field in fields),
                      "{} BFD counters are missing: {}".format(session.af, row))
    wait_for(lambda: all(counters().get(session.peer, {}).get(field, 0) > before[session.peer][field]
                         for session in primary for field in fields),
             "BFD control packets are not flowing", 15)


def test_bfd_timer_change(duthost, vm_bfd_sessions):
    """Verify that faster BFD timers detect packet loss sooner than slower timers."""
    primary = vm_bfd_sessions["primary"]

    def measure(timers):
        configure_bfd_on_bgp_sessions(duthost, vm_bfd_sessions["sessions"], vm_bfd_sessions["vms"], timers)
        ips, drops = [], []
        for session in primary:
            ips.append(session.peer)
            drops.append("{} {}".format("iptables" if session.ipv4 else "ip6tables", session.peer))
        ips, drops = " ".join(ips), " ".join(drops)
        try:
            output = duthost.shell("DROPS={} IPS={} LIMIT=30 sh -c {}".format(
                shlex.quote(drops), shlex.quote(ips), shlex.quote(DETECT_BFD_LOSS)))["stdout_lines"]
            stamps = {}
            for line in output:
                parts = line.strip().rsplit(" ", 1)
                if len(parts) == 2:
                    stamps[parts[0]] = parts[1]
            pytest_assert("start" in stamps, "did not record the BFD drop: {}".format(output))
            start = float(stamps.pop("start"))
            seen = {ip: float(stamp) - start for ip, stamp in stamps.items()}
            pytest_assert(set(seen) == set(ips.split()), "BFD did not go down on every session: {}".format(seen))
            detect = timers["mult"] * max(timers["rx"], timers["peer_tx"]) / 1000.0
            interval = max(timers["peer_tx"], timers["rx"]) / 1000.0
            low, high = detect - interval - 0.3, detect + 0.7
            for ip, took in seen.items():
                pytest_assert(low <= took <= high,
                              "{} went down after {:.2f}s, expected about {:.2f}s".format(ip, took, detect))
        finally:
            remove_bfd_packet_drops(duthost, primary)
        wait_for(lambda: bfd_bgp_sessions_up(duthost, vm_bfd_sessions["sessions"], timers),
                 "sessions did not recover after BFD packets were dropped", 90)
        return seen

    fast = measure(TIMER_PROFILES["fast"])
    slow = measure(TIMER_PROFILES["slow"])
    for ip in fast:
        pytest_assert(fast[ip] < slow[ip],
                      "{} detection did not slow down: fast {:.2f}s, slow {:.2f}s".format(ip, fast[ip], slow[ip]))


def test_bfd_resets_bgp(duthost, vm_bfd_sessions):
    """Verify that BFD loss resets the primary BGP sessions and leaves the backup established."""
    primary, backup = vm_bfd_sessions["primary"], vm_bfd_sessions["backup"]
    seen = {}

    def primary_reset():
        try:
            neighbors = json.loads(frr_show(duthost, "show bgp neighbors json") or "{}")
        except ValueError:
            neighbors = {}
        seen.clear()
        if isinstance(neighbors, dict):
            for session in primary + backup:
                seen[session.peer] = neighbors.get(session.peer, {})
        return all(seen.get(session.peer, {}).get("bgpState") != "Established"
                   and "BFD" in seen.get(session.peer, {}).get("lastResetDueTo", "")
                   for session in primary)

    with drop_bfd_packets(duthost, primary):
        pytest_assert(wait_until(RESET, 1, 0, primary_reset),
                      "BGP was not reset by BFD within {}s: {}".format(
                          RESET, [(session.peer, seen.get(session.peer, {}).get("bgpState"),
                                   seen.get(session.peer, {}).get("lastResetDueTo")) for session in primary]))
        for session in backup:
            pytest_assert(seen[session.peer].get("bgpState") == "Established",
                          "{} backup neighbor was reset".format(session.af))


def test_route_to_backup(duthost, vm_bfd_sessions):
    """Verify that the test route moves to the backup peer while BFD is down, then returns."""
    primary = vm_bfd_sessions["primary"]
    backup = {session.af: session for session in vm_bfd_sessions["backup"]}
    seen = {}

    def fib_is(session, expect):
        family = "ip" if session.ipv4 else "ipv6"
        try:
            data = json.loads(frr_show(duthost, "show {} route {} json".format(family, session.prefix)) or "{}")
        except ValueError:
            data = {}
        entries = data.get(session.prefix, []) if isinstance(data, dict) else []
        seen[session.af] = {nexthop.get("interfaceName") for entry in entries if entry.get("installed")
                            for nexthop in entry.get("nexthops", []) if nexthop.get("fib")}
        return seen[session.af] == expect

    for session in primary:
        pytest_assert(wait_until(30, 1, 0, lambda item=session: fib_is(item, {item.interface})),
                      "{} route does not use the primary VM: {}".format(session.af, seen.get(session.af)))
    with drop_bfd_packets(duthost, primary):
        for session in primary:
            pytest_assert(wait_until(RESET, 1, 0, lambda item=session: fib_is(item, {backup[item.af].interface})),
                          "{} route did not move to the backup VM: {}".format(session.af, seen.get(session.af)))
    for session in primary:
        pytest_assert(wait_until(90, 2, 0, lambda item=session: fib_is(item, {item.interface})),
                      "{} route did not return to the primary VM: {}".format(session.af, seen.get(session.af)))


def test_reload_persist(duthost, vm_bfd_sessions):
    """Verify that the FRR running configuration persists across config save and config reload."""
    skip = ("Building configuration", "Current configuration", "Last configuration change")

    def running_lines():
        text = frr_show(duthost, "show running-config").replace("\r", "")
        return sorted(line.strip() for line in text.splitlines()
                      if line.strip() and line.strip() != "!" and not line.strip().startswith(skip))

    before = running_lines()
    duthost.shell("sudo config save -y")
    config_reload(duthost, config_source="config_db", safe_reload=True, check_intf_up_ports=True,
                  yang_validate=False)
    names = duthost.get_bgp_docker_names()
    check = " && ".join(
        "sudo docker exec {} sh -c 'supervisorctl status frrcfgd | grep -q RUNNING && pidof bfdd'".format(
            shlex.quote(name)) for name in names) if names else "false"
    wait_for(lambda: duthost.shell(check, module_ignore_errors=True)["rc"] == 0,
             "frrcfgd and bfdd are not running after the reload", 120)
    present = duthost.shell(
        "sudo iptables -C INPUT -p udp --dport {} -j ACCEPT".format(BFD_CONTROL_PORT),
        module_ignore_errors=True)["rc"] == 0
    vm_bfd_sessions["accept_rules"].setdefault(BFD_CONTROL_PORT, present)
    if not present:
        duthost.shell("sudo iptables -I INPUT 1 -p udp --dport {} -j ACCEPT".format(BFD_CONTROL_PORT))
    wait_for(lambda: bfd_bgp_sessions_up(duthost, vm_bfd_sessions["sessions"], DEFAULT_TIMERS),
             "BGP/BFD did not converge after the reload", 300)
    after = running_lines()
    pytest_assert(before == after, "FRR running config changed across the reload: lost {}, added {}".format(
        sorted(set(before) - set(after)), sorted(set(after) - set(before))))
