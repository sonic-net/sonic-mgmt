"""PTF-only addressed hosts for single-homed EVPN-MH attachments."""

import ipaddress
import json
import re
import shlex

from .operations import wait_until


def _checked(ptfhost, command):
    result = ptfhost.shell(command, module_ignore_errors=True)
    if result.get("rc", 1) != 0:
        raise RuntimeError("PTF host command failed: {}: {}".format(
            command, result.get("stderr", result.get("stdout", ""))))
    return result


def _link(ptfhost, interface):
    result = ptfhost.shell(
        "ip -d -j link show dev {}".format(shlex.quote(interface)),
        module_ignore_errors=True)
    if result.get("rc", 1) != 0:
        detail = "\n".join(str(result.get(key, ""))
                           for key in ("stderr", "stdout", "msg")).lower()
        if result.get("rc") == 1 and any(marker in detail for marker in (
                "does not exist", "cannot find device", "not found")):
            return None
        raise RuntimeError("cannot inspect PTF interface {}: {}".format(
            interface, detail))
    payload = json.loads(result.get("stdout", ""))
    if len(payload) != 1 or payload[0].get("ifname") != interface:
        raise RuntimeError("incomplete PTF link state for {}".format(interface))
    return payload[0]


def _host_spec(ports, name, attachment, endpoint):
    interface = attachment.get("ptf_host_interface", "evpn-{}".format(name))
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,14}", interface):
        raise ValueError("invalid single-homed PTF host interface")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", name):
        raise ValueError("invalid single-homed endpoint name")
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", endpoint["mac"]):
        raise ValueError("invalid single-homed endpoint MAC")
    if endpoint.get("tagged_vlan"):
        raise ValueError("single-homed PTF host requires an untagged attachment")
    port_role = attachment["ptf_port_role"]
    if endpoint.get("ptf_port_role") != port_role:
        raise ValueError("single-homed endpoint and attachment PTF roles differ")
    parent = "eth{}".format(int(ports[port_role]))
    if interface == parent:
        raise ValueError("single-homed host must use a child interface")
    return interface, parent, "evpn-mh:single-homed:{}".format(name)


def _require_identity(state, parent, mac):
    if not isinstance(state, dict) or not isinstance(parent, dict):
        raise RuntimeError("single-homed PTF child or parent is unavailable")
    # Same-namespace macvlans report the parent as a name.  Some iproute2
    # representations use an index; validate every reported parent identity.
    parent_matches = []
    if "link" in state:
        parent_matches.append(state["link"] == parent["ifname"])
    if "link_index" in state:
        parent_matches.append(state["link_index"] == parent["ifindex"])
    info = state.get("linkinfo", {})
    if (not parent_matches or not all(parent_matches)
            or state.get("address", "").lower() != mac.lower()
            or info.get("info_kind") != "macvlan"
            or info.get("info_data", {}).get("mode") != "bridge"):
        raise RuntimeError("refusing to change an unowned PTF host interface")


def _require_owned(state, parent, alias, mac):
    _require_identity(state, parent, mac)
    if state.get("ifalias") != alias:
        raise RuntimeError(
            "refusing to change an unowned PTF host interface: "
            "owner alias is missing or differs; interface preserved")


def remove_ptf_single_homed(ptfhost, ports, name, attachment, endpoint):
    """Delete only this fixture's child, including after partial setup."""
    interface, parent_name, alias = _host_spec(ports, name, attachment, endpoint)
    state = _link(ptfhost, interface)
    if state is None:
        return
    parent = _link(ptfhost, parent_name)
    if parent is None:
        raise RuntimeError("single-homed PTF parent is unavailable")
    _require_owned(state, parent, alias, endpoint["mac"])
    _checked(ptfhost, "ip link del {}".format(shlex.quote(interface)))
    if _link(ptfhost, interface) is not None:
        raise RuntimeError("single-homed PTF host remains after cleanup")


def _addresses_ready(ptfhost, interface, expected):
    result = _checked(ptfhost, "ip -j addr show dev {}".format(
        shlex.quote(interface)))
    payload = json.loads(result.get("stdout", ""))
    if len(payload) != 1 or payload[0].get("ifname") != interface:
        raise RuntimeError("incomplete PTF host address state")
    addresses = {item["local"]: item for item in payload[0].get("addr_info", [])}
    for address, prefixlen in expected.items():
        entry = addresses.get(address, {})
        flags = entry.get("flags", [])
        if entry.get("dadfailed") or "dadfailed" in flags:
            raise RuntimeError("duplicate IPv6 address on PTF host {}".format(
                interface))
        if (entry.get("prefixlen") != prefixlen
                or entry.get("tentative") or "tentative" in flags):
            return False
    return True


def configure_ptf_single_homed(ptfhost, ports, name, attachment, endpoint):
    """Keep the semantic host alive for normal kernel ARP and ND replies."""
    interface, parent_name, alias = _host_spec(ports, name, attachment, endpoint)
    expected = {}
    for family, default_prefix in (("ipv4", 24), ("ipv6", 64)):
        address = ipaddress.ip_interface("{}/{}".format(
            endpoint[family], int(endpoint.get(
                "{}_prefixlen".format(family), default_prefix))))
        expected[str(address.ip)] = address.network.prefixlen
    remove_ptf_single_homed(ptfhost, ports, name, attachment, endpoint)
    parent = _link(ptfhost, parent_name)
    if parent is None or parent.get("master"):
        raise RuntimeError("single-homed PTF parent must be available and unbonded")
    links = json.loads(_checked(ptfhost, "ip -j link show").get("stdout", ""))
    if any(link.get("address", "").lower() == endpoint["mac"].lower()
           for link in links):
        raise RuntimeError("single-homed semantic MAC already has a PTF interface")
    _checked(ptfhost, "ip link add link {} name {} address {} alias {} "
             "type macvlan mode bridge".format(
                 shlex.quote(parent_name), shlex.quote(interface),
                 shlex.quote(endpoint["mac"]), shlex.quote(alias)))
    # A successful create can leave the alias unset.  Establish it explicitly
    # only on the child just created here, then verify ownership before setup.
    created = _link(ptfhost, interface)
    _require_identity(created, parent, endpoint["mac"])
    created_index = created.get("ifindex")
    if created.get("ifalias") not in (None, "", alias):
        raise RuntimeError("new single-homed PTF host has an unexpected alias; "
                           "interface preserved")
    if type(created_index) is not int or created_index <= 0:
        raise RuntimeError("new single-homed PTF host has no valid ifindex; "
                           "interface preserved")
    try:
        _checked(ptfhost, "ip link set dev {} alias {}".format(
            shlex.quote(interface), shlex.quote(alias)))
        owned = _link(ptfhost, interface)
        if not isinstance(owned, dict) or owned.get("ifindex") != created_index:
            raise RuntimeError("new single-homed PTF host identity changed")
        _require_owned(owned, parent, alias, endpoint["mac"])
    except RuntimeError as error:
        raise RuntimeError(
            "new single-homed PTF host {} (ifindex {}) ownership could not "
            "be verified; interface preserved: {}".format(
                interface, created_index, error)) from error
    # Match the addressed bond hosts' protection against same-subnet ARP flux.
    for setting, value in (("arp_ignore", 1), ("arp_announce", 2)):
        _checked(ptfhost, "sysctl -w net.ipv4.conf.{}.{}={}".format(
            interface, setting, value))
    for address, prefixlen in expected.items():
        _checked(ptfhost, "ip addr add {}/{} dev {}".format(
            shlex.quote(address), prefixlen, shlex.quote(interface)))
    _checked(ptfhost, "ip link set dev {} up".format(shlex.quote(interface)))
    if not wait_until(15, 1, 0, _addresses_ready,
                      ptfhost, interface, expected):
        raise RuntimeError("single-homed PTF host addresses are not ready")
    _require_owned(_link(ptfhost, interface), _link(ptfhost, parent_name),
                   alias, endpoint["mac"])
    return interface
