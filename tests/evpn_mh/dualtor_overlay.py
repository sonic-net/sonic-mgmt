"""Scoped dualtor-aa VM-host wiring and rollback primitives.

Only the five feature-owned host pairs are touched.  Four are disabled by the
stock topology; pair 1 is temporarily pinned upper for the single-homed host.
The MUX simulator is stopped before its flows change. Active-active pinning
preserves the NIC's control traffic and adds only separately owned rules.
Original flows and forwarding state are verified again during rollback.
"""

import ipaddress
import json
import re
import shlex
import time

from .topology import (
    FEATURE_PINNED_PAIRS,
    NEIGHBOR_NAMES,
    UNDERLAY_NEIGHBOR_ROLES,
    validate_stock_topology,
)


PAIR_SIDES = {
    0: "upper",
    1: "upper",
    25: "upper",
    26: "lower",
    27: "lower",
}
_SAFE_NAME = re.compile(r"^[A-Za-z0-9_.:-]+$")
_VOLATILE_FLOW_FIELDS = (
    "duration=", "n_packets=", "n_bytes=", "idle_age=", "hard_age=",
)
_PIN_COOKIE_BASE = 0x4556504E4D480000


class OverlayCommandError(RuntimeError):
    """A scoped runtime-overlay command failed."""


class RollbackError(RuntimeError):
    """One or more registered teardown actions failed."""


def adaptive_name(template, host, index):
    """Mirror vm_topology.py's 15-byte adaptive interface naming."""
    host_index = "-{}-{}".format(host, int(index))
    leading_length = 15 - len(host_index)
    if leading_length < 1:
        raise ValueError("vm-set name is too long for an OVS interface")
    return template.split("-", 1)[0][:leading_length] + host_index


def mux_bridge_name(vm_set_name, pair_index, active_active=False):
    template = "baa-{}-{}" if active_active else "mbr-{}-{}"
    return adaptive_name(template, vm_set_name, pair_index)


def mux_ptf_port_name(vm_set_name, pair_index, active_active=False):
    template = "iaa-{}-{}" if active_active else "muxy-{}-{}"
    return adaptive_name(template, vm_set_name, pair_index)


def _active_active_pair(tbinfo, pair_index):
    # Select stock cable naming from immutable topology facts, not discovered names.
    topology = validate_stock_topology(tbinfo)
    pair = topology["host_interfaces"][int(pair_index)]
    return pair in topology["host_interfaces_active_active"]


def _soc_address(vmhost, vm_set_name, pair_index):
    # Read the real stock SOC endpoint; never invent its address from an index.
    namespace = _validate_name("ns-" + vm_set_name, "NIC namespace")
    interface = "eth{}".format(int(pair_index))
    try:
        interfaces = json.loads(
            _stdout(vmhost, "sudo ip netns exec {} ip -j -4 address show dev {}".format(namespace, interface))
        )
        # Older iproute2 can include empty records for interfaces excluded by dev.
        interfaces = [link for link in interfaces if link.get("ifname") == interface]
        addresses = [row["local"] for link in interfaces
                     for row in link.get("addr_info", ()) if row.get("family") == "inet"]
        if len(interfaces) != 1 or len(addresses) != 1:
            raise ValueError("expected one IPv4 SOC address")
        return str(ipaddress.IPv4Address(addresses[0]))
    except (KeyError, TypeError, ValueError) as error:
        raise OverlayCommandError("cannot identify pair {} SOC address".format(pair_index)) from error


def _active_active_probe_addresses(duts, pair_index, soc_address):
    """Bind the native probe tuple to this pair before changing its forwarding."""
    addresses = []
    try:
        for role in ("mh_leaf0", "mh_leaf1"):
            dut = duts[role]
            result = dut.config_facts(host=dut.hostname, source="running")
            facts = result.get("ansible_facts", result)
            # The real SoC endpoint identifies the cable without guessing a DUT port.
            cables = [row for row in facts["MUX_CABLE"].values()
                      if row.get("cable_type") == "active-active"
                      and str(ipaddress.IPv4Interface(row["soc_ipv4"]).ip) == soc_address]
            if len(cables) != 1:
                raise ValueError("expected one matching active-active cable")
            server = str(ipaddress.IPv4Interface(cables[0]["server_ipv4"]).ip)
            loopbacks = [address.ip for prefix in facts["LOOPBACK_INTERFACE"]["Loopback2"]
                         for address in (ipaddress.ip_interface(prefix),) if address.version == 4]
            if len(loopbacks) != 1 or str(loopbacks[0]) == server:
                raise ValueError("expected one distinct Loopback2 IPv4 address")
            addresses.append((str(loopbacks[0]), server))
        if addresses[0] != addresses[1]:
            raise ValueError("the two ToRs disagree on the native probe tuple")
    except (AttributeError, KeyError, TypeError, ValueError) as error:
        raise OverlayCommandError(
            "cannot identify pair {} native probe addresses: {}".format(pair_index, error)
        ) from error
    return {"loopback_ipv4": addresses[0][0], "server_ipv4": addresses[0][1]}


def nic_forwarding_state(client_factory, address, states=None):
    """Query or restore both ports through the real stock NIC management API."""
    from tests.common.dualtor.nic_simulator import nic_simulator_grpc_service_pb2 as nic_pb2
    from tests.common.dualtor.nic_simulator import nic_simulator_grpc_mgmt_service_pb2 as mgmt_pb2

    client = client_factory() if client_factory is not None else None
    if client is None:
        raise OverlayCommandError("NIC simulator management client is unavailable")
    request = mgmt_pb2.ListOfAdminRequest(
        nic_addresses=[address],
        admin_requests=[nic_pb2.AdminRequest(portid=[0, 1], state=states or [])],
    )
    method = client.QueryAdminForwardingPortState if states is None else client.SetAdminForwardingPortState
    try:
        reply = method(request, timeout=10)
    except Exception as error:
        raise OverlayCommandError("NIC forwarding-state RPC failed for {}: {}".format(address, error)) from error
    if (list(reply.nic_addresses) != [address] or len(reply.admin_replies) != 1
            or list(reply.admin_replies[0].portid) != [0, 1]
            or len(reply.admin_replies[0].state) != 2):
        raise OverlayCommandError("NIC forwarding-state reply does not match {}".format(address))
    actual = tuple(reply.admin_replies[0].state)
    if states is not None and actual != tuple(states):
        raise OverlayCommandError("NIC forwarding state was not restored for {}".format(address))
    return actual


def t1_bridge_name(eos_hostname, link_ordinal):
    return adaptive_name("br-{}-{}", eos_hostname, link_ordinal)


def t1_ptf_port_name(vm_set_name, ptf_index):
    return adaptive_name("inje-{}-{}", vm_set_name, ptf_index)


def t1_vm_port_name(eos_hostname, link_ordinal):
    return _validate_name(
        "{}-t{}".format(eos_hostname, int(link_ordinal)), "T1 VM interface"
    )


def _validate_name(value, kind):
    if not value or not _SAFE_NAME.match(str(value)):
        raise ValueError("unsafe {} name {!r}".format(kind, value))
    return str(value)


def _run(host, command, ignore_errors=False):
    method = getattr(host, "shell", None) or getattr(host, "command", None)
    if method is None:
        raise OverlayCommandError("host object has neither shell nor command")
    result = method(command, module_ignore_errors=True)
    if result is None:
        result = {"rc": 0, "stdout": ""}
    if int(result.get("rc", 0)) != 0 and not ignore_errors:
        detail = result.get("stderr") or result.get("stdout") or result.get("msg")
        raise OverlayCommandError("{}: {}".format(command, detail or "failed"))
    return result


def _stdout(host, command):
    return str(_run(host, command).get("stdout", "")).strip()


class RollbackStack:
    """LIFO teardown stack that attempts every action and aggregates errors."""

    def __init__(self):
        self._actions = []

    def defer(self, label, callback, *args, **kwargs):
        self._actions.append((label, callback, args, kwargs))

    @property
    def pending_labels(self):
        return tuple(item[0] for item in self._actions)

    def rollback(self):
        failures = []
        while self._actions:
            label, callback, args, kwargs = self._actions.pop()
            try:
                callback(*args, **kwargs)
            except Exception as error:  # teardown must attempt every action
                failures.append("{}: {}".format(label, error))
        if failures:
            raise RollbackError("; ".join(failures))


def normalize_ovs_flow_dump(output):
    """Return restorable, counter-independent OpenFlow specifications."""
    normalized = []
    for raw_line in str(output).splitlines():
        line = raw_line.strip()
        if " actions=" not in line:
            continue
        match_fields, actions = line.split(" actions=", 1)
        fields = []
        for field in match_fields.split(","):
            field = field.strip()
            if field and not field.startswith(_VOLATILE_FLOW_FIELDS):
                fields.append(field)
        normalized.append("{},actions={}".format(",".join(fields), actions.strip()))
    return tuple(sorted(normalized))


def snapshot_bridge(vmhost, bridge, expected_ports=3):
    bridge = _validate_name(bridge, "bridge")
    ports = tuple(sorted(filter(None, _stdout(
        vmhost, "sudo ovs-vsctl list-ports {}".format(bridge)
    ).splitlines())))
    if len(ports) != expected_ports:
        raise OverlayCommandError(
            "{} must have exactly {} ports (found {})".format(
                bridge, expected_ports, len(ports)
            )
        )
    flows = normalize_ovs_flow_dump(_stdout(
        vmhost, "sudo ovs-ofctl dump-flows {}".format(bridge)
    ))
    if not flows:
        raise OverlayCommandError("{} has no restorable OpenFlow entries".format(bridge))
    snapshot = {"bridge": bridge, "ports": ports, "flows": flows}
    if expected_ports == 4:
        # The NIC owns its ECMP groups; pinning must leave that table intact.
        snapshot["groups"] = tuple(sorted(
            line.strip() for line in _stdout(
                vmhost, "sudo ovs-ofctl -O OpenFlow13 dump-groups {}".format(bridge)
            ).splitlines() if "group_id=" in line
        ))
    return snapshot


def restore_bridge(vmhost, snapshot):
    bridge = _validate_name(snapshot["bridge"], "bridge")
    current_ports = tuple(sorted(filter(None, _stdout(
        vmhost, "sudo ovs-vsctl list-ports {}".format(bridge)
    ).splitlines())))
    if current_ports != tuple(snapshot["ports"]):
        raise OverlayCommandError(
            "{} members changed; refusing an unsafe flow restore".format(bridge)
        )
    _run(vmhost, "sudo ovs-ofctl del-flows {}".format(bridge))
    for flow in snapshot["flows"]:
        _run(vmhost, "sudo ovs-ofctl add-flow {} {}".format(
            bridge, shlex.quote(flow)
        ))


def _ofport(vmhost, interface):
    interface = _validate_name(interface, "interface")
    value = _stdout(
        vmhost, "sudo ovs-vsctl get Interface {} ofport".format(interface)
    )
    try:
        number = int(value)
    except ValueError as error:
        raise OverlayCommandError(
            "{} has invalid ofport {!r}".format(interface, value)
        ) from error
    if number <= 0:
        raise OverlayCommandError("{} has unusable ofport {}".format(interface, number))
    return number


def _dut_hostnames_by_side(duts, tbinfo):
    """Bind fixture roles to the exact upper/lower identities in ``tbinfo``."""
    try:
        hostnames = {
            "upper": str(duts["mh_leaf0"].hostname),
            "lower": str(duts["mh_leaf1"].hostname),
        }
    except (AttributeError, KeyError, TypeError) as error:
        raise OverlayCommandError(
            "upper/lower DUT identities are unavailable"
        ) from error
    if hostnames["upper"] == hostnames["lower"]:
        raise OverlayCommandError("upper and lower DUT identities are identical")

    topology_duts = tuple(tbinfo.get("duts", ()))
    dut_indexes = tbinfo.get("duts_map", {})
    if len(topology_duts) != 2 or (
            topology_duts[0] != hostnames["upper"] or
            topology_duts[1] != hostnames["lower"] or
            dut_indexes.get(hostnames["upper"]) != 0 or
            dut_indexes.get(hostnames["lower"]) != 1):
        raise OverlayCommandError(
            "upper/lower fixtures do not match the ordered tbinfo DUT identities"
        )
    return hostnames


def _pair_vlan(vlan_map, hostname, pair_index):
    device_map = vlan_map.get(hostname)
    if not isinstance(device_map, dict):
        raise OverlayCommandError(
            "connection graph has no per-port VLAN map for {}".format(hostname)
        )
    for key in (int(pair_index), str(int(pair_index))):
        if key in device_map:
            value = device_map[key]
            try:
                return int(value)
            except (TypeError, ValueError) as error:
                raise OverlayCommandError(
                    "connection graph VLAN for {} pair {} is invalid: {!r}".format(
                        hostname, pair_index, value
                    )
                ) from error
    raise OverlayCommandError(
        "connection graph lacks {} port index {}".format(hostname, pair_index)
    )


def resolve_tor_ports(tor_ports, pair_index, duts, tbinfo, conn_graph_facts):
    """Resolve OVS upper/lower ports from inventory identity, never sort order.

    Physical dualtor VM-host interfaces are VLAN subinterfaces.  The connection
    graph is the source of truth for the host VLAN assigned to each DUT port
    index.  If that exact binding is unavailable (for example, an incomplete
    virtual inventory), the fixture fails closed instead of guessing from OVS
    interface names.
    """
    ports = tuple(tor_ports)
    if len(ports) != 2 or len(set(ports)) != 2:
        raise OverlayCommandError(
            "pair {} must expose two distinct ToR ports".format(pair_index)
        )
    hostnames = _dut_hostnames_by_side(duts, tbinfo)
    vlan_map = conn_graph_facts.get("device_vlan_map_list", {})
    if not isinstance(vlan_map, dict):
        raise OverlayCommandError("connection graph VLAN map is unavailable")

    resolved = {}
    for side in ("upper", "lower"):
        hostname = hostnames[side]
        vlan = _pair_vlan(vlan_map, hostname, pair_index)
        suffix = ".{}".format(vlan)
        matches = [port for port in ports if str(port).endswith(suffix)]
        if len(matches) != 1:
            raise OverlayCommandError(
                "pair {} {} DUT {} VLAN {} matches {} OVS ports".format(
                    pair_index, side, hostname, vlan, len(matches)
                )
            )
        resolved[side] = matches[0]
    if resolved["upper"] == resolved["lower"] or set(resolved.values()) != set(ports):
        raise OverlayCommandError(
            "pair {} inventory binding does not uniquely cover both ToR ports".format(
                pair_index
            )
        )
    return resolved


def _resolve_mux_pair(vmhost, vm_set_name, pair_index, side, duts, tbinfo,
                      conn_graph_facts):
    """Snapshot and bind one fixture-owned MUX bridge without mutating it."""
    if int(pair_index) not in FEATURE_PINNED_PAIRS:
        raise ValueError("pair {} is not fixture-owned".format(pair_index))
    if side not in ("upper", "lower"):
        raise ValueError("side must be upper or lower")
    active_active = _active_active_pair(tbinfo, pair_index)
    bridge = mux_bridge_name(vm_set_name, pair_index, active_active)
    ptf_port = mux_ptf_port_name(vm_set_name, pair_index, active_active)
    snapshot = snapshot_bridge(vmhost, bridge, 4 if active_active else 3)
    if ptf_port not in snapshot["ports"]:
        raise OverlayCommandError(
            "{} lacks expected PTF port {}".format(bridge, ptf_port)
        )
    # Active-active pairs also contain the NIC's SOC endpoint, never a third ToR.
    soc_port = adaptive_name("nic-{}-{}", vm_set_name, pair_index) if active_active else None
    if active_active and soc_port not in snapshot["ports"]:
        raise OverlayCommandError("{} lacks expected SOC port {}".format(bridge, soc_port))
    cookie = hex(_PIN_COOKIE_BASE | int(pair_index))
    if any(flow.startswith("cookie=" + cookie + ",") for flow in snapshot["flows"]):
        raise OverlayCommandError("{} already contains feature pin rules".format(bridge))
    tor_ports = tuple(port for port in snapshot["ports"] if port not in (ptf_port, soc_port))
    bound_ports = resolve_tor_ports(
        tor_ports, pair_index, duts, tbinfo, conn_graph_facts
    )
    selected = bound_ports[side]
    blocked = bound_ports["lower" if side == "upper" else "upper"]
    soc_address = _soc_address(vmhost, vm_set_name, pair_index) if active_active else None
    probe_addresses = _active_active_probe_addresses(duts, pair_index, soc_address) if active_active else None

    return {
        "pair_index": int(pair_index),
        "side": side,
        "bridge": bridge,
        "ptf_port": ptf_port,
        "soc_port": soc_port,
        "soc_address": soc_address,
        "probe_addresses": probe_addresses,
        "selected_tor_port": selected,
        "blocked_tor_port": blocked,
        "before": snapshot,
    }


def resolve_mux_overlay(vmhost, mux_server_info, tbinfo, duts,
                        conn_graph_facts):
    """Resolve and snapshot all five feature-owned bridges before mutation."""
    if not mux_server_info or len(mux_server_info) != 3:
        raise OverlayCommandError("mux_server_info is unavailable")
    _server_ip, _service_port, vm_set_name = mux_server_info
    if vm_set_name != tbinfo.get("group-name"):
        raise OverlayCommandError("MUX vm-set does not match tbinfo group-name")
    return {
        pair_index: _resolve_mux_pair(
            vmhost, vm_set_name, pair_index, PAIR_SIDES[pair_index],
            duts, tbinfo, conn_graph_facts,
        )
        for pair_index in FEATURE_PINNED_PAIRS
    }


def _restore_active_active_pin(vmhost, snapshot, cookie, client_factory, address, states):
    # Keep native NIC polling alive and remove only this fixture's overlay rules.
    bridge = snapshot["bridge"]
    if snapshot_bridge(vmhost, bridge, 4)["ports"] != snapshot["ports"]:
        raise OverlayCommandError("{} members changed; refusing an unsafe pin restore".format(bridge))
    failures = []
    try:
        nic_forwarding_state(client_factory, address, states)
        if nic_forwarding_state(client_factory, address) != tuple(states):
            raise OverlayCommandError("NIC forwarding-state verification failed for {}".format(address))
    except Exception as error:
        failures.append(str(error))
    try:
        _run(vmhost, "sudo ovs-ofctl del-flows {} {}".format(
            bridge, shlex.quote("cookie={}/0xffffffffffffffff".format(cookie))))
        # The NIC RPC can acknowledge before its OVS group update is visible.
        # Wait for the complete original snapshot, retaining every restore check.
        deadline = time.monotonic() + 30
        while True:
            restored = snapshot_bridge(vmhost, bridge, 4)
            if restored == snapshot:
                break
            if restored["ports"] != snapshot["ports"]:
                raise OverlayCommandError(
                    "{} members changed during pin restore".format(bridge))
            if time.monotonic() >= deadline:
                raise OverlayCommandError(
                    "{} OVS state differs from before-state after NIC restore".format(bridge))
            time.sleep(1)
    except Exception as error:
        failures.append(str(error))
    if failures:
        raise OverlayCommandError("; ".join(failures))


def pin_bridge(vmhost, vm_set_name, pair_index, side, rollback_stack,
               duts, tbinfo, conn_graph_facts, planned=None, nic_simulator_client=None):
    """Pin one feature-owned PTF pair to one ToR and register rollback."""
    details = planned or _resolve_mux_pair(
        vmhost, vm_set_name, pair_index, side, duts, tbinfo,
        conn_graph_facts,
    )
    if (details.get("pair_index") != int(pair_index)
            or details.get("side") != side
            or details.get("bridge") != mux_bridge_name(
                vm_set_name, pair_index, _active_active_pair(tbinfo, pair_index))):
        raise OverlayCommandError(
            "pre-resolved MUX bridge does not match pair {} {}".format(
                pair_index, side))
    bridge = details["bridge"]
    ptf_port = details["ptf_port"]
    selected = details["selected_tor_port"]
    snapshot = details["before"]

    ptf_ofport = _ofport(vmhost, ptf_port)
    tor_ofport = _ofport(vmhost, selected)
    flows = [
        "table=0,priority=100,in_port={},actions=output:{}".format(ptf_ofport, tor_ofport),
        "table=0,priority=100,in_port={},actions=output:{}".format(tor_ofport, ptf_ofport),
    ]
    if details.get("soc_port"):
        # Preserve both ToRs' SOC paths while pinning only PTF server traffic.
        states = nic_forwarding_state(nic_simulator_client, details["soc_address"])
        current = snapshot_bridge(vmhost, bridge, 4)
        if (current["ports"] != snapshot["ports"]
                or nic_forwarding_state(nic_simulator_client, details["soc_address"]) != states):
            raise OverlayCommandError("{} changed while preparing its active-active pin".format(bridge))
        snapshot = details["before"] = current
        cookie = hex(_PIN_COOKIE_BASE | int(pair_index))
        soc_ofport = _ofport(vmhost, details["soc_port"])
        blocked_ofport = _ofport(vmhost, details["blocked_tor_port"])
        flows[1] += ",output:{}".format(soc_ofport)
        flows.append("table=0,priority=100,in_port={},actions=output:{}".format(
            blocked_ofport, soc_ofport))
        probe = details["probe_addresses"]
        probe_flows = [
            # Native LinkProber requests must still reach the PTF ICMP responder.
            "table=0,priority=101,in_port={},icmp,nw_src={},nw_dst={},"
            "icmp_type=8,icmp_code=0,actions=output:{},output:{}".format(
                blocked_ofport, probe["loopback_ipv4"], probe["server_ipv4"],
                ptf_ofport, soc_ofport),
            # Both ToRs observe replies to their shared Loopback2, as in the stock NIC.
            "table=0,priority=101,in_port={},icmp,nw_src={},nw_dst={},"
            "icmp_type=0,icmp_code=0,actions=output:{},output:{}".format(
                ptf_ofport, probe["server_ipv4"], probe["loopback_ipv4"],
                tor_ofport, blocked_ofport),
        ]
        # Install probe exceptions first so adding the pin never interrupts them.
        flows = ["cookie={},{}".format(cookie, flow) for flow in probe_flows + flows]
        rollback_stack.defer(
            "restore active-active pin on {}".format(bridge), _restore_active_active_pin,
            vmhost, snapshot, cookie, nic_simulator_client, details["soc_address"], states,
        )
    else:
        # Register the exact original state before the first destructive command.
        rollback_stack.defer("restore OVS flows on {}".format(bridge), restore_bridge, vmhost, snapshot)
        _run(vmhost, "sudo ovs-ofctl del-flows {}".format(bridge))
    for flow in flows:
        _run(vmhost, "sudo ovs-ofctl add-flow {} {}".format(
            bridge, shlex.quote(flow)
        ))
    return details


def mux_service_active(vmhost, port):
    port = int(port)
    result = _run(
        vmhost,
        "systemctl is-active mux-simulator-{}.service".format(port),
        ignore_errors=True,
    )
    try:
        rc = int(result.get("rc", 1))
    except (TypeError, ValueError) as error:
        raise OverlayCommandError(
            "MUX simulator service-state query returned an invalid rc") from error
    state = str(result.get("stdout", "")).strip()
    if rc == 0 and state == "active":
        return True
    if rc == 3 and state == "inactive":
        return False
    raise OverlayCommandError(
        "cannot prove MUX simulator service state (rc={}, state={!r})".format(
            rc, state))


def set_mux_service(vmhost, port, active):
    action = "start" if active else "stop"
    _run(vmhost, "sudo systemctl {} mux-simulator-{}.service".format(
        action, int(port)
    ))


def prepare_mux_overlay(vmhost, mux_server_info, tbinfo, rollback_stack,
                        duts, conn_graph_facts, mapping=None, nic_simulator_client=None):
    """Stop the task MUX service and pin only pairs 0/1/25/26/27."""
    if not mux_server_info or len(mux_server_info) != 3:
        raise OverlayCommandError("mux_server_info is unavailable")
    _server_ip, service_port, vm_set_name = mux_server_info
    if vm_set_name != tbinfo.get("group-name"):
        raise OverlayCommandError("MUX vm-set does not match tbinfo group-name")
    initially_active = mux_service_active(vmhost, service_port)
    rollback_stack.defer(
        "restore MUX simulator service",
        set_mux_service, vmhost, service_port, initially_active,
    )
    if initially_active:
        set_mux_service(vmhost, service_port, False)

    mapping = mapping or resolve_mux_overlay(
        vmhost, mux_server_info, tbinfo, duts, conn_graph_facts
    )
    for pair_index in FEATURE_PINNED_PAIRS:
        pin_bridge(
            vmhost, vm_set_name, pair_index, PAIR_SIDES[pair_index],
            rollback_stack, duts, tbinfo, conn_graph_facts,
            planned=mapping[pair_index], nic_simulator_client=nic_simulator_client,
        )
    return mapping


def _parse_vm_link(link):
    text = str(link)
    if "@" not in text or "." not in text.split("@", 1)[0]:
        raise OverlayCommandError("invalid stock T1 link {!r}".format(link))
    dut_port, ptf_index = text.split("@", 1)
    dut_index, port_index = dut_port.split(".", 1)
    try:
        return int(dut_index), int(port_index), int(ptf_index)
    except ValueError as error:
        raise OverlayCommandError(
            "invalid stock T1 link {!r}".format(link)
        ) from error


def resolve_vxlan_path_bridges(vmhost, vm_set_name, tbinfo, duts,
                               neighbors, conn_graph_facts):
    """Resolve the six A01--A03 DUT-facing OVS bridges from inventory facts."""
    vm_set_name = _validate_name(vm_set_name, "VM-set")
    hostnames = _dut_hostnames_by_side(duts, tbinfo)
    duts_by_index = {0: hostnames["upper"], 1: hostnames["lower"]}
    vlan_map = conn_graph_facts.get("device_vlan_map_list", {})
    if not isinstance(vlan_map, dict):
        raise OverlayCommandError("connection graph VLAN map is unavailable")
    topology = tbinfo.get("topo", {}).get("properties", {}).get(
        "topology", {}
    )
    vms = topology.get("VMs", {})
    resolved = {}
    for role in UNDERLAY_NEIGHBOR_ROLES:
        name = NEIGHBOR_NAMES[role]
        if role not in neighbors or name not in vms:
            raise OverlayCommandError("{} T1 neighbor is unavailable".format(name))
        eos_hostname = _validate_name(
            getattr(neighbors[role], "hostname", ""), "EOS hostname"
        )
        links = tuple(vms[name].get("vlans", ()))
        if len(links) != 2:
            raise OverlayCommandError(
                "{} must have exactly two DUT-facing links".format(name)
            )
        for ordinal, link in enumerate(links):
            dut_index, port_index, ptf_index = _parse_vm_link(link)
            if dut_index not in duts_by_index:
                raise OverlayCommandError(
                    "{} link {} has invalid DUT index {}".format(
                        name, ordinal, dut_index
                    )
                )
            bridge = t1_bridge_name(eos_hostname, ordinal)
            snapshot = snapshot_bridge(vmhost, bridge)
            ptf_port = t1_ptf_port_name(vm_set_name, ptf_index)
            vm_port = t1_vm_port_name(eos_hostname, ordinal)
            dut_hostname = duts_by_index[dut_index]
            dut_vlan = _pair_vlan(vlan_map, dut_hostname, port_index)
            matches = [
                port for port in snapshot["ports"]
                if str(port).endswith(".{}".format(dut_vlan))
            ]
            if len(matches) != 1:
                raise OverlayCommandError(
                    "{} {} DUT VLAN {} matches {} OVS ports".format(
                        name, dut_hostname, dut_vlan, len(matches)
                    )
                )
            dut_port = matches[0]
            if set(snapshot["ports"]) != {ptf_port, vm_port, dut_port}:
                raise OverlayCommandError(
                    "{} ports do not match VM, PTF and inventory-derived DUT"
                    .format(bridge)
                )
            resolved[(role, dut_index)] = {
                "role": role,
                "neighbor": name,
                "dut_index": dut_index,
                "dut_hostname": dut_hostname,
                "dut_port_index": port_index,
                "ptf_index": ptf_index,
                "bridge": bridge,
                "vm_port": vm_port,
                "ptf_port": ptf_port,
                "dut_port": dut_port,
                "before": snapshot,
            }
    if len(resolved) != 6:
        raise OverlayCommandError("exactly six A01--A03 VXLAN paths are required")
    return resolved


def prepare_vxlan_path_bridges(vmhost, vm_set_name, tbinfo, duts,
                               neighbors, conn_graph_facts, rollback_stack,
                               mapping=None):
    """Mirror UDP/4789 on only the six A01--A03 DUT/T1 bridges."""
    mapping = mapping or resolve_vxlan_path_bridges(
        vmhost, vm_set_name, tbinfo, duts, neighbors, conn_graph_facts)
    for details in mapping.values():
        bridge = details["bridge"]
        rollback_stack.defer(
            "restore VXLAN OVS flows on {}".format(bridge),
            restore_bridge, vmhost, details["before"],
        )
        dut_ofport = _ofport(vmhost, details["dut_port"])
        vm_ofport = _ofport(vmhost, details["vm_port"])
        ptf_ofport = _ofport(vmhost, details["ptf_port"])
        for ingress, forwarding in (
                (dut_ofport, (vm_ofport, ptf_ofport)),
                (vm_ofport, (dut_ofport, ptf_ofport))):
            flow = (
                "table=0,priority=200,udp,in_port={},tp_dst=4789,"
                "actions=output:{},output:{}"
            ).format(ingress, forwarding[0], forwarding[1])
            _run(vmhost, "sudo ovs-ofctl add-flow {} {}".format(
                bridge, shlex.quote(flow)
            ))
    return mapping


def assert_mux_overlay_restored(vmhost, mapping):
    """Prove selected bridge members and stable flow contracts match before-state."""
    failures = []
    for pair_index, details in sorted(mapping.items()):
        before = details["before"]
        try:
            after = snapshot_bridge(vmhost, details["bridge"], len(before["ports"]))
        except Exception as error:
            failures.append("pair {}: {}".format(pair_index, error))
            continue
        if (after["ports"] != before["ports"] or after["flows"] != before["flows"]
                or after.get("groups") != before.get("groups")):
            failures.append("pair {} OVS state differs from before-state".format(pair_index))
    if failures:
        raise OverlayCommandError("; ".join(failures))


def require_ptf_backplane(ptfhost):
    """Fail fast unless the stock PTF backplane exists before any mutation."""
    result = _run(ptfhost, "ip -j link show dev backplane", ignore_errors=True)
    if result.get("rc", 1) != 0:
        raise OverlayCommandError("PTF interface 'backplane' is unavailable")
    try:
        payload = json.loads(result.get("stdout", "[]"))
    except ValueError as error:
        raise OverlayCommandError("PTF backplane state is not valid JSON") from error
    if len(payload) != 1 or payload[0].get("ifname") != "backplane":
        raise OverlayCommandError("PTF backplane state is incomplete")
    return payload[0]
