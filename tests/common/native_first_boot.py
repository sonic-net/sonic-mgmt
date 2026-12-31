"""Controller-side expectations for the single-DUT, dual-stack T0 first-boot check."""
import hashlib
import json
from ipaddress import ip_address, ip_interface
from pathlib import Path


MARK_FACTS = ('minigraph_interfaces', 'minigraph_portchannels', 'minigraph_portchannel_interfaces',
              'minigraph_neighbors')


def read_first_boot_bundle(path, digest):
    data = Path(path).read_bytes()
    if hashlib.sha256(data).hexdigest() != digest.lower():
        raise ValueError("Topology facts do not match the job's expected SHA-256")
    bundle = json.loads(data)
    if (not isinstance(bundle, dict) or type(bundle.get('schema_version')) is not int or
            bundle['schema_version'] != 1 or 'schema_name' in bundle):
        raise ValueError("Expected a public version 1 topology-facts bundle")
    if not isinstance(bundle.get('metadata'), dict) or not isinstance(bundle.get('hosts'), dict):
        raise ValueError("Missing testbed metadata or hosts in topology facts")
    return bundle


def first_boot_facts(bundle, tbinfo, hostname, device):
    topo = tbinfo['topo']
    meta = bundle['metadata']
    if (topo['name'] != 't0' or topo['type'] != 't0' or tbinfo['duts'] != [hostname] or
            meta['testbed'] != tbinfo['conf-name'] or meta['duts'] != [hostname] or
            set(bundle['hosts']) != {hostname} or set(bundle['hosts'][hostname]) != {'default'}):
        raise ValueError("Topology facts do not match the selected single-DUT T0 testbed")
    port_map = {str(port): ptf for port, ptf in topo['ptf_map']['0'].items()}
    if not port_map or meta['ptf_map'] != port_map:
        raise ValueError("Topology facts do not match the testbed PTF port assignment")
    facts = bundle['hosts'][hostname]['default']['ansible_facts']
    if (device.get('asic_type') != 'vs' or type(device.get('num_asic')) is not int or device['num_asic'] != 1 or
            not device.get('hwsku') or
            facts['minigraph_hwsku'] != device['hwsku'] or facts['minigraph_hostname'] != hostname or
            facts['inventory_hostname'] != hostname):
        raise ValueError("Topology facts do not match the observed single-ASIC virtual switch")
    for key, kind in zip(MARK_FACTS, (list, dict, list, dict)):
        if not isinstance(facts[key], kind):
            raise ValueError(f"Invalid topology facts: {key}")
    if any(not isinstance(pc['members'], list) or not pc['members'] for pc in facts['minigraph_portchannels'].values()):
        raise ValueError("Invalid port-channel members in topology facts")

    properties = topo['properties']
    vms = properties['topology']['VMs']
    wires = facts['minigraph_neighbors']
    indices = facts['minigraph_port_indices']
    disabled = set(properties['topology'].get('disabled_host_interfaces', ()))
    if {indices[port] for port in wires} != {int(port) for port in port_map} - disabled:
        raise ValueError("Expected neighbors for every assigned, enabled port")
    channels = facts['minigraph_portchannels']
    declared = set()
    routed_links = set()
    for name in vms:
        members = {port for port, peer in wires.items() if peer['name'] == name}
        if not members or {indices[port] for port in members} != set(vms[name]['vlans']):
            raise ValueError(f"Neighbor wiring does not match the assignment for {name}")
        interfaces = properties['configuration'][name]['interfaces']
        routed = [(intf, ports) for intf, ports in interfaces.items() if not intf.startswith('Loopback') and
                  ('ipv4' in ports or 'ipv6' in ports)]
        if len(routed) != 1 or not all(f'ipv{v}' in routed[0][1] for v in (4, 6)):
            raise ValueError(f"Expected one dual-stack routed interface on {name}")
        intf, ports = routed[0]
        if intf.startswith('Port-Channel'):
            attached = [pc for pc, record in channels.items() if set(record['members']) == members]
            field = 'minigraph_portchannel_interfaces'
        else:
            attached = list(members)
            field = 'minigraph_interfaces'
        if len(attached) != 1:
            raise ValueError(f"Expected one DUT routed interface for {name}")
        for version in (4, 6):
            address = ip_interface(ports[f'ipv{version}']).ip
            if address.version != version:
                raise ValueError(f"Invalid IPv{version} peer address on {name}")
            declared.add((name, address))
            routed_links.add((field, attached[0], address))
    actual_links = [(key, row['attachto'], ip_address(row['peer_addr']))
                    for key in ('minigraph_interfaces', 'minigraph_portchannel_interfaces') for row in facts[key]]
    if (set(actual_links) != routed_links or len(actual_links) != len(routed_links) or
            set(channels) != {link for key, link, _ in routed_links if key == 'minigraph_portchannel_interfaces'}):
        raise ValueError("Routed interfaces do not match the testbed peers")
    peers = [(p['name'], ip_address(p['addr'])) for p in facts['minigraph_bgp']]
    if not peers or set(peers) != declared or len({addr for _, addr in peers}) != len(peers):
        raise ValueError("Topology facts do not match the declared dual-stack BGP peers")
    router_ids = [ip_address(lo['addr']) for lo in facts['minigraph_lo_interfaces'] if lo['name'] == 'Loopback0']
    ipv4 = [addr for addr in router_ids if addr.version == 4]
    if len(ipv4) != 1:
        raise ValueError("Expected one IPv4 Loopback0 address in topology facts")
    loops = properties['topology'].get('DUT', {}).get('loopback')
    if loops is not None and [ip_interface(addr).ip for addr in loops['ipv4']] != ipv4:
        raise ValueError("IPv4 Loopback0 does not match the selected topology override")
    return {key: facts[key] for key in MARK_FACTS}, {addr for _, addr in peers}, str(ipv4[0])


def native_router_ids_match(dut, expected):
    result = dut.shell('vtysh -c "show bgp summary json"', module_ignore_errors=True)
    if result['rc']:
        return False
    try:
        summary = json.loads(result['stdout'])
        return all(summary[family]['routerId'] == expected for family in ('ipv4Unicast', 'ipv6Unicast'))
    except (KeyError, TypeError, ValueError):
        return False
