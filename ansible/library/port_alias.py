#!/usr/bin/python

from ansible.module_utils.basic import AnsibleModule
import json
import re
import os
import copy
import tempfile

GENERIC_PORT_CONFIG_FILES = ("/host/port_config_generic.json", "/etc/sonic/port_config_generic.json")

try:
    import fcntl
except ImportError:
    fcntl = None

try:
    from sonic_py_common import multi_asic
except ImportError:
    print("Failed to import multi_asic")

try:
    from portconfig import parse_platform_json_file
except ImportError:
    parse_platform_json_file = None

DOCUMENTATION = '''
module: port_alias.py
Ansible_version_added:  2.0.0.2
short_description:   Find SONiC device port alias mapping if there is alias mapping
Description:
        Minigraph file is using SONiC device alias to describe the interface name,
        it's vendor and hardware platform dependent.
        This module is used to find the correct port configuration file
        for the hwsku and return Ansible ansible_facts.port_alias.
        The definition of this mapping is specified in http://github.com/sonic-net/sonic-buildimage/device
        You should build docker-sonic-mgmt from sonic-buildimage and run Ansible from sonic-mgmt docker container.

        Port config file lookup priority:
          1. platform.json (if hwsku.json exists alongside it and platform.json contains
             a non-empty "interfaces" section)
          2. port_config.ini (fallback, supports per-asic and per-slot paths)

        For multi-asic platforms, the port config for each asic will be parsed to get
        the port_alias information.
        When bringing up the testbed, port-alias will only contain external interfaces,
        so that vs image can come up with external interfaces.
    Input:
        hwsku num_asic
        inspect_config reads the saved Generic layout and peer baseline marker on the DUT.

    Return Ansible_facts:
    port_alias:  SONiC interface name or SONiC interface alias if alias is available

'''

EXAMPLES = '''
    - name: get hardware interface name
      port_alias: hwsku='ACS-MSN2700' num_asic=1
'''

RETURN = '''
      ansible_facts{
        port_alias: [Ethernet0, Ethernet4, ....],
        port_speed: {'Ethernet0':'40000', 'Ethernet4':'40000', ......},
        port_speed_is_platform_default: True when port_speed came from platform.json/hwsku.json
      }
'''

# Here are the expectation of files of device port_config.ini located, in case changed please modify it here
FILE_PATH = '/usr/share/sonic/device'
PORTMAP_FILE = 'port_config.ini'
ALLOWED_HEADER = ['name', 'lanes', 'alias', 'index', 'asic_port_name', 'role', 'speed',
                  'core_id', 'core_port_id', 'num_voq']

MACHINE_CONF = '/host/machine.conf'
ONIE_PLATFORM_KEY = 'onie_platform'
ABOOT_PLATFORM_KEY = 'aboot_platform'
NVIDIA_BF_PLATFORM_KEY = 'bf_platform'

PLATFORM_KEYS = [ONIE_PLATFORM_KEY, ABOOT_PLATFORM_KEY, NVIDIA_BF_PLATFORM_KEY]

KVM_PLATFORM = 'x86_64-kvm_x86_64-r0'

PLATFORM_JSON = 'platform.json'
HWSKU_JSON = 'hwsku.json'
INTF_KEY = "interfaces"
PORT_STR = "Ethernet"


class SonicPortAliasMap():
    """
    Retrieve SONiC device interface port alias mapping and port speed if they are definded

    """

    def __init__(self, hwsku):
        self.hwsku = hwsku
        # platform.json/hwsku.json carry a speed for every port, so those are platform defaults
        # rather than the explicit per-port overrides port_config.ini optionally provides.
        self.speed_is_platform_default = False
        return

    def get_platform_type(self):
        if not os.path.exists(MACHINE_CONF):
            return KVM_PLATFORM
        with open(MACHINE_CONF) as machine_conf:
            for line in machine_conf:
                tokens = line.split('=')
                key = tokens[0].strip()
                value = tokens[1].strip()
                if key in PLATFORM_KEYS:
                    return value
        return None

    def get_config_inputs(self, current_ports):
        from ansible.module_utils.port_layout import expand_modes
        from portconfig import BreakoutCfg, get_port_config

        platform = self.get_platform_type()
        platform_dir = os.path.join(FILE_PATH, platform)
        with open(os.path.join(platform_dir, PLATFORM_JSON)) as source:
            capabilities = json.load(source)
        path = self.get_portconfig_path()
        if path is None:
            raise ValueError("Cannot find installed port configuration for " + self.hwsku)
        base_ports, _, _ = get_port_config(hwsku=self.hwsku, platform=platform, port_config_file=path)
        return {
            "platform": platform, "hwsku": self.hwsku, "base_ports": base_ports,
            "cages": expand_modes(capabilities, BreakoutCfg), "current_ports": current_ports,
        }

    def generate_config(self, connections, vlan_map, min_subports, current_ports=None, fanouts=None, dut_name=None,
                        vlan_config=None, buffer_pools=None):
        from ansible.module_utils.generic_config_db import has_only_lossy_pools, read_generic_lookup
        from ansible.module_utils.port_layout import generate_port_config

        inputs = self.get_config_inputs(current_ports)
        hwsku_dir = os.path.join(FILE_PATH, inputs["platform"], self.hwsku)
        lookup = read_generic_lookup(hwsku_dir)
        if lookup is None and not has_only_lossy_pools(buffer_pools or {}):
            raise ValueError("pg_profile_lookup contains no speed/cable entries")
        result = generate_port_config(
            inputs["cages"], lookup, inputs["base_ports"], connections, vlan_map, min_subports,
            current_ports=current_ports, fanouts=fanouts, dut_name=dut_name, vlan_config=vlan_config)
        result.update(platform=inputs["platform"], hwsku=self.hwsku, profile="generic", active=False)
        return result

    def get_portconfig_path(self, slotid=None, asic_id=None):
        platform = self.get_platform_type()
        if platform is None:
            return None

        platform_dir = os.path.join(FILE_PATH, platform)
        hwsku_dir = os.path.join(platform_dir, self.hwsku)

        # JSON-first: check hwsku.json + platform.json with non-empty interfaces guard
        # (mirrors device_info.get_path_to_port_config_file logic)
        hwsku_json_file = os.path.join(hwsku_dir, HWSKU_JSON)
        if parse_platform_json_file is not None and os.path.isfile(hwsku_json_file):
            platform_json_file = os.path.join(platform_dir, PLATFORM_JSON)
            if os.path.isfile(platform_json_file):
                try:
                    with open(platform_json_file) as f:
                        platform_data = json.load(f)
                    interfaces = platform_data.get(INTF_KEY, None)
                    if interfaces is not None and len(interfaces) > 0:
                        return platform_json_file
                except (json.JSONDecodeError, ValueError, KeyError):
                    # platform.json is unreadable or malformed;
                    # fall through to port_config.ini.
                    pass

        # INI fallback
        if asic_id is None or asic_id == '':
            portconfig = os.path.join(
                FILE_PATH, platform, self.hwsku, PORTMAP_FILE)
        elif slotid is None or slotid == '':
            portconfig = os.path.join(
                FILE_PATH, platform, self.hwsku, str(asic_id), PORTMAP_FILE)
        else:
            portconfig = os.path.join(FILE_PATH, platform, self.hwsku, str(
                slotid), str(asic_id), PORTMAP_FILE)
        if os.path.exists(portconfig):
            return portconfig
        return None

    def _get_portmap_from_json(self, platform_json_path, asic_id=None, include_internal=False,
                               hostname=None, switchid=None, card_type=None):
        """Parse platform.json + hwsku.json and return the same tuple format as get_portmap()."""
        platform_dir = os.path.dirname(platform_json_path)
        hwsku_json_path = os.path.join(platform_dir, self.hwsku, HWSKU_JSON)

        (ports, _, _) = parse_platform_json_file(hwsku_json_path, platform_json_path)
        self.speed_is_platform_default = True
        aliases = []
        front_panel_aliases = []
        inband_aliases = []
        portmap = {}
        aliasmap = {}
        portspeed = {}
        indexmap = {}
        front_panel_asic_ifnames = {}
        front_panel_asic_id_map = {}
        asic_if_names = {}
        asic_if_ids = {}
        sysports = []

        for name in sorted(
            (n for n in ports.keys() if n.startswith(PORT_STR)),
            key=lambda x: int(x.replace(PORT_STR, ''))
        ):
            port_data = ports[name]
            alias = port_data.get('alias', name)
            speed = port_data.get('speed', None)
            index = port_data.get('index', '-1')
            role = port_data.get('role', 'Ext')

            if role == "Ext":
                front_panel_aliases.append(alias)
            if role == "Inb":
                inband_aliases.append(alias)

            add_port = False
            if role in {"Ext"} or (role in ["Int", "Inb", "Rec"] and include_internal):
                add_port = True
                aliases.append((alias, index))
                portmap[name] = alias
                aliasmap[alias] = name

                if asic_id is not None:
                    asic_if_names[alias] = name
                    asic_if_ids[alias] = "ASIC" + str(asic_id)
                    if role == "Ext":
                        front_panel_asic_ifnames[alias] = name
                        front_panel_asic_id_map[alias] = "ASIC" + str(asic_id)

            if speed is not None and add_port:
                portspeed[alias] = speed

            if index != '-1':
                indexmap[index] = name

        if include_internal and card_type == "linecard":
            aliases.append(("Cpu0/{}".format(asic_id if asic_id is not None else 0), -1))
        if asic_id is not None and card_type == "linecard":
            asic_if_names["Cpu0/{}".format(asic_id)] = "Cpu0"
            asic_if_ids["Cpu0/{}".format(asic_id)] = "ASIC" + str(asic_id)

        return (aliases, front_panel_aliases, inband_aliases, portmap, aliasmap, portspeed,
                front_panel_asic_ifnames, front_panel_asic_id_map,
                asic_if_names, asic_if_ids, sysports, indexmap)

    def get_portmap(self, asic_id=None, include_internal=False,
                    hostname=None, switchid=None, slotid=None, card_type=None):
        aliases = []
        front_panel_aliases = []
        inband_aliases = []
        portmap = {}
        aliasmap = {}
        portspeed = {}
        indexmap = {}
        # Front end interface asic names
        front_panel_asic_ifnames = {}
        front_panel_asic_id = {}
        # All asic names
        asic_if_names = {}
        asic_if_ids = {}
        sysports = []
        port_coreid_index = -1
        port_core_portid_index = -1
        num_voq_index = -1
        # default to Asic0 as minigraph.py parsing code has that assumption.
        asic_name = "Asic0" if asic_id is None else "asic" + str(asic_id)

        filename = self.get_portconfig_path(slotid, asic_id)
        if filename is None:
            raise Exception(
                "Something wrong when trying to find the portmap file, "
                "either the hwsku is not available or file location is not correct")

        if filename.endswith('.json'):
            return self._get_portmap_from_json(
                filename, asic_id, include_internal, hostname, switchid, card_type)

        with open(filename) as f:
            lines = f.readlines()
        alias_index = -1
        speed_index = -1
        role_index = -1
        asic_name_index = -1
        port_index = -1
        while len(lines) != 0:
            line = lines.pop(0)
            if re.match('^#', line):
                title = re.sub('#', '', line.strip().lower()).split()
                for text in title:
                    if text in ALLOWED_HEADER:
                        index = title.index(text)
                        if 'alias' in text:
                            alias_index = index
                        if 'speed' in text:
                            speed_index = index
                        if 'role' in text:
                            role_index = index
                        if 'asic_port_name' in text:
                            asic_name_index = index
                        if 'core_id' in text:
                            port_coreid_index = index
                        if 'core_port_id' in text:
                            port_core_portid_index = index
                        if 'num_voq' in text:
                            num_voq_index = index
                        if 'index' in text:
                            port_index = index
            else:
                # added support to parse recycle port
                if re.match('^Ethernet', line) or re.match('^Recirc', line):
                    mapping = line.split()
                    name = mapping[0]
                    sysport = {}
                    sysport['name'] = name
                    sysport['hostname'] = hostname
                    sysport['asic_name'] = asic_name
                    sysport['switchid'] = switchid
                    if (role_index != -1) and (len(mapping) > role_index):
                        role = mapping[role_index]
                    else:
                        role = 'Ext'
                    if alias_index != -1 and len(mapping) > alias_index:
                        alias = mapping[alias_index]
                    else:
                        alias = name
                    add_port = False

                    if role == "Ext":
                        front_panel_aliases.append(alias)
                    if role == "Inb":
                        inband_aliases.append(alias)

                    if role in {"Ext"} or (role in ["Int", "Inb", "Rec", "Dpc"] and include_internal):
                        add_port = True
                        aliases.append(
                            (alias, -1 if port_index == -1 or len(mapping) <= port_index else mapping[port_index]))
                        portmap[name] = alias
                        aliasmap[alias] = name

                        if (asic_name_index != -1) and (len(mapping) > asic_name_index):
                            asicifname = mapping[asic_name_index]
                            if asic_id is not None:
                                asic_if_names[alias] = asicifname
                                asic_if_ids[alias] = "ASIC" + str(asic_id)
                                if role == "Ext":
                                    front_panel_asic_ifnames[alias] = asicifname
                                    front_panel_asic_id[alias] = "ASIC" + str(asic_id)
                    if (speed_index != -1) and (len(mapping) > speed_index):
                        speed = mapping[speed_index]
                        sysport['speed'] = speed
                        if add_port is True:
                            portspeed[alias] = speed
                    if (port_coreid_index != -1) and (len(mapping) > port_coreid_index):
                        coreid = mapping[port_coreid_index]
                        sysport['coreid'] = coreid
                    if (port_core_portid_index != -1) and (len(mapping) > port_core_portid_index):
                        core_portid = mapping[port_core_portid_index]
                        sysport['core_portid'] = core_portid
                    if (num_voq_index != -1) and (len(mapping) > num_voq_index):
                        voq = mapping[num_voq_index]
                        sysport['num_voq'] = voq
                        sysports.append(sysport)
                    if port_index != -1 and len(mapping) > port_index:
                        indexmap[mapping[port_index]] = name

        # Special handling for the Cpu port
        if include_internal and card_type == "linecard":
            aliases.append(("Cpu0/{}".format(asic_id if asic_id is not None else 0), -1))
        if asic_id is not None and card_type == "linecard":
            asic_if_names["Cpu0/{}".format(asic_id)] = "Cpu0"
            asic_if_ids["Cpu0/{}".format(asic_id)] = "ASIC" + str(asic_id)
        if len(sysports) > 0:
            sysport = {}
            sysport['name'] = 'Cpu0'
            sysport['asic_name'] = asic_name
            sysport['speed'] = 10000
            sysport['switchid'] = switchid
            sysport['coreid'] = 0
            sysport['core_portid'] = 0
            sysport['num_voq'] = voq
            sysport['hostname'] = hostname
            sysports.insert(0, sysport)

        return (aliases, front_panel_aliases, inband_aliases, portmap, aliasmap, portspeed,
                front_panel_asic_ifnames, front_panel_asic_id,
                asic_if_names, asic_if_ids, sysports, indexmap)


def resolve_local_hwsku_json(hwsku, connections, device_root=FILE_PATH):
    matches = []
    for platform in sorted(os.listdir(device_root)) if os.path.isdir(device_root) else ():
        if "kvm" in platform.lower() or "simx" in platform.lower():
            continue
        pfile = os.path.join(device_root, platform, PLATFORM_JSON)
        hfile = os.path.join(device_root, platform, hwsku, HWSKU_JSON)
        if os.path.isfile(pfile) and os.path.isfile(hfile):
            with open(pfile) as pf, open(hfile) as hf:
                pdata, hdata = json.load(pf), json.load(hf)
            if pdata.get(INTF_KEY) and isinstance(hdata.get(INTF_KEY), dict):
                matches.append((pdata, hdata))
    if not matches:
        raise ValueError("Cannot find local platform.json/hwsku.json for fanout HWSKU " + hwsku)
    pdata, hdata = matches[0][0], copy.deepcopy(matches[0][1])
    if any(m[0][INTF_KEY] != pdata[INTF_KEY]
           or any(m[1][INTF_KEY].get(c) != hdata[INTF_KEY].get(c)
                  for c, props in pdata[INTF_KEY].items()
                  if "," in str(props.get("lanes", "")) or c in connections)
           for m in matches[1:]):
        raise ValueError("Ambiguous local metadata for fanout HWSKU " + hwsku)
    hdata[INTF_KEY] = {c: v for c, v in hdata[INTF_KEY].items()
                       if all(m[1][INTF_KEY].get(c) == v for m in matches[1:])}
    return pdata, hdata


def collect_local_fanouts(dut_name, device_conn, device_info, device_port_vlans,
                          inventory_hosts, device_root=FILE_PATH, restore_only=False):
    peers = sorted({link["peerdevice"] for link in device_conn.get(dut_name, {}).values() if link.get("peerdevice")})
    targets = {}
    for peer in peers:
        info = device_info.get(peer, {})
        is_sonic = info.get("Os") == "sonic" and "Fanout" in str(info.get("Type", ""))
        if restore_only and not is_sonic:
            continue
        if peer not in inventory_hosts or not is_sonic:
            raise ValueError("Generic paired breakout requires native SONiC fanout capabilities: " + peer)
        entry = {
            "hwsku": info["HwSku"],
            "connections": device_conn.get(peer, {}),
            "port_vlans": device_port_vlans.get(peer, {}),
        }
        if restore_only:
            entry.update(dut_name=dut_name, restore=True)
        else:
            entry["platform_json"], entry["hwsku_json"] = resolve_local_hwsku_json(
                info["HwSku"], entry["connections"], device_root)
        targets[peer] = entry
    return targets


def expand_fanout_facts(fanout_facts):
    if fanout_facts is None:
        return None
    from ansible.module_utils.port_layout import expand_modes

    expanded = {}
    for peer, spec in fanout_facts.items():
        if "cages" in spec and "base_ports" in spec:
            expanded[peer] = spec
            continue
        from portconfig import BreakoutCfg
        if parse_platform_json_file is None:
            raise ValueError("Installed SONiC portconfig parser is unavailable")
        with tempfile.TemporaryDirectory(prefix="generic-fanout-") as directory:
            pfile, hfile = os.path.join(directory, PLATFORM_JSON), os.path.join(directory, HWSKU_JSON)
            with open(pfile, "w") as pf, open(hfile, "w") as hf:
                json.dump(spec["platform_json"], pf)
                json.dump(spec["hwsku_json"], hf)
            base_ports, _, _ = parse_platform_json_file(hfile, pfile)
        item = {k: copy.deepcopy(v) for k, v in spec.items() if k not in ("platform_json", "hwsku_json")}
        item.update(base_ports=base_ports, cages=expand_modes(spec["platform_json"], BreakoutCfg))
        expanded[peer] = item
    return expanded


def main():
    module = AnsibleModule(
        argument_spec=dict(
            hwsku=dict(required=True, type='str'),
            num_asic=dict(type='int', required=False),
            include_internal=dict(required=False, type='bool', default=False),
            card_type=dict(type='str', required=False),
            hostname=dict(type='str', required=False),
            switchids=dict(type='list', required=False),
            slotid=dict(type='str', required=False),
            sort_by_index=dict(type='bool', required=False, default=True),
            generate_config=dict(type='bool', default=False),
            collect_local_fanouts=dict(type='bool', default=False),
            restore_only=dict(type='bool', default=False),
            inspect_config=dict(type='bool', default=False),
            topo_name=dict(type='str', default=''),
            device_conn=dict(type='dict', default={}),
            device_info=dict(type='dict', default={}),
            device_port_vlans=dict(type='dict', default={}),
            inventory_hosts=dict(type='list', elements='str', default=[]),
            device_root=dict(type='str', default=FILE_PATH),
            vlan_map=dict(type='dict', default={}),
            dhcp_servers=dict(type='list', elements='str', default=[]),
            dhcpv6_servers=dict(type='list', elements='str', default=[]),
            fanout_facts=dict(type='dict', default=None),
            fanout_layout=dict(type='dict', default=None),
            dut_name=dict(type='str', default=None),
            min_subports=dict(type='int', default=0)
        ),
        supports_check_mode=True
    )
    m_args = module.params
    try:
        if m_args.get('collect_local_fanouts'):
            targets = collect_local_fanouts(
                m_args['dut_name'], m_args['device_conn'], m_args['device_info'],
                m_args['device_port_vlans'], set(m_args['inventory_hosts']),
                device_root=m_args['device_root'], restore_only=m_args['restore_only'])
            fact_key = 'fanout_targets' if m_args['restore_only'] else 'fanout_port_config_facts'
            module.exit_json(ansible_facts={fact_key: targets})
            return
        if m_args.get('inspect_config'):
            if (m_args.get('topo_name') != 'generic'
                    and not any(os.path.isfile(p) for p in GENERIC_PORT_CONFIG_FILES)):
                module.exit_json(ansible_facts={
                    'generic_port_config_state': {'config': None, 'needs_restore': False}
                })
                return
            from ansible.module_utils.generic_config_db import (
                generic_port_config_state, set_generic_layout_active,
            )

            state = generic_port_config_state(m_args['hwsku'], m_args['dut_name'])
            if m_args.get('topo_name') != 'generic' and not module.check_mode:
                set_generic_layout_active(module, False)
            facts = {'generic_port_config_state': state}
            if m_args.get('topo_name') == 'generic':
                saved = state['config'] or {}
                saved_cfg = saved.get('config') or {}
                vlan = (saved_cfg.get('VLAN') or {}).get('Vlan1000') or {}
                if (not saved or int(saved.get('min_subports', 0)) != int(m_args['min_subports'])
                        or list(vlan.get('dhcp_servers', [])) != list(m_args['dhcp_servers'])
                        or list(vlan.get('dhcpv6_servers', [])) != list(m_args['dhcpv6_servers'])
                        or 'STATIC_ROUTE' not in saved_cfg
                        or bool(saved_cfg.get('INTERFACE')) != bool(saved_cfg.get('STATIC_ROUTE'))
                        or not saved.get('fanout_config')):
                    module.fail_json(msg="Generic layout is missing or out of date on {}; "
                                         "run add-topo before deploy-mg".format(m_args['dut_name'] or m_args['hwsku']))
                facts.update(generic_layout=saved, fanout_targets=saved['fanout_config'])
            module.exit_json(ansible_facts=facts)
            return
        if m_args.get('fanout_layout') is not None:
            from ansible.module_utils.port_layout import (
                build_csv_fanout_layout, fanout_running_matches, generate_fanout_config,
            )

            path = "/etc/sonic/config_db.json"
            inputs = SonicPortAliasMap(m_args['hwsku']).get_config_inputs(None)
            layout = m_args['fanout_layout']
            if layout.get("restore"):
                layout = build_csv_fanout_layout(
                    m_args.get('hostname') or m_args['hwsku'], m_args['hwsku'], layout['dut_name'],
                    inputs["cages"], inputs["base_ports"],
                    layout.get("connections", {}), layout.get("port_vlans", {}))
            lock_file = open("/var/lock/generic_fanout_config.lock", "w") if fcntl and not module.check_mode else None
            try:
                if lock_file is not None:
                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
                with open(path) as source:
                    startup = json.load(source)
                desired = generate_fanout_config(startup, layout, inputs["cages"])
                rc, out, err = module.run_command(["sonic-cfggen", "-d", "--print-data"])
                if rc != 0:
                    module.fail_json(msg="Failed to read native fanout CONFIG_DB: " + err)
                running = json.loads(out)
                startup_changed = desired != startup
                reload_needed = not fanout_running_matches(running, desired, layout, inputs["cages"])
                if startup_changed and not module.check_mode:
                    with tempfile.NamedTemporaryFile(mode="w", dir=module.tmpdir, delete=False) as target:
                        json.dump(desired, target, indent=4)
                        target.write("\n")
                    os.chmod(target.name, 0o600)
                    module.atomic_move(target.name, path)
                if reload_needed and not module.check_mode:
                    rc, _, err = module.run_command(["config", "reload", "-y", "-f"])
                    if rc != 0:
                        module.fail_json(msg="Failed to reload native fanout CONFIG_DB: " + err)
            finally:
                if lock_file is not None:
                    lock_file.close()
            module.exit_json(changed=startup_changed or reload_needed, reload_needed=reload_needed)
            return
        if m_args['generate_config']:
            from ansible.module_utils.generic_config_db import generic_port_config_path

            rc, out, err = module.run_command(["sonic-cfggen", "-d", "--print-data"])
            if rc != 0:
                module.fail_json(msg="Failed to read native CONFIG_DB for Generic port configuration: " + err)
            running = json.loads(out)
            current_ports = running.get("PORT")
            if not isinstance(current_ports, dict) or not current_ports:
                module.fail_json(msg="Running PORT configuration is missing for Generic service-port preservation")
            options = {}
            if m_args.get('fanout_facts') is not None:
                options.update(fanouts=expand_fanout_facts(m_args['fanout_facts']), dut_name=m_args.get('dut_name'))
            vlan_config = {"Vlan1000": {
                "id": 1000, "prefix": "192.168.0.1/21", "prefix_v6": "fc02:1000::1/64",
                "dhcp_servers": m_args["dhcp_servers"], "dhcpv6_servers": m_args["dhcpv6_servers"],
            }}
            result = SonicPortAliasMap(m_args['hwsku']).generate_config(
                m_args['device_conn'], m_args['vlan_map'], m_args['min_subports'],
                current_ports=current_ports, vlan_config=vlan_config,
                buffer_pools=running.get("BUFFER_POOL"), **options)
            if not result["routed_port_indices"]:
                module.fail_json(msg="Generic needs two compatible PTF data ports for routed and VLAN interfaces")
            if "fanout_config" in result and not module.check_mode:
                dest = generic_port_config_path()
                with tempfile.NamedTemporaryFile(mode="w", dir=module.tmpdir, delete=False) as target:
                    json.dump(result, target, indent=4)
                    target.write("\n")
                os.chmod(target.name, 0o600)
                module.atomic_move(target.name, dest)
                for legacy in GENERIC_PORT_CONFIG_FILES:
                    if legacy != dest and os.path.exists(legacy):
                        os.remove(legacy)
            module.exit_json(ansible_facts={'port_config': result})
            return
        aliases = []  # list of port aliases
        front_panel_aliases = []  # list of (front panel port aliases, port indexes)
        portmap = {}  # name to alias map
        aliasmap = {}  # alias to name map
        portspeed = {}  # alias to speed map
        sysports = []  # list of system ports
        indexmap = {}  # index to port name map
        front_panel_asic_ifnames = {}  # Map of interface aliases to interface names for front panel ports
        front_panel_asic_ifs_asic_id = {}  # Map of interface aliases to asic ids for front panel ports
        asic_if_names = {}   # Map of interface aliases to interface names for front panel ports
        asic_if_asic_ids = {}  # Map of interface aliases to asic ids
        # Chassis related info
        midplane_port_alias = []  # list of (midplane port aliases, port indexes)
        inband_port_alias = []  # list of (inband port aliases, port indexes)

        if 'card_type' in m_args and m_args['card_type'] == 'supervisor':
            midplane_port_alias.append(("Midplane", 0))
            if 'include_internal' in m_args and m_args['include_internal'] is True:
                aliases.append(("Midplane", -1))

            module.exit_json(ansible_facts={'port_alias': aliases,
                                            'front_panel_port_alias': front_panel_aliases,
                                            'midplane_port_alias': midplane_port_alias,
                                            'inband_port_alias': inband_port_alias,
                                            'port_name_map': portmap,
                                            'port_alias_map': aliasmap,
                                            'port_speed': portspeed,
                                            'port_speed_is_platform_default': False,
                                            'front_panel_asic_ifnames': [],
                                            'front_panel_asic_ids': [],
                                            'asic_if_names': [],
                                            'asic_if_asic_ids': [],
                                            'sysports': sysports,
                                            'port_index_map': indexmap})
            return
        allmap = SonicPortAliasMap(m_args['hwsku'])
        switchids = None
        slotid = None
        if 'switchids' in m_args and m_args['switchids'] is not None and len(m_args['switchids']):
            switchids = m_args['switchids']

        if 'slotid' in m_args and m_args['slotid'] is not None:
            slotid = m_args['slotid']
        # When this script is invoked on sonic-mgmt docker, num_asic
        # parameter is passed.
        if m_args['num_asic'] is not None:
            num_asic = m_args['num_asic']
        else:
            # When this script is run on the device, num_asic parameter
            # is not passed.
            try:
                num_asic = multi_asic.get_num_asics()
            except Exception:
                num_asic = 1
        # Modify KVM platform string based on num_asic
        global KVM_PLATFORM
        if num_asic == 4:
            KVM_PLATFORM = "x86_64-kvm_x86_64_4_asic-r0"
        if num_asic == 6:
            KVM_PLATFORM = "x86_64-kvm_x86_64_6_asic-r0"

        switchid = 0
        include_internal = False
        if 'include_internal' in m_args:
            include_internal = m_args['include_internal']
        hostname = ""
        if 'hostname' in m_args:
            hostname = m_args['hostname']
        card_type = None
        if 'card_type' in m_args:
            card_type = m_args['card_type']

        if card_type == 'linecard':
            midplane_port_alias.append(("Midplane", 0))  # midplane port is always the first port (after the mgmt port)
            if include_internal:
                aliases.append(("Midplane", -1))

        front_panel_aliases_set = set()
        inband_port_alias_set = set()
        for asic_id in range(num_asic):
            if switchids and asic_id is not None:
                switchid = switchids[asic_id]
            if num_asic == 1:
                asic_id = None
            (aliases_asic, front_panel_aliases_asic, inband_port_alias_asic, portmap_asic, aliasmap_asic,
             portspeed_asic, front_panel_asic, front_panel_asic_ids,
             asicifnames_asic, asicifids_asic, sysport_asic, indexmap_asic) = allmap.get_portmap(
                asic_id, include_internal, hostname, switchid, slotid, card_type)
            if aliases_asic is not None:
                aliases.extend(aliases_asic)
            if front_panel_aliases_asic is not None:
                front_panel_aliases_set.update(front_panel_aliases_asic)
            if inband_port_alias_asic is not None:
                inband_port_alias_set.update(inband_port_alias_asic)
            if portmap_asic is not None:
                portmap.update(portmap_asic)
            if aliasmap_asic is not None:
                aliasmap.update(aliasmap_asic)
            if portspeed_asic is not None:
                portspeed.update(portspeed_asic)
            if front_panel_asic is not None:
                front_panel_asic_ifnames.update(front_panel_asic)
            if front_panel_asic_ids is not None:
                front_panel_asic_ifs_asic_id.update(front_panel_asic_ids)
            if asicifnames_asic is not None:
                asic_if_names.update(asicifnames_asic)
            if asicifids_asic is not None:
                asic_if_asic_ids.update(asicifids_asic)
            if sysport_asic is not None:
                sysports.extend(sysport_asic)
            if indexmap_asic is not None:
                indexmap.update(indexmap_asic)

        # Sort the Interface Name needed in multi-asic
        if m_args['sort_by_index']:
            # Use the optional argument to enable opt out of sorting by index
            aliases.sort(key=lambda x: int(x[1]))

        # Get ASIC interface names list based on sorted aliases
        front_panel_asic_ifnames_list = []
        front_panel_asic_ifs_asic_id_list = []
        asic_ifnames_list = []
        asic_ifs_asic_id_list = []
        for k in aliases:
            if k[0] in front_panel_asic_ifnames:
                front_panel_asic_ifnames_list.append(
                    front_panel_asic_ifnames[k[0]])
                front_panel_asic_ifs_asic_id_list.append(
                    front_panel_asic_ifs_asic_id[k[0]])
            if k[0] in asic_if_names:
                asic_ifnames_list.append(asic_if_names[k[0]])
                asic_ifs_asic_id_list.append(asic_if_asic_ids[k[0]])

        # Get front panel and inband interface alias list based on sorted aliases
        for i, k in enumerate(aliases):
            if k[0] in front_panel_aliases_set:
                front_panel_aliases.append((k[0], i))
            if k[0] in inband_port_alias_set:
                inband_port_alias.append((k[0], i))

        module.exit_json(ansible_facts={'port_alias': [k[0] for k in aliases],
                                        'front_panel_port_alias': front_panel_aliases,
                                        'midplane_port_alias': midplane_port_alias,
                                        'inband_port_alias': inband_port_alias,
                                        'port_name_map': portmap,
                                        'port_alias_map': aliasmap,
                                        'port_speed': portspeed,
                                        'port_speed_is_platform_default': allmap.speed_is_platform_default,
                                        'front_panel_asic_ifnames': front_panel_asic_ifnames_list,
                                        'front_panel_asic_ifs_asic_id': front_panel_asic_ifs_asic_id_list,
                                        'asic_if_names': asic_ifnames_list,
                                        'asic_if_asic_ids': asic_ifs_asic_id_list,
                                        'sysports': sysports,
                                        'port_index_map': indexmap})

    except (IOError, OSError) as e:
        fail_msg = "IO error" + str(e)
        module.fail_json(msg=fail_msg)
    except Exception as e:
        fail_msg = "failed to find the correct port config for " + \
            m_args['hwsku'] + "\n" + str(e)
        module.fail_json(msg=fail_msg)


if __name__ == "__main__":
    main()
