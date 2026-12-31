#!/usr/bin/python

# This ansible module is for generate golden_config_db.json
# Currently, only enable dhcp_server feature and generated related configuration in MX device
# which has dhcp_server feature.


import copy
from jinja2 import Template
import logging
import json
import os
import re
import ipaddress

from ansible.module_utils.basic import AnsibleModule
from sonic_py_common import device_info, multi_asic
from ansible.module_utils.smartswitch_utils import smartswitch_hwsku_config, smartswitch_vlan_config

DOCUMENTATION = '''
module: generate_golden_config_db.py
author: Yaqiang Zhu (yaqiangzhu@microsoft.com)
short_description:   Generate golden_config_db.json
Description:
        When load_minigraph, SONiC support to use parameter --override_config to add configuration via
        golden_config_db.json. This module is to generate required /etc/sonic/golden_config_db.json
    Input:
        topo_name: Name of current topo
'''

GOLDEN_CONFIG_DB_PATH = "/etc/sonic/golden_config_db.json"
GOLDEN_CONFIG_DB_PATH_ORI = "/etc/sonic/golden_config_db.json.origin.backup"
TEMP_DHCP_SERVER_CONFIG_PATH = "/tmp/dhcp_server.json"
TEMP_SMARTSWITCH_CONFIG_PATH = "/tmp/smartswitch.json"
DUMMY_QUOTA = "dummy_single_quota"
MACSEC_PROFILE_PATH = '/tmp/profile.json'
# 9100 default minus the 32B MACsec overhead (SecTAG+ICV); frames above the ASIC
# MAX_FRAME limit are dropped once MACsec is applied.
MACSEC_MTU = '9068'
GOLDEN_CONFIG_TEMPLATE = 'golden_config_db_t2.j2'
GOLDEN_CONFIG_TEMPLATE_PATH = '/tmp/golden_config_db_t2.j2'
DNS_CONFIG_PATH = '/tmp/dns_config.json'

logger = logging.getLogger(__name__)

LOSSY_HWSKU = frozenset({'Arista-7060X6-64PE-C256S2', 'Arista-7060X6-64PE-C224O8',
                         'Mellanox-SN5600-C256S1', 'Mellanox-SN5600-C224O8',
                         'Arista-7060X6-64PE-B-C512S2', 'Arista-7060X6-64PE-B-C448O16',
                         'Mellanox-SN5640-C512S2', 'Mellanox-SN5640-C448O16',
                         'Mellanox-SN5640-C508O1X2', 'Mellanox-SN5640-O128X2', 'Mellanox-SN5640-C512X2',
                         "Mellanox-SN6600_LD-P64O128C2", "Mellanox-SN6600_LD-P128C2", "Mellanox-SN4280-O4X96"})


def is_full_lossy_hwsku(hwsku):
    """
    Return True if the platform is lossy-only and PFCWD should default to 'disable'.
    """
    return hwsku in LOSSY_HWSKU


def find_matching_breakout_mode(breakout_modes, num_ports, speed_mbps):
    """Find matching breakout mode in platform.json's breakout_modes dict.

    Returns (bmode_key, aliases_list) or (None, None) if no match found.
    """
    speed_g = speed_mbps // 1000
    for bmode_key, bmode_aliases in breakout_modes.items():
        bmode_clean = re.sub(r'\[.*\]', '', bmode_key)
        m = re.match(r'(\d+)x(\d+)G', bmode_clean)
        if not m or int(m.group(1)) != num_ports:
            continue
        default_speed_g = int(m.group(2))
        if default_speed_g == speed_g:
            return bmode_key, bmode_aliases
        bracket_match = re.search(r'\[(.*?)\]', bmode_key)
        if bracket_match:
            supported = [int(s.strip().replace('G', '')) for s in bracket_match.group(1).split(',')]
            if speed_g in supported:
                return bmode_key, bmode_aliases
    return None, None


def generate_port_table_from_platform(port_speeds, platform_json_path):
    """Generate a PORT table from port names/speeds + platform.json.

    For each physical cage in platform.json, finds which ports from port_speeds
    belong to it, determines the breakout mode, and generates PORT entries with
    correct lanes, aliases, indices, speed, and FEC.

    Args:
        port_speeds: dict of {port_name: speed_str} from minigraph
        platform_json_path: path to platform.json on the DUT

    Returns:
        dict of PORT table entries, or None on failure
    """
    if not os.path.isfile(platform_json_path):
        return None

    with open(platform_json_path) as f:
        platform_data = json.load(f)

    if 'interfaces' not in platform_data:
        return None

    plat_intfs = platform_data['interfaces']
    port_table = {}

    for cage_name in sorted(plat_intfs.keys(), key=lambda x: int(x.replace('Ethernet', ''))):
        cage_info = plat_intfs[cage_name]
        cage_base = int(cage_name.replace('Ethernet', ''))
        lane_str = cage_info.get('lanes', '')
        lane_list = [ln.strip() for ln in lane_str.split(',') if ln.strip()]
        total_lanes = len(lane_list)
        if total_lanes == 0:
            continue

        index_str = cage_info.get('index', '')
        index_list = [i.strip() for i in index_str.split(',') if i.strip()]
        breakout_modes = cage_info.get('breakout_modes', {})

        # Find which ports from port_speeds belong to this cage
        ports_in_cage = {}
        for pname, pspeed in port_speeds.items():
            if not pname.startswith('Ethernet') or not pname[8:].isdigit():
                continue
            pnum = int(pname[8:])
            if cage_base <= pnum < cage_base + total_lanes:
                ports_in_cage[pname] = int(pspeed)

        if not ports_in_cage:
            continue

        num_ports = len(ports_in_cage)
        speed_mbps = list(ports_in_cage.values())[0]

        # Find matching breakout mode for alias resolution
        _, aliases = find_matching_breakout_mode(breakout_modes, num_ports, speed_mbps)

        # Fallback alias generation
        if aliases is None:
            cage_idx = index_list[0] if index_list else str(cage_base // total_lanes + 1)
            if num_ports == 1:
                aliases = ['etp{}'.format(cage_idx)]
            else:
                aliases = ['etp{}{}'.format(cage_idx, chr(ord('a') + i)) for i in range(num_ports)]

        # Generate PORT entries
        lanes_per_port = total_lanes // num_ports
        sorted_port_names = sorted(ports_in_cage.keys(), key=lambda x: int(x[8:]))

        for sub_idx, port_name in enumerate(sorted_port_names):
            start_lane = sub_idx * lanes_per_port
            end_lane = start_lane + lanes_per_port
            sub_lanes = ','.join(lane_list[start_lane:end_lane])

            alias = aliases[sub_idx] if sub_idx < len(aliases) else port_name
            index = index_list[start_lane] if start_lane < len(index_list) else '1'

            port_entry = {
                'alias': alias,
                'lanes': sub_lanes,
                'speed': str(speed_mbps),
                'index': index,
                'admin_status': 'up',
                'mtu': '9100',
                'tpid': '0x8100',
                'pfc_asym': 'off'
            }

            if speed_mbps >= 200000:
                port_entry['fec'] = 'rs'

            port_table[port_name] = port_entry

    return port_table


class GenerateGoldenConfigDBModule(object):
    def __init__(self):
        self.module = AnsibleModule(argument_spec=dict(topo_name=dict(required=True, type='str'),
                                    port_index_map=dict(required=False, type='dict', default=None),
                                    port_config=dict(type='dict', default={}),
                                    finalize_generic_buffers=dict(type='bool', default=False),
                                    port_speeds=dict(required=False, type='dict', default=None),
                                    port_override_from_links=dict(required=False, type='bool', default=False),
                                    macsec_profile=dict(required=False, type='str', default=None),
                                    macsec_links=dict(required=False, type='list', default=[]),
                                    num_asics=dict(required=False, type='int', default=1),
                                    hwsku=dict(required=False, type='str', default=None),
                                    vm_configuration=dict(required=False, type='dict', default={}),
                                    prober_type=dict(required=False, type='str', default=None),
                                    neighbor_mode=dict(required=False, type='str', default=None),
                                    is_lit_mode=dict(required=False, type='bool', default=True),
                                    npu_index=dict(required=False, type='int', default=0),
                                    duts_list=dict(required=False, type='list', default=[]),
                                    dut_loopbacks=dict(required=False, type='dict', default={}),
                                    console_ports=dict(required=False, type='dict', default=None),
                                    bgp_confd_asn=dict(required=False, type='str', default=None),
                                    bgp_confd_peers=dict(required=False, type='str', default=None),
                                    enabled_dpu_indices=dict(required=False, type='list',
                                                             elements='int', default=None),
                                    lacp_fast_rate=dict(required=False, type='bool', default=False),
                                    device_conn=dict(required=False, type='dict', default={})),
                                    supports_check_mode=True)
        self.topo_name = self.module.params['topo_name']
        self.port_index_map = self.module.params['port_index_map']
        self.port_speeds = self.module.params['port_speeds']
        self.port_override_from_links = self.module.params['port_override_from_links']
        self.macsec_profile = self.module.params['macsec_profile']
        self.macsec_links = self.module.params['macsec_links']
        self.num_asics = self.module.params['num_asics']
        self.hwsku = self.module.params['hwsku']
        self.platform, dut_hwsku = device_info.get_platform_and_hwsku()
        # Use DUT's own hwsku as fallback only when port override is active
        if self.port_override_from_links and not self.hwsku and dut_hwsku:
            self.hwsku = dut_hwsku

        self.vm_configuration = self.module.params['vm_configuration']
        self.prober_type = self.module.params['prober_type']
        self.neighbor_mode = self.module.params['neighbor_mode']
        self.is_lit_mode = self.module.params['is_lit_mode']
        self.bgp_confd_asn = self.module.params['bgp_confd_asn']
        self.bgp_confd_peers = self.module.params['bgp_confd_peers']
        self.npu_index = self.module.params['npu_index']
        self.duts_list = self.module.params['duts_list']
        self.dut_loopbacks = self.module.params['dut_loopbacks']
        self.console_ports = self.module.params['console_ports']
        self.enabled_dpu_indices = self.module.params['enabled_dpu_indices']
        self.lacp_fast_rate = self.module.params['lacp_fast_rate']
        self.device_conn = self.module.params['device_conn'] or {}
        self.generic = None
        self.finalize_generic_buffers = self.module.params['finalize_generic_buffers']
        layout = self.module.params['port_config']
        if self.topo_name == "generic":
            from ansible.module_utils.generic_config_db import GenericConfigDB

            if self.port_override_from_links:
                self.module.fail_json(msg="Generic port_config cannot be combined with port_override_from_links")
            self.generic = GenericConfigDB(self.module, layout, dut_hwsku)
        elif layout or self.finalize_generic_buffers:
            self.module.fail_json(msg="port_config and finalize_generic_buffers are only supported on Generic")

    def _update_config_db_in_ns(self, config, table, value, namespaces_to_update='asic'):
        """Update a table entry across all ASIC namespaces for multi-ASIC platforms.

        Args:
            config: Dict with the original config db content to update.
            table: The config table path to update, using '/' to denote nested levels.
                   e.g. "DEVICE_METADATA/localhost" navigates to asicN -> DEVICE_METADATA -> localhost.
            value: A dict of field-value pairs to merge at the resolved path.
            namespaces_to_update: Specifies which namespaces to update. can be "asic" or "localhost" or "all"

        Returns:
            Updated config as a JSON string.
        """

        if namespaces_to_update == "localhost":
            ns_to_update = ["localhost"]
        elif namespaces_to_update == "all":
            ns_to_update = ["localhost"] + ["asic{}".format(asic) for asic in range(self.num_asics)]
        else:
            ns_to_update = ["asic{}".format(asic) for asic in range(self.num_asics)]
        path_parts = table.split("/")
        for ns in ns_to_update:
            ns_cfg = config.get(ns)
            if ns_cfg is None:
                continue
            target = ns_cfg
            for part in path_parts:
                target = target.setdefault(part, {})
            target.update(value)
        return config

    def _macsec_profile_names(self):
        """Every profile the golden config must carry: the global macsec_profile
        plus each profile named by a macsec_links entry, in first-seen order."""
        names = []
        for name in [self.macsec_profile] + [link.get('profile') for link in self.macsec_links]:
            name = str(name) if name is not None else None
            if name and name not in names:
                names.append(name)
        return names

    def _render_macsec_config(self):
        if not self.macsec_profile:
            return {}

        with open(MACSEC_PROFILE_PATH) as f:
            macsec_profiles = json.load(f)
        if self.macsec_profile not in macsec_profiles:
            return {}

        return self._render_one_macsec_profile(self.macsec_profile)

    @staticmethod
    def _merge_macsec_profile_render(dst, src):
        """Merge one profile's template render into ``dst`` (both carry the same
        MACSEC_PROFILE layout: top-level on single-ASIC, per-asicN on multi-ASIC)."""
        for key, value in src.items():
            if key == 'MACSEC_PROFILE':
                dst.setdefault(key, {}).update(value)
            elif isinstance(value, dict) and 'MACSEC_PROFILE' in value:
                dst.setdefault(key, {}).setdefault('MACSEC_PROFILE', {}).update(value['MACSEC_PROFILE'])
            else:
                dst.setdefault(key, value)
        return dst

    def generate_mgfx_golden_config_db(self):
        rc, out, err = self.module.run_command("sonic-cfggen -H -m -j /etc/sonic/init_cfg.json --print-data")
        if rc != 0:
            self.module.fail_json(msg="Failed to get config from minigraph: {}".format(err))

        # Generate config table from init_cfg.ini
        ori_config_db = json.loads(out)

        golden_config_db = {}
        if "DEVICE_METADATA" in ori_config_db:
            golden_config_db["DEVICE_METADATA"] = ori_config_db["DEVICE_METADATA"]
            if ("localhost" in golden_config_db["DEVICE_METADATA"] and
               "default_pfcwd_status" in golden_config_db["DEVICE_METADATA"]["localhost"]):
                golden_config_db["DEVICE_METADATA"]["localhost"]["default_pfcwd_status"] = "disable"

        if self.topo_name == "mx":
            golden_config_db.update(self.generate_mx_golden_config_db())
        return json.dumps(golden_config_db, indent=4)

    def generate_mx_golden_config_db(self):
        """
        If FEATURE table in init_cfg.json contains dhcp_server, enable it.
        And add dhcp_server related configuration
        """
        rc, out, err = self.module.run_command("sonic-cfggen -H -m -j /etc/sonic/init_cfg.json --print-data")
        if rc != 0:
            self.module.fail_json(msg="Failed to get config from minigraph: {}".format(err))

        # Generate FEATURE table from init_cfg.ini
        ori_config_db = json.loads(out)
        if "FEATURE" not in ori_config_db or "dhcp_server" not in ori_config_db["FEATURE"]:
            return {}

        ori_config_db["FEATURE"]["dhcp_server"]["state"] = "enabled"
        gold_config_db = {
            "FEATURE": copy.deepcopy(ori_config_db["FEATURE"]),
            "PORT": copy.deepcopy(ori_config_db["PORT"])
        }

        # Generate dhcp_server related configuration
        rc, out, err = self.module.run_command("cat {}".format(TEMP_DHCP_SERVER_CONFIG_PATH))
        if rc != 0:
            self.module.fail_json(msg="Failed to get dhcp_server config: {}".format(err))
        if self.port_index_map is None or self.port_index_map == {}:
            self.module.fail_json(msg="port_index_map is missing")
        dhcp_server_config_obj = json.loads(out)
        # Update DHCP_SERVER_IPV4_PORT based on port index map
        dhcp_server_port_config = {}
        for key, value in dhcp_server_config_obj["DHCP_SERVER_IPV4_PORT"].items():
            splits = key.split("|")
            new_key = "{}|{}".format(splits[0], self.port_index_map[splits[1]])
            dhcp_server_port_config[new_key] = value
        dhcp_server_config_obj["DHCP_SERVER_IPV4_PORT"] = dhcp_server_port_config

        gold_config_db.update(dhcp_server_config_obj)
        return gold_config_db

    def generate_full_lossy_golden_config_db(self):
        rc, out, err = self.module.run_command("sonic-cfggen -H -m -j /etc/sonic/init_cfg.json --print-data")
        if rc != 0:
            self.module.fail_json(msg="Failed to get config from minigraph: {}".format(err))

        # Generate config table from init_cfg.ini
        ori_config_db = json.loads(out)

        golden_config_db = {}
        if "DEVICE_METADATA" in ori_config_db:
            golden_config_db["DEVICE_METADATA"] = ori_config_db["DEVICE_METADATA"]
            if ("localhost" in golden_config_db["DEVICE_METADATA"] and
               "default_pfcwd_status" in golden_config_db["DEVICE_METADATA"]["localhost"]):
                golden_config_db["DEVICE_METADATA"]["localhost"]["default_pfcwd_status"] = "disable"
                golden_config_db["DEVICE_METADATA"]["localhost"]["buffer_model"] = "traditional"

        return json.dumps(golden_config_db, indent=4)

    def check_version_for_bmp(self):
        output_version = device_info.get_sonic_version_info()
        build_version = output_version['build_version']

        if re.match(r'^(\d{6})', build_version):
            version_number = int(re.findall(r'\d{6}', build_version)[0])
            if version_number < 202411:
                return False
        elif re.match(r'^internal-(\d{6})', build_version):
            internal_version_number = int(re.findall(r'\d{6}', build_version)[0])
            if internal_version_number < 202411:
                return False
        else:
            return True
        return True

    def is_bmc_device(self):
        return device_info.get_localhost_info('type') == 'NetworkBmc'

    def has_otel_image(self):
        rc, out, _ = self.module.run_command("docker images --format '{{.Repository}}'")
        if rc != 0:
            return False
        repos = [line.strip().lower() for line in out.splitlines() if line.strip()]
        return "docker-sonic-otel" in repos

    def get_port_config_path(self, asic_id):
        platform = device_info.get_platform()
        hwsku = device_info.get_hwsku()

        return "/usr/share/sonic/device/{}/{}/{}/port_config.ini".format(
                platform, hwsku, asic_id)

    def get_config_from_minigraph_multiasic(self):
        full_config = {}
        cmd = "sonic-cfggen -H -m -j /etc/sonic/init_cfg.json --print-data"
        # get the config for the host
        rc, out, err = self.module.run_command(cmd)
        if rc != 0:
            self.module.fail_json(
                msg="Failed to get config from minigraph for namespace {}: {}".format("localhost", err))
        full_config["localhost"] = json.loads(out)

        # get the config for asic namespaces
        for asic_id in range(self.num_asics):
            ns = "asic{}".format(asic_id)
            port_config_path = self.get_port_config_path(asic_id)
            asic_cmd = f"{cmd} -n {ns} -p {port_config_path}"
            rc, out, err = self.module.run_command(asic_cmd)
            if rc != 0:
                self.module.fail_json(msg="Failed to get config from minigraph for namespace {}: {}".format(ns, err))
            full_config[ns] = json.loads(out)
        return full_config

    def get_config_from_minigraph(self):
        rc, out, err = self.module.run_command("sonic-cfggen -H -m -j /etc/sonic/init_cfg.json --print-data")
        if rc != 0:
            self.module.fail_json(msg="Failed to get config from minigraph: {}".format(err))
        return out

    def get_multiasic_feature_config(self):
        rc, out, err = self.module.run_command("show runningconfiguration all")
        if rc != 0:
            self.module.fail_json(msg="Failed to get config from runningconfiguration: {}".format(err))
        config = json.loads(out)
        # From the running configure, only keep the key "FEATURE"
        for namespace, ns_data in config.items():
            config[namespace] = {k: ns_data[k] for k in ns_data if k == "FEATURE"}
        return config

    def overwrite_feature_golden_config_db_multiasic(self, config, feature_key, auto_restart="enabled",
                                                     state="enabled", feature_data=None):
        full_config = json.loads(config)
        if "FEATURE" not in full_config.get("localhost", {}):
            # Merge running config FEATURE into existing config instead of replacing,
            # to preserve other tables (e.g. BGP_DEVICE_GLOBAL) already in full_config.
            feature_config = self.get_multiasic_feature_config()
            for ns, ns_data in feature_config.items():
                if ns in full_config:
                    full_config[ns].update(ns_data)
                else:
                    full_config[ns] = ns_data

        gold_config_db = full_config

        if feature_data is None:
            feature_data = {
                feature_key: {
                    "auto_restart": auto_restart,
                    "check_up_status": "false",
                    "delayed": "False",
                    "has_global_scope": "False",
                    "has_per_asic_scope": "True",
                    "high_mem_alert": "disabled",
                    "set_owner": "local",
                    "state": state,
                    "support_syslog_rate_limit": "false"
                }
            }

        for namespace, ns_data in gold_config_db.items():
            if "FEATURE" in ns_data:
                feature_section = ns_data["FEATURE"]
                feature_section.update(feature_data)
                ns_data["FEATURE"] = feature_section
            else:
                ns_data["FEATURE"] = feature_data

        return json.dumps(gold_config_db, indent=4)

    def overwrite_feature_golden_config_db_singleasic(self, config, feature_key,
                                                      auto_restart="enabled", state="enabled"):
        full_config = config
        onlyFeature = config == "{}"  # FEATURE needs special handling since it does not support incremental update.
        if config == "{}":
            full_config = self.get_config_from_minigraph()

        ori_config_db = json.loads(full_config)
        if "FEATURE" not in ori_config_db:
            full_config = self.get_config_from_minigraph()
            feature_config_db = json.loads(full_config)
            ori_config_db["FEATURE"] = feature_config_db.get("FEATURE", {})

        # Append the specified feature section to the original "FEATURE" section
        ori_config_db.setdefault("FEATURE", {}).setdefault(feature_key, {}).update({
            "auto_restart": auto_restart,
            "check_up_status": "false",
            "delayed": "False",
            "has_global_scope": "True",
            "has_per_asic_scope": "False",
            "high_mem_alert": "disabled",
            "set_owner": "local",
            "state": state,
            "support_syslog_rate_limit": "false"
        })

        # Create the gold_config_db dictionary with both "FEATURE" and the specified feature section
        if onlyFeature:
            gold_config_db = {
                "FEATURE": copy.deepcopy(ori_config_db["FEATURE"])
            }
        else:
            gold_config_db = ori_config_db

        return json.dumps(gold_config_db, indent=4)

    def apply_bmc_feature_allowlist(self, config, enabled_features):
        enabled_features = set(enabled_features)
        full_config = self.get_config_from_minigraph() if config == "{}" else config
        ori_config_db = json.loads(full_config)
        minigraph_config = json.loads(self.get_config_from_minigraph())
        feature_section = copy.deepcopy(minigraph_config.get("FEATURE", {}))
        feature_section.update(ori_config_db.get("FEATURE", {}))
        self._apply_bmc_feature_allowlist_to_features(feature_section, enabled_features)
        ori_config_db["FEATURE"] = feature_section

        if config == "{}":
            gold_config_db = {
                "FEATURE": copy.deepcopy(ori_config_db["FEATURE"])
            }
        else:
            gold_config_db = ori_config_db

        return json.dumps(gold_config_db, indent=4)

    def _apply_bmc_feature_allowlist_to_features(self, feature_section, enabled_features):
        for feature, feature_data in feature_section.items():
            if not isinstance(feature_data, dict):
                continue
            if feature in enabled_features:
                feature_data["state"] = "enabled"
            else:
                feature_data["auto_restart"] = "disabled"
                feature_data["state"] = "disabled"

    def get_portchannle_config(self, vm_configuration):
        portchannel_configs = []

        for device_name, device_data in vm_configuration.items():
            # Only process T0 neighbors
            if not device_name.endswith("T0"):
                continue

            interfaces = device_data.get("interfaces", {})
            for intf_name, intf_config in interfaces.items():
                if "Port-Channel" in intf_name and '.' in intf_name:
                    base, sub_id = intf_name.split('.')
                    base = base.replace("Port-Channel", "PortChannel")

                    # Handle IPv4
                    ipv4_addr = intf_config.get("ipv4")
                    if ipv4_addr:
                        try:
                            network_v4 = ipaddress.IPv4Interface(ipv4_addr).network
                            subinterface_ipv4 = str(network_v4)
                            portchannel_configs.append((device_name, base, sub_id, subinterface_ipv4))
                        except Exception as e:
                            raise ValueError("Error parsing IPv4 on {}: {}".format(intf_name, e))

                    # Handle IPv6
                    ipv6_addr = intf_config.get("ipv6")
                    if ipv6_addr:
                        try:
                            iface_v6 = ipaddress.IPv6Interface(ipv6_addr)
                            new_ip = str(iface_v6.ip - 1)
                            subnet = "{}/{}".format(new_ip, iface_v6.network.prefixlen)
                            portchannel_configs.append((device_name, base, sub_id, subnet))
                        except Exception as e:
                            raise ValueError("Error parsing IPv6 on {}: {}".format(intf_name, e))

        if not portchannel_configs:
            raise ValueError("No valid Port-Channel subinterface found in any T0 neighbor")

        return portchannel_configs

    def get_bgp_config(self, vm_configuration):

        vrf_name = "Vrf_Q10DDOS"
        bgp_neighbors = {}
        for device_name, config in self.vm_configuration.items():
            if not device_name.endswith("T0"):
                continue  # Skip non-T0 devices
            interfaces = config.get("interfaces", {})
            subintf_exists = any(
                "Port-Channel" in intf_name and '.' in intf_name
                for intf_name in interfaces
            )
            if not subintf_exists:
                continue  # Skip if no Port-Channel subinterfaces

            bgp = config.get("bgp", {})
            local_asn = bgp.get("asn")
            peers = bgp.get("peers", {})
            if not peers:
                continue  # Skip if no BGP peers
            ipv4_count = 0
            ipv6_count = 0

            for peer_asn, neighbor_list in peers.items():
                for idx, ip in enumerate(neighbor_list):
                    try:
                        ip_obj = ipaddress.ip_address(ip)
                        local_ip = str(ip_obj)
                        neighbor_ip = str(ip_obj + 1)
                        if isinstance(ip_obj, ipaddress.IPv4Address):
                            if ipv4_count == 0:
                                neighbor_key = neighbor_ip
                            else:
                                neighbor_key = "{}|{}".format(vrf_name, neighbor_ip)
                            ipv4_count += 1

                        else:
                            if ipv6_count == 0:
                                neighbor_key = neighbor_ip
                            else:
                                neighbor_key = "{}|{}".format(vrf_name, neighbor_ip)
                            ipv6_count += 1

                        bgp_neighbors[neighbor_key] = {
                            "admin_status": "up",
                            "name": device_name,
                            "holdtime": "10",
                            "keepalive": "3",
                            "rrclient": "0",
                            "local_addr": local_ip,
                            "asn": local_asn,
                            "nhopself": "0"
                        }
                    except ipaddress.AddressValueError:
                        print("[ERROR] Invalid IPv4 address in {}: {}".format(device_name, ip))
        return bgp_neighbors

    def generate_filterleaf_golden_config_db(self):
        rc, out, err = self.module.run_command("sonic-cfggen -H -m -j /etc/sonic/init_cfg.json --print-data")
        if rc != 0:
            self.module.fail_json(msg="Failed to get config from minigraph: {}".format(err))

        # Generate FEATURE table from init_cfg.ini
        ori_config_db = json.loads(out)
        if "DEVICE_METADATA" not in ori_config_db or "localhost" not in ori_config_db["DEVICE_METADATA"]:
            return "{}"

        if "FEATURE" not in ori_config_db \
                or "dhcp_relay" not in ori_config_db["FEATURE"]:
            return "{}"
        ori_config_db["FEATURE"]["dhcp_relay"]["state"] = "disabled"

        if "VRF" not in ori_config_db:
            ori_config_db["VRF"] = {}
        ori_config_db["VRF"]["Vrf_Q10DDOS"] = {}

        if "VLAN_SUB_INTERFACE" not in ori_config_db:
            ori_config_db["VLAN_SUB_INTERFACE"] = {}

        portchannel_configs = self.get_portchannle_config(self.vm_configuration)

        for device_name, base_interface, vlan, ip_subnet in portchannel_configs:
            base_interface = base_interface + '.' + vlan
            if vlan in ['7', '9', '11', '13']:
                ori_config_db["VLAN_SUB_INTERFACE"][base_interface] = {}
                ori_config_db["VLAN_SUB_INTERFACE"]["{}|{}".format(base_interface, ip_subnet)] = {}
            else:
                ori_config_db["VLAN_SUB_INTERFACE"][base_interface] = {
                    "vrf_name": "Vrf_Q10DDOS"
                }
                ori_config_db["VLAN_SUB_INTERFACE"]["{}|{}".format(base_interface, ip_subnet)] = {}

        bgp_neighbors = self.get_bgp_config(self.vm_configuration)
        ori_config_db["BGP_NEIGHBOR"] = bgp_neighbors

        gold_config_db = {
            "DEVICE_METADATA": copy.deepcopy(ori_config_db["DEVICE_METADATA"]),
            "FEATURE": copy.deepcopy(ori_config_db["FEATURE"]),
            "VRF": copy.deepcopy(ori_config_db["VRF"]),
            "VLAN_SUB_INTERFACE": copy.deepcopy(ori_config_db["VLAN_SUB_INTERFACE"]),
            "BGP_NEIGHBOR": copy.deepcopy(ori_config_db["BGP_NEIGHBOR"]),
        }

        return json.dumps(gold_config_db, indent=4)

    def generate_smartswitch_golden_config_db(self):
        rc, out, err = self.module.run_command("sonic-cfggen -H -m -j /etc/sonic/init_cfg.json --print-data")
        if rc != 0:
            self.module.fail_json(msg="Failed to get config from minigraph: {}".format(err))

        ori_config_db = json.loads(out)
        if "DEVICE_METADATA" not in ori_config_db or "localhost" not in ori_config_db["DEVICE_METADATA"]:
            return "{}"
        ori_config_db["DEVICE_METADATA"]["localhost"]["subtype"] = "SmartSwitch"
        hwsku = ori_config_db["DEVICE_METADATA"]["localhost"].get("hwsku", None)

        if "FEATURE" not in ori_config_db \
                or "dhcp_server" not in ori_config_db["FEATURE"] \
                or "dhcp_relay" not in ori_config_db["FEATURE"]:
            return "{}"
        ori_config_db["FEATURE"]["dhcp_server"]["state"] = "enabled"
        ori_config_db["FEATURE"]["dhcp_relay"]["state"] = "enabled"

        if "PORT" not in ori_config_db or "INTERFACE" not in ori_config_db:
            return "{}"

        # Filter PORT entries: YANG validation requires the 'lanes' leaf for
        # every PORT_LIST entry.  sonic-cfggen may emit PORT entries (e.g. from
        # init_cfg.json or internal ports) that lack 'lanes', which causes
        # 'config load_minigraph --override_config' to abort.  Exclude them so
        # the golden config remains YANG-valid; those ports will keep their
        # minigraph-generated values.
        ori_config_db["PORT"] = {
            k: v for k, v in ori_config_db["PORT"].items() if "lanes" in v
        }

        if hwsku not in smartswitch_hwsku_config:
            return "{}"

        if "DPUS" not in ori_config_db:
            ori_config_db["DPUS"] = {}

        if "CHASSIS_MODULE" not in ori_config_db:
            ori_config_db["CHASSIS_MODULE"] = {}

        if "DHCP_SERVER_IPV4_PORT" not in ori_config_db:
            ori_config_db["DHCP_SERVER_IPV4_PORT"] = {}

        hwsku_config = smartswitch_hwsku_config[hwsku]
        dpu_num = hwsku_config["dpu_num"]

        # All DPU config entries are always emitted for every DPU supported by
        # the hwsku. The `enabled_dpus` testbed entry only controls which DPUs
        # are administratively brought up (admin_status=up); the rest are
        # generated with admin_status=down. When the testbed.yaml does not
        # specify an `enabled_dpus:` mapping for this DUT (parameter is None),
        # fall back to enabling every DPU supported by the hwsku (legacy
        # behavior). An explicitly-passed empty list means "no DPUs admin-up".
        if self.enabled_dpu_indices is None:
            enabled_dpu_set = set(range(dpu_num))
        else:
            enabled_dpu_set = {int(i) for i in self.enabled_dpu_indices if 0 <= int(i) < dpu_num}

        vlan_cfg = smartswitch_vlan_config.get(self.npu_index, smartswitch_vlan_config[0])
        vlan_name = vlan_cfg["vlan_name"]

        ori_config_db["VLAN"] = {
            vlan_name: {"vlanid": vlan_cfg["vlanid"]}
        }
        ori_config_db["VLAN_INTERFACE"] = {
            vlan_name: {},
            "{}|{}".format(vlan_name, vlan_cfg["vlan_interface_ip"]): {}
        }
        ori_config_db["VLAN_MEMBER"] = {}

        for i in range(dpu_num):
            port_index = hwsku_config["base"] + i * hwsku_config["step"] \
                if "base" in hwsku_config and "step" in hwsku_config else i
            port_key = hwsku_config["port_key"].format(port_index)
            dpu_key = hwsku_config["dpu_key"].format(i)
            is_enabled = i in enabled_dpu_set
            admin_status = "up" if is_enabled else "down"

            if port_key in ori_config_db["PORT"]:
                ori_config_db["PORT"][port_key]["admin_status"] = admin_status

            # Remove any minigraph-generated INTERFACE entries for DPU dataplane ports
            keys_to_remove = [k for k in ori_config_db["INTERFACE"]
                              if k == port_key or k.startswith(port_key + "|")]
            for k in keys_to_remove:
                del ori_config_db["INTERFACE"][k]

            vlan_member_key = "{}|{}".format(vlan_name, port_key)
            ori_config_db["VLAN_MEMBER"][vlan_member_key] = {"tagging_mode": "untagged"}

            ori_config_db["CHASSIS_MODULE"]["DPU{}".format(i)] = {"admin_status": admin_status}

            if dpu_key not in ori_config_db["DPUS"]:
                ori_config_db["DPUS"][dpu_key] = {}
            ori_config_db["DPUS"][dpu_key]["midplane_interface"] = dpu_key

            key = "bridge-midplane|dpu{}".format(i)
            if key not in ori_config_db["DHCP_SERVER_IPV4_PORT"]:
                ori_config_db["DHCP_SERVER_IPV4_PORT"][key] = {}
            ori_config_db["DHCP_SERVER_IPV4_PORT"][key]["ips"] = ["169.254.200.{}".format(i + 1)]

        mid_plane_bridge_config = {
                "GLOBAL": {
                    "bridge": "bridge-midplane",
                    "ip_prefix": "169.254.200.254/24"
                }
            }

        ori_config_db["MID_PLANE_BRIDGE"] = mid_plane_bridge_config

        dhcp_server_ipv4_config = {
            "DHCP_SERVER_IPV4": {
                "bridge-midplane": {
                    "lease_time": "600000000",
                    "mode": "PORT",
                    "netmask": "255.255.255.0",
                    "state": "enabled"
                }
            }
        }
        ori_config_db["DHCP_SERVER_IPV4"] = dhcp_server_ipv4_config["DHCP_SERVER_IPV4"]
        gold_config_db = {
            "DEVICE_METADATA": copy.deepcopy(ori_config_db["DEVICE_METADATA"]),
            "FEATURE": copy.deepcopy(ori_config_db["FEATURE"]),
            "INTERFACE": copy.deepcopy(ori_config_db["INTERFACE"]),
            "PORT": copy.deepcopy(ori_config_db["PORT"]),
            "VLAN": copy.deepcopy(ori_config_db["VLAN"]),
            "VLAN_INTERFACE": copy.deepcopy(ori_config_db["VLAN_INTERFACE"]),
            "VLAN_MEMBER": copy.deepcopy(ori_config_db["VLAN_MEMBER"]),
            "CHASSIS_MODULE": copy.deepcopy(ori_config_db["CHASSIS_MODULE"]),
            "DPUS": copy.deepcopy(ori_config_db["DPUS"]),
            "DPU": self._generate_dpu_config(dpu_num, enabled_dpu_set),
            "DHCP_SERVER_IPV4_PORT": copy.deepcopy(ori_config_db["DHCP_SERVER_IPV4_PORT"]),
            "MID_PLANE_BRIDGE": copy.deepcopy(ori_config_db["MID_PLANE_BRIDGE"]),
            "DHCP_SERVER_IPV4": copy.deepcopy(ori_config_db["DHCP_SERVER_IPV4"])
        }

        gold_config_db["DEVICE_METADATA"]["localhost"]["buffer_model"] = "traditional"
        if self.topo_name == "t1-smartswitch-ha":
            gold_config_db["DEVICE_METADATA"]["localhost"]["cluster"] = "cluster1"
            gold_config_db["DEVICE_METADATA"]["localhost"]["region"] = "west"
            ha_config = self._generate_ha_config(dpu_num)
            # Merge FEATURE dict so we don't overwrite existing features
            if "FEATURE" in ha_config and "FEATURE" in gold_config_db:
                gold_config_db["FEATURE"].update(ha_config.pop("FEATURE"))
            gold_config_db.update(ha_config)

        rc, out, err = self.module.run_command("cat {}".format(TEMP_SMARTSWITCH_CONFIG_PATH))
        if rc != 0:
            self.module.fail_json(msg="Failed to get smartswitch config: {}".format(err))
        smartswitch_config_obj = json.loads(out)
        gold_config_db.update(smartswitch_config_obj)
        return json.dumps(gold_config_db, indent=4)

    def _generate_dpu_config(self, dpu_num, enabled_dpu_set):
        switch_id = self.npu_index
        hostname = self.duts_list[switch_id] if self.duts_list and switch_id < len(self.duts_list) else "dpu"

        pa_prefix = "20.0.20{}.".format(switch_id)
        vip_prefix = "3.2.1."
        midplane_prefix = "169.254.200."
        swbus_start = 23606

        dpu_table = {}
        for idx in range(dpu_num):
            dpu_key = self._format_dpu_key(hostname, idx)
            dpu_table[dpu_key] = {
                "dpu_id": str(idx),
                "gnmi_port": "50052",
                "local_port": "8080",
                "orchagent_zmq_port": "8100",
                "pa_ipv4": "{}{}".format(pa_prefix, idx + 1),
                "state": "up" if idx in enabled_dpu_set else "down",
                "swbus_port": str(swbus_start + idx),
                "vdpu_id": "vdpu{}_{}".format(switch_id, idx),
                "vip_ipv4": "{}{}".format(vip_prefix, idx),
                "midplane_ipv4": "{}{}".format(midplane_prefix, idx + 1),
            }

        return dpu_table

    def _format_dpu_key(self, hostname, dpu_index):
        return "{}-dpu{}".format(hostname, dpu_index)

    def _generate_ha_config(self, dpu_num):
        """
        Generate DASH-HA configuration tables (REMOTE_DPU, VDPU,
        DASH_HA_GLOBAL_CONFIG, FEATURE, VNET, VXLAN_TUNNEL) for the
        t1-smartswitch-ha topology.

        Entries are emitted for every DPU supported by the hwsku
        (0..dpu_num-1) so the config schema stays consistent across NPUs.

        Args:
            dpu_num: Total number of DPUs supported by the hwsku.

        Requires self.duts_list (ordered list of DUT hostnames) and
        self.dut_loopbacks (dict with 'ipv4' and 'ipv6' lists from topology).
        """
        switch_id = self.npu_index
        if not self.duts_list or len(self.duts_list) != 2:
            logger.warning(
                "HA config generation skipped: duts_list must have "
                "exactly 2 entries, got %d",
                len(self.duts_list) if self.duts_list else 0)
            return {}

        if switch_id not in (0, 1):
            logger.warning(
                "HA config generation skipped: npu_index (switch_id) "
                "must be 0 or 1, got %d", switch_id)
            return {}

        hostname = self.duts_list[switch_id]
        peer_switch_id = 1 - switch_id
        peer_hostname = self.duts_list[peer_switch_id]

        loopback_ip = self.dut_loopbacks['ipv4'][switch_id]
        loopback_v6 = (self.dut_loopbacks['ipv6'][switch_id]
                       if 'ipv6' in self.dut_loopbacks else None)
        peer_loopback_ip = self.dut_loopbacks['ipv4'][peer_switch_id]

        vxlan_src_ip = loopback_ip.split("/")[0]
        peer_npu_ip = peer_loopback_ip.split("/")[0]

        swbus_start = 23606

        # --- Remote DPU table ---
        remote_pa_prefix = "20.0.20{}.".format(peer_switch_id)
        remote_dpu_table = {}
        for idx in range(dpu_num):
            dpu_key = self._format_dpu_key(peer_hostname, idx)
            remote_dpu_table[dpu_key] = {
                "dpu_id": str(idx),
                "npu_ipv4": peer_npu_ip,
                "pa_ipv4": "{}{}".format(remote_pa_prefix, idx + 1),
                "swbus_port": str(swbus_start + idx),
                "type": "cluster"
            }

        # --- VDPU table ---
        hostname_0 = hostname if switch_id == 0 else peer_hostname
        hostname_1 = peer_hostname if switch_id == 0 else hostname

        vdpu_table = {}
        '''
        TODO:
        main_dpu_ids is taken as comma separated string in hamgrd code, but defined as list in YANG.
        Need to close on that.
        '''
        for idx in range(dpu_num):
            vdpu_table["vdpu0_{}".format(idx)] = {
                "main_dpu_ids": self._format_dpu_key(hostname_0, idx)
            }
        for idx in range(dpu_num):
            vdpu_table["vdpu1_{}".format(idx)] = {
                "main_dpu_ids": self._format_dpu_key(hostname_1, idx)
            }

        vxlan_tunnel_entry = {"src_ip": vxlan_src_ip}
        if (device_info.get_sonic_version_info() or {}).get("asic_type") == "cisco-8000":
            vxlan_tunnel_entry["ttl_mode"] = "pipe"

        ha_config = {
            "REMOTE_DPU": remote_dpu_table,
            "VDPU": vdpu_table,
            "DASH_HA_GLOBAL_CONFIG": {
                "global": {
                    "dpu_bfd_probe_interval_in_ms": "1000",
                    "dpu_bfd_probe_multiplier": "3",
                    "cp_data_channel_port": "11362",
                    "dp_channel_dst_port": "11368",
                    "dp_channel_src_port_min": "7001",
                    "dp_channel_src_port_max": "7010",
                    "dp_channel_probe_interval_ms": "500",
                    "vnet_name": "Vnet_55",
                    "dpu_vnet": "Vnet_55",
                    "dpu_vlan": "Vlan55",
                    "dp_channel_probe_fail_threshold": "5"
                }
            },
            "LOOPBACK_INTERFACE": dict(
                [("Loopback0", {}),
                 ("Loopback0|{}".format(loopback_ip), {})]
                + ([("Loopback0|{}".format(loopback_v6), {})]
                   if loopback_v6 else [])
            ),
            "FEATURE": {
                "dash-ha": {
                    "auto_restart": "disabled",
                    "delayed": "False",
                    "has_global_scope": "False",
                    "has_per_asic_scope": "False",
                    "has_per_dpu_scope": "True",
                    "high_mem_alert": "disabled",
                    "state": "enabled",
                    "support_syslog_rate_limit": "true"
                }
            },
            "VNET": {
                "Vnet_55": {
                    "scope": "default",
                    "vni": "10000",
                    "vxlan_tunnel": "t4",
                    "advertise_prefix": "true"
                }
            },
            "VXLAN_TUNNEL": {
                "t4": vxlan_tunnel_entry
            }
        }

        return ha_config

    def _set_bgp_confed_config(self, config):
        """Write BGP confederation config for both FRR config daemons.

        bgpcfgd reads BGP_DEVICE_GLOBAL.CONFED; frrcfgd only reads
        BGP_GLOBALS.<vrf>.confed_id / confed_peers. Emit both so the DUT gets
        confederation regardless of which daemon the image runs.
        """
        peers = str(self.bgp_confd_peers).split()

        bgp_device_global = config.setdefault("BGP_DEVICE_GLOBAL", {})
        bgp_device_global["CONFED"] = {
            "asn": str(self.bgp_confd_asn),
            "peers": ";".join(peers)
        }

        bgp_globals_default = config.setdefault("BGP_GLOBALS", {}).setdefault("default", {})
        bgp_globals_default["confed_id"] = str(self.bgp_confd_asn)
        bgp_globals_default["confed_peers"] = peers

    def generate_ut2_golden_config_db(self):
        full_config = {}
        if self.num_asics > 1:
            full_config = self.get_config_from_minigraph_multiasic()
        else:
            full_config = json.loads(self.get_config_from_minigraph())

        macsec_config = self._render_macsec_config()

        if self.num_asics > 1:
            for asic in range(self.num_asics):
                asic_name = f"asic{asic}"
                if macsec_config:
                    full_config[asic_name].update(macsec_config[asic_name])

                if self.bgp_confd_asn and self.bgp_confd_peers:
                    self._set_bgp_confed_config(full_config[asic_name])
        else:
            full_config.update(macsec_config)
            if self.bgp_confd_asn and self.bgp_confd_peers:
                self._set_bgp_confed_config(full_config)

        return json.dumps(full_config, indent=4)

    def generate_t2_golden_config_db(self):
        rendered_dict = self._render_macsec_profile_table()

        # Seed DEVICE_METADATA from minigraph unconditionally: downstream helpers
        # mutate single DEVICE_METADATA fields, and override-config-table would
        # otherwise table-level-replace it with a nearly empty row (dropping
        # hwsku/switch_type and failing YANG validation).
        minigraph_data = self._minigraph_config()
        self._seed_device_metadata(rendered_dict, minigraph_data)

        # Confederation reaches CONFIG_DB only through golden config (minigraph
        # never emits it). The non-MACsec t2_single_node path
        # (generate_ut2_golden_config_db) sets it, so keep the MACsec path
        # equivalent: enabling MACsec must not change the DUT's BGP identity.
        if self.bgp_confd_asn and self.bgp_confd_peers:
            # Seed the tables the helper writes into (BGP_DEVICE_GLOBAL carries
            # STATE.tsa_enabled etc.) so confed is added, not substituted.
            self._seed_table(rendered_dict, minigraph_data, 'BGP_DEVICE_GLOBAL')
            self._seed_table(rendered_dict, minigraph_data, 'BGP_GLOBALS')
            self._set_bgp_confed_config(rendered_dict)

        return json.dumps(rendered_dict, indent=4)

    def _render_macsec_profile_table(self):
        """Render the MACSEC_PROFILE table from the template: the global
        macsec_profile and every profile a macsec_links entry names, so a link
        can run a different profile from its neighbours (PORT.macsec is a
        leafref into this table)."""
        rendered = {}
        for name in self._macsec_profile_names():
            self._merge_macsec_profile_render(rendered, self._render_one_macsec_profile(name))
        return rendered

    def _render_one_macsec_profile(self, name):
        """Render MACSEC_PROFILE.<name> from profile.json through the template."""
        with open(MACSEC_PROFILE_PATH) as f:
            macsec_profiles = json.load(f)

        profile = macsec_profiles.get(name)
        if not profile:
            self.module.fail_json(
                msg="MACsec profile '{}' not found in {}".format(name, MACSEC_PROFILE_PATH))
        profile['macsec_profile'] = name
        profile['asic_cnt'] = self.num_asics

        # Surface the ASIC vendor: on Broadcom the template emits
        # rekey_period/enable_replay_protect explicitly (see the template header).
        try:
            platform_info = device_info.get_platform_info()
            profile['asic_type'] = platform_info.get('asic_type', '') or ''
        except Exception:
            profile['asic_type'] = ''

        def safe_open_template(template_path):
            with open(template_path) as template_file:
                return Template(template_file.read(), autoescape=True)

        # Render the MACSEC_PROFILE block via Jinja2 template
        return json.loads(
            safe_open_template(GOLDEN_CONFIG_TEMPLATE_PATH).render(profile)
        )

    def apply_macsec_links(self, config):
        """Bind the topology's macsec_links into the golden config:
          - MACSEC_PROFILE.<profile>  (if the topology branch did not render it)
          - PORT.<port>.macsec        = profile name
          - PORT.<port>.mtu           = 9068 (MACsec adds 32B; ASIC MAX_FRAME limit)
          - PORTCHANNEL.<pc>.mtu      = 9068 (PortChannel MTU overrides member mtu)
        so that `config load_minigraph --override_config` and any subsequent
        `config reload` restore the binding + MTU without re-running the macsec
        playbooks. macsec_links is not tied to a topology type, so this runs on
        whatever config the topology branch produced.
        """
        config_dict = json.loads(config)
        if self.num_asics > 1:
            self.module.warn(
                "macsec_links declared on a multi-ASIC DUT; golden config will "
                "carry no PORT.macsec/MTU bindings.")
            return config

        rendered = config_dict.setdefault('MACSEC_PROFILE', {})
        if any(name not in rendered for name in self._macsec_profile_names()):
            rendered.update(self._render_macsec_profile_table().get('MACSEC_PROFILE', {}))
        self._merge_macsec_port_config(config_dict, self._minigraph_config())
        return json.dumps(config_dict, indent=4)

    def _minigraph_config(self):
        """Render the minigraph-derived CONFIG_DB once for the helpers below.
        Single-ASIC only (multi-ASIC needs per-namespace queries); {} on failure.
        """
        if self.num_asics > 1:
            return {}
        try:
            return json.loads(self.get_config_from_minigraph()) or {}
        except Exception:
            return {}

    def _seed_device_metadata(self, rendered_dict, minigraph_data):
        """Copy DEVICE_METADATA from minigraph-derived config into golden."""
        self._seed_table(rendered_dict, minigraph_data, 'DEVICE_METADATA')

    def _seed_table(self, rendered_dict, minigraph_data, table):
        """Copy one minigraph-derived table into golden config wholesale.

        override_config_table replaces a table as a unit, so any table golden
        config touches must first carry everything minigraph would have put
        there, or the untouched keys are silently dropped on load.
        """
        mg_table = minigraph_data.get(table, {}) or {}
        if not mg_table:
            return
        dst = rendered_dict.setdefault(table, {})
        for key, fields in mg_table.items():
            dst[key] = dict(fields)

    def _fill_missing_rows(self, rendered_dict, minigraph_data, table):
        """Add the minigraph-derived rows of `table` that golden config lacks.

        Rows the topology branch emitted are kept: they come from the same
        render and may carry intended overrides (e.g. FEATURE.dhcp_relay
        disabled for t1-filterleaf-lag).
        """
        dst = rendered_dict.setdefault(table, {})
        for key, fields in (minigraph_data.get(table, {}) or {}).items():
            dst.setdefault(key, dict(fields))
        return dst

    def _merge_macsec_port_config(self, rendered_dict, minigraph_data):
        """Add PORT.<p>.macsec/mtu and PORTCHANNEL.<pc>.mtu entries for every
        DUT port mapped (via minigraph DEVICE_NEIGHBOR) to a VM listed in
        self.macsec_links.  No-op (with a warning) when minigraph_data is
        empty: multi-ASIC or a failed minigraph render.
        """
        if not minigraph_data:
            self.module.warn(
                "macsec_links declared but the minigraph CONFIG_DB render is empty "
                "(multi-ASIC DUT or sonic-cfggen failure); golden config will carry "
                "MACSEC_PROFILE only, without PORT.macsec/MTU bindings.")
            return

        # str(): an unquoted numeric profile name arrives from YAML as an int.
        vm_profile = {
            link['vm']: str(link.get('profile') or self.macsec_profile)
            for link in self.macsec_links if link.get('vm')
        }
        if not vm_profile:
            return

        # PORT.macsec is a leafref into MACSEC_PROFILE, so a profile that is
        # not rendered would fail YANG validation at load_minigraph.
        rendered_profiles = set(rendered_dict.get('MACSEC_PROFILE', {}) or {})
        missing = sorted({prof for prof in vm_profile.values() if prof not in rendered_profiles})
        if missing:
            self.module.fail_json(
                msg="macsec_links profiles {} are not rendered in golden MACSEC_PROFILE "
                    "(rendered: {})".format(missing, sorted(rendered_profiles)))

        # 1. DUT ports whose DEVICE_NEIGHBOR.name matches a macsec_links vm,
        #    each bound to its own link's profile.
        device_neighbor = minigraph_data.get('DEVICE_NEIGHBOR', {}) or {}
        macsec_ports = {
            port: vm_profile[info['name']]
            for port, info in device_neighbor.items()
            if isinstance(info, dict) and info.get('name') in vm_profile
        }
        if not macsec_ports:
            self.module.warn(
                "macsec_links vms {} matched no DEVICE_NEIGHBOR names; golden "
                "config will carry no PORT.macsec bindings".format(
                    sorted(vm_profile)))
            return

        # 2. PortChannels containing any of those ports.  PORTCHANNEL_MEMBER
        #    keys are emitted as 'PortChannelN|EthernetX' by sonic-cfggen.
        pc_members = minigraph_data.get('PORTCHANNEL_MEMBER', {}) or {}
        macsec_port_set = set(macsec_ports)
        macsec_pcs = set()
        for key in pc_members.keys():
            if '|' not in key:
                continue
            pc_name, port_name = key.split('|', 1)
            if port_name in macsec_port_set:
                macsec_pcs.add(pc_name)

        # 3. Merge into the rendered golden config (single-ASIC, host-level).
        # `config override-config-table` does TABLE-LEVEL replacement for any
        # table present in golden config — i.e. the entire PORT table in
        # CONFIG_DB is wiped and re-populated from golden config.  That means
        # a partial PORT block would drop every non-MACsec port (and break
        # any reference to those ports from PORTCHANNEL_MEMBER, BGP_NEIGHBOR,
        # BUFFER_QUEUE etc., failing YANG validation).
        #
        # To stay safe we fill the golden PORT (and PORTCHANNEL) tables with
        # every minigraph-derived row the topology branch did not already emit
        # — preserving lanes, alias, admin_status, etc. — then layer macsec/mtu
        # overlays only on the rows that need them.  Rows the branch emitted
        # (e.g. a PORT table rebuilt from platform.json) are kept as they are,
        # and override-config-table can replace the tables wholesale without
        # losing data.
        port_table = self._fill_missing_rows(rendered_dict, minigraph_data, 'PORT')
        for port, port_profile in macsec_ports.items():
            port_table.setdefault(port, {})
            port_table[port]['macsec'] = port_profile
            port_table[port]['mtu'] = MACSEC_MTU

        pc_table = self._fill_missing_rows(rendered_dict, minigraph_data, 'PORTCHANNEL')
        for pc in macsec_pcs:
            pc_table.setdefault(pc, {})
            pc_table[pc]['mtu'] = MACSEC_MTU

        # Fill the FEATURE table from minigraph-derived config, then
        # flip FEATURE.macsec.state to 'enabled'.  Without this, every config
        # reload / `config load_minigraph --override_config` after deploy-mg
        # tears macsec down because:
        #   1. init_cfg.json carries FEATURE.macsec.state as a jinja template
        #      gated on DEVICE_METADATA.type ∈ {SpineRouter, UpperSpineRouter,
        #      LowerRegionalHub} AND DEVICE_RUNTIME_METADATA.MACSEC_SUPPORTED.
        #      On images / device types where either condition is false it
        #      renders 'disabled', so hostcfgd stops the macsec container.
        #   2. Even when it renders 'enabled', the playbook's runtime
        #      `config feature state macsec enabled` writes to CONFIG_DB only
        #      — it doesn't update init_cfg.json or golden config, so a later
        #      reload reverts FEATURE.macsec to whatever init_cfg.json's
        #      template resolves to.
        # We must copy the whole table (not just FEATURE.macsec) because
        # `config override-config-table` does TABLE-LEVEL replacement — any
        # feature row missing here would be wiped from CONFIG_DB.
        feature_table = self._fill_missing_rows(rendered_dict, minigraph_data, 'FEATURE')
        if 'macsec' in feature_table:
            feature_table['macsec']['state'] = 'enabled'
        else:
            # init_cfg.json on this image has no macsec entry; fall back to the
            # FEATURE.macsec row init_cfg.json emits on T2 images that carry one.
            feature_table['macsec'] = {
                'state': 'enabled',
                'auto_restart': 'enabled',
                'high_mem_alert': 'disabled',
                'set_owner': 'local',
                'delayed': 'false',
                'has_global_scope': 'false',
                'has_per_asic_scope': 'true',
                'support_syslog_rate_limit': 'true',
                'check_up_status': 'false',
            }

    def update_dns_config(self, config):
        # Generate dns_server related configuration
        rc, out, err = self.module.run_command("cat {}".format(DNS_CONFIG_PATH))
        if rc != 0:
            self.module.fail_json(msg="Failed to get dns config: {}".format(err))
        try:
            dns_config_obj = json.loads(out)
        except json.JSONDecodeError:
            self.module.fail_json(msg="Invalid JSON in DNS config: {}".format(out))
        if "DNS_NAMESERVER" in dns_config_obj:
            ori_config_db = json.loads(config)
            if multi_asic.is_multi_asic():
                for key, value in ori_config_db.items():
                    value.update(dns_config_obj)
            else:
                ori_config_db.update(dns_config_obj)
            return json.dumps(ori_config_db, indent=4)
        else:
            return config

    def set_switch_host_admin_up_config(self, config):
        """Set switch-host admin_up by default"""
        ori_config_db = json.loads(config)
        ori_config_db.setdefault("CHASSIS_MODULE", {}).setdefault("SWITCH-HOST", {})["admin_status"] = "up"
        return json.dumps(ori_config_db, indent=4)

    def generate_default_init_config_db(self):
        rc, out, err = self.module.run_command("sonic-cfggen -H -m -j /etc/sonic/init_cfg.json --print-data")
        if rc != 0:
            self.module.fail_json(msg="Failed to get config from minigraph: {}".format(err))

        # Generate config table from init_cfg.ini
        ori_config_db = json.loads(out)

        golden_config_db = {}
        if "DEVICE_METADATA" in ori_config_db:
            golden_config_db["DEVICE_METADATA"] = ori_config_db["DEVICE_METADATA"]

        # Set buffer_model to traditional to prevent regression, as it is currently
        # hardcoded here:
        # See sonic-utilities config/main.py:L2216.
        golden_config_db["DEVICE_METADATA"]["localhost"]["buffer_model"] = "traditional"

        return json.dumps(golden_config_db, indent=4)

    def _parse_zebra_nexthop_from_minigraph(self):
        """Parse ZebraNexthop attribute directly from /etc/sonic/minigraph.xml."""
        try:
            import xml.etree.ElementTree as ET
            tree = ET.parse("/etc/sonic/minigraph.xml")
            root = tree.getroot()
            for prop in root.iter():
                if prop.tag.split('}')[-1] == 'DeviceProperty':
                    name_elem = None
                    value_elem = None
                    for child in prop:
                        tag = child.tag.split('}')[-1]
                        if tag == 'Name':
                            name_elem = child
                        elif tag == 'Value':
                            value_elem = child
                    if name_elem is not None and name_elem.text == 'ZebraNexthop' and value_elem is not None:
                        return value_elem.text
        except FileNotFoundError:
            self.module.warn("Minigraph file not found: /etc/sonic/minigraph.xml")
        except ET.ParseError as e:
            self.module.warn("Failed to parse minigraph XML: {}".format(e))
        return None

    def update_zebra_nexthop_config(self, config):
        """Inject zebra_nexthop into DEVICE_METADATA from minigraph if present.

        sonic_cfggen does not parse ZebraNexthop from minigraph, so we read
        the XML directly and set it via the golden_config_db override mechanism.

        Only injects the value if the installed YANG model supports zebra_nexthop
        (older KVM images may not have this leaf, causing YANG validation failures).
        """
        # Check if the installed YANG schema supports zebra_nexthop before injecting.
        # Older images may lack this leaf, causing load_minigraph --override_config to
        # fail YANG validation.
        rc, yang_content, _ = self.module.run_command(
            "sudo cat /usr/local/yang-models/sonic-device_metadata.yang")
        if rc != 0 or "zebra_nexthop" not in yang_content:
            return config
        zebra_nexthop = self._parse_zebra_nexthop_from_minigraph()
        if zebra_nexthop is None:
            return config
        if zebra_nexthop not in ("enabled", "disabled"):
            self.module.fail_json(
                msg="Invalid zebra_nexthop value '{}': must be 'enabled' or 'disabled'".format(zebra_nexthop))
        ori_config_db = json.loads(config)
        if self.num_asics > 1:
            ori_config_db = self._update_config_db_in_ns(
                ori_config_db, "DEVICE_METADATA/localhost",
                {"zebra_nexthop": zebra_nexthop})
        else:
            if "DEVICE_METADATA" not in ori_config_db or \
                    "localhost" not in ori_config_db["DEVICE_METADATA"]:
                # For topologies where golden config has no DEVICE_METADATA (e.g. T0/T1),
                # do not inject a minigraph-derived entry. Injecting a full localhost entry
                # from sonic-cfggen would cause config override-config-table to REPLACE the
                # CONFIG_DB localhost entry, wiping fields like default_pfcwd_status that
                # are only present via init_cfg.json (not in minigraph).
                # zebra_nexthop is restored separately by config_reload.py via hset.
                return config
            ori_config_db["DEVICE_METADATA"]["localhost"]["zebra_nexthop"] = zebra_nexthop
        return json.dumps(ori_config_db, indent=4)

    def update_swss_zmq_config(self, config):
        """Enable SWSS ZMQ on T1, T2 and DRH topologies via SYSTEM_DEFAULTS|swss_zmq.

        The knob drives both the northbound (fpmsyncd<->orchagent) and southbound
        (orchagent<->syncd) route ZMQ channels, which run per ASIC. On multi-ASIC
        platforms the entry must therefore land in each ASIC namespace's CONFIG_DB,
        so it is injected under the per-namespace ``asicN`` keys of the golden
        config. The ASIC count is autodetected because the golden config module is
        not always invoked with a reliable ``num_asics`` value.

        Applies to the T1 family (``t1``), the T2 family (``t2``, ``ft2``,
        ``lt2``, ``t2_single_node``) and the disaggregated Regional Hub family
        (``lrh``, ``urh``, ``drh``), which are the route-scaling roles that rely
        on the ZMQ route datapath.
        Chassis supervisors are excluded: they hold no BGP sessions and run no
        per-ASIC route programming, so the ZMQ knob does not apply to them.
        SmartSwitch NPUs (DEVICE_METADATA subtype ``SmartSwitch``) are excluded:
        their orchagent binds the northbound ZMQ endpoint on the midplane
        interface, while fpmsyncd connects on localhost.
        """
        topo = self.topo_name
        if not any(t in topo for t in ("t1", "t2", "lrh", "urh", "drh")):
            return config
        if device_info.is_supervisor():
            return config
        ori_config_db = json.loads(config)
        subtype = ori_config_db.get("DEVICE_METADATA", {}).get("localhost", {}).get("subtype")
        if subtype == "SmartSwitch":
            return config
        zmq_value = {"swss_zmq": {"status": "enabled"}}
        if multi_asic.is_multi_asic():
            for asic in range(multi_asic.get_num_asics()):
                ns = "asic{}".format(asic)
                ori_config_db.setdefault(ns, {}).setdefault(
                    "SYSTEM_DEFAULTS", {}).update(zmq_value)
        else:
            ori_config_db.setdefault("SYSTEM_DEFAULTS", {}).update(zmq_value)
        return json.dumps(ori_config_db, indent=4)

    def update_ip_decap_config(self, config):
        """Set SYSTEM_DEFAULTS|ip_decap to mirror the IP-in-IP decap default that
        sonic-buildimage PR #28693 generates in minigraph.py.

        IP-in-IP decap is disabled for DPU switches, the lossy
        Arista-7060X6-64PE-B-C512S2 / -C448O16 hwskus, and NVIDIA/Mellanox
        non-storage backend devices; it is enabled everywhere else. The knob is
        consumed by ipinip.json.j2 in swss, which runs per ASIC, so on multi-ASIC
        platforms the entry is injected into each ASIC namespace's CONFIG_DB.

        config load_minigraph --override_config replaces each golden table as a
        whole (delete-then-write), so the minigraph SYSTEM_DEFAULTS entries are
        seeded into the golden table to avoid dropping existing entries such as
        tunnel_qos_remap and mux_tunnel_egress_acl.
        """
        minigraph_config = json.loads(self.get_config_from_minigraph())
        metadata = minigraph_config.get("DEVICE_METADATA", {}).get("localhost", {})
        switch_type = metadata.get("switch_type")
        device_type = metadata.get("type")
        is_storage_device = metadata.get("storage_device") == "true"
        hwsku = self.hwsku or metadata.get("hwsku")
        platform = self.platform or metadata.get("platform")

        enable_ip_decap = True
        if switch_type == "dpu":
            enable_ip_decap = False
        elif hwsku in ("Arista-7060X6-64PE-B-C512S2", "Arista-7060X6-64PE-B-C448O16"):
            enable_ip_decap = False
        elif (platform and platform.startswith(("x86_64-nvidia", "x86_64-mlnx"))
                and device_type in ("BackEndToRRouter", "BackEndLeafRouter", "BackEndSpineRouter")
                and not is_storage_device):
            enable_ip_decap = False

        ip_decap_value = {"ip_decap": {"status": "enabled" if enable_ip_decap else "disabled"}}

        def _seed_and_set(system_defaults, seed):
            # Carry minigraph entries that aren't already in the golden table, then
            # apply the computed ip_decap policy (which overrides any existing one).
            for key, value in seed.items():
                system_defaults.setdefault(key, copy.deepcopy(value))
            system_defaults.update(ip_decap_value)

        ori_config_db = json.loads(config)
        if multi_asic.is_multi_asic():
            for asic in range(multi_asic.get_num_asics()):
                ns = "asic{}".format(asic)
                # Same command load_minigraph uses (no -p): works for fabric ASICs
                # on chassis supervisors, which have no per-ASIC port_config.ini.
                rc, out, err = self.module.run_command(
                    "sonic-cfggen -H -m -j /etc/sonic/init_cfg.json -n {} --print-data".format(ns))
                if rc != 0:
                    self.module.fail_json(
                        msg="Failed to get config from minigraph for namespace {}: {}".format(ns, err))
                seed = json.loads(out).get("SYSTEM_DEFAULTS", {})
                _seed_and_set(ori_config_db.setdefault(ns, {}).setdefault("SYSTEM_DEFAULTS", {}), seed)
        else:
            _seed_and_set(ori_config_db.setdefault("SYSTEM_DEFAULTS", {}),
                          minigraph_config.get("SYSTEM_DEFAULTS", {}))
        return json.dumps(ori_config_db, indent=4)

    def generate_drh_golden_config_db(self):
        """
        Generate golden_config for disaggregated Regional Hub (LRH/URH) topologies.
        Sets BGP confederation config, and optionally enables LACP fast rate on all
        PortChannels when lacp_fast_rate is requested.
        """
        ori_config = json.loads(self.get_config_from_minigraph())
        golden_config = ori_config

        if self.bgp_confd_asn and self.bgp_confd_peers:
            golden_config["BGP_DEVICE_GLOBAL"] = ori_config.get("BGP_DEVICE_GLOBAL", {})
            golden_config["BGP_DEVICE_GLOBAL"]["CONFED"] = \
                {"asn": str(self.bgp_confd_asn), "peers": str(self.bgp_confd_peers).replace(' ', ';')}

        # Enable LACP fast rate on all PortChannels so neighbor-facing LAGs run 1s LACPDUs.
        if self.lacp_fast_rate:
            golden_config["PORTCHANNEL"] = ori_config.get("PORTCHANNEL", {})
            for portchannel_config in golden_config["PORTCHANNEL"].values():
                portchannel_config["fast_rate"] = "true"

        return json.dumps(golden_config, indent=4)

    def generate_lt2_ft2_golden_config_db(self):
        """
        Generate golden_config for FT2/LT2 topologies.
        Enables FEC for high-speed ports. PORT table rebuild from platform.json
        is handled separately by override_port_table_from_platform().
        """
        SUPPORTED_TOPO = ["lt2-min", "ft2-64", "ft2-cpo-64", "ft2-cpo-16", "lt2-p32o64", "lt2-o128", "lt2-o128-d110u14",
                          "ft2-o128", "lt2-o256-u32d224", "lt2-u32d128"]
        if self.topo_name not in SUPPORTED_TOPO:
            return "{}"
        SUPPORTED_PORT_SPEED = ["200000", "400000", "800000"]
        ori_config = json.loads(self.get_config_from_minigraph())
        golden_config = ori_config
        golden_config["PORT"] = ori_config.get("PORT", {})
        for _, config in golden_config["PORT"].items():
            # Enable FEC for ports with supported speed
            if config["speed"] in SUPPORTED_PORT_SPEED and "fec" not in config:
                config["fec"] = "rs"

        # Add BGP confederation config
        if self.bgp_confd_asn and self.bgp_confd_peers:
            self._set_bgp_confed_config(golden_config)

        return json.dumps(golden_config, indent=4)

    def generate_dualtor_golden_config_db(self):
        """
        Generate golden config for dualtor topology with prober_type and
        neighbor_mode support.

        This adds prober_type to existing MUX_CABLE entries from minigraph.
        """
        rc, out, err = self.module.run_command("sonic-cfggen -H -m -j /etc/sonic/init_cfg.json --print-data")
        if rc != 0:
            self.module.fail_json(msg="Failed to get config from minigraph: {}".format(err))
        # Get existing config from minigraph
        ori_config_db = json.loads(out)
        golden_config_db = {}

        # Preserve DEVICE_METADATA
        if "DEVICE_METADATA" in ori_config_db:
            golden_config_db["DEVICE_METADATA"] = ori_config_db["DEVICE_METADATA"]
        golden_config_db["DEVICE_METADATA"]["localhost"]["buffer_model"] = "traditional"

        if "MUX_CABLE" in ori_config_db and "PORT" in ori_config_db:
            mux_cable_config = copy.deepcopy(ori_config_db["MUX_CABLE"])
            port_config = copy.deepcopy(ori_config_db["PORT"])

            for intf_name, intf_config in mux_cable_config.items():
                # Set prober_type only when explicitly provided
                if self.prober_type and self.prober_type != "":
                    intf_config["prober_type"] = self.prober_type
                # Set neighbor_mode only when explicitly provided
                if self.neighbor_mode and self.neighbor_mode != "":
                    intf_config["neighbor_mode"] = self.neighbor_mode

            golden_config_db["MUX_CABLE"] = mux_cable_config
            golden_config_db["PORT"] = port_config

        if self.topo_name == "dualtor-aa-o32v192":
            if self.hwsku != "Arista-7060X6-64PE-B-O32V192":
                self.module.fail_json(msg="dualtor-aa-o32v192 requires the native B-O32V192 HWSKU")
            ports = golden_config_db.get("PORT", {})
            if len(ports) != 224 or not self.device_conn or set(self.device_conn) - set(ports):
                self.module.fail_json(msg="O32V192 requires all 224 native ports and a valid connection graph")
            for port, fields in ports.items():
                fields["admin_status"] = "up" if port in self.device_conn else "down"
            try:
                from config.main import get_child_ports

                hwsku_path = device_info.get_path_to_hwsku_dir()
                with open(os.path.join(hwsku_path, "hwsku.json")) as stream:
                    interfaces = json.load(stream)["interfaces"]
                breakout = {
                    port: {"brkout_mode": fields["default_brkout_mode"]}
                    for port, fields in interfaces.items()
                }
                platform_path = os.path.join(os.path.dirname(hwsku_path), "platform.json")
                native_ports = {
                    port: fields
                    for parent, settings in breakout.items()
                    for port, fields in get_child_ports(parent, settings["brkout_mode"], platform_path).items()
                }
                subports = {port: fields["subport"] for port, fields in native_ports.items()}
            except (ImportError, OSError, ValueError, KeyError, TypeError) as error:
                self.module.fail_json(msg="Cannot load native O32V192 breakout defaults: {}".format(error))
            if len(breakout) != 64 or set(breakout) - set(ports):
                self.module.fail_json(msg="O32V192 requires 64 valid physical-port breakout defaults")
            if set(subports) != set(ports):
                self.module.fail_json(msg="Native O32V192 breakout children must match all 224 minigraph ports")
            for port, subport in subports.items():
                ports[port]["subport"] = subport
            golden_config_db["BREAKOUT_CFG"] = breakout
            golden_config_db["MUX_LINKMGR"] = {
                "LINK_PROBER": {"interval_v4": "3000"},
                "TIMED_OSCILLATION": {"oscillation_enabled": "false"},
            }

        return json.dumps(golden_config_db, indent=4)

    def override_port_table_from_platform(self, config):
        """
        Rebuild the PORT table from port_speeds + platform.json.

        Runs as a post-processing step in generate(), independent of topology.
        When port_speeds is provided (from links.csv), rebuilds the PORT table
        with correct lanes, aliases, indices, speed, and FEC from platform.json.
        Falls back to the existing config if platform.json is unavailable.
        """
        if not self.port_speeds:
            return config

        platform_json_path = os.path.join(
            '/usr/share/sonic/device', self.platform, 'platform.json')
        port_speeds = {name: str(speed) for name, speed in self.port_speeds.items()}

        port_table = generate_port_table_from_platform(port_speeds, platform_json_path)
        if not port_table:
            return config

        config_dict = json.loads(config)
        config_dict["PORT"] = port_table
        return json.dumps(config_dict, indent=4)

    def generate_t0_f2_golden_config_db(self):
        """
        Generate golden_config for t0-f2 to enable link_training on server facing ports.
        """
        SUPPORTED_TOPO = ["t0-f2-d40u8", "t0-f2-d40u8-po2vlan"]
        if self.topo_name not in SUPPORTED_TOPO:
            return "{}"
        ori_config = json.loads(self.get_config_from_minigraph())
        golden_config = ori_config
        golden_config["PORT"] = ori_config.get("PORT", {})
        for _, config in golden_config["PORT"].items():
            # Enable link_training for server facing ports
            if "Server" in config.get("description", ""):
                config["link_training"] = "on"

        return json.dumps({'PORT': golden_config['PORT']}, indent=4)

    def generate_c0_golden_config_db(self):
        """
        Generate golden_config_db for C0 topology.
        Add CONSOLE_PORT and CONSOLE_SWITCH config based on serial_links data
        passed via the console_ports parameter from device_serial_link fact.
        """
        rc, out, err = self.module.run_command("sonic-cfggen -H -m -j /etc/sonic/init_cfg.json --print-data")
        if rc != 0:
            self.module.fail_json(msg="Failed to get config from minigraph: {}".format(err))

        ori_config_db = json.loads(out)

        golden_config_db = {}
        if "DEVICE_METADATA" in ori_config_db:
            golden_config_db["DEVICE_METADATA"] = ori_config_db["DEVICE_METADATA"]

        if self.console_ports:
            console_port_config = {}
            for port, link_info in self.console_ports.items():
                console_port_config[str(port)] = {
                    "baud_rate": str(link_info.get("baud_rate", "9600")),
                    "flow_control": str(link_info.get("flow_control", "0")),
                    "remote_device": link_info.get("peerdevice", "")
                }
            golden_config_db["CONSOLE_PORT"] = console_port_config
            golden_config_db["CONSOLE_SWITCH"] = {
                "console_mgmt": {
                    "enabled": "yes"
                }
            }

        return json.dumps(golden_config_db, indent=4)

    def get_minigraph_port_table(self):
        """
        PORT table as `config load_minigraph` would render it. Without an
        explicit -p, sonic-cfggen seeds PORT from the running CONFIG_DB when
        it is reachable (portconfig.get_port_config), inheriting live state
        such as admin_status=up on unused ports. load_minigraph renders
        against a flushed CONFIG_DB and never sees that, so pass the
        platform's port_config file explicitly to get the same pristine
        render.
        """
        cmd = "sonic-cfggen -H -m -j /etc/sonic/init_cfg.json --print-data"
        try:
            port_config_path = device_info.get_path_to_port_config_file()
        except Exception as e:
            logger.warning("get_minigraph_port_table: failed to resolve port_config path, "
                           "falling back to plain render: %s", e)
            port_config_path = None
        if port_config_path:
            cmd += " -p {}".format(port_config_path)
        rc, out, err = self.module.run_command(cmd)
        if rc != 0:
            logger.warning("get_minigraph_port_table: sonic-cfggen failed: %s", err)
            return {}
        try:
            return json.loads(out).get('PORT', {})
        except (TypeError, ValueError):
            return {}

    def apply_link_training_from_device_conn(self, config_str):
        """
        Inject per-port link_training values from device_conn (the LinkTraining
        column of sonic_lab_links.csv) into the PORT table of the rendered
        golden config. `config load_minigraph --override_config` replaces the
        PORT table wholesale, so the emitted PORT table must contain every
        port, not just the LT-tagged ones.
        """
        if not self.device_conn:
            return config_str

        if multi_asic.is_multi_asic():
            logger.warning("apply_link_training_from_device_conn: multi-asic not supported, skipping")
            return config_str

        try:
            config = json.loads(config_str) if config_str else {}
        except (TypeError, ValueError):
            return config_str

        lt_updates = {}
        for port_name, link in self.device_conn.items():
            if not isinstance(link, dict):
                continue
            lt = link.get('linktraining')
            if lt in ('on', 'off'):
                lt_updates[port_name] = lt

        if not lt_updates:
            logger.info(
                "apply_link_training_from_device_conn: no ports with "
                "linktraining=on|off in device_conn; skipping"
            )
            return config_str

        port_table = config.get('PORT')
        if not port_table:
            port_table = self.get_minigraph_port_table()

        for port_name, lt in lt_updates.items():
            if port_name in port_table:
                port_table[port_name]['link_training'] = lt
            else:
                logger.warning(
                    "apply_link_training_from_device_conn: port %s has "
                    "linktraining=%s but is not in the PORT table; skipping", port_name, lt
                )

        if port_table:
            config['PORT'] = port_table

        return json.dumps(config, indent=4)

    def generate(self):
        if self.finalize_generic_buffers:
            self.generic.finalize_generic_lossless(GOLDEN_CONFIG_DB_PATH, GOLDEN_CONFIG_DB_PATH_ORI)
            return
        module_msg = "Success to generate golden_config_db.json"
        # topo check
        if self.generic:
            config = self.generic.build(is_full_lossy_hwsku(self.generic.hwsku))
        elif self.topo_name == "mx" or "m0" in self.topo_name:
            config = self.generate_mgfx_golden_config_db()
            module_msg = module_msg + " for mgfx"
            self.module.run_command("sudo rm -f {}".format(TEMP_DHCP_SERVER_CONFIG_PATH))
        elif self.topo_name in ["t1-smartswitch-ha", "t1-28-lag", "smartswitch-t1", "t1-48-lag"] \
                and self.is_lit_mode:
            config = self.generate_smartswitch_golden_config_db()
            module_msg = module_msg + " for smartswitch"
            self.module.run_command("sudo rm -f {}".format(TEMP_SMARTSWITCH_CONFIG_PATH))
        elif "t0-f2" in self.topo_name:
            config = self.generate_t0_f2_golden_config_db()
            module_msg = module_msg + " for t0-f2"
        elif "lrh" in self.topo_name or "urh" in self.topo_name:
            config = self.generate_drh_golden_config_db()
            module_msg = module_msg + " for drh"
        elif "ft2" in self.topo_name or "lt2" in self.topo_name:
            config = self.generate_lt2_ft2_golden_config_db()
        elif "t2_single_node" in self.topo_name and not self.macsec_profile:
            config = self.generate_ut2_golden_config_db()
            self.module.run_command("sudo rm -f {}".format(MACSEC_PROFILE_PATH))
            self.module.run_command("sudo rm -f {}".format(GOLDEN_CONFIG_TEMPLATE_PATH))
            module_msg = module_msg + " for ut2 device"
        elif "t2" in self.topo_name and self.macsec_profile:
            config = self.generate_t2_golden_config_db()
            module_msg = module_msg + " for t2"
        elif self.hwsku and is_full_lossy_hwsku(self.hwsku):
            module_msg = module_msg + " for full lossy hwsku"
            config = self.generate_full_lossy_golden_config_db()
        elif self.topo_name in ["t1-filterleaf-lag"]:
            config = self.generate_filterleaf_golden_config_db()
        elif "dualtor" in self.topo_name:
            config = self.generate_dualtor_golden_config_db()
            module_msg = module_msg + " for dualtor"
        elif "c0" in self.topo_name:
            config = self.generate_c0_golden_config_db()
            module_msg = module_msg + " for c0"
        else:
            config = self.generate_default_init_config_db()

        # set switch-host admin_up by default for BMC
        if "bmc" in self.topo_name:
            config = self.set_switch_host_admin_up_config(config)

        config = self.apply_link_training_from_device_conn(config)

        # update dns config
        config = self.update_dns_config(config)

        # update zebra_nexthop config from minigraph
        config = self.update_zebra_nexthop_config(config)
        config = self.update_swss_zmq_config(config)
        config = self.update_ip_decap_config(config)

        # Rebuild PORT table from port_speeds + platform.json when port override is active
        if self.port_override_from_links:
            config = self.override_port_table_from_platform(config)

        # After the PORT rebuild above, which would otherwise drop the bindings.
        if self.macsec_profile:
            if self.macsec_links:
                config = self.apply_macsec_links(config)
            self.module.run_command("sudo rm -f {}".format(MACSEC_PROFILE_PATH))
            self.module.run_command("sudo rm -f {}".format(GOLDEN_CONFIG_TEMPLATE_PATH))

        # To enable bmp feature when the image version is >= 202411 and the device is not supervisor
        # Note: the Chassis supervisor is not holding any BGP sessions so the BMP feature is not needed
        # Note: BMC devices also do not host BGP sessions, so the BMP feature is not applicable
        if (self.check_version_for_bmp() is True
                and device_info.is_supervisor() is False
                and not self.is_bmc_device()):
            if multi_asic.is_multi_asic():
                config = self.overwrite_feature_golden_config_db_multiasic(config, "frr_bmp", "disabled", "enabled")
                config = self.overwrite_feature_golden_config_db_multiasic(config, "bmp")
            else:
                config = self.overwrite_feature_golden_config_db_singleasic(config, "frr_bmp", "disabled", "enabled")
                config = self.overwrite_feature_golden_config_db_singleasic(config, "bmp")

        # Enable otel feature when docker-sonic-otel image exists
        if self.has_otel_image():
            config = self.overwrite_feature_golden_config_db_singleasic(config, "otel", "enabled", "enabled")

        # Disable dash-ha feature for all multi-asic platforms
        if multi_asic.is_multi_asic():
            config = self.overwrite_feature_golden_config_db_multiasic(config, "dash-ha", feature_data={
                "dash-ha": {
                    "auto_restart": "disabled",
                    "state": "disabled",
                    "has_per_asic_scope": "True",
                }
            })

        # BMC runs only these services. Disable any other feature present in the image.
        # DEVICE_METADATA may still be "not-provisioned" before the first
        # minigraph load, so also identify BMC from the requested topology.
        if self.is_bmc_device() or "bmc" in self.topo_name.lower():
            bmc_enabled_features = [
                "database", "gnmi", "lldp", "pmon", "redfish", "sysmgr",
                "acms"
            ]
            config = self.apply_bmc_feature_allowlist(config, bmc_enabled_features)

        # When port override is active, ensure DEVICE_METADATA includes hwsku and
        # platform — config override-config-table replaces the entire table, so
        # missing fields get wiped on the DUT.
        if self.port_override_from_links and self.port_speeds:
            config_dict = json.loads(config)
            if "DEVICE_METADATA" not in config_dict:
                config_dict["DEVICE_METADATA"] = {}
            if "localhost" not in config_dict["DEVICE_METADATA"]:
                config_dict["DEVICE_METADATA"]["localhost"] = {}
            dm = config_dict["DEVICE_METADATA"]["localhost"]
            if self.hwsku:
                dm["hwsku"] = self.hwsku
            if not dm.get("platform") and self.platform:
                dm["platform"] = self.platform
            config = json.dumps(config_dict, indent=4)

        if self.generic:
            config = self.generic.generate_generic_qos_config(config)

        with open(GOLDEN_CONFIG_DB_PATH, "w") as temp_file:
            temp_file.write(config)
        with open(GOLDEN_CONFIG_DB_PATH_ORI, "w") as temp_file:
            temp_file.write(config)
        self.module.exit_json(change=True, msg=module_msg)


def main():
    generate_golden_config_db = GenerateGoldenConfigDBModule()
    generate_golden_config_db.generate()


if __name__ == '__main__':
    main()
