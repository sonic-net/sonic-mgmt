"""Build Generic CONFIG_DB overrides using the installed SONiC configuration."""

import copy
import json
import os
import re
import tempfile

GENERIC_PORT_CONFIG_FILE = "/etc/sonic/port_config_generic.json"


def generic_port_config_state(hwsku, dut_name=None, testbed_name=None):
    """Read the deployment marker; named inspection requires an active pytest layout."""
    if testbed_name is not None and (not testbed_name or not dut_name):
        raise ValueError("Named Generic inspection requires testbed_name and dut_name")

    try:
        with open(GENERIC_PORT_CONFIG_FILE, encoding="utf-8") as source:
            layout = json.load(source)
    except FileNotFoundError:
        if testbed_name is None:
            return {"config": None, "needs_restore": False}
        raise ValueError("Generic layout marker is missing for {}; run add-topo and deploy-mg first".format(
            testbed_name)) from None
    except (OSError, ValueError) as error:
        raise ValueError("Cannot read {}: {}".format(GENERIC_PORT_CONFIG_FILE, error)) from error

    config = layout.get("config") if isinstance(layout, dict) else None
    ports = config.get("PORT") if isinstance(config, dict) else None
    if (not isinstance(ports, dict) or not ports or layout.get("profile") != "generic"
            or hwsku is not None and layout.get("hwsku") != hwsku
            or dut_name is not None and layout.get("dut_name") != dut_name):
        raise ValueError("Invalid Generic port configuration metadata")
    if any(not isinstance(row, dict) or not row.get("lanes") or not str(row.get("speed", "")).isdigit()
           for row in ports.values()):
        raise ValueError("Invalid Generic PORT expectations")
    if testbed_name is not None:
        _validate_deployed_generic_layout(layout, testbed_name)
    return {"config": layout, "needs_restore": True}


def _validate_deployed_generic_layout(layout, testbed_name):
    if layout.get("deployment") != "active" or layout.get("testbed") != testbed_name:
        raise ValueError("Generic layout is not active for {}; run add-topo and deploy-mg first".format(testbed_name))
    for field in ("hwsku", "dut_type"):
        if not isinstance(layout.get(field), str) or not layout[field]:
            raise ValueError("Missing or invalid Generic layout {}".format(field))

    config = layout["config"]
    mapping = layout.get("port_vlan_map")
    if not isinstance(mapping, dict) or not mapping or any(
            not re.fullmatch(r"0|[1-9][0-9]*", index) or int(index) >= len(config["PORT"]) for index in mapping):
        raise ValueError("Invalid Generic port_vlan_map")
    routed = layout.get("routed_port_indices")
    if not isinstance(routed, list) or any(type(index) is not int or str(index) not in mapping for index in routed):
        raise ValueError("Invalid Generic routed_port_indices")

    vlans = config.get("VLAN")
    interfaces = config.get("VLAN_INTERFACE")
    if not isinstance(vlans, dict) or len(vlans) != 1 or not isinstance(interfaces, dict):
        raise ValueError("Generic layout must contain one VLAN and its VLAN_INTERFACE")
    vlan, row = next(iter(vlans.items()))
    vlanid = str(row.get("vlanid", "")) if isinstance(row, dict) else ""
    if vlan not in interfaces or not vlanid.isdecimal() or not 1 <= int(vlanid) <= 4094:
        raise ValueError("Invalid Generic VLAN configuration")


class GenericConfigDB:
    def __init__(self, module, layout, hwsku):
        self.module = module
        self.hwsku = hwsku
        self.layout = layout
        self.port_config = layout.get("config", {})
        self.service_ports = layout.get("service_ports", [])
        self.generic_headroom_limits = None
        required_tables = ("PORT", "CABLE_LENGTH", "BREAKOUT_CFG", "INTERFACE", "VLAN", "VLAN_INTERFACE", "VLAN_MEMBER")
        if (layout.get("profile") != "generic" or layout.get("hwsku") != hwsku
                or not self.port_config.get("PORT") or any(table not in self.port_config for table in required_tables)):
            module.fail_json(msg="Generic layout is incomplete or does not match the installed HWSKU")
        if not set(self.service_ports).issubset(self.port_config["PORT"]):
            module.fail_json(msg="Generic service ports must be present in PORT")

    def build(self, full_lossy):
        config = self._get_minigraph_config()
        metadata = config["DEVICE_METADATA"]["localhost"]
        if not full_lossy:
            metadata["buffer_model"] = "traditional"
        elif "default_pfcwd_status" in metadata:
            metadata["default_pfcwd_status"] = "disable"
            metadata["buffer_model"] = "traditional"

        config.update(copy.deepcopy(self.port_config))
        config["DEVICE_NEIGHBOR"] = {
            name: {"name": link["peerdevice"], "port": link["peerport"]}
            for name, link in self.layout["device_conn"].items()
        }
        for name in ("EVERFLOW", "EVERFLOWV6"):
            acl = config.get("ACL_TABLE", {}).get(name)
            if acl is not None and acl.get("ports") == []:
                acl["ports"] = list(config["DEVICE_NEIGHBOR"])
        return json.dumps(config, indent=4)

    def _get_minigraph_config(self):
        command = ["sonic-cfggen", "-H", "-m", "-j", "/etc/sonic/init_cfg.json", "--print-data"]
        rc, out, err = self.module.run_command(command)
        if rc != 0:
            self.module.fail_json(msg="Failed to get config from minigraph: {}".format(err))
        return json.loads(out)

    def generate_generic_qos_config(self, config):
        """Render native QoS/buffers using selected cables before loading the configuration."""
        from sonic_py_common import device_info

        configured = json.loads(config)
        for name in self.service_ports:
            configured["PORT"][name] = copy.deepcopy(self.port_config["PORT"][name])
        platform_dir, _ = device_info.get_paths_to_platform_and_hwsku_dirs()
        hwsku_dir = os.path.join(platform_dir, self.hwsku)
        with tempfile.TemporaryDirectory(prefix="generic-qos-") as directory:
            config_path = os.path.join(directory, "config.json")
            template_path = os.path.join(directory, "buffers.j2")
            buffers_path = os.path.join(directory, "buffers.json")
            qos_path = os.path.join(directory, "qos.json")
            render_config = dict(configured)
            # The physical graph must not restrict configured mode/PG coverage.
            render_config.pop("DEVICE_NEIGHBOR", None)
            with open(config_path, "w") as config_file:
                json.dump(render_config, config_file)
            with open(template_path, "w") as template_file:
                template_file.write(
                    "{% macro cable_length(port_name) %}"
                    "{{ CABLE_LENGTH['AZURE'][port_name] }}{% endmacro %}\n"
                    "{% include 'buffers.json.j2' %}\n")
            command = [
                "sonic-cfggen", "-j", config_path, "-T", hwsku_dir,
                "-t", template_path + "," + buffers_path,
                "-t", os.path.join(hwsku_dir, "qos.json.j2") + "," + qos_path,
                "-y", device_info.get_sonic_version_file(),
            ]
            rc, _, err = self.module.run_command(command)
            if rc != 0:
                self.module.fail_json(msg="Failed to generate native Generic QoS/buffers: {}".format(err))
            rendered = configured
            for path in (buffers_path, qos_path):
                with open(path) as generated:
                    rendered.update(json.load(generated))
            if rendered.get("CABLE_LENGTH") != self.port_config["CABLE_LENGTH"]:
                self.module.fail_json(msg="Native QoS/buffer templates replaced generated cable lengths")
            with open(os.path.join(hwsku_dir, "pg_profile_lookup.ini")) as lookup_file:
                lookup = lookup_file.read()
            try:
                rendered = self.configure_generic_lossless(rendered, lookup)
            except (ValueError, KeyError) as error:
                self.module.fail_json(msg="Failed to configure Generic lossless QoS: {}".format(error))
            return json.dumps(rendered, indent=4)

    def configure_generic_lossless(self, native_config, lookup):
        """Allocate PGs from actual port limits; stage lossy ports until those limits exist."""
        configured = copy.deepcopy(native_config)
        data_ports = set(configured["PORT"]) - set(self.service_ports)
        tables = ("BUFFER_POOL", "BUFFER_PROFILE", "BUFFER_PG", "BUFFER_QUEUE",
                  "PORT_QOS_MAP", "TC_TO_PRIORITY_GROUP_MAP", "TC_TO_QUEUE_MAP",
                  "MAP_PFC_PRIORITY_TO_QUEUE")
        missing = [table for table in tables if table not in configured]
        if missing:
            raise ValueError("Missing native QoS tables: " + ", ".join(missing))

        def reference(value):
            return value[1:-1].split("|", 1)[1] if value.startswith("[") and value.endswith("]") else value

        def indices(selector):
            result = set()
            for token in selector.split(","):
                interval = token.split("-")
                if len(interval) not in (1, 2):
                    raise ValueError("Invalid native buffer selector " + selector)
                first, last = int(interval[0]), int(interval[-1])
                if not 0 <= first <= last <= 255:
                    raise ValueError("Invalid native buffer selector " + selector)
                result.update(range(first, last + 1))
            return result

        def reservation(table, pool_name):
            bindings = {}
            for key, row in table.items():
                names, selector = key.split("|", 1)
                for name in set(names.split(",")) & data_ports:
                    for index in indices(selector) & {3, 4}:
                        bindings[name, index] = reference(row["profile"])
            result = 0
            for profile_name in bindings.values():
                if profile_name not in native_config["BUFFER_PROFILE"]:
                    raise ValueError("Missing native buffer profile " + profile_name)
                profile = native_config["BUFFER_PROFILE"][profile_name]
                if reference(profile["pool"]) == pool_name:
                    result += int(profile["size"])
            return result

        def rebind(table, profiles_by_port, indices_by_port):
            result = {}
            for key, row in table.items():
                names, selector = key.split("|", 1)
                names = names.split(",")
                retained = [name for name in names if name not in data_ports]
                if retained:
                    result[",".join(retained) + "|" + selector] = copy.deepcopy(row)
                selected = [name for name in names if name in data_ports]
                selected_indices = indices(selector)
                if not selected_indices & {3, 4}:
                    if selected:
                        result[",".join(selected) + "|" + selector] = copy.deepcopy(row)
                else:
                    for name in selected:
                        for index in sorted(selected_indices - {3, 4}):
                            result[name + "|" + str(index)] = copy.deepcopy(row)
            for name, profile in profiles_by_port.items():
                selected = indices_by_port[name]
                if selected:
                    result[name + "|" + "-".join(map(str, selected))] = {"profile": profile}
            return result

        lookup_profiles = {}
        for number, line in enumerate(lookup.splitlines(), 1):
            fields = line.split()
            if not fields or fields[0].startswith("#"):
                continue
            if len(fields) not in (6, 7):
                raise ValueError("Invalid lossless buffer lookup row {}".format(number))
            size, xon, xoff, threshold = map(int, fields[2:6])
            if int(fields[0]) <= 0 or size < 0 or xon < 0 or xoff <= 0:
                raise ValueError("Invalid lossless buffer lookup row {}".format(number))
            values = {"size": size, "xon": xon, "xoff": xoff, "threshold": threshold}
            if len(fields) == 7:
                values["xon_offset"] = int(fields[6])
                if values["xon_offset"] < 0:
                    raise ValueError("Invalid lossless buffer lookup row {}".format(number))
            key = (fields[0], fields[1])
            if key in lookup_profiles and lookup_profiles[key] != values:
                raise ValueError("Conflicting lossless buffer lookup rows for " + str(key))
            lookup_profiles[key] = values

        pools = configured["BUFFER_POOL"]
        for name, pool_type in (("ingress_lossless_pool", "ingress"), ("egress_lossless_pool", "egress")):
            if name not in pools or pools[name].get("type") != pool_type:
                raise ValueError("Missing native " + name)
        ingress = pools["ingress_lossless_pool"]
        if ingress["mode"] not in ("dynamic", "static"):
            raise ValueError("Unsupported native ingress buffer threshold mode")
        shared_headroom = int(ingress.get("xoff", "0")) > 0
        profiles = configured["BUFFER_PROFILE"]
        traditional = configured.get("DEVICE_METADATA", {}).get("localhost", {}).get("buffer_model") != "dynamic"
        retained_profiles = set()
        if traditional:
            for table in ("BUFFER_PG", "BUFFER_QUEUE"):
                for key, row in native_config[table].items():
                    names, selector = key.split("|", 1)
                    if set(names.split(",")) - data_ports or indices(selector) - {3, 4}:
                        retained_profiles.add(reference(row["profile"]))
            for table in ("BUFFER_PORT_INGRESS_PROFILE_LIST", "BUFFER_PORT_EGRESS_PROFILE_LIST"):
                for row in native_config.get(table, {}).values():
                    retained_profiles.update(reference(name) for name in row["profile_list"].split(","))

        def configure_profile(speed, cable):
            if (speed, cable) not in lookup_profiles:
                raise ValueError("Missing lossless buffer lookup for {} {}".format(speed, cable))
            values = lookup_profiles[speed, cable]
            # A nonshared pool reserves XON+XOFF, not the shared-headroom lookup size.
            size = max(values["size"], values["xon"] + values["xoff"]) if not shared_headroom else values["size"]
            if size < values["xon"]:
                raise ValueError("Lossless buffer reserved size is smaller than XON")
            native_name = "pg_lossless_{}_{}_profile".format(speed, cable)
            profile_name = native_name if traditional else "generic_pg_{}_{}_profile".format(speed, cable)
            profile = copy.deepcopy(profiles.get(native_name, {}))
            profile.update(pool="ingress_lossless_pool", size=str(size),
                           xon=str(values["xon"]), xoff=str(values["xoff"]))
            profile.pop("packet_discard_action", None)
            threshold_field = "dynamic_th" if ingress["mode"] == "dynamic" else "static_th"
            profile.pop("static_th" if threshold_field == "dynamic_th" else "dynamic_th", None)
            profile[threshold_field] = str(values["threshold"])
            if "xon_offset" in values:
                profile["xon_offset"] = str(values["xon_offset"])
            if traditional and native_name in retained_profiles:
                original = native_config["BUFFER_PROFILE"][native_name]
                normalized = copy.deepcopy(original)
                normalized["pool"] = reference(normalized["pool"])
                if profile != normalized:
                    raise ValueError("Cannot change retained native buffer profile " + native_name)
                profile = copy.deepcopy(original)
            profiles[profile_name] = profile
            return profile_name

        pg_profiles = {
            name: configure_profile(
                str(configured["PORT"][name]["speed"]), configured["CABLE_LENGTH"]["AZURE"][name])
            for name in sorted(data_ports)
        }
        pg_indices = {name: (3, 4) for name in data_ports}
        limits = getattr(self, "generic_headroom_limits", None)
        if not shared_headroom:
            if limits is None:
                # Breakout-dependent limits are published only after native port creation.
                pg_indices = {name: () for name in data_ports}
            else:
                retained = {}
                for key, row in native_config["BUFFER_PG"].items():
                    names, selector = key.split("|", 1)
                    for name in set(names.split(",")) & data_ports:
                        for index in indices(selector) - {3, 4}:
                            retained[name, index] = reference(row["profile"])
                reserved = {name: 0 for name in data_ports}
                for (name, _), profile in retained.items():
                    reserved[name] += int(profiles[profile]["size"])
                classes = {}
                for name in sorted(data_ports):
                    if name not in limits:
                        raise ValueError("Missing native headroom limit for " + name)
                    limit = int(limits[name])
                    if limit < 0:
                        raise ValueError("Invalid native headroom limit for " + name)
                    size = int(profiles[pg_profiles[name]]["size"])
                    if limit and reserved[name] + size > limit:
                        raise ValueError("Native headroom cannot fit one lossless PG on " + name)
                    if limit and reserved[name] + 2 * size > limit:
                        pg_indices[name] = (3,)
                    key = (str(configured["PORT"][name]["speed"]), configured["CABLE_LENGTH"]["AZURE"][name])
                    classes.setdefault(key, []).append(name)
                for (speed, cable), names in classes.items():
                    single = [name for name in names if len(pg_indices[name]) == 1]
                    if len(single) == len(names) == 1:
                        raise ValueError("Cannot cover PG3 and PG4 for {} {} on a single-PG port".format(speed, cable))
                    for index, name in enumerate(single):
                        pg_indices[name] = (3 + index % 2,)
        if traditional:
            # Native BufferMgr creates canonical profiles even when PFC is empty.
            for cables in configured["CABLE_LENGTH"].values():
                for name, cable in sorted(cables.items()):
                    if name not in configured["PORT"] or cable in ("0m", "None"):
                        continue
                    if name not in data_ports and "pfc_enable" not in configured["PORT_QOS_MAP"].get(name, {}):
                        continue
                    configure_profile(str(configured["PORT"][name]["speed"]), cable)

        # Full-lossy SKUs still provide native egress profile sizing.
        for candidate in ("generic_egress_lossless_profile", "egress_lossless_profile", "egress_lossy_profile"):
            if candidate in profiles:
                egress_profile = copy.deepcopy(profiles[candidate])
                break
        else:
            raise ValueError("Missing native egress buffer profile sizing")
        egress_profile["pool"] = "egress_lossless_pool"
        egress_profile.pop("packet_discard_action", None)
        egress_threshold = "dynamic_th" if pools["egress_lossless_pool"]["mode"] == "dynamic" else "static_th"
        if egress_threshold not in egress_profile:
            raise ValueError("Native egress lossless pool and profile threshold modes differ")
        profiles["generic_egress_lossless_profile"] = egress_profile
        queue_profiles = {name: "generic_egress_lossless_profile" for name in data_ports}

        queue_indices = {name: (3, 4) for name in data_ports}
        for table, pool_name, assignments, selected in (
                ("BUFFER_PG", "ingress_lossless_pool", pg_profiles, pg_indices),
                ("BUFFER_QUEUE", "egress_lossless_pool", queue_profiles, queue_indices)):
            new_reserved = sum(len(selected[name]) * int(profiles[profile]["size"])
                               for name, profile in assignments.items())
            delta = new_reserved - reservation(native_config[table], pool_name)
            pool = pools[pool_name]
            remaining = int(pool["size"]) - delta
            if remaining <= 0 or int(pool.get("xoff", "0")) > remaining:
                raise ValueError("{} native buffer budget cannot fit Generic lossless reservations".format(pool_name))
            pool["size"] = str(remaining)
            configured[table] = rebind(native_config[table], assignments, selected)

        lossy_pg0 = set()
        for key, row in configured["BUFFER_PG"].items():
            names, selector = key.split("|", 1)
            profile = profiles[reference(row["profile"])]
            if 0 in indices(selector) and not int(profile.get("xoff", "0")) \
                    and profile.get("headroom_type") != "dynamic":
                lossy_pg0.update(names.split(","))

        for name in sorted(data_ports):
            if name not in configured["PORT_QOS_MAP"]:
                raise ValueError("Native QoS templates omitted data port " + name)
            qos = configured["PORT_QOS_MAP"][name]
            native_map = qos["tc_to_pg_map"]
            selected = pg_indices[name]
            if len(selected) != 2 and name not in lossy_pg0:
                raise ValueError("Missing native lossy PG0 for disabled priorities on " + name)
            base = (re.sub(r"_PG(?:3|4|NONE)$", "", native_map)
                    if native_map.startswith("GENERIC_") else "GENERIC_" + native_map)
            map_name = base if len(selected) == 2 else base + "_PG" + ("".join(map(str, selected)) or "NONE")
            priority_map = {str(priority): str(priority if priority in selected else 0) for priority in (3, 4)}
            pg_map = copy.deepcopy(configured["TC_TO_PRIORITY_GROUP_MAP"][native_map])
            pg_map.update(priority_map)
            if map_name in configured["TC_TO_PRIORITY_GROUP_MAP"] \
                    and configured["TC_TO_PRIORITY_GROUP_MAP"][map_name] != pg_map:
                raise ValueError("Conflicting Generic TC-to-PG map " + map_name)
            configured["TC_TO_PRIORITY_GROUP_MAP"][map_name] = pg_map
            qos["tc_to_pg_map"] = map_name
            pfc_maps = configured.get("PFC_PRIORITY_TO_PRIORITY_GROUP_MAP", {})
            if pfc_maps:
                source = qos.get("pfc_to_pg_map", native_map)
                pfc_map = copy.deepcopy(pfc_maps[source])
                pfc_map.update(priority_map)
                if map_name in pfc_maps and pfc_maps[map_name] != pfc_map:
                    raise ValueError("Conflicting Generic PFC-to-PG map " + map_name)
                pfc_maps[map_name] = pfc_map
                qos["pfc_to_pg_map"] = map_name
            queue_map = qos.get("pfc_to_queue_map", qos["tc_to_queue_map"])
            for priority in ("3", "4"):
                if configured["TC_TO_QUEUE_MAP"][qos["tc_to_queue_map"]].get(priority) != priority \
                        or configured["MAP_PFC_PRIORITY_TO_QUEUE"][queue_map].get(priority) != priority:
                    raise ValueError("Native queue mapping is incompatible with Generic lossless priorities")
            qos["pfc_to_queue_map"] = queue_map
            qos["pfc_enable"] = ",".join(map(str, selected))
        return configured

    def read_generic_headroom_limits(self, config):
        command = ["sonic-cfggen", "-d", "--var-json", "PORT"]
        rc, out, err = self.module.run_command(command)
        if rc != 0:
            raise ValueError("Failed to read running PORT configuration: " + err)
        running = json.loads(out)
        ports = set(config["PORT"]) - set(self.service_ports)
        for name in sorted(ports):
            if any(str(config["PORT"][name].get(field)) != str(running.get(name, {}).get(field))
                   for field in ("lanes", "speed", "mtu")):
                raise ValueError("Running Generic port layout does not match " + name)
        state = {}
        for table in ("PORT_TABLE", "BUFFER_MAX_PARAM_TABLE"):
            rc, out, err = self.module.run_command(
                ["sonic-db-dump", "-n", "STATE_DB", "-k", table + "|*"])
            if rc != 0:
                raise ValueError("Failed to read native {}: {}".format(table, err))
            state[table] = json.loads(out)
        limits = {}
        for name in sorted(ports):
            port = state["PORT_TABLE"].get("PORT_TABLE|" + name, {}).get("value", {})
            if port.get("state") != "ok":
                raise ValueError("Native Generic port is not initialized: " + name)
            row = state["BUFFER_MAX_PARAM_TABLE"].get("BUFFER_MAX_PARAM_TABLE|" + name, {}).get("value", {})
            if "max_headroom_size" not in row:
                raise ValueError("Missing native headroom limit for " + name)
            limits[name] = int(row["max_headroom_size"])
            if limits[name] < 0:
                raise ValueError("Invalid native headroom limit for " + name)
        return limits

    def finalize_generic_lossless(self, golden_path, backup_path):
        """Finish native PG/PFC configuration after the ordinary port reload."""
        from sonic_py_common import device_info

        with open(golden_path) as config_file:
            initialized = json.load(config_file)
        platform_dir, _ = device_info.get_paths_to_platform_and_hwsku_dirs()
        with open(os.path.join(platform_dir, self.hwsku, "pg_profile_lookup.ini")) as lookup_file:
            lookup = lookup_file.read()
        try:
            if int(initialized["BUFFER_POOL"]["ingress_lossless_pool"].get("xoff", "0")) <= 0:
                self.generic_headroom_limits = self.read_generic_headroom_limits(initialized)
            configured = self.configure_generic_lossless(initialized, lookup)
            ordered_tables = ("TC_TO_PRIORITY_GROUP_MAP", "PFC_PRIORITY_TO_PRIORITY_GROUP_MAP",
                              "BUFFER_POOL", "BUFFER_PG", "PORT_QOS_MAP")
            if any(initialized.get(table) != configured.get(table)
                   for table in set(initialized) | set(configured) if table not in ordered_tables):
                raise ValueError("Generic finalization unexpectedly changed non-PG configuration")
            delta = {}
            for table in ordered_tables:
                before, after = initialized.get(table, {}), configured.get(table, {})
                if set(before) - set(after):
                    raise ValueError("Generic finalization cannot remove initialized " + table)
                rows = {key: value for key, value in after.items() if before.get(key) != value}
                if rows:
                    delta[table] = rows
        except (ValueError, KeyError) as error:
            self.module.fail_json(msg="Failed to finalize Generic lossless QoS: {}".format(error))
        if delta and not self.module.check_mode:
            with tempfile.TemporaryDirectory(prefix="generic-lossless-") as directory:
                path = os.path.join(directory, "config.json")
                for table, rows in delta.items():
                    with open(path, "w") as config_file:
                        json.dump({table: rows}, config_file)
                    rc, _, err = self.module.run_command(["sonic-cfggen", "-j", path, "--write-to-db"])
                    if rc != 0:
                        self.module.fail_json(msg="Failed to apply Generic {}: {}".format(table, err))
            for path in (golden_path, backup_path):
                with open(path, "w") as config_file:
                    json.dump(configured, config_file, indent=4)
        self.module.exit_json(changed=bool(delta), msg="Finalized Generic lossless QoS using native port limits")
