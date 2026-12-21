"""Build Generic CONFIG_DB overrides using the installed SONiC configuration."""

import copy
import json
import os
import re
import tempfile
import time

GENERIC_PORT_CONFIG_FILES = ("/host/port_config_generic.json", "/etc/sonic/port_config_generic.json")


def generic_port_config_path():
    return GENERIC_PORT_CONFIG_FILES[0] if os.path.isdir("/host") else GENERIC_PORT_CONFIG_FILES[1]


def generic_port_config_state(hwsku, dut_name=None):
    """Read the saved Generic layout and peer baseline marker on the DUT."""
    path = next((candidate for candidate in GENERIC_PORT_CONFIG_FILES if os.path.isfile(candidate)), None)
    if path is None:
        return {"config": None, "needs_restore": False}
    try:
        with open(path, encoding="utf-8") as source:
            layout = json.load(source)
    except (OSError, ValueError) as error:
        raise ValueError("Cannot read {}: {}".format(path, error)) from error

    config = layout.get("config") if isinstance(layout, dict) else None
    ports = config.get("PORT") if isinstance(config, dict) else None
    if (not isinstance(ports, dict) or not ports or layout.get("profile") != "generic"
            or dut_name is not None and layout.get("dut_name") != dut_name):
        raise ValueError("Invalid Generic port configuration metadata")
    if any(not isinstance(row, dict) or not row.get("lanes") or not str(row.get("speed", "")).isdigit()
           for row in ports.values()):
        raise ValueError("Invalid Generic PORT expectations")
    if hwsku and layout.get("hwsku") != hwsku:
        return {"config": None, "needs_restore": True}
    return {"config": layout, "needs_restore": True}


def set_generic_layout_active(module, active):
    """Update the active flag on an existing Generic layout marker atomically."""
    for path in GENERIC_PORT_CONFIG_FILES:
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8") as source:
            layout = json.load(source)
        if not isinstance(layout, dict) or bool(layout.get("active")) == bool(active):
            continue
        layout["active"] = bool(active)
        with tempfile.NamedTemporaryFile(mode="w", dir=module.tmpdir, delete=False) as target:
            json.dump(layout, target, indent=4)
            target.write("\n")
        os.chmod(target.name, 0o600)
        module.atomic_move(target.name, path)


class GenericConfigDB:
    def __init__(self, module, layout, hwsku):
        self.module = module
        self.hwsku = hwsku
        self.layout = layout
        self.port_config = layout.get("config", {})
        self.service_ports = layout.get("service_ports", [])
        self.generic_headroom_limits = None
        required_tables = (
            "PORT", "CABLE_LENGTH", "BREAKOUT_CFG", "INTERFACE",
            "STATIC_ROUTE", "VLAN", "VLAN_INTERFACE", "VLAN_MEMBER",
        )
        if (layout.get("profile") != "generic" or layout.get("hwsku") != hwsku
                or not self.port_config.get("PORT") or any(table not in self.port_config for table in required_tables)):
            module.fail_json(msg="Generic layout is incomplete or does not match the installed HWSKU")
        if not set(self.service_ports).issubset(self.port_config["PORT"]):
            module.fail_json(msg="Generic service ports must be present in PORT")

    def build(self, full_lossy):
        config = self._get_minigraph_config()
        metadata = config["DEVICE_METADATA"]["localhost"]
        metadata["buffer_model"] = "traditional"
        if full_lossy:
            metadata["default_pfcwd_status"] = "disable"

        overrides = copy.deepcopy(self.port_config)
        static_routes = overrides.pop("STATIC_ROUTE", {})
        config.update(overrides)
        if static_routes:
            config.setdefault("STATIC_ROUTE", {}).update(static_routes)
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

    @staticmethod
    def _has_lossless_lookup(lookup):
        return any(line.split() and not line.lstrip().startswith("#") for line in lookup.splitlines())

    def configure_generic_lossy(self, native_config, deduct_reservations=False):
        """Validate native lossy QoS/buffer tables when HWSKU has no lossless lookup."""
        configured = copy.deepcopy(native_config)
        pools = configured.get("BUFFER_POOL", {})
        if "ingress_lossless_pool" in pools or "egress_lossless_pool" in pools:
            raise ValueError("pg_profile_lookup contains no speed/cable entries")
        tables = (
            "BUFFER_POOL", "BUFFER_PROFILE", "BUFFER_QUEUE",
            "PORT_QOS_MAP", "TC_TO_PRIORITY_GROUP_MAP", "TC_TO_QUEUE_MAP",
        )
        missing = [table for table in tables if table not in configured]
        if missing:
            raise ValueError("Missing native QoS tables: " + ", ".join(missing))
        for name, pool_type in (("ingress_lossy_pool", "ingress"), ("egress_lossy_pool", "egress")):
            if name not in pools or pools[name].get("type") != pool_type:
                raise ValueError("Missing native " + name)
        data_ports = set(configured["PORT"]) - set(self.service_ports)
        for name in sorted(data_ports):
            if name not in configured["PORT_QOS_MAP"]:
                raise ValueError("Native QoS templates omitted data port " + name)
            if str(configured["PORT_QOS_MAP"][name].get("pfc_enable", "")).strip():
                raise ValueError("Full-lossy Generic HWSKU cannot enable lossless PFC on " + name)
        if deduct_reservations:
            profiles = configured["BUFFER_PROFILE"]
            counts = {}
            for key, row in configured["BUFFER_QUEUE"].items():
                names, selector = key.split("|", 1)
                port_count = len([item for item in names.split(",") if item])
                queue_count = 0
                for token in selector.split(","):
                    bounds = [int(value) for value in token.split("-")]
                    if len(bounds) not in (1, 2) or not 0 <= bounds[0] <= bounds[-1] <= 255:
                        raise ValueError("Invalid native buffer selector " + selector)
                    queue_count += bounds[-1] - bounds[0] + 1
                prof_name = row["profile"]
                if prof_name.startswith("[") and prof_name.endswith("]"):
                    prof_name = prof_name[1:-1].split("|", 1)[-1]
                counts[prof_name] = counts.get(prof_name, 0) + port_count * queue_count
            reserved = 0
            for prof_name, total_queues in counts.items():
                if prof_name not in profiles:
                    raise ValueError("Missing native buffer profile " + prof_name)
                prof = profiles[prof_name]
                pool_ref = prof.get("pool", "")
                if pool_ref.startswith("[") and pool_ref.endswith("]"):
                    pool_ref = pool_ref[1:-1].split("|", 1)[-1]
                size = int(prof.get("size", "0"))
                if pool_ref == "egress_lossy_pool" and size > 0:
                    reserved += (total_queues + total_queues % 2) * size
            if reserved > 0:
                remaining = int(pools["egress_lossy_pool"]["size"]) - reserved
                if remaining <= 0:
                    raise ValueError(
                        "egress_lossy_pool native buffer budget cannot fit Generic queue reservations"
                    )
                pools["egress_lossy_pool"]["size"] = str(remaining)
        configured.setdefault("DEVICE_METADATA", {}).setdefault("localhost", {})["default_pfcwd_status"] = "disable"
        return configured

    def generate_generic_qos_config(self, config):
        """Render native QoS/buffers using selected cables before loading the configuration."""
        from sonic_py_common import device_info

        configured = json.loads(config)
        for name in self.service_ports:
            configured["PORT"][name] = copy.deepcopy(self.port_config["PORT"][name])
        platform_dir, _ = device_info.get_paths_to_platform_and_hwsku_dirs()
        hwsku_dir = os.path.join(platform_dir, self.hwsku)
        lookup_path = os.path.join(hwsku_dir, "pg_profile_lookup.ini")
        lookup = ""
        if os.path.isfile(lookup_path):
            with open(lookup_path) as lookup_file:
                lookup = lookup_file.read()
        has_lossless = self._has_lossless_lookup(lookup)
        with tempfile.TemporaryDirectory(prefix="generic-qos-") as directory:
            config_path = os.path.join(directory, "config.json")
            template_path = os.path.join(directory, "buffers.j2")
            buffers_path = os.path.join(directory, "buffers.json")
            qos_path = os.path.join(directory, "qos.json")
            render_config = dict(configured)
            if has_lossless:
                # The physical graph must not restrict configured mode/PG coverage.
                render_config.pop("DEVICE_NEIGHBOR", None)
            else:
                routed_ports = {key.split("|", 1)[0] for key in self.port_config.get("INTERFACE", {})}
                active_ports = [
                    port for port in render_config.get("PORT", {})
                    if not port.startswith(("Ethernet-Rec", "Ethernet-IB"))
                ]
                dut_type = render_config.get("DEVICE_METADATA", {}).get("localhost", {}).get("type", "ToRRouter")
                uplink_type = "SpineRouter" if "LeafRouter" in dut_type else "LeafRouter"
                downlink_type = "ToRRouter" if "LeafRouter" in dut_type else "Server"
                render_config["DEVICE_NEIGHBOR"] = {
                    port: {
                        "name": "_generic_uplink" if port in routed_ports else "_generic_downlink",
                        "port": "Ethernet1",
                    }
                    for port in active_ports
                }
                render_config["DEVICE_NEIGHBOR_METADATA"] = {
                    "_generic_uplink": {"type": uplink_type},
                    "_generic_downlink": {"type": downlink_type},
                }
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
            try:
                if has_lossless:
                    rendered = self.configure_generic_lossless(rendered, lookup)
                else:
                    rendered = self.configure_generic_lossy(rendered, deduct_reservations=True)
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

    def read_generic_port_state(self, config):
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
        port_table = self._read_port_db("STATE_DB", "PORT_TABLE|*")
        uses_tx_ready = any(isinstance(row, dict) and "host_tx_ready" in row.get("value", {})
                            for row in port_table.values())
        for name in sorted(ports):
            port = port_table.get("PORT_TABLE|" + name, {}).get("value", {})
            if port.get("state") != "ok":
                raise ValueError("Native Generic port is not initialized: " + name)
            if (uses_tx_ready and config["PORT"][name].get("admin_status") == "up"
                    and port.get("host_tx_ready") != "true"):
                raise ValueError("Native Generic port serdes is not ready: " + name)
        return port_table

    def read_generic_headroom_limits(self, config, port_table=None):
        if port_table is None:
            self.read_generic_port_state(config)
        ports = set(config["PORT"]) - set(self.service_ports)
        rc, out, err = self.module.run_command(
            ["sonic-db-dump", "-n", "STATE_DB", "-k", "BUFFER_MAX_PARAM_TABLE|*"])
        if rc != 0:
            raise ValueError("Failed to read native BUFFER_MAX_PARAM_TABLE: {}".format(err))
        max_param = json.loads(out)
        limits = {}
        for name in sorted(ports):
            row = max_param.get("BUFFER_MAX_PARAM_TABLE|" + name, {}).get("value", {})
            if "max_headroom_size" not in row:
                raise ValueError("Missing native headroom limit for " + name)
            limits[name] = int(row["max_headroom_size"])
            if limits[name] < 0:
                raise ValueError("Invalid native headroom limit for " + name)
        return limits

    def _read_port_db(self, database, pattern):
        rc, out, err = self.module.run_command(
            ["sonic-db-dump", "-n", database, "-k", pattern], handle_exceptions=False)
        if rc != 0:
            raise ValueError("Failed to read {} {}: {}".format(database, pattern, err))
        return json.loads(out)

    def _read_asic_ports(self, names, port_oids):
        ports = self._read_port_db("ASIC_DB", "ASIC_STATE:SAI_OBJECT_TYPE_PORT:*")
        return {name: ports["ASIC_STATE:SAI_OBJECT_TYPE_PORT:" + port_oids[name]]["value"] for name in names}

    def _wait_for_autoneg(self, names, port_oids, expected):
        for _ in range(60):
            ports = self._read_asic_ports(names, port_oids)
            pending = [name for name in names if ports[name].get("SAI_PORT_ATTR_AUTO_NEG_MODE") != expected]
            if not pending:
                return
            time.sleep(0.5)
        raise ValueError("Timed out waiting for ASIC autoneg={} on {}".format(expected, ", ".join(pending)))

    def _set_autoneg(self, name, mode):
        try:
            rc, _, err = self.module.run_command(
                ["config", "interface", "autoneg", name, mode], handle_exceptions=False)
        except OSError as error:
            raise ValueError("Failed to set autoneg {} on {}: {}".format(mode, name, error)) from error
        if rc != 0:
            raise ValueError("Failed to set autoneg {} on {}: {}".format(mode, name, err))

    def _toggle_ports_autoneg(self, port_names, port_oids):
        disabled = []
        errors = []
        try:
            for name in port_names:
                self._set_autoneg(name, "disabled")
                disabled.append(name)
            # Back-to-back CONFIG_DB updates can coalesce before the ASIC sees the disable.
            self._wait_for_autoneg(disabled, port_oids, "false")
        except (OSError, ValueError, KeyError) as error:
            errors.append(str(error))
        finally:
            for name in disabled:
                try:
                    self._set_autoneg(name, "enabled")
                except ValueError as error:
                    errors.append(str(error))
        if errors:
            raise ValueError("; ".join(errors))
        self._wait_for_autoneg(disabled, port_oids, "true")

    def reconcile_generic_autoneg_ports(self, config, port_table):
        down = sorted(name for name, port in config["PORT"].items()
                      if name not in self.service_ports and port.get("admin_status") == "up"
                      and port.get("autoneg") == "on" and port.get("adv_speeds")
                      and port_table["PORT_TABLE|" + name]["value"].get("netdev_oper_status") == "down")
        if not down:
            return False
        port_oids = self._read_port_db("COUNTERS_DB", "COUNTERS_PORT_NAME_MAP")["COUNTERS_PORT_NAME_MAP"]["value"]

        def unresolved(names, state, asic):
            # A port without a peer can stay down. Conversely, a negotiated link
            # can be up even when the SDK did not republish the advertisement.
            return [name for name in names
                    if state["PORT_TABLE|" + name]["value"].get("netdev_oper_status") != "up"
                    and not asic[name].get("SAI_PORT_ATTR_ADVERTISED_SPEED")]

        asic = self._read_asic_ports(down, port_oids)
        candidates = unresolved(down, port_table, asic)
        if not candidates:
            return False
        # Every advertisement can be missing, even on a supported platform.
        unknown = [name for name in candidates
                   if asic[name].get("SAI_PORT_ATTR_AUTO_NEG_MODE") not in ("true", "false")]
        if unknown:
            raise ValueError("Cannot verify ASIC autoneg mode on " + ", ".join(unknown))
        pending = candidates
        for attempt in range(18):
            if attempt in (0, 10, 15):
                self._toggle_ports_autoneg(pending, port_oids)
            time.sleep(5)
            state = self._read_port_db("STATE_DB", "PORT_TABLE|*")
            pending = unresolved(candidates, state, self._read_asic_ports(candidates, port_oids))
            if not pending:
                return True
        raise ValueError("Missing ASIC advertised speed after autoneg recovery: " + ", ".join(pending))

    def finalize_generic_lossless(self, golden_path, backup_path):
        """Finish native PG/PFC configuration after the ordinary port reload."""
        from sonic_py_common import device_info

        with open(golden_path) as config_file:
            initialized = json.load(config_file)
        platform_dir, _ = device_info.get_paths_to_platform_and_hwsku_dirs()
        lookup_path = os.path.join(platform_dir, self.hwsku, "pg_profile_lookup.ini")
        lookup = ""
        if os.path.isfile(lookup_path):
            with open(lookup_path) as lookup_file:
                lookup = lookup_file.read()
        try:
            port_table = self.read_generic_port_state(initialized)
            if self._has_lossless_lookup(lookup):
                if int(initialized["BUFFER_POOL"]["ingress_lossless_pool"].get("xoff", "0")) <= 0:
                    self.generic_headroom_limits = self.read_generic_headroom_limits(initialized, port_table)
                configured = self.configure_generic_lossless(initialized, lookup)
            else:
                configured = self.configure_generic_lossy(initialized)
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
        except (OSError, ValueError, KeyError) as error:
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
        pfcwd_started = False
        autoneg_repaired = False
        if not self.module.check_mode:
            try:
                autoneg_repaired = self.reconcile_generic_autoneg_ports(configured, port_table)
            except (OSError, ValueError, KeyError) as error:
                self.module.fail_json(msg="Failed to reconcile Generic autoneg: {}".format(error))
            set_generic_layout_active(self.module, True)
            rc, out, err = self.module.run_command(
                ["sonic-cfggen", "-d", "-v", "DEVICE_METADATA.localhost.get('default_pfcwd_status', 'enable')"])
            if rc != 0:
                self.module.fail_json(msg="Failed to read Generic PFC watchdog policy: {}".format(err))
            if out.strip().lower() == "enable":
                rc, _, err = self.module.run_command(["pfcwd", "start_default"])
                if rc != 0:
                    self.module.fail_json(msg="Failed to start Generic PFC watchdog: {}".format(err))
                pfcwd_started = True
        self.module.exit_json(changed=bool(delta or pfcwd_started or autoneg_repaired),
                              msg="Finalized Generic lossless QoS using native port limits")
