#!/usr/bin/python
"""Apply or check native SONiC port layouts without reloading an entire fanout."""

import copy
import contextlib
import fcntl
import io
import json
import os
import tempfile
import time

from ansible.module_utils.basic import AnsibleModule
from ansible.module_utils.port_layout import _port_signature, expand_modes, remap_cable_lengths


PORT_TABLES = (
    "PORT_QOS_MAP", "BUFFER_PG", "BUFFER_QUEUE", "BUFFER_PORT_INGRESS_PROFILE_LIST",
    "BUFFER_PORT_EGRESS_PROFILE_LIST", "QUEUE", "CABLE_LENGTH", "PFC_WD",
)
CONFIG_TABLES = (
    "PORT", "BREAKOUT_CFG", "VLAN", "VLAN_MEMBER", "INTERFACE", "PORTCHANNEL_MEMBER", "ACL_TABLE",
    "BUFFER_PROFILE", "BUFFER_POOL", "DEVICE_NEIGHBOR", "MGMT_PORT", "MGMT_INTERFACE",
) + PORT_TABLES
PORT_FIELDS = (
    "alias", "index", "lanes", "speed", "subport", "mtu", "autoneg", "adv_speeds", "fec",
    "admin_status", "pfc_asym", "link_training", "tpid", "role", "description",
)


class FanoutPortConfig:
    def __init__(self, module, workdir):
        self.module = module
        self.workdir = workdir
        self.layout = module.params["layout"]
        self.tables = self.read_tables()
        self.native = self.native_cages()
        self.owned_ports = set()
        self.validate_layout()

    def run(self, arguments):
        rc, out, err = self.module.run_command(arguments, cwd=self.workdir)
        if rc:
            self.module.fail_json(msg="Native port operation failed", command=arguments, rc=rc, stderr=err)
        return out.strip()

    def read_table(self, name):
        value = self.run(["sonic-cfggen", "-d", "--var-json", name])
        if not value:
            return {}
        result = json.loads(value)
        if not isinstance(result, dict):
            raise ValueError("Invalid CONFIG_DB table " + name)
        return result

    def read_tables(self):
        return {name: self.read_table(name) for name in CONFIG_TABLES}

    def native_cages(self):
        from portconfig import BreakoutCfg
        from sonic_py_common import device_info

        metadata = self.read_table("DEVICE_METADATA").get("localhost", {})
        if metadata.get("hwsku") != self.layout.get("hwsku"):
            raise ValueError("Port layout does not match the actual HWSKU")
        platform = device_info.get_platform()
        path = os.path.join("/usr/share/sonic/device", platform, "platform.json")
        with open(path) as source:
            return expand_modes(json.load(source), BreakoutCfg)

    @staticmethod
    def lanes(ports):
        return set().union(*(set(row["lanes"].split(",")) for row in ports.values())) if ports else set()

    @staticmethod
    def port_field_value(key, value):
        if key == "adv_speeds" and value is not None:
            speeds = value if isinstance(value, list) else str(value).split(",")
            return tuple(sorted(str(speed).lower() for speed in speeds))
        return str(value)

    def cage_ports(self, cage, ports):
        lanes = self.lanes(self.native[cage][0]["ports"])
        return {name: row for name, row in ports.items() if set(row["lanes"].split(",")) <= lanes}

    def validate_neighbor_scope(self, neighbors, ports):
        if (not isinstance(neighbors, dict) or set(neighbors) - set(ports)
                or neighbors and (not isinstance(self.layout.get("dut_name"), str)
                                  or not self.layout["dut_name"])):
            raise ValueError("Invalid owned fanout neighbor scope")
        for row in neighbors.values():
            if (not isinstance(row, dict) or row.get("name") != self.layout["dut_name"]
                    or not isinstance(row.get("port"), str) or not row["port"]):
                raise ValueError("Configured fanout neighbor belongs to an unrelated DUT")

    def validate_layout(self):
        if not self.tables["PORT"] or not self.layout.get("cages") or not self.layout.get("ports"):
            raise ValueError("Native port layout is empty")
        covered = set()
        for cage, mode in self.layout["cages"].items():
            if cage not in self.native:
                raise ValueError("Unknown native breakout cage " + cage)
            expected = self.cage_ports(cage, self.layout["ports"])
            matches = [
                choice for choice in self.native[cage]
                if choice["mode"] == mode and _port_signature(choice["ports"]) == _port_signature(expected)
            ]
            if not matches:
                raise ValueError("Port layout is not a supported native breakout for " + cage)
            for name, row in expected.items():
                for key in ("alias", "index", "subport"):
                    if key in matches[0]["ports"][name] and str(row.get(key)) != str(matches[0]["ports"][name][key]):
                        raise ValueError("Noncanonical {} for {}".format(key, name))
            covered.update(expected)
            self.owned_ports.update(name for choice in self.native[cage] for name in choice["ports"])
        if covered != set(self.layout["ports"]):
            raise ValueError("Port layout contains ports outside its native cages")
        if set(self.layout.get("port_vlans", {})) - covered:
            raise ValueError("Transport VLAN layout contains an unrelated port")
        for scope in (self.layout, self.layout.get("baseline", {})):
            cables = scope.get("cable_lengths", {})
            if (not isinstance(cables, dict)
                    or any(not isinstance(rows, dict) or set(rows) - set(scope.get("ports", {}))
                           for rows in cables.values())):
                raise ValueError("Invalid owned fanout cable scope")
            for rows in cables.values():
                if any(not isinstance(value, str) or not value.endswith("m") or not value[:-1].isdigit()
                       for value in rows.values()):
                    raise ValueError("Invalid native fanout cable annotations")
            if "device_neighbors" not in scope:
                continue
            self.validate_neighbor_scope(scope["device_neighbors"], scope.get("ports", {}))
        if "current_device_neighbors" in self.layout:
            self.validate_neighbor_scope(self.layout["current_device_neighbors"], self.owned_ports)
        if "baseline" in self.layout:
            baseline = self.layout["baseline"]
            if set(baseline.get("cages", {})) != set(self.layout["cages"]):
                raise ValueError("Original fanout baseline has a different cage scope")
            baseline_ports = set()
            for cage, mode in baseline["cages"].items():
                original = self.cage_ports(cage, baseline.get("ports", {}))
                baseline_ports.update(original)
                if not any(choice["mode"] == mode
                           and _port_signature(choice["ports"]) == _port_signature(original)
                           for choice in self.native[cage]):
                    raise ValueError("Original fanout baseline is not native for " + cage)
            if baseline_ports != set(baseline.get("ports", {})):
                raise ValueError("Original fanout baseline contains ports outside its cages")
            if set(baseline.get("port_vlans", {})) - set(baseline.get("ports", {})):
                raise ValueError("Original transport VLAN baseline contains an unrelated port")
            desired = {key.split("|", 1)[0] for key in self.vlan_members(self.layout)}
            allowed = {key.split("|", 1)[0] for key in self.vlan_members(baseline)}
            if desired - allowed:
                raise ValueError("Generated transport VLANs are absent from the original wiring")
        owned_lanes = self.lanes(self.layout["ports"])
        for name, row in self.tables["PORT"].items():
            lanes = set(row["lanes"].split(","))
            if lanes & owned_lanes and (not lanes <= owned_lanes or name not in self.owned_ports):
                raise ValueError("Port layout overlaps an unrelated current port " + name)

    @staticmethod
    def vlan_members(layout):
        members = {}
        for port, policy in layout.get("port_vlans", {}).items():
            mode = policy.get("mode", "Access").lower()
            if mode not in ("access", "trunk"):
                raise ValueError("Unsupported fanout VLAN mode for " + port)
            ids = policy.get("vlanlist")
            if ids is None:
                ids = []
                for part in str(policy.get("vlanids", "")).split(","):
                    if not part:
                        continue
                    bounds = [int(value) for value in part.split("-")]
                    if len(bounds) == 1:
                        ids.append(bounds[0])
                    elif len(bounds) == 2 and bounds[0] <= bounds[1]:
                        ids.extend(range(bounds[0], bounds[1] + 1))
                    else:
                        raise ValueError("Invalid fanout VLAN range")
            if any(int(vid) < 1 or int(vid) > 4094 for vid in ids) or mode == "access" and len(ids) > 1:
                raise ValueError("Invalid fanout transport VLAN for " + port)
            for vid in ids:
                members["Vlan{}|{}".format(vid, port)] = {
                    "tagging_mode": "untagged" if mode == "access" else "tagged"}
        return members

    def configuration_errors(self, tables=None):
        tables = self.tables if tables is None else tables
        errors = []
        current_ports = tables["PORT"]
        for cage in self.layout["cages"]:
            expected = self.cage_ports(cage, self.layout["ports"])
            current = self.cage_ports(cage, current_ports)
            if set(expected) != set(current):
                errors.append("Port names differ in cage " + cage)
        for name, row in self.layout["ports"].items():
            actual = current_ports.get(name)
            if actual is None:
                errors.append("Missing port " + name)
                continue
            for key, value in row.items():
                if self.port_field_value(key, value) != self.port_field_value(key, actual.get(key)):
                    errors.append("{} {} differs: expected {}, actual {}".format(name, key, value, actual.get(key)))
        expected_members = self.vlan_members(self.layout)
        if "port_vlans" in self.layout:
            actual_members = {key: value for key, value in tables["VLAN_MEMBER"].items()
                              if key.split("|", 1)[1] in self.owned_ports}
            if actual_members != expected_members:
                errors.append("Fanout transport VLAN membership differs")
        for key, expected in self.layout.get("interfaces", {}).items():
            if tables["INTERFACE"].get(key) != expected:
                errors.append("Routed interface differs for " + key)
            if "|" not in key and any(member.split("|", 1)[1] == key for member in tables["VLAN_MEMBER"]):
                errors.append("Routed interface is also a VLAN member: " + key)
        if "device_neighbors" in self.layout:
            actual_neighbors = {key: value for key, value in tables["DEVICE_NEIGHBOR"].items()
                                if key in self.owned_ports}
            if actual_neighbors != self.layout["device_neighbors"]:
                errors.append("Owned fanout neighbor metadata differs")
        for group, rows in self.layout.get("cable_lengths", {}).items():
            if any(tables["CABLE_LENGTH"].get(group, {}).get(name) != length for name, length in rows.items()):
                errors.append("Owned fanout cable annotations differ in " + group)
        return errors

    def startup_errors(self):
        with open(self.module.params["config_file"]) as source:
            startup = json.load(source)
        if not isinstance(startup, dict) or not startup.get("PORT"):
            raise ValueError("Native startup PORT configuration is missing")
        tables = {name: startup.get(name, {}) for name in CONFIG_TABLES}
        return ["Startup: " + error for error in self.configuration_errors(tables)]

    def dump(self, database, pattern):
        return json.loads(self.run(["sonic-db-dump", "-n", database, "-k", pattern]))

    def health_errors(self, check_links=True):
        errors = self.configuration_errors()
        if check_links:
            errors.extend(self.startup_errors())
        names = self.dump("COUNTERS_DB", "COUNTERS_PORT_NAME_MAP").get("COUNTERS_PORT_NAME_MAP", {}).get("value", {})
        asic = self.dump("ASIC_DB", "ASIC_STATE:SAI_OBJECT_TYPE_PORT:*")
        appl = self.dump("APPL_DB", "PORT_TABLE:*")
        state = self.dump("STATE_DB", "PORT_TABLE|*")
        native_maps = None
        for name, row in self.layout["ports"].items():
            applied = appl.get("PORT_TABLE:" + name, {}).get("value")
            if applied is None:
                errors.append("Missing APPL port " + name)
            else:
                for key in ("lanes", "speed", "admin_status", "autoneg", "adv_speeds", "fec", "link_training"):
                    if key in row and (
                            self.port_field_value(key, applied.get(key)) != self.port_field_value(key, row[key])):
                        errors.append("APPL {} differs for {}".format(key, name))
            oid = names.get(name)
            value = asic.get("ASIC_STATE:SAI_OBJECT_TYPE_PORT:" + oid, {}).get("value") if oid else None
            if value is None:
                errors.append("Missing ASIC port " + name)
                continue
            lanes = row["lanes"]
            if "SAI_PORT_ATTR_HW_LANE_LIST" in value:
                if value["SAI_PORT_ATTR_HW_LANE_LIST"] != str(len(lanes.split(","))) + ":" + lanes:
                    errors.append("ASIC lanes differ for " + name)
            elif "," in lanes:
                errors.append("Missing ordered ASIC lane evidence for " + name)
            else:
                # Read-only lanes may be absent from ASIC_STATE; syncd's SAI-derived lane/RID map is unordered.
                if native_maps is None:
                    native_maps = {
                        key: self.dump("ASIC_DB", key).get(key, {}).get("value", {})
                        for key in ("LANES", "VIDTORID", "RIDTOVID")
                    }
                rid = native_maps["VIDTORID"].get(oid)
                actual_lanes = {
                    lane for lane, mapped in native_maps["LANES"].items() if mapped == rid
                } if rid else set()
                if not rid or native_maps["RIDTOVID"].get(rid) != oid:
                    errors.append("Missing consistent native ASIC port identity for " + name)
                elif not actual_lanes:
                    errors.append("Missing native ASIC lane assignment for " + name)
                elif actual_lanes != {lanes}:
                    errors.append("ASIC lanes differ for " + name)
            if value.get("SAI_PORT_ATTR_SPEED") != str(row["speed"]):
                errors.append("ASIC speed differs for " + name)
            if "autoneg" in row and value.get("SAI_PORT_ATTR_AUTO_NEG_MODE") != str(row["autoneg"] == "on").lower():
                errors.append("ASIC autoneg differs for " + name)
            if row.get("autoneg") == "on" and "adv_speeds" in row:
                expected = self.port_field_value("adv_speeds", row["adv_speeds"])
                actual = value.get("SAI_PORT_ATTR_ADVERTISED_SPEED", "")
                count, separator, speeds = actual.partition(":") if isinstance(actual, str) else ("", "", "")
                if expected == ("all",):
                    matches = actual == "0:null"
                else:
                    matches = (separator and count.isdigit() and int(count) == len(expected)
                               and self.port_field_value("adv_speeds", speeds) == expected)
                if not matches:
                    errors.append("ASIC advertised speeds differ for " + name)
            if "fec" in row:
                modes = {"none": "NONE", "rs": "RS", "fc": "FC"}
                if row["fec"] not in modes:
                    raise ValueError("Unsupported expected FEC mode for " + name)
                if value.get("SAI_PORT_ATTR_FEC_MODE") != "SAI_PORT_FEC_MODE_" + modes[row["fec"]]:
                    errors.append("ASIC FEC differs for " + name)
            if row.get("admin_status") in ("up", "down"):
                if value.get("SAI_PORT_ATTR_ADMIN_STATE") != str(row["admin_status"] == "up").lower():
                    errors.append("ASIC admin state differs for " + name)
            if check_links and row.get("admin_status") == "up":
                actual = state.get("PORT_TABLE|" + name, {}).get("value", {})
                if actual.get("netdev_oper_status") != "up":
                    errors.append("Link is not up for " + name)
                if str(actual.get("speed")) != str(row["speed"]):
                    errors.append("Operational speed differs for " + name)
        return errors

    def write_db(self, tables):
        path = os.path.join(self.workdir, "port_config_update.json")
        with open(path, "w") as target:
            json.dump(tables, target)
        for name, row in tables.get("PORT", {}).items():
            current = self.tables["PORT"].get(name, {})
            if "adv_speeds" in row and row["adv_speeds"] != current.get("adv_speeds"):
                # ConfigDB merges hashes, so remove the alternate scalar/leaf-list encoding.
                alternate = "adv_speeds" if isinstance(row["adv_speeds"], list) else "adv_speeds@"
                self.run(["sonic-db-cli", "CONFIG_DB", "HDEL", "PORT|" + name, alternate])
        self.run(["sonic-cfggen", "-j", path, "--write-to-db"])

    def protected(self, tables):
        result = {}
        allowed_vlans = {key.split("|", 1)[0] for key in self.vlan_members(self.layout)}
        allowed_vlans.update(key.split("|", 1)[0] for key in self.vlan_members(self.layout.get("baseline", {})))
        for table, values in tables.items():
            if table == "CABLE_LENGTH":
                result[table] = {
                    group: {name: length for name, length in rows.items() if name not in self.owned_ports}
                    for group, rows in values.items() if set(rows) - self.owned_ports}
            elif table in PORT_TABLES or table in ("PORT", "INTERFACE", "PORTCHANNEL_MEMBER", "DEVICE_NEIGHBOR"):
                result[table] = {
                    key: value for key, value in values.items()
                    if key.split("|", 1)[0] not in self.owned_ports
                    and (table != "PORTCHANNEL_MEMBER" or key.split("|")[-1] not in self.owned_ports)
                }
            elif table == "BREAKOUT_CFG":
                result[table] = {key: value for key, value in values.items() if key not in self.layout["cages"]}
            elif table == "VLAN_MEMBER":
                result[table] = {
                    key: value for key, value in values.items() if key.split("|", 1)[1] not in self.owned_ports}
            elif table == "VLAN":
                result[table] = {key: value for key, value in values.items() if key not in allowed_vlans}
            else:
                result[table] = values
        return result

    def port_bindings(self, ports, before):
        result = {}
        for table in PORT_TABLES:
            if table == "CABLE_LENGTH":
                continue
            samples = []
            for name in ports:
                samples.append({key[len(name):]: value for key, value in before[table].items()
                                if key == name or key.startswith(name + "|")})
            if any(sample != samples[0] for sample in samples[1:]):
                raise ValueError("Cannot safely expand nonuniform native fanout policy in " + table)
            result[table] = samples[0] if samples else {}
        if str(result["PORT_QOS_MAP"].get("", {}).get("pfc_enable", "")) not in ("", "0"):
            raise ValueError("Scoped fanout breakout requires a native lossy fanout policy")
        for table in ("BUFFER_PG", "BUFFER_QUEUE"):
            for binding in result[table].values():
                profile = str(binding["profile"]).strip("[]").split("|")[-1]
                if profile not in before["BUFFER_PROFILE"]:
                    raise ValueError("Missing native fanout buffer profile " + profile)
                if int(before["BUFFER_PROFILE"][profile].get("xoff", "0")):
                    raise ValueError("Scoped fanout breakout requires native lossy buffer bindings")
        return result

    def validate_current_neighbors(self, neighbors):
        baseline = self.layout.get("baseline", {}).get("device_neighbors", {})
        desired = self.layout.get("device_neighbors", {})
        current = self.layout.get("current_device_neighbors", {})
        for name, row in neighbors.items():
            if name not in self.owned_ports:
                continue
            if "device_neighbors" not in self.layout:
                raise ValueError("Refusing to change a fanout cage with configured neighbors")
            if row != baseline.get(name) and row != desired.get(name) and row != current.get(name):
                raise ValueError("Refusing to change an unverified fanout neighbor: " + name)

    def native_breakout(self, current, expected=None):
        from config.main import ConfigMgmtDPB

        operation = self
        owned = set(current)

        class PortConfigMgmt(ConfigMgmtDPB):
            def readConfigDB(self):
                super().readConfigDB()
                self.cable_error = None
                self.cable_ports = {
                    group: set(ports) for group, ports in self.configdbJsonIn.get("CABLE_LENGTH", {}).items()}
                management = self.configdbJsonIn.get("MGMT_INTERFACE", {})
                names = {key.split("|", 1)[0] for key in management}
                if (names - set(self.configdbJsonIn.get("MGMT_PORT", {}))
                        or names & set(self.configdbJsonIn.get("PORT", {}))):
                    raise ValueError("Refusing to omit management rows without exclusive MGMT_PORT ownership")
                # Management-only addresses are outside the native data-port model.
                self.configdbJsonIn.pop("MGMT_INTERFACE", None)

            def writeConfigDB(self, changes):
                removals = {}
                for group, ports in changes.get("CABLE_LENGTH", {}).items():
                    deleted = self.cable_ports.get(group, set()) if ports is None else {
                        port for port, length in ports.items() if length is None}
                    if deleted - owned or deleted - self.cable_ports.get(group, set()):
                        self.cable_error = "Unrelated native cable deletion in " + group
                        raise ValueError(self.cable_error)
                    if ports is None and group not in self.cable_ports:
                        self.cable_error = "Unrelated native cable deletion in " + group
                        raise ValueError(self.cable_error)
                    if ports is not None and deleted:
                        removals[group] = deleted
                payload = copy.deepcopy(changes)
                for group, ports in removals.items():
                    # Native mod_config stringifies null hash fields instead of deleting them.
                    arguments = ["sonic-db-cli", "CONFIG_DB", "HDEL", "CABLE_LENGTH|" + group] + sorted(ports)
                    rc, _, stderr = operation.module.run_command(arguments, cwd=operation.workdir)
                    if rc:
                        self.cable_error = "Native cable field deletion failed (rc {}): {}".format(rc, stderr.strip())
                        raise ValueError(self.cable_error)
                    for port in ports:
                        del payload["CABLE_LENGTH"][group][port]
                    if not payload["CABLE_LENGTH"][group]:
                        del payload["CABLE_LENGTH"][group]
                if "CABLE_LENGTH" in payload and not payload["CABLE_LENGTH"]:
                    del payload["CABLE_LENGTH"]
                if payload:
                    super().writeConfigDB(payload)

            def _createConfigToLoad(self, diff, before, after):
                before = copy.deepcopy(before)
                for name, row in before.get("PORT", {}).items():
                    value = row.get("adv_speeds")
                    updated = after.get("PORT", {}).get(name, {})
                    expected = updated.get("adv_speeds") if isinstance(updated, dict) else None
                    if (isinstance(value, list) and len(value) == 1 and isinstance(expected, str)
                            and str(value[0]).lower() == expected.lower()):
                        # Native YANG can render a singleton speed leaf-list as its scalar union.
                        row["adv_speeds"] = expected
                return super()._createConfigToLoad(diff, before, after)

        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            native = PortConfigMgmt(debug=False)
            extra = native.configWithKeys(configIn=native.tablesWithOutYang(), keys=list(current))
            if set(extra) - set(PORT_TABLES + ("DEVICE_NEIGHBOR",)):
                raise ValueError("Unmodeled native breakout dependencies: " + ", ".join(sorted(extra)))
            if set(extra.get("DEVICE_NEIGHBOR", {})) - owned:
                raise ValueError("Unmodeled native breakout neighbor dependency")
            if extra.get("DEVICE_NEIGHBOR"):
                operation.validate_current_neighbors(extra["DEVICE_NEIGHBOR"])
            for port in current:
                for dependency in native.sy.find_data_dependencies(str(native.sy.findXpathPortLeaf(port))):
                    path = str(dependency).lstrip("/").split("/")
                    if len(path) < 3 or path[1] not in PORT_TABLES + ("VLAN_MEMBER",):
                        raise ValueError("Unmodeled native breakout dependencies: " + str(dependency))
            if expected is not None:
                _, succeeded = native.breakOutPort(
                    delPorts=list(current), portJson={"PORT": expected}, force=True, loadDefConfig=False)
                if not succeeded:
                    detail = native.cable_error or output.getvalue().strip()
                    message = "Native dynamic port breakout failed for " + ", ".join(sorted(current))
                    raise ValueError(message + ": " + (
                        detail or "Native API returned failure without details; inspect the fanout syslog"))

    def validate_saved_dependencies(self, startup=None):
        if startup is None:
            with open(self.module.params["config_file"]) as source:
                startup = json.load(source)
        references = {
            "PORT_QOS_MAP": {
                "tc_to_pg_map": "TC_TO_PRIORITY_GROUP_MAP", "tc_to_queue_map": "TC_TO_QUEUE_MAP",
                "pfc_to_queue_map": "MAP_PFC_PRIORITY_TO_QUEUE", "pfc_to_pg_map": "PFC_PRIORITY_TO_PRIORITY_GROUP_MAP",
                "dscp_to_tc_map": "DSCP_TO_TC_MAP", "tc_to_dscp_map": "TC_TO_DSCP_MAP",
                "dot1p_to_tc_map": "DOT1P_TO_TC_MAP", "tc_to_dot1p_map": "TC_TO_DOT1P_MAP",
                "scheduler": "SCHEDULER",
            },
            "BUFFER_PG": {"profile": "BUFFER_PROFILE"},
            "BUFFER_QUEUE": {"profile": "BUFFER_PROFILE"},
            "BUFFER_PORT_INGRESS_PROFILE_LIST": {"profile_list": "BUFFER_PROFILE"},
            "BUFFER_PORT_EGRESS_PROFILE_LIST": {"profile_list": "BUFFER_PROFILE"},
            "QUEUE": {"scheduler": "SCHEDULER", "wred_profile": "WRED_PROFILE"},
            "BUFFER_PROFILE": {"pool": "BUFFER_POOL"},
        }

        def dependencies(table, row):
            for field, target in references.get(table, {}).items():
                if field not in row:
                    continue
                values = row[field] if isinstance(row[field], list) else str(row[field]).split(",")
                for value in values:
                    name = str(value).strip("[]").split("|")[-1]
                    if not name:
                        raise ValueError("Invalid native startup dependency in " + table)
                    yield target, name

        pending = [
            dependency for table in PORT_TABLES for key, row in self.tables[table].items()
            if key.split("|", 1)[0] in self.owned_ports
            for dependency in dependencies(table, row)
        ]
        visited = set()
        current = dict(self.tables)
        while pending:
            table, name = pending.pop()
            if (table, name) in visited:
                continue
            visited.add((table, name))
            if table not in current:
                current[table] = self.read_table(table)
            saved = startup.get(table, {})
            row = current[table].get(name)
            if not isinstance(saved, dict) or not isinstance(row, dict) or row != saved.get(name):
                raise ValueError("Refusing native startup dependency that is missing or differs: {}|{}".format(
                    table, name))
            pending.extend(dependencies(table, row))

    def persist(self):
        path = self.module.params["config_file"]
        with open(path) as source:
            startup = json.load(source)
        self.validate_saved_dependencies(startup)
        protected = self.protected({name: startup.get(name, {}) for name in CONFIG_TABLES})
        current_protected = self.protected(self.tables)
        for table in ("PORT", "BREAKOUT_CFG", "VLAN_MEMBER", "DEVICE_NEIGHBOR") + PORT_TABLES:
            if table == "CABLE_LENGTH":
                startup[table] = copy.deepcopy(protected[table])
                for group, rows in self.tables[table].items():
                    owned = {name: value for name, value in rows.items() if name in self.owned_ports}
                    if owned:
                        startup[table].setdefault(group, {}).update(owned)
                continue
            startup[table] = copy.deepcopy(protected[table])
            startup[table].update({key: value for key, value in self.tables[table].items()
                                   if key not in current_protected[table]})
        for key, value in self.tables["VLAN"].items():
            if key not in current_protected["VLAN"]:
                startup.setdefault("VLAN", {}).setdefault(key, {"vlanid": value["vlanid"]})
        target = os.path.join(self.workdir, "startup_port_config.json")
        with open(target, "w") as output:
            json.dump(startup, output, indent=4)
            output.write("\n")
        os.chmod(target, 0o600)
        self.module.atomic_move(target, path)

    def apply(self):
        errors = self.configuration_errors()
        if not errors:
            if self.startup_errors():
                if not self.module.check_mode:
                    self.persist()
                return True
            return False
        if self.module.check_mode:
            return True
        if not os.path.isfile(self.module.params["config_file"]):
            raise ValueError("Native startup configuration is missing; refusing an unpersistable port change")
        self.startup_errors()
        self.validate_saved_dependencies()
        before = copy.deepcopy(self.tables)
        payload = {"PORT": {name: {key: value for key, value in row.items() if key in PORT_FIELDS}
                            for name, row in self.layout["ports"].items()}, "BREAKOUT_CFG": {}}
        cables = (self.layout["cable_lengths"] if "cable_lengths" in self.layout else remap_cable_lengths(
            self.tables["PORT"], self.layout["ports"], before["CABLE_LENGTH"]))
        if cables:
            payload["CABLE_LENGTH"] = copy.deepcopy(cables)
        operations = []
        for value in before["ACL_TABLE"].values():
            ports = value.get("ports", [])
            if isinstance(ports, str):
                ports = ports.split(",")
            if set(ports) & self.owned_ports:
                raise ValueError("Refusing to change a fanout cage with ACL port bindings")
        desired_neighbors = self.layout.get("device_neighbors", {})
        self.validate_current_neighbors(before["DEVICE_NEIGHBOR"])
        allowed_members = self.vlan_members(self.layout.get("baseline", self.layout))
        allowed_vlans = {key.split("|", 1)[0] for key in allowed_members}
        if any(key.split("|", 1)[1] in self.owned_ports and key.split("|", 1)[0] not in allowed_vlans
               for key in before["VLAN_MEMBER"]):
            raise ValueError("Fanout cage carries an unrelated transport VLAN")
        for cage, mode in self.layout["cages"].items():
            current = self.cage_ports(cage, self.tables["PORT"])
            expected = self.cage_ports(cage, self.layout["ports"])
            if not current:
                raise ValueError("Current native cage is empty: " + cage)
            for table in ("INTERFACE", "PORTCHANNEL_MEMBER"):
                if any(key.split("|", 1)[0] in current or key.split("|")[-1] in current
                       for key in before[table]):
                    raise ValueError("Refusing to break out a routed or portchannel fanout cage " + cage)
            bindings = self.port_bindings(current, before)
            recreate = set(current) != set(expected) or any(
                row["lanes"] != current[name]["lanes"]
                or "fec" not in row and str(row["speed"]) != str(current[name]["speed"])
                for name, row in expected.items() if name in current)
            if recreate:
                # Recreate an unspecified target FEC through native DPB; a field deletion leaves old ASIC FEC.
                self.native_breakout(current)
                operations.append((current, expected))
                for table, sample in bindings.items():
                    payload.setdefault(table, {}).update({
                        name + suffix: value for name in expected for suffix, value in sample.items()})
            payload["BREAKOUT_CFG"][cage] = {"brkout_mode": mode}
        if self.read_table("DEVICE_NEIGHBOR") != before["DEVICE_NEIGHBOR"]:
            raise ValueError("Fanout neighbor metadata changed during native preflight")
        for current, expected in operations:
            self.native_breakout(current, {
                name: {key: value for key, value in row.items() if key in PORT_FIELDS}
                for name, row in expected.items()})
        self.write_db({name: values for name, values in payload.items() if values})
        self.tables = self.read_tables()
        if "device_neighbors" in self.layout:
            self.validate_current_neighbors(self.tables["DEVICE_NEIGHBOR"])
            for name in self.tables["DEVICE_NEIGHBOR"]:
                if name in self.owned_ports and name not in desired_neighbors:
                    self.run(["sonic-db-cli", "CONFIG_DB", "DEL", "DEVICE_NEIGHBOR|" + name])
            if desired_neighbors:
                self.write_db({"DEVICE_NEIGHBOR": desired_neighbors})
        expected_members = self.vlan_members(self.layout)
        current_members = {key: value for key, value in self.tables["VLAN_MEMBER"].items()
                           if key.split("|", 1)[1] in self.owned_ports}
        for key, value in current_members.items():
            if expected_members.get(key) != value:
                vlan, port = key.split("|", 1)
                self.run(["config", "vlan", "member", "del", vlan[4:], port])
        for key, value in expected_members.items():
            vlan, port = key.split("|", 1)
            if vlan not in self.tables["VLAN"]:
                self.run(["config", "vlan", "add", vlan[4:]])
                self.tables["VLAN"][vlan] = before["VLAN"].get(vlan, {"vlanid": vlan[4:]})
                self.write_db({"VLAN": {vlan: self.tables["VLAN"][vlan]}})
            if current_members.get(key) != value:
                arguments = ["config", "vlan", "member", "add"]
                if value["tagging_mode"] == "untagged":
                    arguments.append("--untagged")
                self.run(arguments + [vlan[4:], port])
        self.tables = self.read_tables()
        if self.protected(before) != self.protected(self.tables):
            raise ValueError("Native breakout changed unrelated fanout configuration; refusing to report success")
        deadline = time.monotonic() + 60
        while True:
            self.tables = self.read_tables()
            errors = self.health_errors(check_links=False)
            if not errors:
                break
            if time.monotonic() >= deadline:
                raise ValueError("Native fanout layout did not converge: " + "; ".join(errors))
            time.sleep(2)
        self.persist()
        return True


def main():
    module = AnsibleModule(
        argument_spec=dict(
            layout=dict(type="dict", required=True),
            action=dict(type="str", choices=("apply", "check"), default="apply"),
            config_file=dict(type="path", default="/etc/sonic/config_db.json"),
        ),
        supports_check_mode=True,
    )
    try:
        with contextlib.ExitStack() as stack:
            if module.params["action"] == "apply" and not module.check_mode:
                descriptor = os.open("/run/sonic-generic-port-config.lock",
                                     os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
                lock = stack.enter_context(os.fdopen(descriptor, "a"))
                metadata = os.fstat(lock.fileno())
                if metadata.st_uid != 0 or metadata.st_mode & 0o077:
                    raise ValueError("Fanout coordination lock must be root-owned and private")
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            workdir = stack.enter_context(tempfile.TemporaryDirectory(prefix="sonic-port-layout-"))
            operation = FanoutPortConfig(module, workdir)
            if module.params["action"] == "check":
                errors = operation.health_errors()
                module.exit_json(changed=False, health_valid=not errors, health_errors=errors)
            changed = operation.apply()
            module.exit_json(changed=changed)
    except (OSError, ValueError, KeyError) as error:
        module.fail_json(msg=str(error))


if __name__ == "__main__":
    main()
