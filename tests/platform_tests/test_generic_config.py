"""Read-only acceptance checks for a deployed Generic testbed."""

import json
import logging
import shlex
from collections import defaultdict

import pytest

from tests.common.fixtures.conn_graph_facts import conn_graph_facts  # noqa: F401
from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.sonic_db import SonicDbCli


pytestmark = [pytest.mark.topology("generic")]
logger = logging.getLogger(__name__)
CONFIG_TABLES = (
    "PORT", "CABLE_LENGTH", "BREAKOUT_CFG", "BUFFER_PG", "BUFFER_PROFILE", "BUFFER_POOL",
    "BUFFER_QUEUE", "BUFFER_PORT_INGRESS_PROFILE_LIST", "PORT_QOS_MAP",
    "TC_TO_PRIORITY_GROUP_MAP", "PFC_PRIORITY_TO_PRIORITY_GROUP_MAP", "INTERFACE", "VLAN_MEMBER",
)


def _port_field_value(field, value):
    if field == "adv_speeds" and value is not None:
        values = value if isinstance(value, list) else str(value).split(",")
        return tuple(sorted(str(speed).lower() for speed in values))
    return str(value)


def _table(host, database, table, separator="|"):
    prefix = table + separator
    return {key[len(prefix):]: row["value"]
            for key, row in SonicDbCli(host, database).dump(prefix).items() if key.startswith(prefix)}


def _saved_tables(host, filename):
    source = (
        "import json,sys; config=json.load(open(sys.argv[1])); "
        "print(json.dumps({table:config.get(table,{}) for table in sys.argv[2:]}))"
    )
    return json.loads(host.command(argv=["python3", "-c", source, filename, *CONFIG_TABLES])["stdout"])


def _pg_bindings(config):
    bindings = {}
    for key, row in config["BUFFER_PG"].items():
        port, selector = key.rsplit("|", 1)
        limits = [int(value) for value in selector.split("-")]
        pytest_assert(len(limits) in (1, 2) and 0 <= limits[0] <= limits[-1] <= 7,
                      "Invalid PG selector: " + key)
        for index in range(limits[0], limits[-1] + 1):
            pytest_assert((port, index) not in bindings, "Overlapping PG bindings: " + key)
            bindings[port, index] = row["profile"]
    return bindings


@pytest.fixture(scope="module")
def generic_config(duthosts, rand_one_dut_hostname, tbinfo, conn_graph_facts):  # noqa: F811
    pytest_assert(tbinfo["topo"]["name"] == "generic" and len(tbinfo["duts"]) == 1,
                  "This check requires a single-DUT Generic testbed")
    host = duthosts[rand_one_dut_hostname]
    layout = tbinfo["topo"]["properties"]["topology"]["DUT"]["port_config"]
    pytest_assert(layout["hwsku"] == host.facts["hwsku"], "The real HWSKU changed")
    pytest_assert("physical_ports" in layout, "Regenerate this Generic topology with add-topo before checking it")
    config = {table: json.loads(host.command("sonic-cfggen -d --var-json " + table)["stdout"])
              for table in CONFIG_TABLES}
    counters = {}
    for name in ("PORT_NAME", "PG_NAME", "PG_PORT", "PG_INDEX", "BUFFER_POOL_NAME"):
        table = "COUNTERS_{}_MAP".format(name)
        counters[name] = SonicDbCli(host, "COUNTERS_DB").dump(table)[table]["value"]
    asic = {kind: _table(host, "ASIC_DB", "ASIC_STATE:SAI_OBJECT_TYPE_" + kind, ":")
            for kind in ("PORT", "INGRESS_PRIORITY_GROUP", "BUFFER_PROFILE", "BUFFER_POOL",
                         "QOS_MAP", "ROUTER_INTERFACE")}
    path = "/usr/share/sonic/device/{}/{}/pg_profile_lookup.ini".format(layout["platform"], layout["hwsku"])
    lookup = {}
    for line in host.command("cat " + shlex.quote(path))["stdout"].splitlines():
        fields = line.split()
        if fields and not fields[0].startswith("#"):
            lookup[fields[0], fields[1]] = dict(zip(("size", "xon", "xoff", "dynamic_th"), fields[2:]))
    return {
        "host": host, "layout": layout, "config": config, "counters": counters, "asic": asic, "lookup": lookup,
        "startup": _saved_tables(host, "/etc/sonic/config_db.json"),
        "golden": _saved_tables(host, "/etc/sonic/golden_config_db.json"),
        "ports": _table(host, "STATE_DB", "PORT_TABLE"),
        "limits": _table(host, "STATE_DB", "BUFFER_MAX_PARAM_TABLE"),
        "connections": layout.get("device_conn", conn_graph_facts["device_conn"][host.hostname]),
    }


def test_generic_layout_phy_and_persistence(generic_config):
    state = generic_config
    config, layout = state["config"], state["layout"]
    pytest_assert(set(config["PORT"]) == set(layout["config"]["PORT"]), "Running PORT names differ from add-topo")
    for name, expected in layout["config"]["PORT"].items():
        for field, value in expected.items():
            pytest_assert(_port_field_value(field, config["PORT"][name].get(field)) ==
                          _port_field_value(field, value),
                          "{}: generated {} changed".format(name, field))
        if name not in layout["service_ports"]:
            pytest_assert(config["PORT"][name]["admin_status"] == "up", name + ": data port is admin-down")
    for table in ("BREAKOUT_CFG", "CABLE_LENGTH", "INTERFACE"):
        pytest_assert(config[table] == layout["config"][table], table + ": generated configuration changed")
    for name in layout["physical_ports"]:
        connection = state["connections"][name]
        if connection.get("autoneg") in ("on", "off"):
            pytest_assert(config["PORT"][name].get("autoneg") == connection["autoneg"],
                          name + ": physical-link autoneg was lost, even if the port has no PTF VLAN")
        if connection.get("fec_disable"):
            pytest_assert(config["PORT"][name].get("fec") == "none", name + ": FEC-disabled policy was lost")
        if connection.get("linktraining") in ("on", "off"):
            pytest_assert(config["PORT"][name].get("link_training") == connection["linktraining"],
                          name + ": physical-link training policy was lost")
    for table in CONFIG_TABLES:
        pytest_assert(config[table] == state["startup"][table], table + ": startup differs from running")
        golden = state["golden"][table]
        if table == "PORT":
            matches = set(config[table]) == set(golden) and all(
                _port_field_value(field, config[table][name].get(field)) == _port_field_value(field, value)
                for name, row in golden.items() for field, value in row.items())
        else:
            matches = config[table] == golden
        pytest_assert(matches, table + ": golden differs from running")


def test_generic_fanout_layout_and_links(generic_config, fanouthosts):
    """Verify native peer layout, PHY state, transport VLANs and startup persistence."""
    expected = generic_config["layout"].get("fanout_config")
    pytest_assert(expected, "Regenerate Generic with paired fanout capabilities before checking peers")
    for name, layout in expected.items():
        pytest_assert(name in fanouthosts and fanouthosts[name].os == "sonic",
                      "Missing native SONiC fanout " + name)
        result = fanouthosts[name].host.fanout_port_config(layout=layout, action="check")
        pytest_assert(result["health_valid"], name + ": " + "; ".join(result["health_errors"]))


def test_generic_lossless_config(generic_config):
    state = generic_config
    config, layout = state["config"], state["layout"]
    bindings = _pg_bindings(config)
    cables = config["CABLE_LENGTH"]["AZURE"]
    coverage = defaultdict(set)
    data_ports = set(config["PORT"]) - set(layout["service_ports"])
    for name in sorted(data_ports):
        port = config["PORT"][name]
        qos = config["PORT_QOS_MAP"][name]
        enabled = {int(value) for value in qos["pfc_enable"].split(",") if value}
        pytest_assert(enabled and enabled <= {3, 4}, name + ": lossless PFC3/4 is missing or invalid")
        key = port["speed"], cables[name]
        lookup = state["lookup"][key]
        reserved = 0
        for (bound_port, index), profile_name in bindings.items():
            if bound_port != name:
                continue
            profile = config["BUFFER_PROFILE"][profile_name]
            reserved += int(profile["size"])
            if index not in enabled:
                pytest_assert(int(profile.get("xoff", "0")) == 0, name + ": inactive PG is still lossless")
        for index in (3, 4):
            target = str(index) if index in enabled else "0"
            for field, table in (("tc_to_pg_map", "TC_TO_PRIORITY_GROUP_MAP"),
                                 ("pfc_to_pg_map", "PFC_PRIORITY_TO_PRIORITY_GROUP_MAP")):
                pytest_assert(config[table][qos[field]][str(index)] == target,
                              "{}: priority {} has an incorrect PG map".format(name, index))
            if index not in enabled:
                continue
            profile = config["BUFFER_PROFILE"][bindings[name, index]]
            pytest_assert(profile["pool"] == "ingress_lossless_pool", name + ": wrong lossless pool")
            for field in ("xon", "xoff", "dynamic_th"):
                pytest_assert(profile[field] == lookup[field], name + ": profile disagrees with lookup " + field)
            required = int(lookup["size"])
            shared = int(config["BUFFER_POOL"][profile["pool"]].get("xoff", "0")) > 0
            if not shared:
                required = max(required, int(lookup["xon"]) + int(lookup["xoff"]))
            pytest_assert(int(profile["size"]) >= required, name + ": unsafe headroom reservation")
            coverage[key].add(index)
        if not int(config["BUFFER_POOL"]["ingress_lossless_pool"].get("xoff", "0")):
            limit = int(state["limits"][name]["max_headroom_size"])
            pytest_assert(limit >= 0 and (limit == 0 or reserved <= limit), name + ": native headroom limit exceeded")
    for key, observed in coverage.items():
        pytest_assert(observed == {3, 4}, "{}: PG3/PG4 coverage is incomplete".format(key))
    for speed in {config["PORT"][name]["speed"] for name in data_ports}:
        expected = {key for key in state["lookup"] if key[0] == speed}
        pytest_assert(expected <= set(coverage), speed + ": lookup cable classes are missing")
    logger.info("Generic configured lossless coverage: %s", sorted(coverage))


def test_generic_native_ingress_budget(generic_config):
    state = generic_config
    config = state["config"]
    reservations = defaultdict(int)
    for profile_name in _pg_bindings(config).values():
        profile = config["BUFFER_PROFILE"][profile_name]
        reservations[profile["pool"]] += int(profile["size"])
    for row in config["BUFFER_PORT_INGRESS_PROFILE_LIST"].values():
        profiles = row["profile_list"]
        if isinstance(profiles, str):
            profiles = profiles.split(",")
        for profile_name in profiles:
            profile = config["BUFFER_PROFILE"][profile_name]
            reservations[profile["pool"]] += int(profile["size"])
    for key, row in config["BUFFER_QUEUE"].items():
        selector = [int(value) for value in key.rsplit("|", 1)[1].split("-")]
        profile = config["BUFFER_PROFILE"][row["profile"]]
        reservations[profile["pool"]] += (selector[-1] - selector[0] + 1) * int(profile["size"])
    total = sum(int(row["size"]) + reservations[name]
                for name, row in config["BUFFER_POOL"].items() if row["type"] == "ingress")
    limit = int(state["limits"]["global"]["mmu_size"])
    pytest_assert(0 < total <= limit, "Ingress shared plus bound reservations exceed native MMU capacity")


def _asic_pg(state, name, index):
    counters = state["counters"]
    oid = counters["PG_NAME"].get("{}:{}".format(name, index))
    pytest_assert(oid and counters["PG_PORT"].get(oid) == counters["PORT_NAME"][name]
                  and counters["PG_INDEX"].get(oid) == str(index),
                  "{} PG{}: missing or stale ASIC PG identity".format(name, index))
    return state["asic"]["INGRESS_PRIORITY_GROUP"][oid]


def test_generic_asic_lossless_policy(generic_config):
    state = generic_config
    config, asic, counters = state["config"], state["asic"], state["counters"]
    bindings = _pg_bindings(config)
    for name in set(config["PORT"]) - set(state["layout"]["service_ports"]):
        port = asic["PORT"][counters["PORT_NAME"][name]]
        expected = config["PORT"][name]
        lanes = port["SAI_PORT_ATTR_HW_LANE_LIST"].split(":", 1)[1]
        pytest_assert(lanes.split(",") == expected["lanes"].split(","), name + ": ASIC lane identity differs")
        pytest_assert(port["SAI_PORT_ATTR_ADMIN_STATE"] == "true", name + ": ASIC is admin-down")
        pytest_assert(port["SAI_PORT_ATTR_SPEED"] == expected["speed"], name + ": ASIC configured speed differs")
        if expected.get("autoneg") in ("on", "off"):
            pytest_assert(port.get("SAI_PORT_ATTR_AUTO_NEG_MODE") == str(expected["autoneg"] == "on").lower(),
                          name + ": ASIC autoneg differs")
        qos = config["PORT_QOS_MAP"][name]
        enabled = {int(value) for value in qos["pfc_enable"].split(",") if value}
        pytest_assert(int(port["SAI_PORT_ATTR_PRIORITY_FLOW_CONTROL"]) == sum(1 << index for index in enabled),
                      name + ": ASIC PFC mask differs")
        for attr, table, field, key in (
            ("SAI_PORT_ATTR_QOS_TC_TO_PRIORITY_GROUP_MAP", "TC_TO_PRIORITY_GROUP_MAP", "tc_to_pg_map", "tc"),
            ("SAI_PORT_ATTR_QOS_PFC_PRIORITY_TO_PRIORITY_GROUP_MAP", "PFC_PRIORITY_TO_PRIORITY_GROUP_MAP",
             "pfc_to_pg_map", "prio"),
        ):
            actual_map = json.loads(asic["QOS_MAP"][port[attr]]["SAI_QOS_MAP_ATTR_MAP_TO_VALUE_LIST"])
            values = {str(entry["key"][key]): str(entry["value"]["pg"]) for entry in actual_map["list"]}
            pytest_assert(values == config[table][qos[field]], name + ": ASIC priority map differs")
        for index in enabled:
            pg = _asic_pg(state, name, index)
            actual = asic["BUFFER_PROFILE"][pg["SAI_INGRESS_PRIORITY_GROUP_ATTR_BUFFER_PROFILE"]]
            profile = config["BUFFER_PROFILE"][bindings[name, index]]
            for field, attr in (("size", "SAI_BUFFER_PROFILE_ATTR_RESERVED_BUFFER_SIZE"),
                                ("xon", "SAI_BUFFER_PROFILE_ATTR_XON_TH"), ("xoff", "SAI_BUFFER_PROFILE_ATTR_XOFF_TH")):
                pytest_assert(actual[attr] == profile[field], "{} PG{}: ASIC {} differs".format(name, index, field))
            pytest_assert(actual["SAI_BUFFER_PROFILE_ATTR_POOL_ID"] == counters["BUFFER_POOL_NAME"][profile["pool"]],
                          name + ": ASIC lossless pool differs")
        for index in {3, 4} - enabled:
            if "{}:{}".format(name, index) in counters["PG_NAME"]:
                pg = _asic_pg(state, name, index)
                oid = pg.get("SAI_INGRESS_PRIORITY_GROUP_ATTR_BUFFER_PROFILE")
                if oid and oid != "oid:0x0":
                    profile = asic["BUFFER_PROFILE"][oid]
                    pytest_assert(int(profile.get("SAI_BUFFER_PROFILE_ATTR_XOFF_TH", "0")) == 0,
                                  name + ": inactive ASIC PG is still lossless")
        pg0 = _asic_pg(state, name, 0)
        lossy = asic["BUFFER_PROFILE"][pg0["SAI_INGRESS_PRIORITY_GROUP_ATTR_BUFFER_PROFILE"]]
        pytest_assert(int(lossy.get("SAI_BUFFER_PROFILE_ATTR_XOFF_TH", "0")) == 0, name + ": PG0 is not lossy")
    for name, row in config["BUFFER_POOL"].items():
        actual = asic["BUFFER_POOL"][counters["BUFFER_POOL_NAME"][name]]
        pytest_assert(actual["SAI_BUFFER_POOL_ATTR_SIZE"] == row["size"], name + ": ASIC pool size differs")


def test_generic_routed_upstreams(generic_config):
    state = generic_config
    config, layout = state["config"], state["layout"]
    names = sorted(config["PORT"], key=lambda name: int(name[len("Ethernet"):]))
    routed = {names[index] for index in layout["routed_port_indices"]}
    mapped = {names[int(index)] for index in layout["port_vlan_map"]}
    pytest_assert(0 < len(routed) <= 2 and routed < mapped, "Both mapped upstream and downstream links are required")
    vlan_ports = {key.split("|", 1)[1] for key in config["VLAN_MEMBER"]}
    pytest_assert(not routed & vlan_ports and (mapped - routed) <= vlan_ports,
                  "Routed upstreams and VLAN downlinks overlap or are missing")
    for name in routed:
        addresses = [key.split("|", 1)[1] for key in config["INTERFACE"] if key.startswith(name + "|")]
        pytest_assert(any("." in value for value in addresses) and any(":" in value for value in addresses),
                      name + ": both IPv4 and IPv6 routed addresses are required")
        port_oid = state["counters"]["PORT_NAME"][name]
        rifs = [row for row in state["asic"]["ROUTER_INTERFACE"].values()
                if row.get("SAI_ROUTER_INTERFACE_ATTR_PORT_ID") == port_oid
                and row.get("SAI_ROUTER_INTERFACE_ATTR_TYPE") == "SAI_ROUTER_INTERFACE_TYPE_PORT"]
        pytest_assert(len(rifs) == 1, name + ": missing or ambiguous actual PORT router interface")
        pytest_assert(state["ports"][name]["netdev_oper_status"] == "up", name + ": routed upstream is down")


def test_generic_link_readiness(generic_config):
    state = generic_config
    down = []
    for name, row in state["config"]["PORT"].items():
        if name in state["layout"]["service_ports"]:
            continue
        actual = state["ports"][name]
        if actual.get("netdev_oper_status") != "up" or actual.get("speed") != row["speed"]:
            down.append("{}: configured {}, oper {}/{}".format(
                name, row["speed"], actual.get("netdev_oper_status"), actual.get("speed")))
    pytest_assert(not down, "Generic wire qualification failed; configured PG coverage is not link coverage. "
                  "Check peer lane/speed/autoneg/FEC compatibility:\n" + "\n".join(down))
