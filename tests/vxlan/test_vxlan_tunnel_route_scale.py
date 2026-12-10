import json
import random
import sys
import time
import logging
import pytest
import traceback
from tests.common.config_reload import config_reload
from tests.common.utilities import wait_until
from ipaddress import IPv4Address
from pathlib import Path
from tests.common.helpers.assertions import pytest_assert, pytest_require
from tests.ptf_runner import ptf_runner
from tests.common.vxlan_ecmp_utils import Ecmp_Utils
from tests.common.fixtures.ptfhost_utils import copy_ptftests_directory     # noqa:F401

logger = logging.getLogger(__name__)
ecmp_utils = Ecmp_Utils()

PTF_VTEP = "100.0.1.10"
TUNNEL_NAME = "tunnel_v4"
VNI_BUCKET_SIZE = 1000
VPP_ROUTE_PROGRAMMING_TIMEOUT = 15 * 60
VPP_MAC_VNI_PROGRAMMING_TIMEOUT = 40 * 60
VPP_RELOAD_TRAFFIC_READY_TIMEOUT = 60

pytestmark = [
    pytest.mark.topology('t0'),
    pytest.mark.disable_loganalyzer,
    pytest.mark.device_type('physical'),
    pytest.mark.device_type('vs'),
    pytest.mark.asic('cisco-8000', 'vpp')
]


# -------------------------------------------------------------------
# Utility Functions
# -------------------------------------------------------------------
def get_loopback_ip(cfg_facts):
    for key in cfg_facts.get("LOOPBACK_INTERFACE", {}):
        if key.startswith("Loopback0|") and "." in key:
            return key.split("|")[1].split("/")[0]

    pytest.fail("Cannot find IPv4 Loopback0 address in LOOPBACK_INTERFACE")


def generate_routes_and_endpoint(vnet_id: int, count: int, endpoint_offset=0):
    base = int(IPv4Address(f"30.{vnet_id}.0.0"))
    endpoint_base = int(IPv4Address(f"100.{vnet_id}.0.0")) + endpoint_offset
    return [f"{IPv4Address(base + i)}/32" for i in range(count)], \
           [f"{IPv4Address(endpoint_base + i)}" for i in range(count)]


def apply_chunk(duthost, payload, config_name):
    content = json.dumps(payload, indent=2)
    file_dest = f"/tmp/{config_name}_chunk.json"
    duthost.copy(content=content, dest=file_dest)
    duthost.shell(f"sonic-cfggen -j {file_dest} --write-to-db")


def all_vnet_routes_in_state_db(duthost, num_vnets, routes_per_vnet):
    try:
        total_expected = num_vnets * routes_per_vnet
        dump_cmd = "redis-dump -d 6 -k 'VNET_ROUTE_TUNNEL_TABLE|*'"
        dump_text = duthost.shell(dump_cmd)["stdout"]
        logger.debug(f"redis-dump full output: {dump_text}")

        if not dump_text.strip():
            logger.warning("redis-dump returned empty output")
            return False

        dump_dict = json.loads(dump_text)
        logger.debug(f"Parsed redis-dump entries: {len(dump_dict)} keys")
        total_active = 0

        for vnet_id in range(1, num_vnets + 1):
            vnet_name = f"Vnet{vnet_id}"
            prefix = f"VNET_ROUTE_TUNNEL_TABLE|{vnet_name}|30.{vnet_id}."
            count_active = 0
            for key, entry in dump_dict.items():
                if not key.startswith(prefix):
                    continue
                value = entry.get("value", {})
                if isinstance(value, dict) and value.get("state") == "active":
                    count_active += 1

            logger.info(f"{vnet_name}: ACTIVE routes = {count_active}/{routes_per_vnet}")
            total_active += count_active

        logger.info(f"STATE_DB total ACTIVE = {total_active}/{total_expected}")

        return total_active >= total_expected

    except Exception as e:
        logger.warning(f"Error checking STATE_DB route readiness: {e}")
        return False


def wait_for_mac_vni_routes(duthost, setup, probe_dir, route_updates, phase):
    if probe_dir is None:
        ready = wait_until(
            180, 15, 0, all_vnet_routes_in_state_db, duthost, setup["num_vnets"], setup["routes_per_vnet"]
        )
        if not ready:
            pytest.fail(f"Routes failed to update in STATE_DB after {phase}")
        total_routes = setup["num_vnets"] * setup["routes_per_vnet"]
        time.sleep(max(30, min(180, (total_routes // 500) * 10)))
        return

    wait_for_vpp_routes(
        duthost, setup, probe_dir, route_updates, phase, VPP_MAC_VNI_PROGRAMMING_TIMEOUT
    )


def wait_for_vpp_routes(duthost, setup, probe_dir, routes, phase, timeout, *, check_state_db=False):
    manifest = {
        "dut_vtep": setup["dut_vtep"],
        "vnet_prefixes": {
            f"{mapping['dut_intf_ip']}/32": vnet for vnet, mapping in setup["vnet_ptf_map"].items()
        },
        "routes": routes,
    }
    expected_path = f"{probe_dir}/expected.json"
    duthost.copy(content=json.dumps(manifest), dest=expected_path)

    def routes_ready():
        if check_state_db and not all_vnet_routes_in_state_db(duthost, setup["num_vnets"], setup["routes_per_vnet"]):
            return False
        result = duthost.command(
            f"python3 {probe_dir}/vpp_route_scale_check.py {expected_path}", module_ignore_errors=True
        )
        return result["rc"] == 0 and int(result["stdout"]) == len(routes)

    interval = 30 if check_state_db else 60
    logger.info("Waiting up to %d s for VPP VXLAN forwarding state after %s", timeout, phase)
    if not wait_until(timeout, interval, 0, routes_ready):
        pytest.fail(f"VPP did not install the expected VXLAN forwarding state within {timeout} s after {phase}")


def get_available_vlan_id_and_ports(cfg_facts, num_ports_needed):
    """
    Return vlan id and available ports in that vlan if there are enough ports available.

    Args:
        cfg_facts: DUT config facts
        num_ports_needed: number of available ports needed for test
    """
    port_status = cfg_facts["PORT"]
    vlan_id = -1
    available_ports = []
    pytest_require("VLAN_MEMBER" in cfg_facts, "Can't get vlan member")
    for vlan_name, members in list(cfg_facts["VLAN_MEMBER"].items()):
        # Number of members in vlan is insufficient
        if len(members) < num_ports_needed:
            continue

        # Get available ports in vlan
        possible_ports = []
        for vlan_member in members:
            if port_status[vlan_member].get("admin_status", "down") != "up":
                continue

            possible_ports.append(vlan_member)
            if len(possible_ports) == num_ports_needed:
                available_ports = possible_ports[:]
                vlan_id = int(''.join([i for i in vlan_name if i.isdigit()]))
                break

        if vlan_id != -1:
            break

    logger.debug(f"Vlan {vlan_id} has available ports: {available_ports}")
    return available_ports


def restore_config_db(localhost, duthost, ptfhost, setup_params=None):
    logger.info("Restoring DUT config DB from backup")
    try:
        if setup_params and "vnet_ptf_map" in setup_params and ptfhost:
            vnet_map = setup_params["vnet_ptf_map"]
            logger.info(f"Flushing IPs on {len(vnet_map)} PTF interfaces")
            for vnet, info in vnet_map.items():
                port_name = info.get("ptf_intf")
                if port_name:
                    logger.info(f"Flushing IP address on {port_name}")
                    try:
                        ptfhost.shell(f"ip addr flush dev {port_name}")
                    except Exception as e:
                        logger.warning(f"Failed to flush {port_name}: {e}")
                else:
                    logger.warning(f"No ptf_intf defined for {vnet}")
    except Exception as e:
        logger.warning(f"PTF interface cleanup failed: {e}")

    # Restore DUT config
    duthost.shell("mv /etc/sonic/config_db.json.bak /etc/sonic/config_db.json")
    config_reload(duthost, safe_reload=True, yang_validate=False)


def generate_routes_to_test_file(ptfhost, num_samples, num_routes, vnet, routes,
                                 endpoints, mac_addresses=None, vnis=None):
    """
    Generate a JSON file containing test routes and corresponding endpoints, MACs, and VNIs.
    This file can be used by PTF tests to validate VXLAN encapsulation and routing.
    """
    num_routes_to_test = num_routes if num_samples < 0 else min(num_samples, num_routes)

    test_data = []
    sample_indices = sorted(random.sample(
        range(num_routes),
        min(num_routes_to_test, num_routes)
    ))
    for i in sample_indices:
        entry = {
            "route": routes[i].split("/")[0],  # Strip prefix length for test
            "endpoint": endpoints[i],
            "mac_address": mac_addresses[i] if mac_addresses else None,
            "vni": vnis[i] if vnis else None
        }
        test_data.append(entry)

    content = json.dumps(test_data, indent=2)
    file_dest = f"/tmp/vxlan_test_routes_{vnet}.json"
    ptfhost.copy(content=content, dest=file_dest)
    logger.info(f"Generated test routes file at {file_dest}")

    return file_dest


def configure_vxlan_switch_with_mac(duthost, vxlan_port, vxlan_sport=None, vxlan_mask=None):
    """Configure VXLAN switch and return the MAC address used"""
    vxlan_router_mac = ecmp_utils.get_vxlan_router_mac(duthost)
    logger.info(f"Using VXLAN router MAC: {vxlan_router_mac}")
    ecmp_utils.configure_vxlan_switch(duthost, vxlan_port=vxlan_port, dutmac=vxlan_router_mac,
                                      vxlan_sport=vxlan_sport, vxlan_mask=vxlan_mask)
    return vxlan_router_mac


def vxlan_setup_config(config_facts, cfg_facts, duthost, dut_indx, ptfhost,
                       tbinfo, num_vnets, routes_per_vnet, vnet_base, vxlan_port, samples_per_vnet,
                       vxlan_sport=None, vxlan_mask=None):
    ports = get_available_vlan_id_and_ports(config_facts, num_vnets)
    pytest_assert(ports and len(ports) >= num_vnets, "Not enough ports for VNET setup")

    port_indexes = config_facts["port_index_map"]

    host_interfaces = tbinfo["topo"]["ptf_map"][str(dut_indx)]
    ptf_ports_available_in_topo = {host_interfaces[k]: f"eth{k}" for k in host_interfaces}
    logger.info(f"PTF port map: {ptf_ports_available_in_topo}")

    ecmp_utils.Constants["KEEP_TEMP_FILES"] = False
    ecmp_utils.Constants["DEBUG"] = True

    for p in ports:
        duthost.shell(f"config vlan member del all {p} || true")

    is_vpp = duthost.facts["asic_type"] == "vpp"
    if is_vpp:
        # VPP consumes switch defaults when creating each tunnel and neighbor.
        vxlan_router_mac = configure_vxlan_switch_with_mac(duthost, vxlan_port)

    dut_vtep = get_loopback_ip(cfg_facts)
    ptf_vtep = PTF_VTEP
    vxlan_tun = TUNNEL_NAME
    vxlan_tunnel_entry = {"src_ip": dut_vtep}
    # On cisco-8000, base topology IP-in-IP decap tunnels may already use pipe TTL mode.
    # Set VXLAN decap ttl_mode to pipe so orchagent passes DECAP_TTL_MODE consistently.
    if duthost.facts.get("asic_type") == "cisco-8000":
        vxlan_tunnel_entry["ttl_mode"] = "pipe"
    apply_chunk(duthost, {"VXLAN_TUNNEL": {vxlan_tun: vxlan_tunnel_entry}}, "vxlan_tunnel")

    vnet_ptf_map = {}

    for idx in range(num_vnets):
        vnet_id = idx + 1
        vnet_name = f"Vnet{vnet_id}"
        vni = vnet_base + vnet_id
        iface = ports[idx]
        ptf_port_index = port_indexes[iface]
        port_name = ptf_ports_available_in_topo[ptf_port_index]

        dut_intf_ip = f"201.0.{vnet_id}.1"
        ingress_ptf_ip = f"201.0.{vnet_id}.101"

        vnet_ptf_map[vnet_name] = {
            "vnet_id": vnet_id,
            "dut_intf": iface,
            "dut_intf_ip": dut_intf_ip,
            "ptf_intf": port_name,
            "ptf_ifindex": ptf_port_index,
        }

        logger.info(f"Configuring {vnet_name} on {iface} <-> {port_name}")

        ptfhost.shell(f"ip addr flush dev {port_name}")
        ptfhost.shell(f"ip addr add {ingress_ptf_ip}/24 dev {port_name}")
        ptfhost.shell(f"ip link set {port_name} up")

        apply_chunk(
            duthost,
            {
                "VNET": {
                    vnet_name: {
                        "vni": str(vni),
                        "vxlan_tunnel": vxlan_tun
                    }
                }
            },
            f"vnet_{vnet_name}",
        )
        time.sleep(1)
        apply_chunk(
            duthost,
            {
                "INTERFACE": {
                    iface: {"vnet_name": vnet_name},
                    f"{iface}|{dut_intf_ip}/24": {},
                }
            },
            f"intf_{vnet_name}",
        )

    routes_to_test_file_paths = {}
    for idx in range(num_vnets):
        vnet_id = idx + 1
        vnet_name = f"Vnet{vnet_id}"
        vni = vnet_base + vnet_id
        logger.info(f"Generating {routes_per_vnet} routes for {vnet_name}")
        routes, endpoints = generate_routes_and_endpoint(vnet_id, routes_per_vnet)
        vnet_routes = {
            f"{vnet_name}|{routes[i]}": {"endpoint": endpoints[i]} for i in range(routes_per_vnet)
        }

        logger.info(f"Applying {len(vnet_routes)} routes for {vnet_name}")
        apply_chunk(duthost, {"VNET_ROUTE_TUNNEL": vnet_routes}, f"vnet_routes_{vnet_name}")

        logger.info(f"Generating test routes file for {vnet_name} during setup.")
        file_path = generate_routes_to_test_file(
            ptfhost,
            samples_per_vnet,
            routes_per_vnet,
            vnet_name,
            routes,
            endpoints
        )
        routes_to_test_file_paths[vnet_name] = file_path
        time.sleep(3)

    logger.info("Discovering PortChannel egress members ...")
    egress_ptf_if = []
    pc_members = cfg_facts.get("PORTCHANNEL_MEMBER", {})

    for pc_key in pc_members.keys():
        # key format: "PortChannel101|Ethernet0"
        _, member = pc_key.split("|")
        if member in port_indexes:
            ptf_index = port_indexes[member]
            if ptf_index in ptf_ports_available_in_topo:
                egress_ptf_if.append(ptf_index)

    pytest_assert(egress_ptf_if, "No egress PTF interfaces discovered from PortChannels")
    logger.info(f"Egress PTF interfaces: {egress_ptf_if}")

    if not is_vpp:
        vxlan_router_mac = configure_vxlan_switch_with_mac(duthost, vxlan_port,
                                                           vxlan_sport=vxlan_sport, vxlan_mask=vxlan_mask)

    route_timeout = VPP_ROUTE_PROGRAMMING_TIMEOUT if is_vpp else 120
    poll_interval = 30 if is_vpp else 10
    logger.info("Waiting up to %d s for all VNET routes to appear in STATE_DB", route_timeout)
    ready_state = wait_until(
        route_timeout, poll_interval, 0, all_vnet_routes_in_state_db, duthost, num_vnets, routes_per_vnet
    )
    if not ready_state:
        logger.warning("Timeout waiting for all VNET routes in STATE_DB")
        pytest.fail(f"STATE_DB route programming incomplete after {route_timeout} s")
    else:
        logger.info("All VNET routes detected in STATE_DB")

    setup_params = {
        "dut_vtep": dut_vtep,
        "ptf_vtep": ptf_vtep,
        "vnet_base": vnet_base,
        "num_vnets": num_vnets,
        "routes_per_vnet": routes_per_vnet,
        "vnet_ptf_map": vnet_ptf_map,
        "egress_ptf_if": egress_ptf_if,
        "vxlan_port": vxlan_port,
        "vxlan_sport": vxlan_sport,
        "vxlan_mask": vxlan_mask,
        "router_mac": duthost.facts["router_mac"],
        "mac_switch": vxlan_router_mac,
        "outer_ipv4_df": not is_vpp,
        "samples_per_vnet": samples_per_vnet,
        "routes_to_test_file_paths": routes_to_test_file_paths
    }
    return setup_params


@pytest.fixture(scope="module", autouse=True)
def vxlan_scale_setup_teardown(duthosts, rand_one_dut_hostname, ptfhost, tbinfo,
                               scaled_vnet_params, localhost, request):
    duthost = duthosts[rand_one_dut_hostname]
    logger.info(f"Starting VXLAN scale setup on DUT: {duthost.hostname}")
    setup_params = {}

    duthost.shell("cp /etc/sonic/config_db.json /etc/sonic/config_db.json.bak")
    try:
        cfg_facts = json.loads(duthost.shell("sonic-cfggen -d --print-data")["stdout"])
        config_facts = duthost.config_facts(host=duthost.hostname, source="running")["ansible_facts"]
        num_vnets = scaled_vnet_params.get("num_vnet")
        routes_per_vnet = scaled_vnet_params.get("num_routes")
        samples_per_vnet = request.config.getoption("num_samples")
        vnet_base = 10000
        duts_map = tbinfo["duts_map"]
        dut_indx = duts_map[duthost.hostname]
        vxlan_port = request.config.option.vxlan_port
        vxlan_sport = request.config.option.vxlan_sport
        vxlan_mask = request.config.option.vxlan_mask

        logger.info(f"Using num_vnets={num_vnets}, routes_per_vnet={routes_per_vnet}")

        setup_params = vxlan_setup_config(
            config_facts,
            cfg_facts,
            duthost,
            dut_indx,
            ptfhost,
            tbinfo,
            num_vnets,
            routes_per_vnet,
            vnet_base,
            vxlan_port,
            samples_per_vnet,
            vxlan_sport=vxlan_sport,
            vxlan_mask=vxlan_mask
        )
    except Exception as e:
        logger.error("Exception raised in setup: {}".format(repr(e)))
        logger.error(json.dumps(
            traceback.format_exception(*sys.exc_info()), indent=2))
        restore_config_db(localhost, duthost, ptfhost, setup_params)
        pytest.fail("Vnet testing setup failed")

    yield setup_params, duthost

    restore_config_db(localhost, duthost, ptfhost, setup_params)
    logger.info("VXLAN scale setup and teardown completed")


# -------------------------------------------------------------------
# Testcases
# -------------------------------------------------------------------
def test_vxlan_scale_traffic(vxlan_scale_setup_teardown, ptfhost):
    """
    Run the full-scale VXLAN traffic test via PTF.
    """
    setup_params, duthost = vxlan_scale_setup_teardown
    logger.info("Launching PTF VXLANScaleTest with params: %s", setup_params)

    ptf_runner(
        ptfhost,
        "ptftests",
        "vxlan_traffic_scale.VXLANScaleTest",
        platform_dir="ptftests",
        params=setup_params,
        qlen=1000,
        log_file="/tmp/vxlan_traffic_scale.log",
        is_python3=True
    )

    logger.info("VXLAN traffic test completed successfully")


def test_vxlan_scale_config_reload(vxlan_scale_setup_teardown, ptfhost, vpp_route_probe):
    setup_params, duthost = vxlan_scale_setup_teardown
    logger.info("Running VXLAN scale config reload test")

    num_vnets = setup_params["num_vnets"]
    routes_per_vnet = setup_params["routes_per_vnet"]

    logger.info("Saving config before reload...")
    duthost.shell("config save -y")
    time.sleep(10)
    logger.info("Performing config reload...")
    duthost.shell("config reload -y")
    time.sleep(10)

    vxlan_port = setup_params["vxlan_port"]
    ptf_params = setup_params
    if vpp_route_probe:
        # Restore the test's APPL_DB switch settings before checking route replay.
        ecmp_utils.configure_vxlan_switch(duthost, vxlan_port, setup_params["mac_switch"])
        expected_routes = {}
        for vnet, mapping in setup_params["vnet_ptf_map"].items():
            vnet_id = mapping["vnet_id"]
            routes, endpoints = generate_routes_and_endpoint(vnet_id, routes_per_vnet)
            vni = setup_params["vnet_base"] + vnet_id
            for route, endpoint in zip(routes, endpoints):
                expected_routes[f"{vnet}|{route}"] = {
                    "endpoint": endpoint,
                    "vni": vni,
                    "mac_address": setup_params["mac_switch"],
                }
        wait_for_vpp_routes(
            duthost, setup_params, vpp_route_probe, expected_routes, "config replay",
            VPP_ROUTE_PROGRAMMING_TIMEOUT, check_state_db=True,
        )
        ptf_params = {**setup_params, "reload_readiness_timeout": VPP_RELOAD_TRAFFIC_READY_TIMEOUT}
    else:
        logger.info("Waiting up to 120 s for VNET routes to repopulate STATE_DB after reload")
        if not wait_until(120, 30, 0, all_vnet_routes_in_state_db, duthost, num_vnets, routes_per_vnet):
            pytest.fail("State DB VNET routes failed to repopulate after config reload")
        logger.info("All VNET routes restored in STATE_DB after reload")
        setup_params["mac_switch"] = configure_vxlan_switch_with_mac(
            duthost, vxlan_port, vxlan_sport=setup_params.get("vxlan_sport"), vxlan_mask=setup_params.get("vxlan_mask")
        )

    logger.info("Running PTF traffic after config reload")

    ptf_runner(
        ptfhost,
        "ptftests",
        "vxlan_traffic_scale.VXLANScaleTest",
        platform_dir="ptftests",
        params=ptf_params,
        qlen=1000,
        log_file="/tmp/vxlan_traffic_scale_reload.log",
        is_python3=True
    )

    logger.info("VXLAN scale config-reload test PASSED")


@pytest.fixture
def vpp_route_probe(vxlan_scale_setup_teardown):
    _, duthost = vxlan_scale_setup_teardown
    if duthost.facts["asic_type"] != "vpp":
        yield None
        return
    probe_dir = duthost.tempfile(state="directory", prefix="vxlan-route-scale-")["path"]
    try:
        src = Path(__file__).with_name("vpp_route_scale_check.py")
        duthost.copy(src=str(src), dest=f"{probe_dir}/vpp_route_scale_check.py")
        yield probe_dir
    finally:
        duthost.file(path=probe_dir, state="absent", module_ignore_errors=True)


def test_vxlan_scale_mac_vni(vxlan_scale_setup_teardown, ptfhost, vpp_route_probe):
    """
    Modify all /32 VNET routes created in setup:
    - Assign unique deterministic MAC per route
    - Assign a VNI bucket per route index
    - Apply updates via sonic-cfggen JSON chunks (FAST)
    """
    setup, duthost = vxlan_scale_setup_teardown

    vnet_base = setup["vnet_base"]
    routes_per_vnet = setup["routes_per_vnet"]

    logger.info("Updating ALL VNET routes with deterministic MAC + VNI (cfggen batch mode)...")

    def gen_mac(vnet_id, idx, base_mac="52:54:aa"):
        hi = (idx >> 8) & 0xFF
        lo = idx & 0xFF
        return f"{base_mac}:{vnet_id:02x}:{hi:02x}:{lo:02x}"

    def gen_vni(vnet_id, idx, group_size=VNI_BUCKET_SIZE, offset=0):
        bucket = idx // group_size
        return vnet_base + (vnet_id * group_size) + bucket + offset

    expected_updates = {}
    # Add mac and vni to routes and run datapath test
    for vnet_name, mapping in setup["vnet_ptf_map"].items():
        vnet_id = mapping["vnet_id"]

        logger.info(f"Building JSON update for {vnet_name}, {routes_per_vnet} routes")

        route_updates = {}

        routes, endpoints = generate_routes_and_endpoint(vnet_id, routes_per_vnet)
        all_macs_for_vnet = [gen_mac(vnet_id, i) for i in range(routes_per_vnet)]
        all_vnis_for_vnet = [gen_vni(vnet_id, i) for i in range(routes_per_vnet)]
        for i in range(routes_per_vnet):
            route_updates[f"{vnet_name}|{routes[i]}"] = {
                "endpoint": endpoints[i],
                "mac_address": all_macs_for_vnet[i],
                "vni": str(all_vnis_for_vnet[i])
            }

        expected_updates.update(route_updates)
        # Write JSON file
        cfg_file = f"/tmp/{vnet_name}_route_macvni.json"
        duthost.copy(content=json.dumps({"VNET_ROUTE_TUNNEL": route_updates}, indent=2),
                     dest=cfg_file)

        # Apply with cfggen
        logger.info(f"Applying updates for {vnet_name} via sonic-cfggen")
        duthost.shell(f"sonic-cfggen -j {cfg_file} --write-to-db")

        # Generate new test routes file with MAC and VNI for PTF validation
        # file path should be same as initial setup
        logger.info(f"Generating new test routes file with MAC/VNI for {vnet_name}")
        generate_routes_to_test_file(
            ptfhost,
            setup["samples_per_vnet"],
            routes_per_vnet,
            vnet_name,
            routes,
            endpoints,
            mac_addresses=all_macs_for_vnet,
            vnis=all_vnis_for_vnet
        )

    wait_for_mac_vni_routes(duthost, setup, vpp_route_probe, expected_updates, "MAC/VNI change")

    logger.info("All route MAC+VNI updates applied via batch cfggen.")

    # ---- Run PTF ----
    ptf_params = {
        **setup,
        "mac_vni_per_vnet": "yes",
        "vni_batch_size": VNI_BUCKET_SIZE,
    }

    ptf_runner(
        ptfhost,
        "ptftests",
        "vxlan_traffic_scale.VXLANScaleTest",
        platform_dir="ptftests",
        params=ptf_params,
        log_file="/tmp/vxlan_scale_macvni.log",
        is_python3=True
    )

    expected_updates.clear()
    # Modify mac, vni, and endpoint and rerun datapath test
    for vnet_name, mapping in setup["vnet_ptf_map"].items():
        vnet_id = mapping["vnet_id"]

        logger.info(f"Building JSON update for {vnet_name}, {routes_per_vnet} routes")

        route_updates = {}
        routes, endpoints = generate_routes_and_endpoint(vnet_id, routes_per_vnet, 1)
        all_macs_for_vnet = [gen_mac(vnet_id, i, base_mac="52:54:bb") for i in range(routes_per_vnet)]
        all_vnis_for_vnet = [gen_vni(vnet_id, i, offset=1) for i in range(routes_per_vnet)]
        for i in range(routes_per_vnet):
            route_updates[f"{vnet_name}|{routes[i]}"] = {
                "endpoint": endpoints[i],
                "mac_address": all_macs_for_vnet[i],
                "vni": str(all_vnis_for_vnet[i]),
            }

        expected_updates.update(route_updates)
        # Write JSON file
        cfg_file = f"/tmp/{vnet_name}_route_macvni.json"
        duthost.copy(content=json.dumps({"VNET_ROUTE_TUNNEL": route_updates}, indent=2),
                     dest=cfg_file)

        # Apply with cfggen
        logger.info(f"Applying updates for {vnet_name} via sonic-cfggen")
        duthost.shell(f"sonic-cfggen -j {cfg_file} --write-to-db")

        # Generate new test routes file with MAC and VNI for PTF validation
        # file path should be same as initial setup
        logger.info(f"Generating new test routes file with MAC/VNI for {vnet_name}")
        generate_routes_to_test_file(
            ptfhost,
            setup["samples_per_vnet"],
            routes_per_vnet,
            vnet_name,
            routes,
            endpoints,
            mac_addresses=all_macs_for_vnet,
            vnis=all_vnis_for_vnet
        )

    wait_for_mac_vni_routes(duthost, setup, vpp_route_probe, expected_updates, "second MAC/VNI change")

    logger.info("All route MAC+VNI updates applied via batch cfggen.")

    # ---- Run PTF ----
    ptf_params = {
        **setup,
        "mac_vni_per_vnet": "yes",
        "vni_batch_size": VNI_BUCKET_SIZE,
        "base_mac": "52:54:bb",
    }

    ptf_runner(
        ptfhost,
        "ptftests",
        "vxlan_traffic_scale.VXLANScaleTest",
        platform_dir="ptftests",
        params=ptf_params,
        log_file="/tmp/vxlan_scale_macvni.log",
        is_python3=True
    )

    logger.info("MAC+VNI scale verification complete.")
