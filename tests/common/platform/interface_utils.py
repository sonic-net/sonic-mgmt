"""
Helper script for checking status of interfaces

This script contains re-usable functions for checking status of interfaces on SONiC.
"""

import re
import logging
import json
import functools
import time
from collections import defaultdict
from natsort import natsorted
from .transceiver_utils import all_transceivers_detected
import ast
from tests.common.mellanox_data import is_mellanox_device


def parse_intf_status(lines):
    """
    @summary: Parse the output of command "show interface description".
    @param lines: The output lines of command "show interface description".
    @return: Return a dictionary like:
        {
            "Ethernet0": {
                "oper": "up",
                "admin": "up",
                "alias": "etp1",
                "desc": "ARISTA01T2:Ethernet1"
            },
            ...
        }
    """
    result = {}
    for line in lines:
        fields = line.split()
        intf = fields[0]
        oper, admin, alias, desc = None, None, None, None

        if len(fields) == 4:  # when port description is empty string ""
            oper, admin, alias, desc = fields[1], fields[2], fields[3], ''
        if len(fields) > 4:
            oper, admin, alias, desc = fields[1], fields[2], fields[3], ' '.join(fields[4:])

        if oper and admin and alias:
            result[intf] = {"oper": oper, "admin": admin, "alias": alias, "desc": desc}

    return result


def get_dut_interfaces_status(duthost):
    output = duthost.command("show interface description")
    intf_status = parse_intf_status(output["stdout_lines"][2:])
    return intf_status


def get_admin_up_ports(duthost):
    """@summary: Return the list of front-panel ports CONFIG_DB has as admin_status=up.

    Empty for DUTs with no front-panel PORT table to check: a vs supervisor node, and
    SONiC BMC images (which have no PORT table at all).
    """
    if duthost.facts['asic_type'] == 'vs' and duthost.is_supervisor_node():
        return []

    if duthost.is_bmc():
        return []

    if duthost.is_multi_asic:
        up_ports = []
        for asic in duthost.frontend_asics:
            asic_cfg_facts = asic.config_facts(host=duthost.hostname, source="running",
                                               namespace=asic.namespace)['ansible_facts']
            asic_up_ports = [p for p, v in list(asic_cfg_facts['PORT'].items()) if v.get('admin_status', None) == 'up']
            up_ports.extend(asic_up_ports)
    else:
        cfg_facts = duthost.get_running_config_facts()
        up_ports = [p for p, v in list(cfg_facts['PORT'].items()) if v.get('admin_status', None) == 'up']
    return up_ports


def get_oper_up_ports(duthost):
    """@summary: Return the set of admin-up front-panel ports that are also operationally up.

    The set form of check_interface_status_of_up_ports() below, for callers that need to
    hold a DUT to the ports it actually had up beforehand rather than to every admin-up
    port -- some testbeds carry admin-up ports that are deliberately not connected, and
    those must not make every check fail.
    """
    up_ports = get_admin_up_ports(duthost)
    if not up_ports:
        return set()
    intf_facts = duthost.interface_facts(up_ports=up_ports)['ansible_facts']
    return set(up_ports) - set(intf_facts['ansible_interface_link_down_ports'])


def check_interface_status_of_up_ports(duthost):
    up_ports = get_admin_up_ports(duthost)
    if not up_ports:
        return True

    intf_facts = duthost.interface_facts(up_ports=up_ports)['ansible_facts']
    if len(intf_facts['ansible_interface_link_down_ports']) != 0:
        return False
    return True


def expect_interface_status(dut, interface_name, expected_op_status):
    """
    Compare the operational status of a given interface name to an
    expected value, return True if they are equal False otherwise.
    Raises Exception if given interface name does not exist.
    """
    output = dut.command("show interface description")
    intf_status = parse_intf_status(output["stdout_lines"][2:])
    status = intf_status.get(interface_name)
    if status is None:
        raise Exception(f'interface name {interface_name} does not exist')
    return status['oper'] == expected_op_status


def wait_ports_oper_status(duthost, ports, status, wait_sec, poll_interval_sec=2):
    """Poll until every port in ``ports`` reaches oper-``status``; return failures.

    Issues a single ``show interface description`` per poll (one full-table dump,
    parsed once) and checks every port against that snapshot, rather than one CLI
    call per port -- the latter is O(N) redundant dumps per poll and does not
    scale to hundreds of ports.

    Returns a list with one string per port still not at oper-``status`` after
    ``wait_sec``; empty once all reach it. A port absent from the dump is reported
    as a failure (rather than raising) so a missing/renamed port aggregates like
    any other laggard.
    """
    # Imported lazily to avoid a module-load import cycle
    # (tests.common.utilities <-> tests.common.platform.interface_utils).
    from tests.common.utilities import wait_until

    def _ports_not_at_status():
        snapshot = get_dut_interfaces_status(duthost)
        return [port for port in ports
                if (snapshot.get(port) or {}).get("oper") != status]

    if wait_until(wait_sec, poll_interval_sec, 0, lambda: not _ports_not_at_status()):
        return []
    return [
        "port {} did not reach oper-{} within {}s".format(port, status, wait_sec)
        for port in _ports_not_at_status()
    ]


def check_interface_status(dut, asic_index, interfaces, xcvr_skip_list):
    """
    @summary: Check the admin and oper status of the specified interfaces on DUT.
    @param dut: The AnsibleHost object of DUT. For interacting with DUT.
    @param interfaces: List of interfaces that need to be checked.
    """
    asichost = dut.asic_instance(asic_index)
    namespace = asichost.get_asic_namespace()
    logging.info("Check interface status using cmd 'show interface'")
    # TODO Remove this logic when minigraph facts supports namespace in multi_asic
    mg_ports = dut.minigraph_facts(host=dut.hostname)["ansible_facts"]["minigraph_ports"]
    if asic_index is not None:
        portmap = get_port_map(dut, asic_index)
        # Check if the interfaces of this AISC is present in mg_ports
        interface_list = {k: v for k, v in list(portmap.items()) if k in mg_ports}
        mg_ports = interface_list
    output = dut.command("show interface description")
    intf_status = parse_intf_status(output["stdout_lines"][2:])
    if dut.is_multi_asic:
        check_intf_presence_command = 'show interface transceiver presence -n {}'.format(namespace)
    else:
        check_intf_presence_command = 'show interface transceiver presence'
    check_inerfaces_presence_output = dut.command(check_intf_presence_command)["stdout_lines"][2:]
    check_inerfaces_presence_output = (
        {ports_presence.split()[0]: ports_presence.split()[1] for ports_presence in check_inerfaces_presence_output}
    )
    for intf in interfaces:
        expected_oper = "up" if intf in mg_ports else "down"
        expected_admin = "up" if intf in mg_ports else "down"
        if intf not in intf_status:
            logging.info("Missing status for interface %s" % intf)
            return False
        if intf_status[intf]["oper"] != expected_oper:
            logging.info("Oper status of interface %s is %s, expected '%s'" % (intf, intf_status[intf]["oper"],
                                                                               expected_oper))
            return False
        if intf_status[intf]["admin"] != expected_admin:
            logging.info("Admin status of interface %s is %s, expected '%s'" % (intf, intf_status[intf]["admin"],
                                                                                expected_admin))
            return False

        # Cross check the interface SFP presence status
        if intf not in xcvr_skip_list[dut.hostname]:
            assert intf in check_inerfaces_presence_output, "Wrong interface name in the output for: %s" % str(intf)
            interface_presence = check_inerfaces_presence_output.get(intf, '')
            assert 'Present' in interface_presence, \
                "Status is not expected, presence status: %s" % str({intf: interface_presence})

    logging.info("Check interface status using the interface_facts module")
    # Only require ports from the caller-provided interface set to be up.
    # Admin-down ports may still appear in minigraph and must not fail this check.
    expected_up_ports = {k: v for k, v in mg_ports.items() if k in interfaces}
    intf_facts = dut.interface_facts(up_ports=expected_up_ports, namespace=namespace)["ansible_facts"]
    down_ports = intf_facts["ansible_interface_link_down_ports"]
    if len(down_ports) != 0:
        logging.info("Some interfaces are down: %s" % str(down_ports))
        return False

    return True


# This API to check the interface information actoss all front end ASIC's
def check_all_interface_information(dut, interfaces, xcvr_skip_list):
    # No front-panel interfaces to check (e.g. SONiC BMC has no front-panel ports)
    if len(interfaces) == 0:
        return True
    for asic_index in dut.get_frontend_asic_ids():
        # Get the interfaces pertaining to that asic
        interface_list = get_port_map(dut, asic_index)
        interfaces_per_asic = {k: v for k, v in list(interface_list.items()) if k in interfaces}
        if not all_transceivers_detected(dut, asic_index, interfaces_per_asic, xcvr_skip_list):
            logging.info("Not all transceivers are detected")
            return False
        if not check_interface_status(dut, asic_index, interfaces_per_asic, xcvr_skip_list):
            logging.info("Not all interfaces are up")
            return False

    return True


# This API to check the interface information per asic.
def check_interface_information(dut, asic_index, interfaces, xcvr_skip_list):
    if not all_transceivers_detected(dut, asic_index, interfaces, xcvr_skip_list):
        logging.info("Not all transceivers are detected on asic %s" % asic_index)
        return False
    if not check_interface_status(dut, asic_index, interfaces, xcvr_skip_list):
        logging.info("Not all interfaces are up on asic %s" % asic_index)
        return False

    return True


@functools.lru_cache(maxsize=1)
def get_port_map(dut, asic_index=None):
    """
    @summary: Get the port mapping info from the DUT
    @return: a dictionary containing the port map
    """
    logging.info("Retrieving port mapping from DUT")
    namespace = dut.get_namespace_from_asic_id(asic_index)
    config_facts = dut.config_facts(host=dut.hostname, source="running", namespace=namespace)['ansible_facts']
    port_mapping = config_facts['port_index_map']
    for k, v in list(port_mapping.items()):
        port_mapping[k] = [v]

    return port_mapping


def get_dev_conn(duthost, conn_graph_facts, asic_index):
    dev_conn = conn_graph_facts.get("device_conn", {}).get(duthost.hostname, {})

    # Get the interface pertaining to that asic
    portmap = get_port_map(duthost, asic_index)
    logging.info("Got portmap {}".format(portmap))

    if asic_index is not None:
        # Check if the interfaces of this ASIC is present in conn_graph_facts
        dev_conn = {port: dev_conn[port] for port in portmap if port in dev_conn}
        logging.info("ASIC {} interface_list {}".format(asic_index, dev_conn))

    return portmap, dev_conn


def get_physical_port_indices(duthost, logical_intfs=None):
    """
    @summary: Returns dictionary map of logical ports to corresponding physical port indices
    @param logical_intfs: List of logical interfaces of the DUT
    """
    physical_port_index_dict = {}

    if logical_intfs is None:
        intf_facts = duthost.interface_facts()['ansible_facts']['ansible_interface_facts']
        phy_port = re.compile(r'^Ethernet\d+$')
        logical_intfs = [k for k in list(intf_facts.keys()) if re.match(phy_port, k)]
        logical_intfs = natsorted(logical_intfs)
        logging.info("physical interfaces = {}".format(logical_intfs))

    for asic_index in duthost.get_frontend_asic_ids():
        # Get interfaces of this asic
        interface_list = get_port_map(duthost, asic_index)
        interfaces_per_asic = {k: v for k, v in list(interface_list.items()) if k in logical_intfs}
        logging.debug("ASIC index={} interfaces = {}".format(asic_index, interfaces_per_asic))
        asic_subcommand = f'-n asic{asic_index}' if asic_index is not None else '-s'
        cmd_keys = f'sonic-db-cli {asic_subcommand} CONFIG_DB KEYS "PORT|Ethernet*"'
        cmd_hget = f'sonic-db-cli {asic_subcommand} CONFIG_DB HGET $key index'
        cmd = f'for key in $({cmd_keys}); do echo "$key : $({cmd_hget})" ; done'  # noqa: E702,E203
        cmd_out = duthost.command(cmd, _uses_shell=True)["stdout_lines"]
        cmd_out_dict = {}
        for line in cmd_out:
            key, index = line.split(':')
            intf_name = key.split('|')[1].strip()
            cmd_out_dict[intf_name] = int(index.strip())
        for logical_intf in interfaces_per_asic:
            physical_port_index_dict[logical_intf] = cmd_out_dict.get(logical_intf, None)

    return physical_port_index_dict


def get_dpu_npu_ports_from_hwsku(duthost):
    dpu_npu_port_list = []
    platform, hwsku = duthost.facts["platform"], duthost.facts["hwsku"]
    hwsku_file = f'/usr/share/sonic/device/{platform}/{hwsku}/hwsku.json'
    if duthost.shell(f"ls {hwsku_file}", module_ignore_errors=True)['rc'] != 0:
        return dpu_npu_port_list
    hwsku_content = duthost.shell(f"cat {hwsku_file}")["stdout"]
    hwsku_dict = json.loads(hwsku_content)
    dpu_npu_role_value = "Dpc"

    for intf, intf_config in hwsku_dict.get("interfaces").items():
        if intf_config.get("role") == dpu_npu_role_value:
            dpu_npu_port_list.append(intf)
    logging.info(f"DPU NPU ports in hwsku.json are {dpu_npu_port_list}")
    return dpu_npu_port_list


def get_fec_candidate_interfaces(duthost):
    """Return operationally-up, SFP-present interfaces and their live speeds."""
    logging.info("Get output of 'show interface status'")
    intf_status = duthost.show_and_parse("show interface status")
    logging.info("Interface status: {intf_status}")

    logging.info("Get output of 'sudo sfpshow presence'")
    sfp_presence_output = duthost.show_and_parse("sudo sfpshow presence")
    logging.info("SFP presence: {sfp_presence_output}")

    sfp_presence_dict = {entry['port']: entry.get('presence', '').lower() for entry in sfp_presence_output}

    interfaces = {}
    for intf in intf_status:
        intf_name = intf['interface']
        presence = sfp_presence_dict.get(intf_name, '')

        if presence != "present":
            continue

        oper = intf.get('oper', '').lower()
        speed = intf.get('speed', '')

        if oper == "up" and speed:
            interfaces[intf_name] = speed
        else:
            logging.info(f"Skip for {intf_name}: oper_state: {oper} speed: {speed}")

    return interfaces


def get_fec_eligible_interfaces(duthost, supported_speeds):
    """
    Get interfaces that are operationally up, SFP present and have supported speeds.

    Args:
        duthost: The device under test.
        supported_speeds (list): A list of supported speeds for validation.

    Returns:
        interfaces (list): A list of interface names with SFP present, oper status up
        and speed in supported_speeds.
    """
    logging.info("Get output of 'show interface status'")
    intf_status = duthost.show_and_parse("show interface status")
    logging.info("Interface status: {intf_status}")

    logging.info("Get output of 'sudo sfpshow presence'")
    sfp_presence_output = duthost.show_and_parse("sudo sfpshow presence")
    logging.info("SFP presence: {sfp_presence_output}")

    sfp_presence_dict = {entry['port']: entry.get('presence', '').lower() for entry in sfp_presence_output}

    interfaces = []
    for intf in intf_status:
        intf_name = intf['interface']
        presence = sfp_presence_dict.get(intf_name, '')

        if presence != "present":
            continue

        oper = intf.get('oper', '').lower()
        speed = intf.get('speed', '')

        if oper == "up" and speed in supported_speeds:
            interfaces.append(intf_name)
        else:
            logging.info(f"Skip for {intf_name}: oper_state: {oper} speed: {speed}")

    return interfaces


def clear_interface_counters_and_wait(duthost, wait_time=60):
    """
    Clear SONiC interface counters and wait before validating them.

    Args:
        duthost: The device under test.
        wait_time (int): Number of seconds to wait after clearing counters.

    Returns:
        None
    """
    logging.info("Run 'sudo sonic-clear counters' before validating FEC counters")
    duthost.command("sudo sonic-clear counters")

    logging.info("Wait %s seconds after clearing counters", wait_time)
    time.sleep(wait_time)


def get_physical_to_logical_port_mapping(physical_port_indices):
    """
    @summary: Returns dictionary map of physical ports to corresponding logical port indices
    """
    pport_to_lport_mapping = defaultdict(list)
    for k, v in physical_port_indices.items():
        pport_to_lport_mapping[v].append(k)
    logging.debug("Physical to Logical Port Mapping: {}".format(pport_to_lport_mapping))
    return pport_to_lport_mapping


def get_lport_to_first_subport_mapping(duthost, logical_intfs=None):
    """
    @summary: Returns the first subport of logical ports.
    """
    physical_port_indices = get_physical_port_indices(duthost, logical_intfs)
    pport_to_lport_mapping = get_physical_to_logical_port_mapping(physical_port_indices)
    for sub_ports_list in pport_to_lport_mapping.values():
        sub_ports_list.sort(key=lambda x: int(x.replace("Ethernet", "")))
    first_subport_dict = {k: pport_to_lport_mapping[v][0] for k, v in physical_port_indices.items()}
    logging.debug("First subports mapping: {}".format(first_subport_dict))
    return first_subport_dict


def is_first_subport(port, lport_to_first_subport):
    """
    @summary: Return True iff ``port`` is the first logical sub-port of its
        breakout group.  "First sub-port" is a DUT-local notion: among the
        logical ports that share one physical index, it is the lowest-numbered
        one.  Pairs with :func:`get_lport_to_first_subport_mapping` (which builds
        the map this predicate consumes): a port is the first sub-port iff it
        maps to itself.  A port absent from the map is treated as not-first.
    @param port: logical interface name (e.g. "Ethernet0").
    @param lport_to_first_subport: mapping from
        :func:`get_lport_to_first_subport_mapping`.
    """
    first = lport_to_first_subport.get(port)
    return first is not None and first == port


def get_xcvr_presence_data(duthost, asic_index=None):
    """
    @summary: Returns a dictionary of transceiver presence status for each interface.
    @param asic_index: The ASIC index to query presence for. If None, omits the namespace option so
        the CLI queries all frontend ASIC namespaces.
    @return: A dictionary where keys are interface names and values are booleans indicating presence.
    """
    namespace = duthost.get_namespace_from_asic_id(asic_index)
    namespace_prefix = '-n ' + namespace if namespace else ''
    check_intf_presence_command = 'show interface transceiver presence {}'.format(namespace_prefix)
    interface_presence_parsed = duthost.show_and_parse(check_intf_presence_command)
    interface_presence_dict = {}
    for entry in interface_presence_parsed:
        interface_presence_dict[entry['port']] = entry.get('presence', '') == 'Present'
    return interface_presence_dict


def get_pport_presence_data(duthost, asic_index=None):
    """
    @summary: Returns a dictionary of physical port presence status for each physical port index.
    @param asic_index: The ASIC index to query presence for. If None, omits the namespace option so
        the CLI queries all frontend ASIC namespaces.
    @return: A dictionary where keys are physical port indices and values are booleans indicating presence.
    """
    interface_presence_dict = get_xcvr_presence_data(duthost, asic_index)
    physical_port_indices = get_physical_port_indices(duthost)
    pport_presence_dict = {}
    for intf, is_present in interface_presence_dict.items():
        pport_index = physical_port_indices.get(intf)
        if pport_index is not None:
            pport_presence_dict[pport_index] = is_present
    return pport_presence_dict


def get_ports_with_flat_memory(dut, conn_graph_facts):
    """
    This method is to get ports with flat memory
    """
    physical_intfs = conn_graph_facts["device_conn"][dut.hostname]
    physical_port_index_map = get_physical_port_indices(dut, physical_intfs)
    port_indexes_with_flat_memory = []
    if is_mellanox_device(dut):
        port_indexes_with_flat_memory = get_port_indexes_with_flat_memory(dut, physical_port_index_map.values())

    ports_with_flat_memory = []
    for port, index in physical_port_index_map.items():
        if index in port_indexes_with_flat_memory:
            ports_with_flat_memory.append(port)
    logging.info(f"Ports with flat memory: {ports_with_flat_memory}")
    return ports_with_flat_memory


def get_port_indexes_with_flat_memory(dut, port_indices=None):
    """
    This method is to get port indexes with flat memory
    """
    if port_indices is None:
        port_indices = get_physical_port_indices(dut).values()
    sfp_port_indices = sorted(set(idx for idx in port_indices if idx is not None))
    if not sfp_port_indices:
        return []
    cmd = f"""
cat << EOF > get_port_indexes_with_flat_memory.py
import sonic_platform.platform as P
chassis = P.Platform().get_chassis()
port_indexes_with_flat_memory = []
for i in {sfp_port_indices}:
    sfp = chassis.get_sfp(i)
    if sfp is None:
        continue
    xcvr_api = sfp.get_xcvr_api()
    if xcvr_api is None:
        continue
    is_flat_memory = xcvr_api.is_flat_memory()
    if is_flat_memory:
        port_indexes_with_flat_memory.append(i)
print(port_indexes_with_flat_memory)
EOF
"""
    dut.shell(cmd)
    port_indexes_with_flat_memory = dut.shell("python3 get_port_indexes_with_flat_memory.py")["stdout"]
    port_indexes_with_flat_memory = ast.literal_eval(port_indexes_with_flat_memory)
    logging.info(f"Port indexes with flat memory: {port_indexes_with_flat_memory}")
    return port_indexes_with_flat_memory
