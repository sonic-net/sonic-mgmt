from contextlib import ExitStack
from functools import partial
from typing import Dict, List

import paramiko
import pytest
import logging
import itertools
import collections
import ipaddress
import json

from _pytest.outcomes import OutcomeException
from ansible.errors import AnsibleConnectionFailure as AnsibleCoreConnectionFailure
from pytest_ansible.errors import AnsibleConnectionFailure
from paramiko.ssh_exception import AuthenticationException
from retry import retry

from tests.common import config_reload
from tests.common.helpers.assertions import pytest_assert as pt_assert
from tests.common.helpers.multi_thread_utils import SafeThreadPoolExecutor
from tests.common.utilities import wait_until
from jinja2 import Template
from netaddr import valid_ipv4, valid_ipv6
from tests.common.mellanox_data import is_mellanox_device, get_platform_data
from tests.common.platform.processes_utils import wait_critical_processes


logger = logging.getLogger(__name__)


def _backup_and_restore_config_db(duts, scope='function'):
    """Back up the existing config_db.json file and restore it once the test ends.

    Some cases will update the running config during the test and save the config
    to be recovered aftet reboot. In such a case we need to backup config_db.json before
    the test starts and then restore it after the test ends.
    """
    CONFIG_DB = "/etc/sonic/config_db.json"
    CONFIG_DB_BAK = "/host/config_db.json.before_test_{}".format(scope)

    if type(duts) is not list:
        duthosts = [duts]
    else:
        duthosts = duts

    for duthost in duthosts:
        logger.info("Backup {} to {} on {}".format(CONFIG_DB, CONFIG_DB_BAK, duthost.hostname))
        duthost.shell("cp {} {}".format(CONFIG_DB, CONFIG_DB_BAK))

    yield

    for duthost in duthosts:
        logger.info("Restore {} with {} on {}".format(CONFIG_DB, CONFIG_DB_BAK, duthost.hostname))
        duthost.shell("mv {} {}".format(CONFIG_DB_BAK, CONFIG_DB))


@pytest.fixture(scope="module")
def backup_and_restore_config_db_on_duts(duthosts):
    """
    A module level fixture to backup and restore config_db.json on all duts
    """
    for func in _backup_and_restore_config_db(duthosts, "module"):
        yield func


@pytest.fixture
def backup_and_restore_config_db(duthosts, rand_one_dut_hostname):
    """Back up and restore config DB at the function level."""
    duthost = duthosts[rand_one_dut_hostname]
    # TODO: Use the neater "yield from _function" syntax when we move to python3
    for func in _backup_and_restore_config_db(duthost, "function"):
        yield func


@pytest.fixture(scope="module")
def backup_and_restore_config_db_module(duthosts, rand_one_dut_hostname):
    """Back up and restore config DB at the module level."""
    duthost = duthosts[rand_one_dut_hostname]
    # TODO: Use the neater "yield from _function" syntax when we move to python3
    for func in _backup_and_restore_config_db(duthost, "module"):
        yield func


@pytest.fixture(scope="module")
def backup_and_restore_config_db_package(duthosts):

    for func in _backup_and_restore_config_db(duthosts, "package"):
        yield func


@pytest.fixture(scope="session")
def backup_and_restore_config_db_session(duthosts):

    for func in _backup_and_restore_config_db(duthosts, "session"):
        yield func


@pytest.fixture(scope="module")
def backup_and_restore_ansible_hosts(duthosts):
    """
    Back up the current ansible_host config for each duthost and restore it on
    cleanup and reloads config_db
    """
    original_ansible_hosts = get_ansible_hosts(duthosts)
    logger.info("Backup ansible hosts: {}".format(original_ansible_hosts))

    yield

    # Reload to bring IPv4 mgmt back and then restore the ansible host to IPv4
    current_ansible_hosts = get_ansible_hosts(duthosts)

    def reload_config_and_addr(duthost, ip_address):
        try:
            config_reload(duthost, safe_reload=True, wait_for_bgp=True)
        except AnsibleConnectionFailure as e:
            logger.warning(f'Exception after config reload: {e}')
        finally:
            host = duthost.host.options['inventory_manager'].get_host(duthost.hostname)
            host.vars['ansible_host'] = ip_address

    restoring_ansible = False
    with SafeThreadPoolExecutor(max_workers=8) as executor:
        for duthost in duthosts.nodes:
            original_ip = original_ansible_hosts[duthost.hostname]
            current_ip = current_ansible_hosts[duthost.hostname]
            if current_ip != original_ip:
                executor.submit(reload_config_and_addr, duthost, original_ip)
                restoring_ansible = True

    if restoring_ansible:
        logger.info("Restore ansible_hosts from {} to {}"
                    .format(current_ansible_hosts, original_ansible_hosts))


def _is_route_checker_in_status(duthost, expected_status_substrings):
    """
    Check if routeCheck service status contains any expected substring.
    """
    route_checker_status = duthost.get_monit_services_status().get("routeCheck", {})
    status = route_checker_status.get("service_status", "").lower()
    return any(status_fragment in status for status_fragment in expected_status_substrings)


def stop_route_checker_on_duthost(duthost, wait_for_status=False):
    duthost.command("sudo monit stop routeCheck", module_ignore_errors=True)
    if wait_for_status:
        pt_assert(
            wait_until(600, 15, 0, _is_route_checker_in_status, duthost, ("not monitored",)),
            "routeCheck service did not stop on {}".format(duthost.hostname),
        )


def start_route_checker_on_duthost(duthost, wait_for_status=False):
    duthost.command("sudo monit start routeCheck", module_ignore_errors=True)
    if wait_for_status:
        # Accept both old ("status ok") and new (bare "ok") monit status strings.
        pt_assert(
            wait_until(900, 20, 0, _is_route_checker_in_status, duthost, ("status ok", "ok")),
            "routeCheck service did not start on {}".format(duthost.hostname),
        )


def _disable_route_checker(duthost):
    """
        Some test cases will add static routes for test, which may trigger route_checker
        to report error. This function is to disable route_checker before test, and recover it
        after test.

        Args:
            duthost: DUT fixture
    """
    stop_route_checker_on_duthost(duthost)
    yield
    start_route_checker_on_duthost(duthost)


@pytest.fixture
def disable_route_checker(duthosts, rand_one_dut_hostname):
    """
    Wrapper for _disable_route_checker, function level
    """
    duthost = duthosts[rand_one_dut_hostname]
    for func in _disable_route_checker(duthost):
        yield func


@pytest.fixture(scope='module')
def disable_route_checker_module(duthosts, rand_one_dut_hostname):
    """
    Wrapper for _disable_route_checker, module level
    """
    duthost = duthosts[rand_one_dut_hostname]
    for func in _disable_route_checker(duthost):
        yield func


@pytest.fixture(scope='module')
def disable_fdb_aging(duthost):
    """
    Disable fdb aging by swssconfig.
    The original config will be recovered after running test.
    """
    switch_config = """[
    {
        "SWITCH_TABLE:switch": {
            "ecmp_hash_seed": "0",
            "lag_hash_seed": "0",
            "fdb_aging_time": "{{ aging_time }}"
        },
        "OP": "SET"
    }
    ]"""
    TMP_SWITCH_CONFIG_FILE = "/tmp/switch_config.json"
    DST_SWITCH_CONFIG_FILE = "/switch_config.json"
    switch_config_template = Template(switch_config)
    duthost.copy(content=switch_config_template.render(aging_time=0),
                 dest=TMP_SWITCH_CONFIG_FILE)
    # Each front-end ASIC has its own FDB and swss container, so disable aging on all of them
    if duthost.is_multi_asic:
        swss_dockers = [asic.get_docker_name("swss") for asic in duthost.frontend_asics]
    else:
        swss_dockers = ["swss"]

    # Generate and load config with swssconfig
    cmds = []
    for swss_docker in swss_dockers:
        cmds += [
            "docker cp {} {}:{}".format(TMP_SWITCH_CONFIG_FILE, swss_docker, DST_SWITCH_CONFIG_FILE),
            "docker exec -i {} swssconfig {}".format(swss_docker, DST_SWITCH_CONFIG_FILE)
        ]
    duthost.shell_cmds(cmds=cmds)

    yield
    # Recover default aging time
    DEFAULT_SWITCH_CONFIG_FILE = "/etc/swss/config.d/switch.json"
    cmds = []
    for swss_docker in swss_dockers:
        cmds += [
            "docker exec -i {} rm {}".format(swss_docker, DST_SWITCH_CONFIG_FILE),
            "docker exec -i {} swssconfig {}".format(swss_docker, DEFAULT_SWITCH_CONFIG_FILE)
        ]
    duthost.shell_cmds(cmds=cmds)
    duthost.file(path=TMP_SWITCH_CONFIG_FILE, state="absent")


def get_vlan_test_asic(duthost):
    """
    Get the front-end ASIC used by VLAN tests on a multi-ASIC DUT.

    The ASICs of a multi-ASIC DUT may not be connected to each other (isolated topologies), so the VLAN
    test ports, the test VLAN/portchannel and the PTF traffic must all stay on one ASIC. The first
    front-end ASIC with VLAN members is chosen, so that every caller picks the same ASIC.

    Returns:
        The SonicAsic instance, or None on single-ASIC DUTs or if no front-end ASIC has VLAN members.
    """
    if not duthost.is_multi_asic:
        return None
    for asic in duthost.frontend_asics:
        asic_cfg_facts = asic.config_facts(source="persistent")['ansible_facts']
        if asic_cfg_facts.get('VLAN_MEMBER'):
            logger.info("Use {} for VLAN tests".format(asic.namespace))
            return asic
    logger.warning("No front-end ASIC with VLAN members found on {}".format(duthost.hostname))
    return None


@pytest.fixture(scope="module")
def ports_list(duthosts, rand_one_dut_hostname, rand_selected_dut, tbinfo):
    duthost = duthosts[rand_one_dut_hostname]
    asic = get_vlan_test_asic(duthost)
    cfg_facts = (asic or duthost).config_facts(host=duthost.hostname, source="persistent")['ansible_facts']
    mg_facts = rand_selected_dut.get_extended_minigraph_facts(tbinfo)
    config_ports = {k: v for k, v in list(cfg_facts['PORT'].items()) if v.get('admin_status', 'down') == 'up'}
    config_port_indices = {k: v for k, v in list(mg_facts['minigraph_ptf_indices'].items()) if k in config_ports}
    ptf_ports_available_in_topo = {
        port_index: 'eth{}'.format(port_index) for port_index in list(config_port_indices.values())
    }
    config_portchannels = cfg_facts.get('PORTCHANNEL_MEMBER', {})
    config_port_channel_members = [list(port_channel.keys()) for port_channel in list(config_portchannels.values())]
    config_port_channel_member_ports = list(itertools.chain.from_iterable(config_port_channel_members))
    ports = [
        port for port in config_ports
        if port in config_port_indices
        and config_port_indices[port] in ptf_ports_available_in_topo
        and config_ports[port].get('admin_status', 'down') == 'up'
        and port not in config_port_channel_member_ports
    ]
    return ports


@retry((AnsibleConnectionFailure, AnsibleCoreConnectionFailure), tries=3, delay=2, logger=logger)
def check_orch_cpu_utilization(dut, orch_cpu_threshold, timeout):
    """
    Wait on the DUT for five consecutive orchagent CPU samples below the threshold.
    Retry connection failures up to three attempts, but do not retry a not-ready result.

    Args:
        dut: DUT host object
        orch_cpu_threshold: orch cpu threshold
        timeout: DUT-local polling timeout in seconds
    """
    result = dut.monit_process(delay_interval=1, iterations=5, process_name="orchagent",
                               cpu_threshold=orch_cpu_threshold, timeout=timeout, verbose=False)
    samples = result["monit_results"]
    if len(samples) != 5:
        logger.warning("Expected 5 CPU samples on %s, received %s", dut.hostname, len(samples))
        return False

    for index, (processes, _) in enumerate(samples, 1):
        orch_cpu = {proc["pid"]: proc["cpu_percent"] for proc in processes if proc["name"] == "orchagent"}
        logger.info("Orchagent CPU sample %s on %s: %s", index, dut.hostname, orch_cpu)
        if not orch_cpu:
            logger.warning("No orchagent process in CPU sample %s on %s", index, dut.hostname)
            return False
        if any(int(float(cpu)) > orch_cpu_threshold for cpu in orch_cpu.values()):
            return False
    return result["cpu_ready"]


def check_ebgp_routes(num_v4_routes, num_v6_routes, duthost):
    MAX_DIFF = 5
    sumv4, sumv6 = duthost.get_ip_route_summary()
    rtn_val = True
    if 'ebgp' in sumv4 and 'routes' in sumv4['ebgp'] and \
            abs(int(float(sumv4['ebgp']['routes'])) - int(float(num_v4_routes))) >= MAX_DIFF:
        logger.info("IPv4 ebgp routes: {}".format(float(sumv4['ebgp']['routes'])))
        rtn_val = False
    if 'ebgp' in sumv6 and 'routes' in sumv6['ebgp'] and \
            abs(int(float(sumv6['ebgp']['routes'])) - int(float(num_v6_routes))) >= MAX_DIFF:
        logger.info("IPv6 ebgp routes: {}".format(float(sumv6['ebgp']['routes'])))
        rtn_val = False
    return rtn_val


def duthost_shutdown_ebgp(duthost):
    """Restore eBGP if shutdown or a readiness check fails."""
    orch_cpu_threshold = 10

    orch_cpu_timeout = 60
    # Get the original number of eBGP v4 and v6 routes on the DUT.
    sumv4, sumv6 = duthost.get_ip_route_summary()
    v4_routes_count = sumv4.get('ebgp', {'routes': 0})['routes']
    v6_routes_count = sumv6.get('ebgp', {'routes': 0})['routes']
    if v4_routes_count > 10000 or v6_routes_count > 10000:
        orch_cpu_timeout = 120

    # Fixture teardown is unavailable when setup fails before yield, so this
    # helper must restore its own partially applied shutdown.
    shutdown_complete = False
    try:
        # Shutdown all eBGP neighbors
        duthost.command("sudo config bgp shutdown all")

        # Verify that the total eBGP routes are 0.
        pt_assert(wait_until(60, 2, 5, check_ebgp_routes, 0, 0, duthost),
                  "eBGP routes are not 0 after shutting down all neighbors on {}".format(duthost))
        pt_assert(check_orch_cpu_utilization(duthost, orch_cpu_threshold, orch_cpu_timeout),
                  "Orchagent CPU readiness check failed after shutdown all eBGP on {}; "
                  "threshold {}. See CPU samples in the log.".format(duthost.hostname, orch_cpu_threshold))
        shutdown_complete = True
    finally:
        if not shutdown_complete:
            logger.exception("Failed to quiesce eBGP on %s; restoring the original route state", duthost.hostname)
            try:
                duthost_startup_ebgp(duthost, v4_routes_count, v6_routes_count)
            except (Exception, OutcomeException):
                logger.exception("Failed to restore eBGP on %s after shutdown setup failed", duthost.hostname)

    return v4_routes_count, v6_routes_count


def duthost_startup_ebgp(duthost, v4_routes_count, v6_routes_count):
    orch_cpu_threshold = 10
    orch_cpu_timeout = 60
    if v4_routes_count > 10000 or v6_routes_count > 10000:
        orch_cpu_timeout = 120

    duthost.command("sudo config bgp startup all")

    pt_assert(wait_until(120, 10, 10, check_ebgp_routes, v4_routes_count, v6_routes_count, duthost),
              "eBGP v4 routes are {}, and v6 route are {}, and not what they were originally after enabling "
              "all neighbors on {}".format(v4_routes_count, v6_routes_count, duthost))
    pt_assert(check_orch_cpu_utilization(duthost, orch_cpu_threshold, orch_cpu_timeout),
              "Orchagent CPU readiness check failed after startup all eBGP on {}; "
              "threshold {}. See CPU samples in the log.".format(duthost.hostname, orch_cpu_threshold))


def restore_ebgp_on_exit(duthost, v4_routes_count, v6_routes_count, exc_type, exc, traceback):
    """Restore eBGP without replacing an exception that is already in flight."""
    try:
        duthost_startup_ebgp(duthost, v4_routes_count, v6_routes_count)
    except (Exception, OutcomeException):
        if exc_type is None:
            raise
        logger.exception("Failed to restore eBGP on %s while handling %s", duthost.hostname, exc_type.__name__)
    return False


@pytest.fixture(scope="module")
def shutdown_ebgp(duthosts, rand_one_dut_hostname):
    """Restore every quiesced DUT even if a later DUT fails during setup."""
    # ExitStack also unwinds setup failures that occur before the fixture yields.
    with ExitStack() as cleanup:
        for duthost in duthosts.frontend_nodes:
            v4_routes_count, v6_routes_count = duthost_shutdown_ebgp(duthost)
            cleanup.push(partial(restore_ebgp_on_exit, duthost, v4_routes_count, v6_routes_count))

        yield


@pytest.fixture(scope="module")
def utils_vlan_ports_list(duthosts, rand_one_dut_hostname, rand_selected_dut, tbinfo, ports_list):
    """
    Get configured VLAN ports
    """
    duthost = duthosts[rand_one_dut_hostname]
    cfg_facts = duthost.config_facts(host=duthost.hostname, source="persistent")['ansible_facts']
    mg_facts = rand_selected_dut.get_extended_minigraph_facts(tbinfo)
    vlan_ports_list = []
    config_ports = {k: v for k, v in list(cfg_facts['PORT'].items()) if v.get('admin_status', 'down') == 'up'}
    config_portchannels = cfg_facts.get('PORTCHANNEL_MEMBER', {})
    config_port_indices = {k: v for k, v in list(mg_facts['minigraph_ptf_indices'].items()) if k in config_ports}
    config_ports_vlan = collections.defaultdict(list)
    vlan_members = cfg_facts.get('VLAN_MEMBER', {})
    # key is dev name, value is list for configured VLAN member.
    for k, v in list(cfg_facts['VLAN'].items()):
        vlanid = v['vlanid']
        for addr in cfg_facts['VLAN_INTERFACE']['Vlan'+vlanid]:
            # address could be IPV6 and IPV4, only need IPV4 here
            if addr and valid_ipv4(addr.split('/')[0]):
                ip = addr
                break
        else:
            continue
        if k not in vlan_members:
            continue
        for port in vlan_members[k]:
            if 'tagging_mode' not in vlan_members[k][port]:
                continue
            mode = vlan_members[k][port]['tagging_mode']
            config_ports_vlan[port].append({'vlanid': int(vlanid), 'ip': ip, 'tagging_mode': mode})

    if config_portchannels:
        for po in config_portchannels:
            vlan_port = {
                'dev': po,
                'port_index': [config_port_indices[member] for member in list(config_portchannels[po].keys())],
                'permit_vlanid': []
            }
            if po in config_ports_vlan:
                vlan_port['pvid'] = 0
                for vlan in config_ports_vlan[po]:
                    if 'vlanid' not in vlan or 'ip' not in vlan or 'tagging_mode' not in vlan:
                        continue
                    if vlan['tagging_mode'] == 'untagged':
                        vlan_port['pvid'] = vlan['vlanid']
                    vlan_port['permit_vlanid'].append(vlan['vlanid'])
            if 'pvid' in vlan_port:
                vlan_ports_list.append(vlan_port)

    for i, port in enumerate(ports_list):
        vlan_port = {
            'dev': port,
            'port_index': [config_port_indices[port]],
            'permit_vlanid': []
        }
        if port in config_ports_vlan:
            vlan_port['pvid'] = 0
            for vlan in config_ports_vlan[port]:
                if 'vlanid' not in vlan or 'ip' not in vlan or 'tagging_mode' not in vlan:
                    continue
                if vlan['tagging_mode'] == 'untagged':
                    vlan_port['pvid'] = vlan['vlanid']
                vlan_port['permit_vlanid'].append(vlan['vlanid'])
        if 'pvid' in vlan_port:
            vlan_ports_list.append(vlan_port)

    return vlan_ports_list


def compare_network(src_ipprefix, dst_ipprefix):
    src_network = ipaddress.IPv4Interface(src_ipprefix).network
    dst_network = ipaddress.IPv4Interface(dst_ipprefix).network
    return src_network.overlaps(dst_network)


@pytest.fixture(scope="module")
def utils_vlan_intfs_dict_orig(duthosts, rand_one_dut_hostname, tbinfo):
    '''A module level fixture to record duthost's original vlan info

    Args:
        duthosts: All DUTs belong to the testbed.
        rand_one_dut_hostname: hostname of a random chosen dut to run test.
        tbinfo: A fixture to gather information about the testbed.

    Returns:
        VLAN info dict with original VLAN info
        Example:
            "Vlan1000": {
                "fc02:1000::1/64": {},
                "grat_arp": "enabled",
                "proxy_arp": "enabled",
                "192.168.0.1/21": {}
            }
    '''
    duthost = duthosts[rand_one_dut_hostname]
    asic = get_vlan_test_asic(duthost)
    cfg_facts = (asic or duthost).config_facts(host=duthost.hostname, source="persistent")['ansible_facts']
    vlan_intfs_dict = {}
    if 'VLAN_INTERFACE' not in cfg_facts:
        return vlan_intfs_dict
    for k, v in list(cfg_facts['VLAN'].items()):
        vlanid = v['vlanid']
        for addr in cfg_facts['VLAN_INTERFACE']['Vlan'+vlanid]:
            # NOTE: here only returning IPv4.
            if addr and valid_ipv4(addr.split('/')[0]):
                ip = addr
                break
        else:
            continue
        logger.info("Original VLAN {}, ip {}".format(vlanid, ip))
        vlan_intfs_dict[int(vlanid)] = {'ip': ip, 'orig': True}
    return vlan_intfs_dict


def utils_vlan_intfs_dict_add(vlan_intfs_dict, add_cnt):
    '''Utilities function to add add_cnt of new VLAN

    Args:
        vlan_intfs_dict: Original VLAN info dict
        add_cnt: number of new vlan to add

    Returns:
        VLAN info dict combined with original and new added VLAN info
        Example:
        {
            1000: {'ip':'192.168.0.1/21', 'orig': True},
            108: {'ip':'192.168.8.1/24', 'orig': False},
            109: {'ip':'192.168.9.1/24', 'orig': False}
        }
    '''
    vlan_cnt = 0
    for i in range(0, 255):
        vid = 100 + i
        if vid in vlan_intfs_dict:
            continue
        ip = '192.168.{}.1/24'.format(i)
        for v in list(vlan_intfs_dict.values()):
            if compare_network(ip, v['ip']):
                break
        else:
            logger.info("Add VLAN {}, ip {}".format(vid, ip))
            vlan_intfs_dict[vid] = {'ip': ip, 'orig': False}
            vlan_cnt += 1
        if vlan_cnt >= add_cnt:
            break
    assert vlan_cnt == add_cnt
    return vlan_intfs_dict


def utils_create_test_vlans(duthost, cfg_facts, vlan_ports_list, vlan_intfs_dict, delete_untagged_vlan):
    '''Utilities function to create vlans for test

    Args:
        duthost: Device Under Test (DUT)
        cfg_facts: config facts fot the duthost
        vlan_ports_list: vlan ports info
        vlan_intfs_dict: VLAN info dict with VLAN info
        delete_untagged_vlan: check to delete unttaged vlan
    '''
    cmds = []
    logger.info("Add vlans, assign IPs")
    for k, v in list(vlan_intfs_dict.items()):
        if v['orig']:
            continue
        cmds.append('config vlan add {}'.format(k))
        cmds.append("config interface ip add Vlan{} {}".format(k, v['ip'].upper()))

    # Delete untagged vlans from interfaces to avoid error message
    # when adding untagged vlan to interface that already have one
    if delete_untagged_vlan and '201911' not in duthost.os_version:
        logger.info("Delete untagged vlans from interfaces")
        for vlan_port in vlan_ports_list:
            vlan_members = cfg_facts.get('VLAN_MEMBER', {})
            vlan_name, vid = list(vlan_members.keys())[0], list(vlan_members.keys())[0].replace("Vlan", '')
            try:
                if vlan_members[vlan_name][vlan_port['dev']]['tagging_mode'] == 'untagged':
                    cmds.append("config vlan member del {} {}".format(vid, vlan_port['dev']))
            except KeyError:
                continue

    logger.info("Add members to Vlans")
    for vlan_port in vlan_ports_list:
        for permit_vlanid in vlan_port['permit_vlanid']:
            if vlan_intfs_dict[int(permit_vlanid)]['orig']:
                continue
            cmds.append('config vlan member add {tagged} {id} {port}'.format(
                tagged=('--untagged' if vlan_port['pvid'] == permit_vlanid else ''),
                id=permit_vlanid,
                port=vlan_port['dev']
            ))
    logger.info("Commands: {}".format(cmds))
    duthost.shell_cmds(cmds=cmds)


def _dut_qos_map(dut):
    """
    A helper function to get QoS map from DUT host.
    Return a dict
    {
        "dscp_to_tc_map": {
            "0":"1",
            ...
        },
        "tc_to_queue_map": {
            "0":"0"
        },
        ...
    }
    or an empty dict if failed to parse the output
    """
    maps = {}
    try:
        if dut.is_multi_asic:
            sonic_cfggen_cmd = "sonic-cfggen -n asic0 -d --var-json"
        else:
            sonic_cfggen_cmd = "sonic-cfggen -d --var-json"

        # port_qos_map
        port_qos_map = dut.shell("{} 'PORT_QOS_MAP'".format(sonic_cfggen_cmd))['stdout']
        maps['port_qos_map'] = json.loads(port_qos_map) if port_qos_map else None

        # dscp_to_tc_map
        dscp_to_tc_map = dut.shell("{} 'DSCP_TO_TC_MAP'".format(sonic_cfggen_cmd))['stdout']
        maps['dscp_to_tc_map'] = json.loads(dscp_to_tc_map) if dscp_to_tc_map else None

        # tc_to_queue_map
        tc_to_queue_map = dut.shell("{} 'TC_TO_QUEUE_MAP'".format(sonic_cfggen_cmd))['stdout']
        maps['tc_to_queue_map'] = json.loads(tc_to_queue_map) if tc_to_queue_map else None

        # tc_to_priority_group_map
        tc_to_priority_group_map = dut.shell("{} 'TC_TO_PRIORITY_GROUP_MAP'".format(sonic_cfggen_cmd))['stdout']
        maps['tc_to_priority_group_map'] = json.loads(tc_to_priority_group_map) if tc_to_priority_group_map else None

        # tc_to_dscp_map
        tc_to_dscp_map = dut.shell("{} 'TC_TO_DSCP_MAP'".format(sonic_cfggen_cmd))['stdout']
        maps['tc_to_dscp_map'] = json.loads(tc_to_dscp_map) if tc_to_dscp_map else None
    except Exception as e:
        logger.error("Got exception: " + repr(e))
    return maps


@pytest.fixture(scope='class')
def dut_qos_maps(get_src_dst_asic_and_duts):
    """
    A class level fixture to get QoS map from DUT host.
    Return a dict
    """
    dut = get_src_dst_asic_and_duts['src_dut']
    return _dut_qos_map(dut)


@pytest.fixture(scope='module')
def dut_qos_maps_module(rand_selected_front_end_dut):
    """
    A module level fixture to get QoS map from DUT host.
    return a dict
    """
    dut = rand_selected_front_end_dut
    return _dut_qos_map(dut)


@pytest.fixture(scope='module')
def is_support_mock_asic(duthosts, rand_one_dut_hostname):
    """
    Check if dut supports mock asic. For mellanox device, it doesn't support mock asic
    """
    duthost = duthosts[rand_one_dut_hostname]
    return not is_mellanox_device(duthost)


@pytest.fixture(scope='module')
def is_support_fan(duthosts, rand_one_dut_hostname):
    """
    Check if dut has fan
    """
    duthost = duthosts[rand_one_dut_hostname]
    if is_mellanox_device(duthost):
        platform_data = get_platform_data(duthost)
        return platform_data['fans']['number'] > 0
    else:
        return True


@pytest.fixture(scope='module')
def is_support_psu(duthosts, rand_one_dut_hostname):
    """
    Check if dut has psu
    """
    duthost = duthosts[rand_one_dut_hostname]
    if is_mellanox_device(duthost):
        platform_data = get_platform_data(duthost)
        return platform_data['psus']['number'] > 0
    else:
        return True


@pytest.fixture(scope='module')
def frontend_asic_index_with_portchannel(request, duthosts, tbinfo):
    """
    Select a frontend ASIC that has portchannels configured.
    Returns the ASIC index or None for single-ASIC devices.

    This fixture is useful for tests that require portchannels on multi-ASIC devices,
    ensuring the test runs on an ASIC that actually has portchannels configured.

    Args:
        request: Pytest request object to detect which DUT fixture is being used
        duthosts: Fixture for DUT hosts
        tbinfo: Testbed info fixture

    Returns:
        int: ASIC index for multi-ASIC devices with portchannels
        None: For single-ASIC devices

    Raises:
        pytest_require: If no frontend ASIC with external portchannels is found
    """
    # Determine which DUT hostname fixture is being used
    if "enum_rand_one_per_hwsku_frontend_hostname" in request.fixturenames:
        dut_hostname = request.getfixturevalue("enum_rand_one_per_hwsku_frontend_hostname")
    elif "rand_one_dut_front_end_hostname" in request.fixturenames:
        dut_hostname = request.getfixturevalue("rand_one_dut_front_end_hostname")
    elif "enum_frontend_dut_hostname" in request.fixturenames:
        dut_hostname = request.getfixturevalue("enum_frontend_dut_hostname")
    else:
        # Fallback to rand_one_dut_hostname if no frontend-specific fixture is found
        dut_hostname = request.getfixturevalue("rand_one_dut_hostname")

    duthost = duthosts[dut_hostname]
    mg_facts = duthost.get_extended_minigraph_facts(tbinfo)

    if duthost.is_multi_asic:
        # For multi-ASIC, find an ASIC with portchannels
        for asic_index in duthost.get_frontend_asic_ids():
            asic_namespace = duthost.get_namespace_from_asic_id(asic_index)
            asic_cfg_facts = duthost.config_facts(
                host=duthost.hostname,
                source="persistent",
                namespace=asic_namespace
            )['ansible_facts']

            portchannel_dict = asic_cfg_facts.get('PORTCHANNEL', {})
            if portchannel_dict:
                # Check if there are external (non-backend) portchannels
                for portchannel_key in portchannel_dict:
                    if not duthost.is_backend_portchannel(portchannel_key, mg_facts):
                        logger.info(f"Selected ASIC {asic_index} with external portchannel: {portchannel_key}")
                        return asic_index

        pt_assert(False, "No frontend ASIC with external portchannels found")
    else:
        # For single-ASIC, return None
        return None


def get_pdb_num(duthost):
    """Return pdb_num from chassis_info in STATE_DB."""
    command = 'sonic-db-cli -s STATE_DB HGET "CHASSIS_INFO|chassis 1" pdb_num'
    result = duthost.shell(command, module_ignore_errors=True)
    if result['rc'] != 0:
        stderr = result.get('stderr', '').strip()
        logger.warning("Failed to query pdb_num on '%s' via '%s': rc=%s, stderr=%s",
                       duthost.hostname, command, result['rc'], stderr)
        raise RuntimeError(
            "Failed to query pdb_num from STATE_DB on '{}'".format(duthost.hostname)
        )

    pdb_num_str = result['stdout'].strip()
    if pdb_num_str and pdb_num_str.isdigit():
        return int(pdb_num_str)
    return 0


def check_pdb_support(duthost):
    """Check if duthost has PDB by querying STATE_DB. Returns True if pdb_num > 0."""
    return get_pdb_num(duthost) > 0


@pytest.fixture(scope='module')
def is_support_pdb(duthosts, rand_one_dut_hostname):
    """
    Check if dut has PDB (Power Distribution Board) by querying chassis_info in STATE_DB.
    """
    return check_pdb_support(duthosts[rand_one_dut_hostname])


def separated_dscp_to_tc_map_on_uplink(dut_qos_maps_module):
    """
    A helper function to check if separated DSCP_TO_TC_MAP is applied to
    downlink/unlink ports.
    """
    dscp_to_tc_map_names = set()
    for port_name, qos_map in dut_qos_maps_module['port_qos_map'].items():
        if port_name == "global":
            continue
        dscp_to_tc_map_names.add(qos_map.get("dscp_to_tc_map", ""))
        if len(dscp_to_tc_map_names) > 1:
            return True
    return False


def load_dscp_to_pg_map(duthost, port, dut_qos_maps_module):
    """
    Helper function to calculate DSCP to PG map for a port.
    The map is derived from DSCP_TO_TC_MAP + TC_TO_PG_MAP
    return a dict like {0:0, 1:1...}
    """
    try:
        port_qos_map = dut_qos_maps_module['port_qos_map']
        dscp_to_tc_map_name = port_qos_map[port]['dscp_to_tc_map'].split('|')[-1].strip(']')
        tc_to_pg_map_name = port_qos_map[port]['tc_to_pg_map'].split('|')[-1].strip(']')
        # Load dscp_to_tc_map
        dscp_to_tc_map = dut_qos_maps_module['dscp_to_tc_map'][dscp_to_tc_map_name]
        # Load tc_to_pg_map
        tc_to_pg_map = dut_qos_maps_module['tc_to_priority_group_map'][tc_to_pg_map_name]
        # Calculate dscp to pg map
        dscp_to_pg_map = {}
        for dscp, tc in list(dscp_to_tc_map.items()):
            dscp_to_pg_map[dscp] = tc_to_pg_map[tc]
        return dscp_to_pg_map
    except:     # noqa: E722
        logger.error("Failed to retrieve dscp to pg map for port {} on {}".format(port, duthost.hostname))
        return {}


def load_dscp_to_queue_map(duthost, port, dut_qos_maps_module):
    """
    Helper function to calculate DSCP to Queue map for a port.
    The map is derived from DSCP_TO_TC_MAP + TC_TO_QUEUE_MAP
    return a dict like {0:0, 1:1...}
    """
    try:
        port_qos_map = dut_qos_maps_module['port_qos_map']
        dscp_to_tc_map_name = port_qos_map[port]['dscp_to_tc_map'].split('|')[-1].strip(']')
        tc_to_queue_map_name = port_qos_map[port]['tc_to_queue_map'].split('|')[-1].strip(']')
        # Load dscp_to_tc_map
        dscp_to_tc_map = dut_qos_maps_module['dscp_to_tc_map'][dscp_to_tc_map_name][dscp_to_tc_map_name]
        # Load tc_to_queue_map
        tc_to_queue_map = dut_qos_maps_module['tc_to_queue_map'][tc_to_queue_map_name]
        # Calculate dscp to queue map
        dscp_to_queue_map = {}
        for dscp, tc in list(dscp_to_tc_map.items()):
            dscp_to_queue_map[dscp] = tc_to_queue_map[tc]
        return dscp_to_queue_map
    except:     # noqa: E722
        logger.error("Failed to retrieve dscp to queue map for port {} on {}".format(port, duthost.hostname))
        return {}


def check_bgp_router_id(duthost, mgFacts):
    """
    Check bgp router ID is same as Loopback0
    """
    check_bgp_router_id_cmd = r'vtysh -c "show bgp summary json"'
    bgp_summary = duthost.shell(check_bgp_router_id_cmd, module_ignore_errors=True)
    try:
        bgp_summary_json = json.loads(bgp_summary['stdout'])
        if 'ipv4Unicast' not in bgp_summary_json:
            logger.info("No ipv4Unicast in BGP summary")
            # for Ipv6 only device, just check if routerId exists or not.
            return 'routerId' in bgp_summary_json['ipv6Unicast']
        router_id = str(bgp_summary_json['ipv4Unicast']['routerId'])
        loopback0 = str(mgFacts['minigraph_lo_interfaces'][0]['addr'])
        if router_id == loopback0:
            logger.info("BGP router identifier: %s == Loopback0 address %s" % (router_id, loopback0))
            return True
        else:
            logger.info("BGP router identifier %s != Loopback0 address %s" % (router_id, loopback0))
            return False
    except Exception as e:
        logger.error("Error loading BGP routerID - {}".format(e))


def wait_bgp_sessions(duthost, timeout=120, asic_index=None):
    """
    A helper function to wait bgp sessions on DUT
    """
    if asic_index is None:
        bgp_neighbors = duthost.get_bgp_neighbors_per_asic(state="all")
        check_bgp_session_state = duthost.check_bgp_session_state_all_asics
    else:
        asichost = duthost.asic_instance(asic_index)
        bgp_neighbors = [
            neighbor_ip.lower()
            for neighbor_ip in asichost.bgp_facts()["ansible_facts"]["bgp_neighbors"].keys()
        ]
        check_bgp_session_state = asichost.check_bgp_session_state

    if duthost.get_facts().get("modular_chassis"):
        timeout = 900
    logging.info("Wait until all bgp sessions are up in {} sec"
                 .format(timeout))
    pt_assert(
        wait_until(timeout, 10, 0, check_bgp_session_state, bgp_neighbors),
        "Not all bgp sessions are established after config reload",
    )


def get_ansible_hosts(duthosts):
    ansible_hosts = {}
    for duthost in duthosts.nodes:
        host = duthost.host.options['inventory_manager'].get_host(duthost.hostname)
        ansible_hosts[duthost.hostname] = host.vars['ansible_host']
    return ansible_hosts


def set_ansible_hosts(duthosts, ip_address):
    for duthost in duthosts.nodes:
        host = duthost.host.options['inventory_manager'].get_host(duthost.hostname)
        addr = ip_address[duthost.hostname]
        host.vars['ansible_host'] = addr[0] if isinstance(addr, list) else addr


@pytest.fixture(scope="module")
def duthosts_ipv6_mgmt_only(duthosts, backup_and_restore_ansible_hosts, backup_and_restore_config_db_on_duts):
    """Convert the DUTs mgmt-ip to IPv6 only

    Since the change commands is distributed by IPv4 mgmt-ip,
    the fixture will detect the IPv6 availability first,
    only remove the IPv4 mgmt-ip when the IPv6 mgmt-ip is available,
    and will re-establish the connection to the DUTs with IPv6 mgmt-ip.
    """
    config_db_file = "/etc/sonic/config_db.json"

    # Sample MGMT_INTERFACE:
    #     "MGMT_INTERFACE": {
    #         "eth0|192.168.0.2/24": {
    #             "forced_mgmt_routes": [
    #                 "192.168.1.1/24"
    #             ],
    #             "gwaddr": "192.168.0.1"
    #         },
    #         "eth0|fc00:1234:5678:abcd::2/64": {
    #             "gwaddr": "fc00:1234:5678:abcd::1",
    #             "forced_mgmt_routes": [
    #                 "fc00:1234:5678:abc1::1/64"
    #             ]
    #         }
    #     }
    #
    # Sample SNMP_AGENT_ADDRESS_CONFIG:
    #   "SNMP_AGENT_ADDRESS_CONFIG": {
    #    "10.1.0.32|161|": {},
    #    "10.250.0.101|161|": {},
    #    "FC00:1::32|161|": {},
    #    "fec0::ffff:afa:1|161|": {}
    #    },                                         },

    # duthost_name: config_db_modified
    config_db_modified: Dict[str, bool] = {duthost.hostname: False
                                           for duthost in duthosts.nodes}
    # duthost_name: [ip_addr]
    ipv4_address: Dict[str, List] = {duthost.hostname: []
                                     for duthost in duthosts.nodes}
    ipv6_address: Dict[str, List] = {duthost.hostname: []
                                     for duthost in duthosts.nodes}
    # Check IPv6 mgmt-ip is set and available, otherwise the DUT will lose control after v4 mgmt-ip is removed
    for duthost in duthosts.nodes:
        mgmt_interface = json.loads(duthost.shell(f"jq '.MGMT_INTERFACE' {config_db_file}",
                                                  module_ignore_errors=True)["stdout"])
        # Use list() to make a copy of mgmt_interface.keys() to avoid
        # "RuntimeError: dictionary changed size during iteration" error
        ssh_client = paramiko.SSHClient()
        ssh_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        has_ipv6_config = False
        for key in list(mgmt_interface):
            ip_addr = key.split("|")[1]
            ip_addr_without_mask = ip_addr.split('/')[0]
            if ip_addr:
                is_ipv6 = valid_ipv6(ip_addr_without_mask)
                if is_ipv6:
                    logger.info(f"Host[{duthost.hostname}] IPv6[{ip_addr}]")
                    has_ipv6_config = True
                    try:
                        # Add a temporary debug log to see if the DUT is reachable via IPv6 mgmt-ip. Will remove later
                        duthost_interface = duthost.shell("sudo ifconfig eth0")['stdout']
                        logging.debug(f"Checking host[{duthost.hostname}] ifconfig eth0:[{duthost_interface}]")
                        ssh_client.connect(ip_addr_without_mask,
                                           username="WRONG_USER", password="WRONG_PWD", timeout=15)
                    except AuthenticationException:
                        logger.info(f"Host[{duthost.hostname}] IPv6[{ip_addr_without_mask}] mgmt-ip is available")
                        ipv6_address[duthost.hostname].append(ip_addr_without_mask)
                    except BaseException as e:
                        logger.info(f"Host[{duthost.hostname}] IPv6[{ip_addr_without_mask}] mgmt-ip is unavailable, "
                                    f"exception[{type(e)}], msg[{str(e)}]")
                    finally:
                        ssh_client.close()

        if not has_ipv6_config:
            pytest.skip(f"{duthost.hostname} doesn't have IPv6 Management IP address")
        if not ipv6_address[duthost.hostname]:
            pytest.skip(f"{duthost.hostname} doesn't have available IPv6 Management IP address")

    # Remove IPv4 mgmt-ip
    for duthost in duthosts.nodes:
        mgmt_interface = json.loads(duthost.shell(f"jq '.MGMT_INTERFACE' {config_db_file}",
                                                  module_ignore_errors=True)["stdout"])

        # Use list() to make a copy of mgmt_interface.keys() to avoid
        # "RuntimeError: dictionary changed size during iteration" error
        for key in list(mgmt_interface):
            ip_addr = key.split("|")[1]
            ip_addr_without_mask = ip_addr.split('/')[0]
            if ip_addr:
                is_ipv4 = valid_ipv4(ip_addr_without_mask)
                if is_ipv4:
                    ipv4_address[duthost.hostname].append(ip_addr_without_mask)
                    logger.info(f"Removing host[{duthost.hostname}] IPv4[{ip_addr}]")
                    duthost.shell(f"""jq 'del(."MGMT_INTERFACE"."{key}")' {config_db_file} > temp.json"""
                                  f"""&& mv temp.json {config_db_file}""", module_ignore_errors=True)
                    config_db_modified[duthost.hostname] = True

    # Save both IPv4 and IPv6 SNMP address for verification purpose.
    snmp_ipv4_address: Dict[str, List] = {duthost.hostname: []
                                          for duthost in duthosts.nodes}
    snmp_ipv6_address: Dict[str, List] = {duthost.hostname: []
                                          for duthost in duthosts.nodes}
    for duthost in duthosts.nodes:
        snmp_address = json.loads(duthost.shell(f"jq '.SNMP_AGENT_ADDRESS_CONFIG' {config_db_file}",
                                                module_ignore_errors=True)["stdout"])
        # In case device doesn't have SNMP_AGENT_CONFIG: this could happen if
        # DUT is running old image.
        if not snmp_address:
            logger.info(f"No SNMP_AGENT_ADDRESS_CONFIG found in host[{duthost.hostname}] {config_db_file}, continue.")
            continue
        for key in list(snmp_address):
            ip_addr = key.split("|")[0]
            if ip_addr:
                if valid_ipv4(ip_addr):
                    snmp_ipv4_address[duthost.hostname].append(ip_addr)
                    logger.info(f"Removing host[{duthost.hostname}] SNMP IPv4 address {ip_addr}")
                    duthost.shell(f"""jq 'del(."SNMP_AGENT_ADDRESS_CONFIG"."{key}")' {config_db_file} > temp.json"""
                                  f"""&& mv temp.json {config_db_file}""", module_ignore_errors=True)
                    config_db_modified[duthost.hostname] = True
                elif valid_ipv6(ip_addr):
                    snmp_ipv6_address[duthost.hostname].append(ip_addr.lower())

    # Do config_reload after processing BOTH SNMP and MGMT config
    def config_reload_if_modified(dut):
        if config_db_modified[dut.hostname]:
            logger.info(f"config changed. Doing config reload for {dut.hostname}")
            try:
                config_reload(dut, safe_reload=True, wait_for_bgp=True)
            except AnsibleConnectionFailure as e:
                # IPV4 mgmt interface been deleted by config reload
                # In latest SONiC, config reload command will exit after mgmt interface restart
                # Then 'duthost' will lost IPV4 connection and throw exception
                logger.warning(f'Exception after config reload: {e}')

    set_ansible_hosts(duthosts, ipv6_address)
    with SafeThreadPoolExecutor(max_workers=8) as executor:
        for duthost in duthosts.nodes:
            executor.submit(config_reload_if_modified, duthost)

    duthosts.meta("reset_connection")
    set_ansible_hosts(duthosts, ipv6_address)

    def wait_for_processes_and_bgp(dut):
        if config_db_modified[dut.hostname]:
            # Wait until all critical processes are up,
            # especially snmpd as it needs to be up for SNMP status verification
            wait_critical_processes(dut)
            if not dut.is_supervisor_node():
                wait_bgp_sessions(dut)

    with SafeThreadPoolExecutor(max_workers=8) as executor:
        for duthost in duthosts.nodes:
            executor.submit(wait_for_processes_and_bgp, duthost)

    # Verify mgmt-interface status
    mgmt_intf_name = "eth0"
    for duthost in duthosts.nodes:
        logger.info(f"Checking host[{duthost.hostname}] mgmt interface[{mgmt_intf_name}]")
        mgmt_intf_ifconfig = duthost.shell(f"ifconfig {mgmt_intf_name}", module_ignore_errors=True)["stdout"]
        assert_addr_in_output(addr_set=ipv4_address, hostname=duthost.hostname,
                              expect_exists=False, cmd_output=mgmt_intf_ifconfig,
                              cmd_desc="ifconfig")
        assert_addr_in_output(addr_set=ipv6_address, hostname=duthost.hostname,
                              expect_exists=True, cmd_output=mgmt_intf_ifconfig,
                              cmd_desc="ifconfig")

    # Verify SNMP address status
    for duthost in duthosts.nodes:
        logger.info(f"Checking host[{duthost.hostname}] SNMP status in netstat output")
        snmp_netstat_output = duthost.shell("sudo netstat -tulnpW | grep snmpd",
                                            module_ignore_errors=True)["stdout"]
        assert_addr_in_output(addr_set=snmp_ipv4_address, hostname=duthost.hostname,
                              expect_exists=False, cmd_output=snmp_netstat_output,
                              cmd_desc="netstat")
        assert_addr_in_output(addr_set=snmp_ipv6_address, hostname=duthost.hostname,
                              expect_exists=True, cmd_output=snmp_netstat_output,
                              cmd_desc="netstat")

    return duthosts


@pytest.fixture(scope="module")
def duthosts_ipv4_mgmt_only(duthosts):
    """Convert the DUTs mgmt-ip to IPv4 only

    Since the change commands is distributed by IPv6 mgmt-ip,
    the fixture will detect the IPv4 availability first,
    only remove the IPv6 mgmt-ip when the IPv4 mgmt-ip is available,
    and will re-establish the connection to the DUTs with IPv4 mgmt-ip.
    """
    config_db_file = "/etc/sonic/config_db.json"

    # Sample MGMT_INTERFACE:
    #     "MGMT_INTERFACE": {
    #         "eth0|192.168.0.2/24": {
    #             "forced_mgmt_routes": [
    #                 "192.168.1.1/24"
    #             ],
    #             "gwaddr": "192.168.0.1"
    #         },
    #         "eth0|fc00:1234:5678:abcd::2/64": {
    #             "gwaddr": "fc00:1234:5678:abcd::1",
    #             "forced_mgmt_routes": [
    #                 "fc00:1234:5678:abc1::1/64"
    #             ]
    #         }
    #     }
    #
    # Sample SNMP_AGENT_ADDRESS_CONFIG:
    #   "SNMP_AGENT_ADDRESS_CONFIG": {
    #    "10.1.0.32|161|": {},
    #    "10.250.0.101|161|": {},
    #    "FC00:1::32|161|": {},
    #    "fec0::ffff:afa:1|161|": {}
    #    },                                         },

    # duthost_name: config_db_modified
    config_db_modified: Dict[str, bool] = {duthost.hostname: False
                                           for duthost in duthosts.nodes}
    # duthost_name: [ip_addr]
    ipv4_address: Dict[str, List] = {duthost.hostname: []
                                     for duthost in duthosts.nodes}
    ipv6_address: Dict[str, List] = {duthost.hostname: []
                                     for duthost in duthosts.nodes}
    # Check IPv4 mgmt-ip is set and available, otherwise the DUT will lose control after v6 mgmt-ip is removed
    for duthost in duthosts.nodes:
        mgmt_interface = json.loads(duthost.shell(f"jq '.MGMT_INTERFACE' {config_db_file}",
                                                  module_ignore_errors=True)["stdout"])
        # Use list() to make a copy of mgmt_interface.keys() to avoid
        # "RuntimeError: dictionary changed size during iteration" error
        ssh_client = paramiko.SSHClient()
        ssh_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        has_available_ipv4_addr = False
        for key in list(mgmt_interface):
            ip_addr = key.split("|")[1]
            ip_addr_without_mask = ip_addr.split('/')[0]
            if ip_addr:
                is_ipv4 = valid_ipv4(ip_addr_without_mask)
                if is_ipv4:
                    logger.info(f"Host[{duthost.hostname}] IPv4[{ip_addr}]")
                    ipv4_address[duthost.hostname].append(ip_addr_without_mask)
                    try:
                        # Add a temporary debug log to see if the DUT is reachable via IPv4 mgmt-ip. Will remove later
                        duthost_interface = duthost.shell("sudo ifconfig eth0")['stdout']
                        logger.debug(f"Checking host[{duthost.hostname}] ifconfig eth0:[{duthost_interface}]")
                        ssh_client.connect(ip_addr_without_mask,
                                           username="WRONG_USER", password="WRONG_PWD", timeout=15)
                    except AuthenticationException:
                        logger.info(f"Host[{duthost.hostname}] IPv4[{ip_addr_without_mask}] mgmt-ip is available")
                        has_available_ipv4_addr = True
                    except BaseException as e:
                        logger.info(f"Host[{duthost.hostname}] IPv4[{ip_addr_without_mask}] mgmt-ip is unavailable, "
                                    f"exception[{type(e)}], msg[{str(e)}]")
                    finally:
                        ssh_client.close()

        pt_assert(len(ipv4_address[duthost.hostname]) > 0,
                  f"{duthost.hostname} doesn't have IPv4 Management IP address")
        pt_assert(has_available_ipv4_addr,
                  f"{duthost.hostname} doesn't have available IPv4 Management IP address")

    # Remove IPv6 mgmt-ip
    for duthost in duthosts.nodes:
        mgmt_interface = json.loads(duthost.shell(f"jq '.MGMT_INTERFACE' {config_db_file}",
                                                  module_ignore_errors=True)["stdout"])

        # Use list() to make a copy of mgmt_interface.keys() to avoid
        # "RuntimeError: dictionary changed size during iteration" error
        for key in list(mgmt_interface):
            ip_addr = key.split("|")[1]
            ip_addr_without_mask = ip_addr.split('/')[0]
            if ip_addr:
                is_ipv6 = valid_ipv6(ip_addr_without_mask)
                if is_ipv6:
                    ipv6_address[duthost.hostname].append(ip_addr_without_mask)
                    logger.info(f"Removing host[{duthost.hostname}] IPv6[{ip_addr}]")
                    duthost.shell(f"""jq 'del(."MGMT_INTERFACE"."{key}")' {config_db_file} > temp.json"""
                                  f"""&& mv temp.json {config_db_file}""", module_ignore_errors=True)
                    config_db_modified[duthost.hostname] = True

    # Save both IPv4 and IPv6 SNMP address for verification purpose.
    snmp_ipv4_address: Dict[str, List] = {duthost.hostname: []
                                          for duthost in duthosts.nodes}
    snmp_ipv6_address: Dict[str, List] = {duthost.hostname: []
                                          for duthost in duthosts.nodes}
    for duthost in duthosts.nodes:
        snmp_address = json.loads(duthost.shell(f"jq '.SNMP_AGENT_ADDRESS_CONFIG' {config_db_file}",
                                                module_ignore_errors=True)["stdout"])
        # In case device doesn't have SNMP_AGENT_CONFIG: this could happen if
        # DUT is running old image.
        if not snmp_address:
            logger.info(f"No SNMP_AGENT_ADDRESS_CONFIG found in host[{duthost.hostname}] {config_db_file}, continue.")
            continue
        for key in list(snmp_address):
            ip_addr = key.split("|")[0]
            if ip_addr:
                if valid_ipv6(ip_addr):
                    snmp_ipv6_address[duthost.hostname].append(ip_addr)
                    logger.info(f"Removing host[{duthost.hostname}] SNMP IPv6 address {ip_addr}")
                    duthost.shell(f"""jq 'del(."SNMP_AGENT_ADDRESS_CONFIG"."{key}")' {config_db_file} > temp.json"""
                                  f"""&& mv temp.json {config_db_file}""", module_ignore_errors=True)
                    config_db_modified[duthost.hostname] = True
                elif valid_ipv4(ip_addr):
                    snmp_ipv4_address[duthost.hostname].append(ip_addr.lower())

    # Do config_reload after processing BOTH SNMP and MGMT config
    def config_reload_if_modified(dut):
        if config_db_modified[dut.hostname]:
            logger.info(f"config changed. Doing config reload for {dut.hostname}")
            try:
                config_reload(dut, safe_reload=True, wait_for_bgp=True)
            except AnsibleConnectionFailure as e:
                # IPV6 mgmt interface been deleted by config reload
                # In latest SONiC, config reload command will exit after mgmt interface restart
                # Then 'duthost' will lost IPV6 connection and throw exception
                logger.warning(f'Exception after config reload: {e}')

    with SafeThreadPoolExecutor(max_workers=8) as executor:
        for duthost in duthosts.nodes:
            executor.submit(config_reload_if_modified, duthost)

    duthosts.reset()

    def wait_for_processes_and_bgp(dut):
        if config_db_modified[dut.hostname]:
            # Wait until all critical processes are up,
            # especially snmpd as it needs to be up for SNMP status verification
            wait_critical_processes(dut)
            if not dut.is_supervisor_node():
                wait_bgp_sessions(dut)

    with SafeThreadPoolExecutor(max_workers=8) as executor:
        for duthost in duthosts.nodes:
            executor.submit(wait_for_processes_and_bgp, duthost)

    # Verify mgmt-interface status
    mgmt_intf_name = "eth0"
    for duthost in duthosts.nodes:
        logger.info(f"Checking host[{duthost.hostname}] mgmt interface[{mgmt_intf_name}]")
        mgmt_intf_ifconfig = duthost.shell(f"ifconfig {mgmt_intf_name}", module_ignore_errors=True)["stdout"]
        assert_addr_in_output(addr_set=ipv4_address, hostname=duthost.hostname,
                              expect_exists=True, cmd_output=mgmt_intf_ifconfig,
                              cmd_desc="ifconfig")
        assert_addr_in_output(addr_set=ipv6_address, hostname=duthost.hostname,
                              expect_exists=False, cmd_output=mgmt_intf_ifconfig,
                              cmd_desc="ifconfig")

    # Verify SNMP address status
    for duthost in duthosts.nodes:
        logger.info(f"Checking host[{duthost.hostname}] SNMP status in netstat output")
        snmp_netstat_output = duthost.shell("sudo netstat -tulnpW | grep snmpd",
                                            module_ignore_errors=True)["stdout"]
        assert_addr_in_output(addr_set=snmp_ipv4_address, hostname=duthost.hostname,
                              expect_exists=True, cmd_output=snmp_netstat_output,
                              cmd_desc="netstat")
        assert_addr_in_output(addr_set=snmp_ipv6_address, hostname=duthost.hostname,
                              expect_exists=False, cmd_output=snmp_netstat_output,
                              cmd_desc="netstat")

    return duthosts


def assert_addr_in_output(addr_set: Dict[str, List], hostname: str,
                          expect_exists: bool, cmd_output: str, cmd_desc: str):
    """
    Assert the address status in the command output,
    if status not as expected, assert as failure

    @param addr_set: addr_set, key is dut hostname, value is the list of ip addresses
    @param hostname: hostname
    @param expect_exists: Expectation of the ip,
            True means expect all ip addresses in addr_set appears in the output of cmd_output
            False means expect no ip addresses in addr_set appears in the output of cmd_output
    @param cmd_output: command output
    @param cmd_desc: command description, used for logging purpose.
    """
    for addr in addr_set[hostname]:
        if expect_exists:
            pt_assert(addr in cmd_output,
                      f"{addr} not appeared in {hostname} {cmd_desc}")
            logger.info(f"{addr} exists in the output of {cmd_desc}")
        else:
            pt_assert(addr not in cmd_output,
                      f"{hostname} {cmd_desc} still with addr {addr}")
            logger.info(f"{addr} not exists in the output of {cmd_desc} which is expected")


def is_sai_profile_multi_binding_enabled(duthost):
    """
    Check if SAI_ACL_MULTI_BINDING_ENABLED is enabled in syncd docker's sai.profile

    Args:
        duthost: DUT host object

    Returns:
        bool: True if SAI_ACL_MULTI_BINDING_ENABLED=1 exists in sai.profile, False otherwise
    """
    try:
        # Check if sai.profile exists in syncd docker
        result = duthost.shell(
            "docker exec syncd ls /tmp/sai.profile", module_ignore_errors=True)
        if result['rc'] != 0:
            return False

        # Check if SAI_ACL_MULTI_BINDING_ENABLED=1 exists in the file
        result = duthost.shell(
            "docker exec syncd grep 'SAI_ACL_MULTI_BINDING_ENABLED=1' /tmp/sai.profile", module_ignore_errors=True)
        return result['rc'] == 0
    except Exception as e:
        logger.error("Failed to check sai.profile: %s", str(e))
        return False


@pytest.fixture(scope="module")
def is_multi_binding_acl_enabled(duthosts, tbinfo):
    """
    Check if multi-binding ACL is enabled on the DUT
    """
    for duthost in duthosts:
        if not is_sai_profile_multi_binding_enabled(duthost):
            if is_mellanox_device(duthost) and 'dualtor' in tbinfo['topo']['name']:
                pytest.fail(
                    "No multi-binding ACL supported on this platform, please check the sai.profile")
            pytest.skip("No multi-binding ACL supported on this platform")
