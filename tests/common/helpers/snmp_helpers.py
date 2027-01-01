import logging
import ipaddress
import shlex

from tests.common.utilities import wait_until
from tests.common.errors import RunAnsibleModuleFail
from tests.common.helpers.assertions import pytest_assert
from tests.common.devices.eos import EosHost
from tests.common.devices.csonic import CsonicHost

logger = logging.getLogger(__name__)

DEF_WAIT_TIMEOUT = 300
DEF_CHECK_INTERVAL = 10
SNMP_DEFAULT_TIMEOUT = 20

global_snmp_facts = {}


def resolve_snmp_host(duthost, host):
    if not duthost.is_ipv6_only_mgmt():
        return host

    inventory_host = duthost.host.options['inventory_manager'].get_host(duthost.hostname)
    if host == inventory_host.vars.get('ansible_host') and duthost.mgmt_ipv6:
        logger.info("Using IPv6 management address %s for SNMP polling", duthost.mgmt_ipv6)
        return duthost.mgmt_ipv6

    return host


def format_snmp_cli_target(host):
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host

    if isinstance(address, ipaddress.IPv6Address):
        return "udp6:[{}]".format(host)
    return host


def is_snmp_subagent_running(duthost):
    cmd = "docker exec snmp supervisorctl status snmp-subagent"
    output = duthost.shell(cmd)
    if "RUNNING" in output["stdout"]:
        logger.info("SNMP Sub-Agent is Running")
        return True
    logger.info("SNMP Sub-Agent is Not Running")
    return False


def _get_snmp_facts(localhost, host, version, community, is_dell, include_swap, module_ignore_errors,
                    timeout=SNMP_DEFAULT_TIMEOUT, collect_only=None):
    optional_args = {'collect_only': collect_only} if collect_only else {}
    snmp_facts = localhost.snmp_facts(host=host, version=version, community=community, is_dell=is_dell,
                                      module_ignore_errors=module_ignore_errors, include_swap=include_swap,
                                      timeout=timeout, **optional_args)
    return snmp_facts


def _update_snmp_facts(localhost, host, version, community, is_dell, include_swap, duthost,
                       timeout=SNMP_DEFAULT_TIMEOUT, collect_only=None):
    global global_snmp_facts

    try:
        snmp_subagent_running = is_snmp_subagent_running(duthost)
        global_snmp_facts = _get_snmp_facts(localhost, host, version, community, is_dell, include_swap,
                                            module_ignore_errors=False, timeout=timeout,
                                            collect_only=collect_only)
    except RunAnsibleModuleFail as e:
        logger.info("encountered error when getting snmp facts: {}".format(e))
        global_snmp_facts = {}
        return False

    return snmp_subagent_running and True


def get_snmp_facts(duthost, localhost, host, version, community, is_dell=False, module_ignore_errors=False,
                   wait=False, include_swap=False, timeout=DEF_WAIT_TIMEOUT, interval=DEF_CHECK_INTERVAL,
                   snmp_timeout=SNMP_DEFAULT_TIMEOUT, collect_only=None):
    host = resolve_snmp_host(duthost, host)

    if not wait:
        return _get_snmp_facts(localhost, host, version, community, is_dell, include_swap, module_ignore_errors,
                               timeout=snmp_timeout, collect_only=collect_only)

    global global_snmp_facts

    pytest_assert(wait_until(timeout, interval, 0, _update_snmp_facts, localhost, host, version,
                             community, is_dell, include_swap, duthost, snmp_timeout, collect_only),
                  "Timeout waiting for SNMP facts")
    return global_snmp_facts


def get_snmp_output(ip, duthost, nbr, creds_all_duts, oid='.1.3.6.1.2.1.1.1.0'):
    """
    Get snmp output from duthost using specific ip to query
    snmp query is sent from neighboring ceos/vsonic

     Args:
        ip(str): IP of dut to be used to send SNMP query
        duthost: duthost
        nbr: from where the snmp query should be executed
        creds_all_duts: creds to get snmp_rocommunity of duthost
        oid: to query

    Returns:
        SNMP result
    """
    ipaddr = ipaddress.ip_address(ip)
    iptables_cmd = "iptables"

    if isinstance(ipaddr, ipaddress.IPv6Address):
        iptables_cmd = "ip6tables"

    ip_tbl_rule_add = "sudo {} -I INPUT 1 -p udp --dport 161 -d {} -j ACCEPT".format(
        iptables_cmd, ip)
    duthost.shell(ip_tbl_rule_add)
    # DUT IP is only accessible through VRF from neighboring devices if the neighbor is a multi-VRF peer
    # This enhancement only handles the case where the neighbor is EoS
    vrf_prefix = ""
    if nbr.get("is_multi_vrf_peer", False):
        vrf = nbr.get("multi_vrf_data", {}).get("vrf", "")
        if vrf:
            vrf_prefix = "sudo ip netns exec ns-{}".format(vrf)
    if isinstance(nbr["host"], EosHost):
        eos_snmpget = "bash {} snmpget -v2c -c {} {} {}".format(
            vrf_prefix, creds_all_duts[duthost.hostname]['snmp_rocommunity'], ip, oid)
        out = nbr['host'].eos_command(commands=[eos_snmpget])
    elif isinstance(nbr["host"], CsonicHost):
        # cSONiC (docker-sonic-vs) neighbor: CsonicHost already runs commands
        # inside the neighbor container, so run net-snmp's snmpwalk directly
        # there. The legacy "docker exec snmp ..." wrapper assumes a nested snmp
        # container and fails with rc=127 'docker: command not found' (cEOS
        # avoids this via the EosHost branch above).
        community = creds_all_duts[duthost.hostname]['snmp_rocommunity']
        # The neighbor Loopback is not routable back from the DUT, so bind the
        # query to a DUT-facing interface address via --clientaddr.
        addr_family = "-6" if isinstance(ipaddr, ipaddress.IPv6Address) else "-4"
        source_intf = "PortChannel1"
        csonic_vrf = ""
        if nbr.get("is_multi_vrf_peer", False):
            csonic_vrf = nbr.get("multi_vrf_data", {}).get("vrf", "")
            family_key = "ipv6" if isinstance(ipaddr, ipaddress.IPv6Address) else "ipv4"
            intf_config = nbr.get("multi_vrf_data", {}).get("intf_config", {})
            candidates = [
                name for name, attrs in intf_config.items()
                if isinstance(attrs, dict) and attrs.get(family_key)
                and (name.startswith("Port-Channel") or name.startswith("Ethernet"))
            ]
            if candidates:
                source_intf = candidates[0].replace("Port-Channel", "PortChannel")
        # Keep the stock command unchanged; converged peers use the remapped
        # interface belonging to their own VRF.
        if csonic_vrf:
            src_lookup = (
                "ip {af} -o addr show dev {intf} scope global 2>/dev/null | "
                "awk '{{print $4}}' | head -n1 | cut -d/ -f1"
            ).format(af=addr_family, intf=shlex.quote(source_intf))
        else:
            src_lookup = (
                "ip {af} -o addr show PortChannel1 scope global 2>/dev/null | "
                "awk '{{print $4}}' | head -n1 | cut -d/ -f1"
            ).format(af=addr_family)
        src_out = nbr['host'].command(src_lookup, module_ignore_errors=True)
        client_addr = ""
        src_stdout = src_out.get('stdout', '') if isinstance(src_out, dict) else ""
        if src_stdout and src_stdout.strip():
            client_addr = "--clientaddr={} ".format(shlex.quote(src_stdout.strip()))
        vrf_exec = "ip vrf exec {} ".format(shlex.quote(csonic_vrf)) if csonic_vrf else ""
        command = "{}snmpwalk -v 2c -c {} {}{} {}".format(
            vrf_exec, shlex.quote(community), client_addr,
            shlex.quote(str(ip)), shlex.quote(oid))
        out = nbr['host'].command(command)
    else:
        command = "docker exec snmp snmpwalk -v 2c -c {} {} {}".format(
                  creds_all_duts[duthost.hostname]['snmp_rocommunity'], ip, oid)
        out = nbr['host'].command(command)

    ip_tbl_rule_del = "sudo {} -D INPUT -p udp --dport 161 -d {} -j ACCEPT".format(
        iptables_cmd, ip)
    duthost.shell(ip_tbl_rule_del)

    return out
