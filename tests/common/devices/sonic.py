import ipaddress
import json
import logging
import os
import re
import shlex
import socket
import time
import sys

from collections import defaultdict
from collections.abc import Mapping
from datetime import datetime, timedelta

from ansible import constants as ansible_constants
from ansible.plugins.loader import connection_loader
try:
    from ansible.template import trust_as_template
except ImportError:
    def trust_as_template(data):
        return data

from tests.common.devices.base import AnsibleHostBase
from tests.common.devices.constants import ACL_COUNTERS_UPDATE_INTERVAL_IN_SEC
from tests.common.helpers.dut_utils import is_supervisor_node, is_macsec_capable_node
from tests.common.utilities import get_host_visible_vars, wait_until
from tests.common.cache import cached
from tests.common.helpers.constants import DEFAULT_ASIC_ID, DEFAULT_NAMESPACE
from tests.common.helpers.platform_api.chassis import is_inband_port
from tests.common.errors import RunAnsibleModuleFail
from tests.common import constants
from typing import Dict, Optional, TypedDict


class ShellResult(TypedDict):
    cmd: str
    rc: int
    stdout: str
    stderr: str
    stdout_lines: list
    stderr_lines: list
    failed: bool
    changed: bool


class ConsoleLineStatus(TypedDict):
    """Type definition for console line status."""
    oper_state: str
    state_duration: str


logger = logging.getLogger(__name__)
PROCESS_TO_CONTAINER_MAP = {
    "nbrmgrd": "swss",
    "orchagent": "swss",
    "syncd": "syncd"
}
UNKNOWN_ASIC = "unknown"


def _ospf_interface_options(interface):
    if isinstance(interface, dict):
        name = interface['name'].replace('Port-Channel', 'PortChannel')
        return name, interface.get('network', name), bool(interface.get('mtu_ignore'))
    name = interface.replace('Port-Channel', 'PortChannel')
    return name, name, False


def _ospf_vtysh_failed(result):
    """Recognize command failure without rejecting benign prose in FRR output."""
    if result.get('rc', 0) != 0:
        return True
    output = '{}\n{}'.format(result.get('stdout', ''), result.get('stderr', ''))
    return bool(re.search(
        r'^\s*%\s+(?:Unknown command|Invalid input|Command incomplete|Ambiguous command)\b',
        output,
        flags=re.IGNORECASE | re.MULTILINE,
    ))


def _ospf_configuration_lines(output):
    return [
        line.strip() for line in output.splitlines()
        if re.match(r'^\s*(?:router ospf(?:\s|$)|ip ospf(?:\s|$))', line)
    ]


def _ospf_daemon_states(output, daemons):
    states = {}
    for line in output.splitlines():
        name, separator, state = line.strip().partition('=')
        if separator and name in daemons and state in ('running', 'stopped'):
            states[name] = state == 'running'
    return states


COUNTER_TYPE_CLI_MAP = {
    'QUEUE_STAT': 'queue',
    'PORT_STAT': 'port',
    'SWITCH_STAT': 'switch',
    'PORT_BUFFER_DROP': 'port-buffer-drop',
    'RIF_STAT': 'rif',
    'QUEUE_WATERMARK_STAT': 'watermark',
    'PG_WATERMARK_STAT': 'watermark',
    'BUFFER_POOL_WATERMARK_STAT': 'watermark',
    'ACL': 'acl',
    'TUNNEL_STAT': 'tunnel',
    'FLOW_CNT_TRAP_STAT': 'flowcnt-trap',
    'FLOW_CNT_ROUTE_STAT': 'flowcnt-route'
}


class SonicHost(AnsibleHostBase):
    """
    A remote host running SONiC.

    This type of host contains information about the SONiC device (device info, services, etc.),
    and also provides the ability to run Ansible modules on the SONiC device.
    """
    DEFAULT_ASIC_SERVICES = ["bgp", "database", "lldp", "swss", "syncd", "teamd"]

    """
    setting either one of shell_user/shell_pw or ssh_user/ssh_passwd pair should yield the same result.
    """
    def __init__(self, ansible_adhoc, hostname,
                 shell_user=None, shell_passwd=None,
                 ssh_user=None, ssh_passwd=None):
        AnsibleHostBase.__init__(self, ansible_adhoc, hostname)

        self.DEFAULT_ASIC_SERVICES = ["bgp", "database", "lldp", "swss", "syncd", "teamd"]

        if shell_user and shell_passwd:
            im = self.host.options['inventory_manager']
            vm = self.host.options['variable_manager']
            sonic_conn = vm.get_vars(
                host=im.get_hosts(pattern='sonic')[0]
            )['ansible_connection']
            hostvars = vm.get_vars(host=im.get_host(hostname=self.hostname))
            # parse connection options and reset those options with
            # passed credentials
            connection_loader.get(sonic_conn, class_only=True)
            user_def = ansible_constants.config.get_configuration_definition(
                "remote_user", "connection", sonic_conn
            )
            pass_def = ansible_constants.config.get_configuration_definition(
                "password", "connection", sonic_conn
            )
            for user_var in (_['name'] for _ in user_def['vars']):
                if user_var in hostvars:
                    vm.extra_vars.update({user_var: shell_user})
            for pass_var in (_['name'] for _ in pass_def['vars']):
                if pass_var in hostvars:
                    vm.extra_vars.update({pass_var: shell_passwd})

        if ssh_user and ssh_passwd:
            evars = {
                'ansible_ssh_user': trust_as_template(ssh_user),
                'ansible_ssh_pass': trust_as_template(ssh_passwd),
            }
            self.host.options['variable_manager'].extra_vars.update(evars)

        _gathered_facts = self._gather_facts()

        self._facts = _gathered_facts.get('basic_facts', {})
        self._facts['features'] = _gathered_facts.get('features', {})

        self.is_multi_asic = True if self.facts["num_asic"] > 1 else False

        self._os_version = _gathered_facts.get('versions', {}).get('build_version', '')
        _sonic_release = _gathered_facts.get('versions', {}).get('release', '')
        if not _sonic_release:
            _sonic_release = self._os_version.split('.')[0][0:6]
        self._sonic_release = _sonic_release
        self._kernel_version = _gathered_facts.get('versions', {}).get('kernel_version', '').split('-')[0]

        router_type = self._facts.get('router_type', '')
        router_subtype = self._facts.get('router_subtype', '')

        if router_type == 'NetworkBmc':
            logger.info("Removing bgp, swss, syncd and teamd from default services for NetworkBmc")
            self.DEFAULT_ASIC_SERVICES.remove("bgp")
            self.DEFAULT_ASIC_SERVICES.remove("swss")
            self.DEFAULT_ASIC_SERVICES.remove("syncd")
            self.DEFAULT_ASIC_SERVICES.remove("teamd")

        if (router_type == 'UpperSpineRouter') or (router_subtype in ['UpstreamLC', 'DownstreamLC']):
            self.DEFAULT_ASIC_SERVICES.append("macsec")
        # Append gbsyncd only for non-VS to avoid pretest check for gbsyncd
        # e.g. in test_feature_status, test_disable_rsyslog_rate_limit
        gbsyncd_enabled = self._facts.get('features', {}).get('gbsyncd', {}).get('state', 'disabled') == 'enabled'
        if gbsyncd_enabled and self.facts["asic_type"] != "vs":
            self.DEFAULT_ASIC_SERVICES.append("gbsyncd")

    def __str__(self):
        return '<SonicHost {}>'.format(self.hostname)

    def __repr__(self):
        return self.__str__()

    @property
    def facts(self):
        """
        Platform information for this SONiC device.

        Returns:
            dict: A dictionary containing the device platform information.

            Refer to docstring of ansible/library/sonic_basic_facts.py.
            The self._facts has the value of res['ansible_facts']['basic_facts']
        """

        return self._facts

    @property
    def os_version(self):
        """
        The OS version running on this SONiC device.

        Returns:
            str: The SONiC OS version (e.g. "20181130.31")
        """

        return self._os_version

    @property
    def sonic_release(self):
        """
        The SONiC release running on this SONiC device.

        Returns:
            str: The SONiC release (e.g. "202012")
        """

        return self._sonic_release

    @property
    def kernel_version(self):
        """
        The kernel version running on this SONiC device.

        Returns:
            str: The SONiC kernel version (e.g. "4.9.0")
        """
        return self._kernel_version

    @property
    def critical_services(self):
        """
        The critical services running on this SONiC device.

        Note:
            This list is used for tracking purposes ONLY. This list does not
            show which critical services are currently running. See the
            critical_services_status method for that info.

        Returns:
            list[str]: A list of the critical services (e.g. ["swss", "syncd"])
        """

        return self._critical_services

    @critical_services.setter
    def critical_services(self, var):
        """
        Updates the list of critical services running on this device.

        Note:
            This list is used for tracking purposes ONLY. Updating the list does
            not actually modify any services running on the device.
        """
        self._critical_services = var

        logging.debug(self._critical_services)

    def reset_critical_services_tracking_list(self, service_list):
        """
        Resets the list of critical services.
        """

        self.critical_services = service_list

    @cached(name='basic_facts')
    def _gather_facts(self):
        """
        Gather facts about the platform for this SONiC device.

        Refer to docstring of ansible/library/sonic_basic_facts.py for example output of the sonic_basic_facts module.
        """
        facts = self.sonic_basic_facts().get('ansible_facts', {})
        asics_present = self.get_asics_present_from_inventory()
        facts['basic_facts']['asics_present'] = asics_present \
            if len(asics_present) != 0 \
            else list(range(facts['basic_facts']['num_asic']))

        logging.debug("Gathered SonicHost facts: %s" % json.dumps(facts))
        return facts

    def get_service_props(self, service, props=["ActiveState", "SubState"]):
        """
        @summary: Use 'systemctl show' command to get detailed properties of a service. By default, only get
            ActiveState and SubState of the service.
        @param service: Service name.
        @param props: Properties of the service to be shown.
        @return: Returns a dictionary containing properties of the specified service, for example:
            {
                "ActivateState": "active",
                "SubState": "running"
            }
        """
        props = " ".join(["-p %s" % prop for prop in props])
        output = self.command("systemctl %s show %s" % (props, service))
        result = {}
        for line in output["stdout_lines"]:
            fields = line.split("=")
            if len(fields) >= 2:
                result[fields[0]] = fields[1]
        return result

    def get_asics_present_from_inventory(self):
        im = self.host.options['inventory_manager']
        inv_files = im._sources
        dut_vars = get_host_visible_vars(inv_files, self.hostname)
        if dut_vars and 'asics_present' in dut_vars:
            return dut_vars['asics_present']
        return []

    def is_supervisor_node(self):
        """Check if the current node is a supervisor node in case of multi-DUT.

        Returns:
            Currently, we are using 'type' in the inventory to make the decision. If 'type' for the node is defined in
            the inventory, and it is 'supervisor', then return True, else return False. In future, we can change this
            logic if possible to derive it from the DUT.
        """
        im = self.host.options['inventory_manager']
        inv_files = im._sources
        return is_supervisor_node(inv_files, self.hostname)

    def is_bmc(self):
        """Check if the current SONiC host is a BMC.

        Returns:
            bool: True if this host is a BMC device, False otherwise.
        """
        return self._facts.get('router_type', '') == 'NetworkBmc'

    def is_frontend_node(self):
        """Check if the current node is a frontend node in case of multi-DUT.

        Returns:
            True if it is not any other type of node. Currently, the only other type of node supported is 'supervisor'
            node. If we add more types of nodes, then we need to exclude them from this method as well.
        """
        return not self.is_supervisor_node() and not self.is_bmc()

    def is_console_switch(self):
        """
        Check if this device has console functionality enabled.

        Returns:
            bool: True if console is enabled, False otherwise
        """
        try:
            result = self.shell(
                'sonic-db-cli -s CONFIG_DB hget "CONSOLE_SWITCH|console_mgmt" enabled',
                module_ignore_errors=True
            )
            if result["rc"] == 0:
                output = result["stdout"].strip().lower()
                return output == 'yes'
            return False
        except Exception:
            return False

    def is_macsec_capable_node(self):
        im = self.host.options['inventory_manager']
        inv_files = im._sources
        return is_macsec_capable_node(inv_files, self.hostname)

    def is_service_fully_started(self, service):
        """
        @summary: Check whether a SONiC specific service is fully started.

        This function assumes that the final step of all services checked by this function is to spawn a Docker
        container with the same name as the service. We determine that the service has fully started if the
        Docker container is running.

        @param service: Name of the SONiC service
        """
        try:
            output = self.command(r"docker inspect -f \{\{.State.Running\}\} %s" % service)
            if output["stdout"].strip() == "true":
                return True
            else:
                return False
        except Exception:
            return False

    def get_running_containers(self):
        """
        Get the running containers names
        :param duthost:  DUT host object
        :return: Running container name list
        """
        return self.shell(r'docker ps --format \{\{.Names\}\}')['stdout_lines']

    def get_all_containers(self):
        """
        Get all containers names
        :param duthost:  DUT host object
        :return: Running container name list
        """
        return self.shell(r'docker ps -a --format \{\{.Names\}\}')['stdout_lines']

    def is_container_running(self, service):
        """
        Checks where a container exits.

        @param service: Container name

        Returns:
            True or False
        """
        status = self.command(
            "docker ps -f name={}".format(service), module_ignore_errors=True
        )

        if len(status["stdout_lines"]) > 1:
            logging.info("container {} status: {}".format(
                service, status["stdout"])
            )
        else:
            logging.info("container {} is not running".format(service))

        return len(status["stdout_lines"]) > 1

    def is_host_service_running(self, service):
        """
        Check if the specified service is running or not
        @param service: Service name
        @return: True if specified service is running, else False
        """
        try:
            service_status = self.shell("sudo systemctl status {} | grep 'Active'".format(service))
        except RunAnsibleModuleFail as e:
            # If the services does not exist, systemd will output
            # "Unit <service> could not be found." with a nonzero return code
            # We want to catch the error here.
            if 'could not be found' in e.results['stderr']:
                return False
            raise
        return "active (running)" in service_status['stdout']

    def critical_services_status(self):
        # Initialize service status
        services = {}
        for service in self.critical_services:
            services[service] = False

        # Check and update service status
        try:
            results = self.command(r"docker ps --filter status=running --format \{\{.Names\}\}")['stdout_lines']
            for service in self.critical_services:
                if service in results:
                    services[service] = True
        except Exception as e:
            logging.info("Critical service status: {}".format(json.dumps(services)))
            logging.info("Get critical service status failed with error {}".format(repr(e)))

        return services

    def critical_services_fully_started(self):
        """
        @summary: Check whether all the SONiC critical services have started
        """
        result = self.critical_services_status()
        logging.debug("Status of critical services: %s" % str(result))
        return all(result.values())

    def get_monit_services_status(self):
        """
        @summary: Get metadata (service name, service status and service type) of services
                  which were monitored by Monit.
        @return: A dictionary in which key is the service name and values are service status
                 and service type.
        """
        monit_services_status = {}
        services_status_result = self.shell("sudo monit status", module_ignore_errors=True, verbose=True)

        exit_code = services_status_result["rc"]
        if exit_code != 0:
            return monit_services_status

        for index, service_info in enumerate(services_status_result["stdout_lines"]):
            if service_info.strip().startswith("status"):
                service_type_name = services_status_result["stdout_lines"][index - 1]
                service_type = service_type_name.split("'")[0].strip()
                service_name = service_type_name.split("'")[1].strip()
                service_status = service_info.split("status", 1)[1].strip()

                monit_services_status[service_name] = {}
                monit_services_status[service_name]["service_status"] = service_status
                monit_services_status[service_name]["service_type"] = service_type

        return monit_services_status

    def _retry_if_oci_exec_race(self, cmd, result, attempts=3, delay=2):
        """
        Re-run `cmd` if `result` is a transient `docker exec` runc-setns race
        (rc=127 with "OCI runtime exec failed: ... setns process | fork/exec
        /proc/self/fd"). The OCI message can land on either stdout or stderr
        depending on the docker / runc version, so we inspect both with a
        DOTALL match so multi-line variants are still caught. The container
        is actually running while this race fires, so a small bounded retry
        keeps the framework from declaring the service unhealthy on what is
        purely an exec infrastructure flake. Pass-through otherwise.
        """
        pattern = r"OCI runtime exec failed:.*(starting setns process|fork/exec /proc/self/fd)"

        def _is_oci(res):
            if not (isinstance(res, Mapping) and res.get("rc") == 127):
                return False
            output = (res.get("stdout") or "") + "\n" + (res.get("stderr") or "")
            return bool(re.search(pattern, output, flags=re.DOTALL))

        if not _is_oci(result):
            return result

        retry = result
        for attempt in range(1, attempts + 1):
            time.sleep(delay)
            logging.info(
                "Executing OCI race retry attempt %d/%d for cmd: %s",
                attempt,
                attempts,
                cmd,
            )
            retry = self.shell(cmd, module_ignore_errors=True)
            if not _is_oci(retry):
                logging.info(
                    "Recovered from transient docker exec OCI race on attempt %d for cmd: %s",
                    attempt, cmd,
                )
                return retry
        # Return the final retried result
        return retry

    def get_critical_group_and_process_lists(self, container_name):
        """
        @summary: Get critical group and process lists by parsing the
                  critical_processes file in the specified container
        @return: Two lists which include the critical groups and critical processes respectively
        """
        critical_group_list = []
        critical_process_list = []
        succeeded = True

        cmd = "docker exec {} bash -c '[ -f /etc/supervisor/critical_processes ] \
                && cat /etc/supervisor/critical_processes'".format(container_name)
        file_content = self.shell(cmd, module_ignore_errors=True)
        file_content = self._retry_if_oci_exec_race(cmd, file_content)
        for line in file_content["stdout_lines"]:
            line_info = line.strip().split(':')
            if len(line_info) != 2:
                if '201811' in self._os_version and len(line_info) == 1:
                    identifier_value = line_info[0].strip()
                    critical_process_list.append(identifier_value)
                    continue

                succeeded = False
                break

            identifier_key = line_info[0].strip()
            identifier_value = line_info[1].strip()
            if identifier_key == "group" and identifier_value:
                critical_group_list.append(identifier_value)
            elif identifier_key == "program" and identifier_value:
                critical_process_list.append(identifier_value)
            else:
                succeeded = False
                break

        # For PMon container, since different daemons are enabled in different platforms, we need find common processes
        # which are not only in the critical_processes file and also are configured to run on that platform.
        if succeeded and container_name == "pmon":
            expected_critical_group_list = []
            expected_critical_process_list = []
            process_list = self.shell("docker exec {} supervisorctl status"
                                      .format(container_name), module_ignore_errors=True)
            for process_info in process_list["stdout_lines"]:
                process_name = process_info.split()[0].strip()
                process_status = process_info.split()[1].strip()
                if ":" in process_name:
                    group_name = process_name.split(":")[0]
                    process_name = process_name.split(":")[1]
                    if process_status == "RUNNING" and group_name in critical_group_list:
                        expected_critical_group_list.append(process_name)
                else:
                    if process_status == "RUNNING" and process_name in critical_process_list:
                        expected_critical_process_list.append(process_name)

            critical_group_list = expected_critical_group_list
            critical_process_list = expected_critical_process_list

        return critical_group_list, critical_process_list, succeeded

    def critical_group_process(self):
        # Get critical group and process definitions by running cmds in batch to save overhead
        cmds = []
        for service in self.critical_services:
            cmd = 'docker exec {} bash -c "[ -f /etc/supervisor/critical_processes ]' \
                  ' && cat /etc/supervisor/critical_processes"'.format(service)

            cmds.append(cmd)
        response = self.shell_cmds(cmds=cmds, continue_on_fail=True, module_ignore_errors=True, timeout=30)
        if response.get('unreachable') or not isinstance(response.get('results'), list):
            raise RuntimeError("Unable to read critical process definitions on {}: {}".format(
                self.hostname, response.get('msg') or 'shell_cmds returned no valid results list'))
        results = response['results']

        # Re-run any commands hit by the transient `docker exec` runc-setns race.
        # The target container is still running; only the new exec failed.
        results = [self._retry_if_oci_exec_race(res['cmd'], res) for res in results]

        # Extract service name of each command result, transform results list to a dict keyed by service name
        service_results = {}
        for res in results:
            service = res['cmd'].split()[2]
            service_results[service] = res

        # Parse critical group and service definition of all services
        group_process_results = {}
        for service in self.critical_services:
            if service not in service_results or service_results[service]['rc'] != 0:
                continue

            service_group_process = {'groups': [], 'processes': []}

            file_content = service_results[service]['stdout_lines']
            for line in file_content:
                line_info = line.strip().split(':')
                if len(line_info) != 2:
                    if '201811' in self._os_version and len(line_info) == 1:
                        process_name = line_info[0].strip()
                        service_group_process['processes'].append(process_name)
                else:
                    group_or_process = line_info[0].strip()
                    group_process_name = line_info[1].strip()
                    if group_or_process == 'group' and group_process_name:
                        service_group_process['groups'].append(group_process_name)
                    elif group_or_process == 'program' and group_process_name:
                        service_group_process['processes'].append(group_process_name)
            group_process_results[service] = service_group_process

        return group_process_results

    def critical_processes_running(self, service):
        """
        @summary: Check whether critical processes are running for a service

        @param service: Name of the SONiC service
        """
        return self.critical_process_status(service)['status']

    def critical_process_status(self, service):
        """
        @summary: Check whether critical process status of a service.

        @param service: Name of the SONiC service
        """
        result = {
            'status': True,
            'exited_critical_process': [],
            'running_critical_process': []
        }

        # return false if the service is not started
        service_status = self.is_service_fully_started(service)
        if service_status is False:
            result['status'] = False
            return result

        # get critical group and process lists for the service
        critical_group_list, critical_process_list, succeeded = self.get_critical_group_and_process_lists(service)
        if succeeded is False:
            result['status'] = False
            return result

        # get process status for the service
        output = self.command("docker exec {} supervisorctl status".format(service), module_ignore_errors=True)
        logging.info("====== supervisor process status for service {} ======".format(service))

        return self.parse_service_status_and_critical_process(
            service_result=output,
            critical_group_list=critical_group_list,
            critical_process_list=critical_process_list
        )

    def all_critical_process_status(self):
        """
        @summary: Check whether all critical processes status for all critical services
        """
        # Get critical process definition of all services
        group_process_results = self.critical_group_process()

        # Get process status of all services. Run cmds in batch to save overhead
        cmds = []
        for service in self.critical_services:
            cmd = 'docker exec {} supervisorctl status'.format(service)
            cmds.append(cmd)
        results = self.shell_cmds(cmds=cmds, continue_on_fail=True, module_ignore_errors=True, timeout=60)['results']

        # Re-run any commands hit by the transient `docker exec` runc-setns race
        # before we let the result feed parse_service_status_and_critical_process,
        # which would otherwise see one garbage "OCI runtime exec failed..." line
        # and flip the service to status=False even though the container is up.
        results = [self._retry_if_oci_exec_race(res['cmd'], res) for res in results]

        # Extract service name of each command result, transform results list to a dict keyed by service name
        service_results = {}
        for res in results:
            service = res['cmd'].split()[2]
            service_results[service] = res

        # Parse critical process status of all services
        all_critical_process = {}
        for service in self.critical_services:
            service_critical_process = {
                'status': True,
                'exited_critical_process': [],
                'running_critical_process': []
            }
            if service not in group_process_results:
                # Container may have started between the critical_processes
                # file read and the supervisorctl status batch. Retry reading
                # the critical_processes file for this specific service.
                if (service in service_results
                        and service_results[service].get('stdout_lines')):
                    logging.info(
                        "Service '%s' was not available during initial "
                        "critical_processes batch read, retrying.", service
                    )
                    critical_group_list, critical_process_list, succeeded = \
                        self.get_critical_group_and_process_lists(service)
                    if succeeded:
                        group_process_results[service] = {
                            'groups': critical_group_list,
                            'processes': critical_process_list
                        }
                    else:
                        service_critical_process['status'] = False
                        all_critical_process[service] = service_critical_process
                        continue
                else:
                    service_critical_process['status'] = False
                    all_critical_process[service] = service_critical_process
                    continue

            if service not in service_results:
                service_critical_process['status'] = False
                all_critical_process[service] = service_critical_process
                continue

            all_critical_process[service] = self.parse_service_status_and_critical_process(
                service_result=service_results[service],
                critical_group_list=group_process_results[service]['groups'],
                critical_process_list=group_process_results[service]['processes']
            )

        return all_critical_process

    def parse_service_status_and_critical_process(self, service_result, critical_group_list,
                                                  critical_process_list):
        """
        Parse the result of command "docker exec <container_name> supervisorctl status"
        and get service container status and critical processes
        """
        service_critical_process = {
            'status': True,
            'exited_critical_process': [],
            'running_critical_process': []
        }
        # If container is not running, stdout_lines is empty
        # In this situation, service container status should be false
        if not service_result['stdout_lines']:
            service_critical_process['status'] = False
        for line in service_result['stdout_lines']:
            pname, status, _ = re.split('\\s+', line, 2)
            # Extract group name from supervisor "group:process" format
            group_name = pname.split(':')[0] if ':' in pname else None
            # 1. Check status is valid
            # Sometimes, stdout_lines may be error messages but not emtpy
            # In this situation, service container status should be false
            # We can check status is valid or not
            # You can just add valid status str in this tuple if meet later
            if status not in ('RUNNING', 'EXITED', 'STOPPED', 'FATAL', 'BACKOFF', 'STARTING'):
                service_critical_process['status'] = False
            # 2. Check status is not running
            elif status != 'RUNNING':
                # 3. Check process is critical (match by exact name or supervisor group prefix)
                if pname in critical_process_list or (group_name and group_name in critical_group_list):
                    service_critical_process['exited_critical_process'].append(pname)
                    service_critical_process['status'] = False
            else:
                if pname in critical_process_list or (group_name and group_name in critical_group_list):
                    service_critical_process['running_critical_process'].append(pname)

        return service_critical_process

    def control_process(self, process, pause=True, namespace='', signal=''):
        """
        Send a signal to a process on the DUT
        """
        process_control_cmd = "docker exec -i {}{} bash -c 'kill -s {} `pgrep {}`'"
        if signal:
            proc_signal = signal
        elif pause:
            proc_signal = "SIGSTOP"
        elif not pause:
            proc_signal = "SIGCONT"
        else:
            logger.error("Must specify either `pause` or a specific signal")
            return

        container = PROCESS_TO_CONTAINER_MAP.get(process, None)
        if not container:
            logger.error("Unknown process {}".format(process))
            return
        cmd = process_control_cmd.format(container, namespace, proc_signal, process)
        self.shell(cmd)

    def get_crm_resources_for_masic(self, namespace=DEFAULT_NAMESPACE):
        """
        @summary: Run the "crm show resources all" command on multi-asic dut and parse its output
        """
        # Construct mapping of {'ASIC0' : {"main_resources": {}, "acl_resources": [], "table_resources": []}, ...}
        # Here we leave value as empty and overwrite it at the end of each ASIC table
        multi_result = dict()
        for n in range(self.num_asics()):
            ns = "asic" + str(n)
            multi_result[ns] = {"main_resources": {}, "acl_resources": [], "table_resources": []}

        output = self.command("crm show resources all")["stdout_lines"]
        current_table = 0   # Totally 3 tables in the command output
        asic = None
        for line in output:
            if len(line.strip()) == 0 or "---" in line:
                continue
            if "ASIC" in line:
                asic = line.lower()
            # Switch table type when 'ASIC0' comes again
            if "ASIC0" in line:
                current_table += 1
                continue
            if current_table == 1:      # content of first table, main resources
                fields = line.split()
                if len(fields) == 3:
                    multi_result[asic]["main_resources"][fields[0]] = \
                        {"used": int(fields[1]), "available": int(fields[2])}
            if current_table == 2:      # content of the second table, acl resources
                fields = line.split()
                if len(fields) == 5:
                    multi_result[asic]["acl_resources"].append({"stage": fields[0],
                                                                "bind_point": fields[1],
                                                                "resource_name": fields[2],
                                                                "used_count": int(fields[3]),
                                                                "available_count": int(fields[4])})
            if current_table == 3:      # content of the third table, table resources
                fields = line.split()
                if len(fields) == 4:
                    multi_result[asic]["table_resources"].append({"table_id": fields[0],
                                                                  "resource_name": fields[1],
                                                                  "used_count": int(fields[2]),
                                                                  "available_count": int(fields[3])})
        return multi_result[namespace]

    def get_crm_resources(self, namespace=DEFAULT_NAMESPACE):
        """
        @summary: Run the "crm show resources all" command and parse its output
        """
        if self.is_multi_asic:
            return self.get_crm_resources_for_masic(namespace)
        result = {"main_resources": {}, "acl_resources": [], "table_resources": []}
        output = self.command("crm show resources all")["stdout_lines"]
        current_table = 0   # Totally 3 tables in the command output
        for line in output:
            if len(line.strip()) == 0:
                continue
            if "---" in line:
                current_table += 1
                continue
            if current_table == 1:      # content of first table, main resources
                fields = line.split()
                if len(fields) == 3:
                    result["main_resources"][fields[0]] = {"used": int(fields[1]), "available": int(fields[2])}
            if current_table == 2:      # content of the second table, acl resources
                fields = line.split()
                if len(fields) == 5:
                    result["acl_resources"].append({"stage": fields[0],
                                                    "bind_point": fields[1],
                                                    "resource_name": fields[2],
                                                    "used_count": int(fields[3]),
                                                    "available_count": int(fields[4])})
            if current_table == 3:      # content of the third table, table resources
                fields = line.split()
                if len(fields) == 4:
                    result["table_resources"].append({"table_id": fields[0],
                                                      "resource_name": fields[1],
                                                      "used_count": int(fields[2]),
                                                      "available_count": int(fields[3])})

        return result

    def get_pmon_daemon_db_value(self, daemon_db_table_key, field):
        """
        @summary: get db value in state db to check the daemon expected status
        """
        ret_val = None
        get_db_value_cmd = 'sonic-db-cli -s STATE_DB hget "{}" {}'.format(daemon_db_table_key, field)

        cmd_output = self.shell(get_db_value_cmd, module_ignore_errors=True)
        if cmd_output['rc'] == 0:
            ret_val = cmd_output['stdout']

        return ret_val

    def start_pmon_daemon(self, daemon_name):
        """
        @summary: start daemon in pmon docker using supervisorctl start command.
        """
        pmon_daemon_start_cmd = "docker exec pmon supervisorctl start {}".format(daemon_name)

        self.shell(pmon_daemon_start_cmd, module_ignore_errors=True)

    def stop_pmon_daemon_service(self, daemon_name):
        """
        @summary: stop daemon in pmon docker using supervisorctl stop command.
        """
        pmon_daemon_stop_cmd = "docker exec pmon supervisorctl stop {}".format(daemon_name)

        self.shell(pmon_daemon_stop_cmd, module_ignore_errors=True)

    def get_pmon_daemon_status(self, daemon_name):
        """
        @summary: get daemon status in pmon docker using supervisorctl status command.

        @return: daemon_status - "RUNNING"/"STOPPED"/"EXITED"
                 daemon_pid - integer number
        """
        daemon_status = None
        daemon_pid = -1

        daemon_info = self.shell("docker exec pmon supervisorctl status {}"
                                 .format(daemon_name), module_ignore_errors=True)["stdout"]
        if daemon_info.find(daemon_name) != -1:
            daemon_status = daemon_info.split()[1].strip()
            if daemon_status == "RUNNING":
                daemon_pid = int(daemon_info.split()[3].strip(','))

        logging.info("Daemon '{}' in the '{}' state with pid {}".format(daemon_name, daemon_status, daemon_pid))

        return daemon_status, daemon_pid

    def kill_pmon_daemon_pid_w_sig(self, pid, sig_name):
        """
        @summary: stop daemon in pmon docker using kill with a sig.

        @return: True if it is stopped or False if not
        """
        if pid != -1:
            daemon_kill_sig_cmd = "docker exec pmon bash -c 'kill {} {}'".format(sig_name, pid)
            self.shell(daemon_kill_sig_cmd, module_ignore_errors=True)

    def stop_pmon_daemon(self, daemon_name, sig_name=None, pid=-1):
        """
        @summary: stop daemon in pmon docker.

        @return: True if it is stopped or False if not
        """
        if sig_name is None:
            self.stop_pmon_daemon_service(daemon_name)
        else:
            self.kill_pmon_daemon_pid_w_sig(pid, sig_name)

    def get_pmon_daemon_states(self):
        """
        @summary: get state list of daemons from pmon docker.
                  Referencing (/usr/share/sonic/device/{platform}/pmon_daemon_control.json)
                  if some daemon is disabled in the config file, then remove it from the daemon list.

        @return: dictionary of { service_name1 : state1, ... ... }
        """
        # some services are meant to have a short life span or not part of the daemons
        exemptions = ['lm-sensors', 'start.sh', 'rsyslogd', 'start', 'dependent-startup', 'chassis_db_init', 'delay']

        daemons = self.shell('docker exec pmon supervisorctl status', module_ignore_errors=True)['stdout_lines']

        daemon_list = [line.strip().split()[0] for line in daemons if len(line.strip()) > 0]

        daemon_ctl_key_prefix = 'skip_'
        daemon_config_file_path = os.path.join('/usr/share/sonic/device',
                                               self.facts["platform"], 'pmon_daemon_control.json')

        try:
            output = self.shell('cat %s' % daemon_config_file_path)
            json_data = json.loads(output["stdout"])
            logging.debug("Original file content is %s" % str(json_data))
            for key in daemon_list:
                if (daemon_ctl_key_prefix + key) not in json_data:
                    logging.debug("Daemon %s is enabled" % key)
                elif not json_data[daemon_ctl_key_prefix + key]:
                    logging.debug("Daemon %s is enabled" % key)
                else:
                    logging.debug("Daemon %s is disabled" % key)
                    exemptions.append(key)

            if self.sonic_release in ['201911']:
                exemptions.append('platform_api_server')
        except Exception:
            # if pmon_daemon_control.json not exist, then it's using default setting,
            # all the pmon daemons expected to be running after boot up.
            pass

        # Collect state of services that are not on the exemption list.
        daemon_states = {}
        for line in daemons:
            words = line.strip().split()
            if len(words) >= 2 and words[0] not in exemptions:
                daemon_states[words[0]] = words[1]

        logging.info("Pmon daemon state list for this platform is %s" % str(daemon_states))
        return daemon_states

    def num_asics(self):
        """
        return the number of NPUs on the DUT
        """
        return self.facts["num_asic"]

    def get_syncd_docker_names(self):
        """
        @summary: get the list of syncd dockers names for the number of NPUs present on the DUT
        for a single NPU dut the list will have only "syncd" in it
        """
        syncd_docker_names = []
        if self.facts["num_asic"] == 1:
            syncd_docker_names.append("syncd")
        else:
            num_asics = int(self.facts["num_asic"])
            for asic in range(0, num_asics):
                syncd_docker_names.append("syncd{}".format(asic))
        return syncd_docker_names

    def get_swss_docker_names(self):
        swss_docker_names = []
        if self.facts["num_asic"] == 1:
            swss_docker_names.append("swss")
        else:
            num_asics = self.facts["num_asic"]
            for asic in range(0, num_asics):
                swss_docker_names.append("swss{}".format(asic))
        return swss_docker_names

    def get_namespace_ids(self, container_name):
        """
        Gets ids of namespace where the container should reside in.

        Returns:
            A list contains ids of namespace such as [DEFAULT_ASIC_ID, "0", "1", ...]}
        """
        has_global_scope = ""
        has_per_asic_scope = ""
        namespace_ids = []

        num_asics = int(self.facts["num_asic"])
        command_config_entry = "sonic-db-cli -s CONFIG_DB hgetall \"FEATURE|{}\"".format(container_name)
        command_output = self.shell(command_config_entry)
        exit_code = command_output["rc"]
        if exit_code != 0:
            return namespace_ids, False

        config_info = command_output["stdout_lines"]
        for index, item in enumerate(config_info):
            if item == "has_global_scope":
                has_global_scope = config_info[index + 1]
            elif item == "has_per_asic_scope":
                has_per_asic_scope = config_info[index + 1]

        if num_asics > 1:
            if has_global_scope == "True":
                namespace_ids.append(DEFAULT_ASIC_ID)
            if has_per_asic_scope == "True":
                for asic_id in range(0, num_asics):
                    namespace_ids.append(str(asic_id))
        else:
            namespace_ids.append(DEFAULT_ASIC_ID)

        return namespace_ids, True

    def get_up_time(self, utc_timezone=False):

        if utc_timezone:
            current_time = self.get_now_time(utc_timezone=True)
            uptime_seconds = self.get_uptime()
            uptime_since = current_time - uptime_seconds
        else:
            up_time_text = self.command("uptime -s")["stdout"]
            uptime_since = datetime.strptime(up_time_text, "%Y-%m-%d %H:%M:%S")

        return uptime_since

    def get_now_time(self, utc_timezone=False):

        command = 'date +"%Y-%m-%d %H:%M:%S"'
        if utc_timezone:
            command += ' -u'
        now_time_text = self.command(command)["stdout"]

        return datetime.strptime(now_time_text, "%Y-%m-%d %H:%M:%S")

    def get_uptime(self):
        uptime_text = self.command("awk '{print $1}' /proc/uptime")["stdout"]
        return timedelta(seconds=float(uptime_text))

    def get_networking_uptime(self):
        # Use monotonic time instead of wall-clock timestamps to avoid timezone parsing and clock corrections.
        service_props = self.get_service_props("networking", props=["ExecMainStartTimestampMonotonic"])
        try:
            start_time_us = int(service_props["ExecMainStartTimestampMonotonic"])
            if start_time_us <= 0:
                raise ValueError("Networking service has no monotonic start timestamp")
            monotonic_now = float(self.command(
                'python3 -c "import time; print(time.clock_gettime(time.CLOCK_MONOTONIC))"')["stdout"])
            return max(timedelta(seconds=monotonic_now) - timedelta(microseconds=start_time_us), timedelta(0))
        except Exception as e:
            logging.error("Exception raised while getting networking restart time: %s" % repr(e))
            # Preserve the None-on-error contract documented in
            # docs/api_wiki/sonichost_methods/get_networking_uptime.md.
            return None

    def get_image_info(self):
        """
        @summary: get list of images installed on the dut.
                  return a dictionary of "current, next, installed_list"
        """
        lines = self.command("sonic_installer list")["stdout_lines"]
        ret = {}
        images = []
        for line in lines:
            words = line.strip().split()
            if len(words) == 2:
                if words[0] == 'Current:':
                    ret['current'] = words[1]
                elif words[0] == 'Next:':
                    ret['next'] = words[1]
            elif len(words) == 1 and words[0].startswith('SONiC-OS'):
                images.append(words[0])

        ret['installed_list'] = images
        return ret

    def get_inactive_image(self) -> Optional[str]:
        """Return an installed image other than the running image."""
        image_info = self.get_image_info()
        current_image = image_info.get("current")
        return next(
            (
                image
                for image in image_info["installed_list"]
                if image != current_image
            ),
            None,
        )

    def set_image_selection(self, image):
        """Set an image as both the default and next boot selection."""
        quoted_image = shlex.quote(image)
        self.command(
            "sudo sonic-installer set-default {}".format(quoted_image)
        )
        self.command(
            "sudo sonic-installer set-next-boot {}".format(quoted_image)
        )

    def shutdown(self, ifname):
        """
            Shutdown interface specified by ifname

            Args:
                ifname: the interface to shutdown
        """
        logging.info("Shutting down {}".format(ifname))
        return self.command("sudo config interface shutdown {}".format(ifname))

    def shutdown_multiple(self, ifnames):
        """
            Shutdown multiple interfaces

            Args:
                ifnames (list): the interface names to shutdown
        """
        image_info = self.get_image_info()
        # 201811 & 201911 images do not support multiple interface shutdown
        # Change the batch shutdown call to individual call here
        current_image = image_info.get("current")
        if "201811" in current_image or "201911" in current_image:
            for ifname in ifnames:
                self.shutdown(ifname)
            return
        else:
            intf_str = ','.join(ifnames)
            return self.shutdown(intf_str)

    def no_shutdown(self, ifname):
        """
            Bring up interface specified by ifname

            Args:
                ifname: the interface to bring up
        """
        logging.info("Starting up {}".format(ifname))
        return self.command("sudo config interface startup {}".format(ifname))

    def no_shutdown_multiple(self, ifnames):
        """
            Bring up multiple interfaces

            Args:
                ifnames (list): the interface names to bring up
        """
        image_info = self.get_image_info()
        # 201811 & 201911 images do not support multiple interface startup
        # Change the batch startup call to individual call here
        current_image = image_info.get("current")
        if "201811" in current_image or "201911" in current_image:
            for ifname in ifnames:
                self.no_shutdown(ifname)
            return
        else:
            intf_str = ','.join(ifnames)
            return self.no_shutdown(intf_str)

    def is_lldp_disabled(self):
        """
        Checks LLDP feature status
        Returns True if disabled
        Returns False if enabled
        """
        # get lldp status without table header
        lldp_status_output = self.command('show feature status lldp | tail -n +3')["stdout_lines"][0]
        if lldp_status_output is not None:
            fields = lldp_status_output.split()
            # State is the second field
            state = fields[1]
            if state == "enabled":
                return False
            return True

    def get_ip_route_info(self, dstip, ns=""):
        """
        @summary: return route information for a destionation. The destination could an ip address or ip prefix.

        @param dstip: destination. either ip_address or ip_network

        Please beware: if dstip is an ip network, you will receive all ECMP nexthops
        But if dstip is an ip address, only one nexthop will be returned,
        the one which is going to be used to send a packet to the destination.

        Exanples:
----------------
get_ip_route_info(ipaddress.ip_address(unicode("192.168.8.0")))
returns {'set_src': IPv4Address(u'10.1.0.32'), 'nexthops': [(IPv4Address(u'10.0.0.13'), u'PortChannel0004')]}

raw data
192.168.8.0 via 10.0.0.13 dev PortChannel0004 src 10.1.0.32
    cache
----------------
get_ip_route_info(ipaddress.ip_network(unicode("192.168.8.0/25")))
returns {'set_src': IPv4Address(u'10.1.0.32'), 'nexthops': [(IPv4Address(u'10.0.0.1'), u'PortChannel0001'),
                                                            (IPv4Address(u'10.0.0.5'), u'PortChannel0002'),
                                                            (IPv4Address(u'10.0.0.9'), u'PortChannel0003'),
                                                            (IPv4Address(u'10.0.0.13'), u'PortChannel0004')]}

raw data
192.168.8.0/25 proto 186 src 10.1.0.32 metric 20
        nexthop via 10.0.0.1  dev PortChannel0001 weight 1
        nexthop via 10.0.0.5  dev PortChannel0002 weight 1
        nexthop via 10.0.0.9  dev PortChannel0003 weight 1
        nexthop via 10.0.0.13  dev PortChannel0004 weight 1

raw data (starting from Bullseye)
192.168.8.0/25 nhid 296 proto bgp src 10.1.0.32 metric 20
        nexthop via 10.0.0.57 dev PortChannel0001 weight 1
        nexthop via 10.0.0.59 dev PortChannel0002 weight 1
        nexthop via 10.0.0.61 dev PortChannel0003 weight 1
        nexthop via 10.0.0.63 dev PortChannel0004 weight 1
----------------
get_ip_route_info(ipaddress.ip_address(unicode("20c0:a818::")))
returns {'set_src': IPv6Address(u'fc00:1::32'), 'nexthops': [(IPv6Address(u'fc00::1a'), u'PortChannel0004')]}

raw data
20c0:a818:: from :: via fc00::1a dev PortChannel0004 proto 186 src fc00:1::32 metric 20  pref medium
----------------
get_ip_route_info(ipaddress.ip_network(unicode("20c0:a818::/64")))
returns {'set_src': IPv6Address(u'fc00:1::32'), 'nexthops': [(IPv6Address(u'fc00::2'), u'PortChannel0001'),
                                                             (IPv6Address(u'fc00::a'), u'PortChannel0002'),
                                                             (IPv6Address(u'fc00::12'), u'PortChannel0003'),
                                                             (IPv6Address(u'fc00::1a'), u'PortChannel0004')]}

raw data
20c0:a818::/64 via fc00::2 dev PortChannel0001 proto 186 src fc00:1::32 metric 20  pref medium
20c0:a818::/64 via fc00::a dev PortChannel0002 proto 186 src fc00:1::32 metric 20  pref medium
20c0:a818::/64 via fc00::12 dev PortChannel0003 proto 186 src fc00:1::32 metric 20  pref medium
20c0:a818::/64 via fc00::1a dev PortChannel0004 proto 186 src fc00:1::32 metric 20  pref medium

raw data (starting from Bullseye)
20c0:a818::/64 nhid 224 proto bgp src fc00:1::32 metric 20 pref medium
        nexthop via fc00::72 dev PortChannel0001 weight 1
        nexthop via fc00::76 dev PortChannel0002 weight 1
        nexthop via fc00::7a dev PortChannel0003 weight 1
        nexthop via fc00::7e dev PortChannel0004 weight 1
----------------
get_ip_route_info(ipaddress.ip_network(unicode("0.0.0.0/0")))
returns {'set_src': IPv4Address(u'10.1.0.32'), 'nexthops': [(IPv4Address(u'10.0.0.1'), u'PortChannel0001'),
                                                            (IPv4Address(u'10.0.0.5'), u'PortChannel0002'),
                                                            (IPv4Address(u'10.0.0.9'), u'PortChannel0003'),
                                                            (IPv4Address(u'10.0.0.13'), u'PortChannel0004')]}

raw data
default proto 186 src 10.1.0.32 metric 20
        nexthop via 10.0.0.1  dev PortChannel0001 weight 1
        nexthop via 10.0.0.5  dev PortChannel0002 weight 1
        nexthop via 10.0.0.9  dev PortChannel0003 weight 1
        nexthop via 10.0.0.13  dev PortChannel0004 weight 1

raw data (starting from Bullseye)
default nhid 296 proto bgp src 10.1.0.32 metric 20
        nexthop via 10.0.0.57 dev PortChannel0001 weight 1
        nexthop via 10.0.0.59 dev PortChannel0002 weight 1
        nexthop via 10.0.0.61 dev PortChannel0003 weight 1
        nexthop via 10.0.0.63 dev PortChannel0004 weight 1
----------------
get_ip_route_info(ipaddress.ip_network(unicode("::/0")))
returns {'set_src': IPv6Address(u'fc00:1::32'), 'nexthops': [(IPv6Address(u'fc00::2'), u'PortChannel0001'),
                                                             (IPv6Address(u'fc00::a'), u'PortChannel0002'),
                                                             (IPv6Address(u'fc00::12'), u'PortChannel0003'),
                                                             (IPv6Address(u'fc00::1a'), u'PortChannel0004')]}

raw data
default via fc00::2 dev PortChannel0001 proto 186 src fc00:1::32 metric 20  pref medium
default via fc00::a dev PortChannel0002 proto 186 src fc00:1::32 metric 20  pref medium
default via fc00::12 dev PortChannel0003 proto 186 src fc00:1::32 metric 20  pref medium
default via fc00::1a dev PortChannel0004 proto 186 src fc00:1::32 metric 20  pref medium

raw data (starting from Bullseye)
default nhid 224 proto bgp src fc00:1::32 metric 20 pref medium
        nexthop via fc00::72 dev PortChannel0001 weight 1
        nexthop via fc00::76 dev PortChannel0002 weight 1
        nexthop via fc00::7a dev PortChannel0003 weight 1
        nexthop via fc00::7e dev PortChannel0004 weight 1
----------------
        """

        rtinfo = {'set_src': None, 'nexthops': []}

        if isinstance(dstip, ipaddress.IPv4Network) or isinstance(dstip, ipaddress.IPv6Network):
            if dstip.version == 4:
                rt = self.command("ip {} route list exact {}".format(ns, dstip))['stdout_lines']
            else:
                rt = self.command("ip {} -6 route list exact {}".format(ns, dstip))['stdout_lines']

            logging.info("route raw info for {}: {}".format(dstip, rt))

            if len(rt) == 0:
                return rtinfo

            # parse set_src
            m = re.match(r"^(default|\S+) proto (zebra|bgp|186) src (\S+)", rt[0])
            m1 = re.match(r"^(default|\S+) via (\S+) dev (\S+) proto (zebra|bgp|186) src (\S+)", rt[0])
            m2 = re.match(r"^(default|\S+) nhid (\d+) proto (zebra|bgp|186) src (\S+)", rt[0])
            # For case when there is no ecmp (below is example on Bullseye)
            # default nhid 2270 via fc00::2 dev PortChannel102 proto bgp src fc00:10::1 metric 20 pref medium
            m3 = re.match(r"^(default|\S+) nhid (\d+) via\s+(\S+)\s+dev\s+(\S+) proto (zebra|bgp|186) src (\S+)", rt[0])
            if m:
                rtinfo['set_src'] = ipaddress.ip_address((m.group(3)).encode().decode())
            elif m1:
                rtinfo['set_src'] = ipaddress.ip_address((m1.group(5)).encode().decode())
            elif m2:
                rtinfo['set_src'] = ipaddress.ip_address((m2.group(4)).encode().decode())
            elif m3:
                rtinfo['set_src'] = ipaddress.ip_address((m3.group(6)).encode().decode())

            # parse nexthops
            for route_entry in rt:
                m = re.search(r"(default|nexthop|\S+)\s+via\s+(\S+)\s+dev\s+(\S+)", route_entry)
                if m:
                    rtinfo['nexthops'].append((ipaddress.ip_address((m.group(2)).encode().decode()),
                                               (m.group(3)).encode().decode()))

        elif isinstance(dstip, ipaddress.IPv4Address) or isinstance(dstip, ipaddress.IPv6Address):
            rt = self.command("ip {} route get {}".format(ns, dstip))['stdout_lines']
            logging.info("route raw info for {}: {}".format(dstip, rt))

            if len(rt) == 0:
                return rtinfo

            m = re.match(r".+\s+via\s+(\S+)\s+.*dev\s+(\S+)\s+.*src\s+(\S+)\s+", rt[0])
            if m:
                nexthop_ip = ipaddress.ip_address(m.group(1))
                gw_if = m.group(2)
                rtinfo['nexthops'].append((nexthop_ip, gw_if))
                rtinfo['set_src'] = ipaddress.ip_address(m.group(3))
        else:
            raise ValueError("Wrong type of dstip")

        logging.info("route parsed info for {}: {}".format(dstip, rtinfo))
        return rtinfo

    def check_default_route(self, ipv4=True, ipv6=True):
        """
        @summary: return default route status with namespace awareness for multi-ASIC

        For multi-ASIC devices, checks default routes in all ASIC namespaces.
        For single-ASIC devices, checks default routes in the global namespace.

        @param ipv4: check ipv4 default
        @param ipv6: check ipv6 default
        @return: True if default route(s) exist in all required namespaces, False otherwise
        """
        if self.is_multi_asic:
            # For multi-ASIC, check default routes in each ASIC namespace
            for asic_index in range(self.facts['num_asic']):
                # Construct namespace option like "-n asic0", "-n asic1", etc.
                ns_option = "-n asic{}".format(asic_index)

                if ipv4:
                    rtinfo_v4 = self.get_ip_route_info(ipaddress.ip_network('0.0.0.0/0'), ns=ns_option)
                    if len(rtinfo_v4['nexthops']) == 0:
                        logger.info("ASIC{}: No IPv4 default route".format(asic_index))
                        return False

                if ipv6:
                    rtinfo_v6 = self.get_ip_route_info(ipaddress.ip_network('::/0'), ns=ns_option)
                    if len(rtinfo_v6['nexthops']) == 0:
                        logger.info("ASIC{}: No IPv6 default route".format(asic_index))
                        return False

            return True
        else:
            # For single ASIC, check default routes in global namespace
            if ipv4:
                rtinfo_v4 = self.get_ip_route_info(ipaddress.ip_network('0.0.0.0/0'))
                if len(rtinfo_v4['nexthops']) == 0:
                    return False

            if ipv6:
                rtinfo_v6 = self.get_ip_route_info(ipaddress.ip_network('::/0'))
                if len(rtinfo_v6['nexthops']) == 0:
                    return False

            return True

    def check_intf_link_state(self, interface_name):
        intf_status = self.show_interface(command="status", interfaces=[interface_name])["ansible_facts"]['int_status']
        return intf_status[interface_name]['oper_state'] == 'up'

    def get_intf_link_local_ipv6_addr(self, intf):
        """
        Get the link local ipv6 address of the interface

        Args:
            intf: The SONiC interface name

        Returns:
            The link local ipv6 address of the interface or empty string if not found

        Sample output:
            fe80::2edd:e9ff:fefc:dd58
        """
        cmd = "ip addr show %s | grep inet6 | grep 'scope link' | awk '{print $2}' | cut -d '/' -f1" % intf
        addr = self.shell(cmd)["stdout"]
        return addr

    def get_bgp_neighbor_info(self, neighbor_ip, asic_id=None):
        """
        @summary: return bgp neighbor info

        @param neighbor_ip: bgp neighbor IP
        """
        nbip = ipaddress.ip_address(neighbor_ip)
        vtysh = "vtysh"
        if asic_id is not None:
            vtysh = "vtysh -n {}".format(asic_id)

        if nbip.version == 4:
            out = self.command("{} -c \"show ip bgp neighbor {} json\"".format(vtysh, neighbor_ip))
        else:
            out = self.command("{} -c \"show bgp ipv6 neighbor {} json\"".format(vtysh, neighbor_ip))

        nbinfo = json.loads(re.sub(r"\\\"", '"', re.sub(r"\\n", "", out['stdout'])))
        logging.info("bgp neighbor {} info {}".format(neighbor_ip, nbinfo))

        return nbinfo[str(neighbor_ip)]

    def check_bgp_session_nsf(self, neighbor_ip):
        """
        @summary: check if bgp neighbor session enters NSF state or not

        @param neighbor_ip: bgp neighbor IP
        """
        nbinfo = self.get_bgp_neighbor_info(neighbor_ip)
        if 'bgpState' in nbinfo and nbinfo['bgpState'].lower() == "Active".lower():
            if 'bgpStateIs' in nbinfo and nbinfo['bgpStateIs'].lower() == "passiveNSF".lower():
                return True
        return False

    def _parse_route_summary(self, output):
        """
        Sample command output:
Route Source         Routes               FIB  (vrf default)
kernel               34                   34
connected            11                   11
static               1                    0
ebgp                 6404                 6404
ibgp                 0                    0
------
Totals               6450                 6449

        Sample parsing output:
        {
            'kernel' : { 'routes' : 34 , 'FIB' : 34 },
            ... ...
            'Totals' : { 'routes' : 6450, 'FIB' : 6449 }
        }
        """
        ret = {}
        for line in output:
            tokens = line.split()
            if len(tokens) > 1:
                key = tokens[0]
                if key in ret:
                    val = ret[key]
                else:
                    val = {'routes': 0, 'FIB': 0}
                if tokens[1].isdigit():
                    val['routes'] += int(tokens[1])
                    if len(tokens) > 2 and tokens[2].isdigit():
                        val['FIB'] += int(tokens[2])
                    ret[key] = val
        return ret

    def get_ip_route_summary(self, skip_kernel_tunnel=False, skip_kernel_linkdown=False):
        """
        @summary: issue "show ip[v6] route summary" and parse output into dicitionary.
                  Going forward, this show command should use tabular output so that
                  we can simply call show_and_parse() function.
        """
        ipv4_output = self.shell("show ip route sum")["stdout_lines"]
        ipv4_summary = self._parse_route_summary(ipv4_output)

        if skip_kernel_tunnel is True:
            ipv4_route_kernel_output = self.shell("show ip route kernel")["stdout_lines"]
            ipv4_route_kernel_count = 0
            for string in ipv4_route_kernel_output:
                if re.search('tun', string):
                    ipv4_route_kernel_count += 1
            logging.debug("IPv4 kernel tun route {}, {}".format(ipv4_route_kernel_count, ipv4_route_kernel_output))

            if ipv4_route_kernel_count > 0:
                ipv4_summary['kernel']['routes'] -= ipv4_route_kernel_count
                ipv4_summary['kernel']['FIB'] -= ipv4_route_kernel_count
                ipv4_summary['Totals']['routes'] -= ipv4_route_kernel_count
                ipv4_summary['Totals']['FIB'] -= ipv4_route_kernel_count

        if skip_kernel_linkdown is True:
            output = self.shell("show ip route kernel")["stdout_lines"]
            ipv4_route_kernel_skip_count = 0
            pattern = re.compile(r'^K\s+.*directly connected')

            for line in output:
                if pattern.search(line):
                    ipv4_route_kernel_skip_count += 1
                    logging.debug("skip IPv4 route kernel for directly connected but not selected: {}".format(line))

            if ipv4_route_kernel_skip_count > 0:
                ipv4_summary['kernel']['routes'] -= ipv4_route_kernel_skip_count
                ipv4_summary['Totals']['routes'] -= ipv4_route_kernel_skip_count

        ipv6_output = self.shell("show ipv6 route sum")["stdout_lines"]
        ipv6_summary = self._parse_route_summary(ipv6_output)

        if skip_kernel_tunnel is True:
            ipv6_route_kernel_output = self.shell("show ipv6 route kernel")["stdout_lines"]
            ipv6_route_kernel_count = 0
            for string in ipv6_route_kernel_output:
                if re.search('tun', string):
                    ipv6_route_kernel_count += 1
            logging.debug("IPv6 kernel tun route {}, {}".format(ipv6_route_kernel_count, ipv6_route_kernel_output))

            if ipv6_route_kernel_count > 0:
                ipv6_summary['kernel']['routes'] -= ipv6_route_kernel_count
                ipv6_summary['kernel']['FIB'] -= ipv6_route_kernel_count
                ipv6_summary['Totals']['routes'] -= ipv6_route_kernel_count
                ipv6_summary['Totals']['FIB'] -= ipv6_route_kernel_count

        if skip_kernel_linkdown is True:
            output = self.shell("show ipv6 route kernel")["stdout_lines"]
            ipv6_route_kernel_skip_count = 0
            pattern = re.compile(r'^K\s+.*directly connected')

            for line in output:
                if pattern.search(line):
                    ipv6_route_kernel_skip_count += 1
                    logging.debug("skip IPv6 route kernel for directly connected but not selected: {}".format(line))

            if ipv6_route_kernel_skip_count > 0:
                ipv6_summary['kernel']['routes'] -= ipv6_route_kernel_skip_count
                ipv6_summary['Totals']['routes'] -= ipv6_route_kernel_skip_count

        return ipv4_summary, ipv6_summary

    def get_route(self, prefix, namespace=DEFAULT_NAMESPACE):
        ns_prefix = ''
        if self.is_multi_asic:
            ns_prefix = '-n {}'.format(self.get_asic_id_from_namespace(namespace))

        if ipaddress.ip_network(prefix.encode().decode()).version == 4:
            out = self.command("vtysh {} -c \"show bgp ipv4 unicast {} json\"".format(ns_prefix, prefix))
        else:
            out = self.command("vtysh {} -c \"show bgp ipv6 unicast {} json\"".format(ns_prefix, prefix))

        prefix_info = json.loads(re.sub(r"\\\"", '"', re.sub(r"\\n", "", out['stdout'])))
        logging.info("bgp {} info {}".format(prefix, prefix_info))
        return prefix_info

    def get_dut_iface_mac(self, iface_name):
        """
        Gets the MAC address of specified interface.

        Returns:
            str: The MAC address of the specified interface, or None if it is not found.
        """
        try:
            mac = self.command('cat /sys/class/net/{}/address'.format(iface_name))['stdout']
            return mac
        except Exception as e:
            logger.error('Failed to get MAC address for interface "{}", exception: {}'.format(iface_name, repr(e)))
            return None

    def iface_macsec_ok(self, interface_name):
        """
        Check if macsec is functional on specified interface.

        Returns: True or False
        """
        try:
            cmd = 'sonic-db-cli -s STATE_DB HGET \"MACSEC_PORT_TABLE|{}\" state'.format(interface_name)
            state = self.shell(cmd)['stdout'].strip()
            return state == 'ok'
        except Exception as e:
            logger.error('Failed to get macsec status for interface "{}", exception: {}'
                         .format(interface_name, repr(e)))
            return False

    def get_container_autorestart_states(self):
        """
        @summary: Get container names and their autorestart states by analyzing
                  the command output of "show feature autorestart"
        @return:  A dictionary where keys are the names of containers which have the
                  autorestart feature implemented and values are the autorestart feature
                  state for that container
        """
        container_autorestart_states = {}

        show_cmd_output = self.shell("show feature autorestart")
        for line in show_cmd_output["stdout_lines"]:
            container_name = line.split()[0].strip()
            container_state = line.split()[1].strip()
            if container_name == "frr_bmp":
                continue

            if container_state in ["enabled", "disabled"]:
                container_autorestart_states[container_name] = container_state

        return container_autorestart_states

    @cached(name='feature_status')
    def get_feature_status(self, disable_cache=True):
        """
        Gets the list of features and states

        params:
            disable_cache: disable cache and get real-time feature status, default True

        Returns:
            dict: feature status dict. { <feature name> : <status: enabled | disabled> }
            bool: status obtained successfully (True | False)
        """
        feature_status = {}
        command_list = ['show feature status', 'show features']
        for cmd in command_list:
            command_output = self.shell(cmd, module_ignore_errors=True)
            if command_output['rc'] == 0:
                break
        else:
            return feature_status, False

        features_stdout = command_output['stdout_lines']
        lines = features_stdout[2:]
        for x in lines:
            if sys.version_info.major < 3:
                result = x.encode('UTF-8')
            else:
                result = x
            r = result.split()
            feature_status[r[0]] = r[1]
        return feature_status, True

    def _parse_column_positions(self, sep_line, sep_char='-'):
        """Parse the position of each columns in the command output

        Args:
            sep_line: The output line separating actual data and column headers
            sep_char: The character used in separation line. Defaults to '-'.

        Returns:
            Returns a list. Each item is a tuple with two elements. The first element is start position of a column.
            The second element is the end position of the column.
        """
        prev = ' ',
        positions = []
        for pos, char in enumerate(sep_line + ' '):
            if char == sep_char:
                if char != prev:
                    left = pos
            else:
                if char != prev:
                    right = pos
                    positions.append((left, right))
            prev = char
        return positions

    def _parse_show(self, output_lines, header_len=1):

        result = []

        sep_line_pattern = re.compile(r"^( *-+ *)+$")
        sep_line_found = False
        for idx, line in enumerate(output_lines):
            if sep_line_pattern.match(line):
                sep_line_found = True
                header_lines = output_lines[idx - header_len:idx]
                sep_line = output_lines[idx]
                content_lines = output_lines[idx + 1:]
                break

        if not sep_line_found:
            logging.error('Failed to find separation line in the show command output')
            return result

        try:
            positions = self._parse_column_positions(sep_line)
        except Exception as e:
            logging.error('Possibly bad command output, exception: {}'.format(repr(e)))
            return result

        headers = []
        for (left, right) in positions:
            header = " ".join([header_line[left:right].strip().lower() for header_line in header_lines]).strip()
            headers.append(header)

        for content_line in content_lines:
            # When an empty line is encountered while parsing the tabulate content, it is highly possible that the
            # tabulate content has been drained. The empty line and rest of the lines should not be parsed.
            if len(content_line) == 0:
                break
            item = {}
            for idx, (left, right) in enumerate(positions):
                k = headers[idx]
                v = content_line[left:right].strip()
                item[k] = v
            result.append(item)

        return result

    def show_and_parse(self, show_cmd, header_len=1, **kwargs):
        """Run a show command and parse the output using a generic pattern.

        This method can adapt to the column changes as long as the output format follows the pattern of
        'show interface status'.

        The key is to have a line of headers. Then a separation line with '-' under each column header. Both header and
        column content are within the width of '-' chars for that column.

        For example, part of the output of command 'show interface status':

        admin@str-msn2700-02:~$ show interface status
              Interface            Lanes    Speed    MTU    FEC    Alias             Vlan    Oper    Admin             Type    Asym PFC     # noqa: E501
        ---------------  ---------------  -------  -----  -----  -------  ---------------  ------  -------  ---------------  ----------     # noqa: E501
              Ethernet0          0,1,2,3      40G   9100    N/A     etp1  PortChannel0002      up       up   QSFP+ or later         off     # noqa: E501
              Ethernet4          4,5,6,7      40G   9100    N/A     etp2  PortChannel0002      up       up   QSFP+ or later         off     # noqa: E501
              Ethernet8        8,9,10,11      40G   9100    N/A     etp3  PortChannel0005      up       up   QSFP+ or later         off     # noqa: E501
        ...

        The parsed example will be like:
            [{
                "oper": "up",
                "lanes": "0,1,2,3",
                "fec": "N/A",
                "asym pfc": "off",
                "admin": "up",
                "type": "QSFP+ or later",
                "vlan": "PortChannel0002",
                "mtu": "9100",
                "alias": "etp1",
                "interface": "Ethernet0",
                "speed": "40G"
              },
              {
                "oper": "up",
                "lanes": "4,5,6,7",
                "fec": "N/A",
                "asym pfc": "off",
                "admin": "up",
                "type": "QSFP+ or later",
                "vlan": "PortChannel0002",
                 "mtu": "9100",
                 "alias": "etp2",
                "interface": "Ethernet4",
                "speed": "40G"
              },
              {
                "oper": "up",
                "lanes": "8,9,10,11",
                "fec": "N/A",
                "asym pfc": "off",
                "admin": "up",
                "type": "QSFP+ or later",
                "vlan": "PortChannel0005",
                "mtu": "9100",
                "alias": "etp3",
                "interface": "Ethernet8",
                "speed": "40G"
              },
              ...
            ]

        Args:
            show_cmd: The show command that will be executed.

        Returns:
            Return the parsed output of the show command in a list of dictionary. Each list item is a dictionary,
            corresponding to one content line under the header in the output. Keys of the dictionary are the column
            headers in lowercase.
        """
        start_line_index = kwargs.pop("start_line_index", 0)
        end_line_index = kwargs.pop("end_line_index", None)
        output = self.shell(show_cmd, **kwargs)["stdout_lines"]
        if end_line_index is None:
            output = output[start_line_index:]
        else:
            output = output[start_line_index:end_line_index]
        return self._parse_show(output, header_len)

    @cached(name='mg_facts')
    def get_extended_minigraph_facts(self, tbinfo, namespace=DEFAULT_NAMESPACE):
        mg_facts = self.minigraph_facts(host=self.hostname, namespace=namespace)['ansible_facts']
        mg_facts['minigraph_ptf_indices'] = {}

        # Fix the ptf port index for multi-dut testbeds. These testbeds have
        # multiple DUTs sharing a same PTF host. Therefore, the indices from
        # the minigraph facts are not always match up with PTF port indices.
        try:
            dut_index = tbinfo['duts'].index(self.hostname)
            map = tbinfo['topo']['ptf_map'][str(dut_index)]
            if map:
                for port, index in list(mg_facts['minigraph_port_indices'].items()):
                    if str(index) in map:
                        mg_facts['minigraph_ptf_indices'][port] = map[str(index)]
        except (ValueError, KeyError):
            pass

        # set 'backend' flag for mg_facts
        # a 'backend' topology may has different name convention for some parameter
        self.update_backend_flag(tbinfo, mg_facts)

        return mg_facts

    def update_backend_flag(self, tbinfo, mg_facts):
        mg_facts[constants.IS_BACKEND_TOPOLOGY_KEY] = self.assert_topo_is_backend(tbinfo)

    # assert whether a topo is 'backend' type
    def assert_topo_is_backend(self, tbinfo):
        topo_key = constants.TOPO_KEY
        name_key = constants.NAME_KEY
        if topo_key in list(tbinfo.keys()) and name_key in list(tbinfo[topo_key].keys()):
            topo_name = tbinfo[topo_key][name_key]
            if constants.BACKEND_TOPOLOGY_IND in topo_name:
                return True
        return False

    def run_sonic_db_cli_cmd(self, sonic_db_cmd, use_tcp=False, authenticate=False):
        socket_option = "" if use_tcp else "-s "
        auth_option = "--authenticate " if authenticate else ""
        cmd = "sonic-db-cli {}{}{}".format(socket_option, auth_option, sonic_db_cmd)
        return self.command(cmd, verbose=False)

    def get_sonic_db_dump_command(self, db_name, namespace=None):
        """Build a sonic-db-dump command for the selected Redis socket."""
        command = "sonic-db-dump -t unix_socket -n {}".format(shlex.quote(db_name))
        if namespace:
            command += " --netns {}".format(shlex.quote(namespace))
        return command

    def run_redis_cli_cmd(self, redis_cmd):
        cmd = "/usr/bin/redis-cli {}".format(redis_cmd)
        return self.command(cmd, verbose=False)

    def _try_get_brcm_asic_name(self, output):
        search_sets = {
            "td2": {"b85", "BCM5685"},
            "td3": {"b87", "BCM5687", "b274", "BCM56274"},
            "td4": {"b78", "BCM5678"},
            "th":  {"b96", "BCM5696"},
            "th2": {"b97", "BCM5697"},
            "th3": {"b98", "BCM5698"},
            "th4": {"b99", "BCM5699"},
            "th5": {"f90", "BCM7890"},
            "th6": {"f91", "BCM7891"},
            "j2": {"Device 869"},
            "j2c+": {"Device 885"},
            "q3d": {"8870", "8872"},
        }
        for asic in search_sets.keys():
            for search_term in search_sets[asic]:
                if search_term in output:
                    return asic
        return UNKNOWN_ASIC

    def _try_get_mrvl_asic_name(self, output):
        prestera_devices = {
            "Device 8400",  # Falcon
            "Device 9400",  # AlleyCat5P
        }

        for search_term in prestera_devices:
            if search_term in output:
                return "marvell-prestera"

        return "marvell-teralynx"

    def get_asic_name(self):
        asic = UNKNOWN_ASIC
        output = self.shell("lspci", module_ignore_errors=True)["stdout"]
        if "Broadcom" in output:
            asic = self._try_get_brcm_asic_name(output)
        elif "Cisco Systems Inc Device a001" in output:
            asic = "gb"
        elif "Mellanox Technologies" in output:
            asic = "spc"
        elif "Marvell Technology" in output:
            asic = self._try_get_mrvl_asic_name(output)

        logger.info("asic: {}".format(asic))

        return asic

    def is_nvidia_platform(self):
        return 'mellanox' == self.facts['asic_type']

    def _get_platform_asic(self, platform):
        platform_asic = os.path.join(
            "/usr/share/sonic/device", platform, "platform_asic"
        )
        output = self.shell(
            "cat {}".format(platform_asic), module_ignore_errors=True
        )
        if output["rc"] == 0:
            return output["stdout_lines"][0]
        return None

    def get_facts(self):
        return self.facts

    def get_running_config_facts(self):
        return self.config_facts(host=self.hostname, source='running', verbose=False)['ansible_facts']

    def get_vlan_intfs(self):
        '''
        Get any interfaces belonging to a VLAN
        '''
        vlan_members_facts = self.get_running_config_facts().get('VLAN_MEMBER', {})
        vlan_intfs = []

        for vlan in vlan_members_facts:
            for intf in vlan_members_facts[vlan]:
                vlan_intfs.append(intf)

        return vlan_intfs

    def get_vlan_brief(self):
        """
        Get vlan brief
        Sample output:
            {
                "Vlan1000": {
                    "interface_ipv4": [ "192.168.0.1/24" ],
                    "interface_ipv6": [ "fc02:1000::1/64" ],
                    "members": ["Ethernet0", "Ethernet1"]
                },
                "Vlan2000": {
                    "interface_ipv4": [ "192.168.1.1/24" ],
                    "interface_ipv6": [ "fc02:1001::1/64" ],
                    "members": ["Ethernet3", "Ethernet4"]
                }
            }
        """
        config = self.get_running_config_facts()
        vlan_brief = {}
        if config.get('VLAN_MEMBER'):
            for vlan_name, members in config["VLAN_MEMBER"].items():
                vlan_brief[vlan_name] = {
                    "interface_ipv4": [],
                    "interface_ipv6": [],
                    "members": list(members.keys())
                }
        if config.get('VLAN_INTERFACE'):
            for vlan_name, vlan_info in config["VLAN_INTERFACE"].items():
                if vlan_name not in vlan_brief:
                    continue
                for prefix in vlan_info.keys():
                    if '.' in prefix:
                        vlan_brief[vlan_name]["interface_ipv4"].append(prefix)
                    elif ':' in prefix:
                        vlan_brief[vlan_name]["interface_ipv6"].append(prefix)
        return vlan_brief

    def get_interfaces_status(self, namespace=None):
        '''
        Get interfaces status by running 'show interfaces status' on the DUT, and parse the result into a dict.
        Can be called with namespace for multi-asic devices to get output on specific namespace. If no namespace
        is provided, the output will be from all namespaces.

        Example output:
            {
                "Ethernet0": {
                    "oper": "down",
                    "lanes": "25,26,27,28",
                    "fec": "N/A",
                    "asym pfc": "off",
                    "admin": "down",
                    "type": "N/A",
                    "vlan": "routed",
                    "mtu": "9100",
                    "alias": "fortyGigE0/0",
                    "interface": "Ethernet0",
                    "speed": "40G"
                },
                "PortChannel101": {
                    "oper": "up",
                    "lanes": "N/A",
                    "fec": "N/A",
                    "asym pfc": "N/A",
                    "admin": "up",
                    "type": "N/A",
                    "vlan": "routed",
                    "mtu": "9100",
                    "alias": "N/A",
                    "interface": "PortChannel101",
                    "speed": "40G"
                }
            }
        '''
        if namespace is None:
            return {x.get('interface'): x for x in self.show_and_parse('show interfaces status')}
        else:
            return {x.get('interface'): x for x in self.show_and_parse('show interfaces status -n {}'
                                                                       .format(namespace))}

    def show_ipv6_interfaces(self):
        '''
        Retrieves information about IPv6 interfaces by running "show ipv6 interfaces" on the DUT
        and then parses the result into a dict.

        Example output:
            {
                "Ethernet16": {
                    'master': 'Bridge',
                    'ipv6 address/mask': 'fe80::2048:23ff:fe27:33d8%Ethernet16/64',
                    'admin': 'up',
                    'oper': 'up',
                    'bgp neighbor': 'N/A',
                    'neighbor ip': 'N/A'
                },
                "PortChannel101": {
                    'master': '',
                    'ipv6 address/mask': 'fc00::71/126',
                    'admin': 'up',
                    'oper': 'up',
                    'bgp neighbor': 'ARISTA01T1',
                    'neighbor ip': 'fc00::72'
                },
                "eth5": {
                    'master': '',
                    'ipv6 address/mask': 'fe80::5054:ff:fee6:bea6%eth5/64',
                    'admin': 'up',
                    'oper': 'up',
                    'bgp neighbor': 'N/A',
                    'neighbor ip': 'N/A'
                }
            }
        '''
        result = {iface_info["interface"]: iface_info for iface_info in self.show_and_parse("show ipv6 interfaces")}
        # Some interfaces have two IPv6 addresses: One public and one link-local address.
        # Since show_and_parse parses each line separately, it cannot handle this case properly.
        # So for interfaces that have two IPv6 addresses, we ignore the second line (which corresponds
        # to the link-local address).
        if "" in result:
            del result[""]
        for iface in result.keys():
            del result[iface]["interface"]  # redundant, because it is equal to iface
            admin_oper = result[iface]["admin/oper"].split('/')
            del result[iface]["admin/oper"]
            result[iface]["admin"] = admin_oper[0]
            result[iface]["oper"] = admin_oper[1]
        return result

    def get_crm_facts(self):
        """Run various 'crm show' commands and parse their output to gather CRM facts

        Executed commands:
            crm show summary
            crm show thresholds
            crm show resources all

        Example output:
            {
                "acl_group": [
                    {
                        "resource name": "acl_group",
                        "bind point": "PORT",
                        "available count": "200",
                        "used count": "24",
                        "stage": "INGRESS"
                    },
                   ...
                ],
                "acl_table": [
                    {
                        "table id": "",
                        "resource name": "",
                        "used count": "",
                        "available count": ""
                    },
                    ...
                ],
                "thresholds": {
                        "ipv4_route": {
                            "high": 85,
                            "type": "percentage",
                            "low": 70
                        },
                    ...
                },
                "resources": {
                    "ipv4_route": {
                        "available": 100000,
                        "used": 16
                    },
                    ...
                },
                "polling_interval": 300
            }

        Returns:
            dict: Gathered CRM facts.
        """
        crm_facts = {}

        # Get polling interval
        output = self.command('crm show summary')['stdout']
        parsed = re.findall(r'Polling Interval: +(\d+) +second', output)
        if parsed:
            crm_facts['polling_interval'] = int(parsed[0])

        # Get thresholds
        crm_facts['thresholds'] = {}
        thresholds = self.show_and_parse('crm show thresholds all')
        for threshold in thresholds:
            crm_facts['thresholds'][threshold['resource name']] = {
                'high': int(threshold['high threshold']),
                'low': int(threshold['low threshold']),
                'type': threshold['threshold type']
            }

        def _show_and_parse_crm_resources():
            # Get output of all resources
            not_ready_prompt = "CRM counters are not ready"
            output = self.command('crm show resources all')['stdout_lines']
            in_section = False
            sections = defaultdict(list)
            section_id = 0
            for line in output:
                if not_ready_prompt in line:
                    logging.warning(
                         "CRM counters are not ready yet, will retry after 10 seconds "
                         "(if timeout not exceeded)"
                    )
                    return False
                if len(line.strip()) != 0:
                    if not in_section:
                        in_section = True
                        section_id += 1
                    sections[section_id].append(line)
                else:
                    in_section = False
                    continue
            # Output of 'crm show resources all' has 3 sections(4 on DPU platform).
            #   section 1: resources usage
            #   section 2: ACL group
            #   section 3: ACL table
            #   section 4: DASH(DPU) ACL rules
            if 1 in list(sections.keys()):
                crm_facts['resources'] = {}
                resources = self._parse_show(sections[1])
                for resource in resources:
                    crm_facts['resources'][resource['resource name']] = {
                        'used': int(resource['used count']),
                        'available': int(resource['available count'])
                    }

            if 2 in list(sections.keys()):
                crm_facts['acl_group'] = self._parse_show(sections[2])

            if 3 in list(sections.keys()):
                crm_facts['acl_table'] = self._parse_show(sections[3])

            if 4 in list(sections.keys()):
                crm_facts['dash_acl_group'] = self._parse_show(sections[4])
            return True
        # Retry until crm resources are ready
        timeout = crm_facts['polling_interval'] + 10
        assert wait_until(timeout, 10, 0, lambda: _show_and_parse_crm_resources()), (
            "Timeout expired while waiting for CRM counters to become ready. "
            "CRM resource data was not available within the allotted time. "
            "- Timeout value: {}\n"
            "- Polling interval: {}\n"
        ).format(
            timeout,
            crm_facts.get('polling_interval', 'N/A')
        )
        return crm_facts

    def start_service(self, service_name, docker_name):
        logging.debug("Starting {}".format(service_name))
        if not self.is_service_fully_started(docker_name):
            self.command("sudo systemctl start {}".format(service_name))
            logging.debug("started {}".format(service_name))

    def stop_service(self, service_name, docker_name):
        logging.debug("Stopping {}".format(service_name))
        if self.is_service_fully_started(docker_name):
            self.command("sudo systemctl stop {}".format(service_name))
        logging.debug("Stopped {}".format(service_name))

    def restart_service(self, service_name, docker_name):
        logging.debug("Restarting {}".format(service_name))
        if self.is_service_fully_started(docker_name):
            self.command("sudo systemctl restart {}".format(service_name))
            logging.debug("Restarted {}".format(service_name))
        else:
            self.command("sudo systemctl start {}".format(service_name))
            logging.debug("started {}".format(service_name))

    def reset_service(self, service_name, docker_name):
        logging.debug("Stopping {}".format(service_name))
        self.command("sudo systemctl reset-failed {}".format(service_name))
        logging.debug("Resetting {}".format(service_name))

    def delete_container(self, service):
        self.command(
            "docker rm {}".format(service), module_ignore_errors=True
        )

    def no_shutdown_bgp(self, asn):
        command = "vtysh -c 'config' -c 'router bgp {}'".format(asn)
        logging.info('No shut BGP: {}'.format(asn))
        return self.command(command)

    def no_shutdown_bgp_neighbors(self, asn, neighbors=[]):
        if not neighbors:
            return
        command = "vtysh -c 'config' -c 'router bgp {}'".format(asn)
        for nbr in neighbors:
            command += " -c 'no neighbor {} shutdown'".format(nbr)
        logging.info('No shut BGP neighbors: {}'.format(json.dumps(neighbors)))
        return self.command(command)

    def is_bgp_state_idle(self):
        """
        Check if all BGP peers are in IDLE state.

        Returns:
            True or False
        """
        bgp_summary_v4 = self.command("show ip bgp summary")["stdout_lines"]
        bgp_summary_v6 = self.command("show ipv6 bgp summary")["stdout_lines"]
        bgp_summary = bgp_summary_v4 + bgp_summary_v6

        idle_count = 0
        expected_idle_count = 0
        bgp_monitor_count = 0
        for line in bgp_summary:
            if "Idle (Admin)" in line:
                idle_count += 1

            if "Total number of neighbors" in line:
                tokens = line.split()
                expected_idle_count += int(tokens[-1])

            if "BGPMonitor" in line:
                bgp_monitor_count += 1

        return idle_count == (expected_idle_count - bgp_monitor_count)

    def is_service_running(self, service_name, docker_name):
        """
        Check if service is running. Service can be a service within a docker

        Args:
            service name, docker name
        Returns:
            True or False
        """
        service_status = self.command(
            "docker exec {} supervisorctl status {}".format(
                docker_name, service_name
            ),
            module_ignore_errors=True
        )["stdout"]

        logging.info("service {}:{} status: {} ".format(
            docker_name, service_name, service_status)
        )

        return "RUNNING" in service_status

    def get_up_ip_ports(self):
        """
        Get a list for all up ip interfaces
        """
        up_ip_ports = []
        ip_intf_facts = self.show_ip_interface()['ansible_facts']['ip_interfaces']
        for intf in ip_intf_facts:
            try:
                if ip_intf_facts[intf]['oper_state'] == 'up':
                    up_ip_ports.append(intf)
            except KeyError:
                pass
        return up_ip_ports

    def get_supported_speeds(self, interface_name):
        """Get supported speeds for a given interface

        Args:
            interface_name (str): Interface name

        Returns:
            list: A list of supported speed strings or None
        """
        cmd = 'sonic-db-cli -s STATE_DB HGET \"PORT_TABLE|{}\" \"{}\"'.format(interface_name, 'supported_speeds')
        supported_speeds = self.shell(cmd)['stdout'].strip()
        return None if not supported_speeds else supported_speeds.split(',')

    def set_auto_negotiation_mode(self, interface_name, mode):
        """Set auto negotiation mode for a given interface

        Args:
            interface_name (str): Interface name
            mode (boolean): True to enable auto negotiation else disable

        Returns:
            boolean: False if the operation is not supported else True
        """
        cmd = 'config interface autoneg {} {}'.format(interface_name, 'enabled' if mode else 'disabled')
        self.shell(cmd)
        return True

    def get_auto_negotiation_mode(self, interface_name):
        """Get auto negotiation mode for a given interface

        Args:
            interface_name (str): Interface name

        Returns:
            boolean: True if auto negotiation mode is enabled else False. Return None if
            the auto negotiation mode is unknown or unsupported.
        """
        cmd = 'sonic-db-cli -s APPL_DB HGET \"PORT_TABLE:{}\" \"{}\"'.format(interface_name, 'autoneg')
        try:
            mode = self.shell(cmd)['stdout'].strip()
        except RunAnsibleModuleFail:
            return None
        if not mode:
            return None
        return True if mode == 'on' else False

    def set_speed(self, interface_name, speed):
        """Set interface speed according to the auto negotiation mode. When auto negotiation mode
        is enabled, set the advertised speeds; otherwise, set the force speed.

        Args:
            interface_name (str): Interface name
            speed (str): SONiC style interface speed. E.g, 1G=1000, 10G=10000, 100G=100000. If the speed
            is None and auto negotiation mode is enabled, it sets the advertised speeds to all supported
            speeds.

        Returns:
            boolean: True if success. Usually, the method return False only if the operation
            is not supported or failed.
        """
        auto_neg_mode = self.get_auto_negotiation_mode(interface_name)
        if not auto_neg_mode:
            cmd = 'config interface speed {} {}'.format(interface_name, speed)
        else:
            if speed:
                cmd = 'config interface advertised-speeds {} {}'.format(interface_name, speed)
            else:
                cmd = f'config interface advertised-speeds {interface_name} all'
        self.shell(cmd)
        return True

    def get_speed(self, interface_name):
        """Get interface speed

        Args:
            interface_name (str): Interface name

        Returns:
            str: SONiC style interface speed value. E.g, 1G=1000, 10G=10000, 100G=100000.
        """
        cmd = 'sonic-db-cli -s STATE_DB HGET \"PORT_TABLE|{}\" \"{}\"'.format(interface_name, 'speed')
        speed = self.shell(cmd)['stdout'].strip()
        return speed

    def get_rsyslog_ipv4(self):
        if not self.is_multi_asic:
            return "127.0.0.1"
        ip_ifs = self.show_ip_interface()["ansible_facts"]
        ns_docker_if_ipv4 = ip_ifs["ip_interfaces"]["docker0"]["ipv4"]
        try:
            socket.inet_aton(ns_docker_if_ipv4)
        except socket.error:
            raise Exception("Invalid V4 address {}".format(ns_docker_if_ipv4))
        return ns_docker_if_ipv4

    def ping_v4(self, ipv4, count=1, ns_arg=""):
        """
        Returns 'True' if ping to IP address works, else 'False'
        Args:
            IPv4 address

        Returns:
            True or False
        """
        try:
            socket.inet_aton(ipv4)
        except socket.error:
            raise Exception("Invalid IPv4 address {}".format(ipv4))

        netns_arg = ""
        if ns_arg is not DEFAULT_NAMESPACE:
            netns_arg = "sudo ip netns exec {} ".format(ns_arg)

        try:
            rc = self.shell("{}ping -q -c{} {} > /dev/null".format(
                netns_arg, count, ipv4
            ))
        except RunAnsibleModuleFail:
            return False
        return not rc.get('failed', False)

    def ping_v6(self, ipv6, count=1, ns_arg=""):
        """
        Returns 'True' if ping to IP address works, else 'False'
        Args:
            IPv6 address

        Returns:
            True or False
        """
        try:
            socket.inet_pton(socket.AF_INET6, ipv6)
        except socket.error:
            raise Exception("Invalid IPv6 address {}".format(ipv6))

        netns_arg = ""
        if ns_arg is not DEFAULT_NAMESPACE:
            netns_arg = "sudo ip netns exec {} ".format(ns_arg)

        try:
            rc = self.shell("{}ping -6 -q -c{} {} > /dev/null".format(
                netns_arg, count, ipv6
            ))
        except RunAnsibleModuleFail:
            return False
        return not rc.get('failed', False)

    def is_backend_portchannel(self, port_channel, mg_facts):
        ports = mg_facts["minigraph_portchannels"].get(port_channel)
        # minigraph facts does not have backend portchannel IFs
        if ports is None:
            return True
        return False if "Ethernet-BP" not in ports["members"][0] else True

    def is_backend_port(self, port, mg_facts):
        return True if "Ethernet-BP" in port else False

    def get_backplane_ports(self):
        # get current interface data from config_db.json
        config_facts = self.config_facts(host=self.hostname, source='running', verbose=False)['ansible_facts']
        config_db_ports = config_facts["PORT"]
        # Build set of Ethernet ports with 18.x.202.0/31 IPs to exclude
        excluded_ports = set()
        for port, val in config_db_ports.items():
            if "role" in val and val["role"] != "Ext":
                excluded_ports.add(port)
        return excluded_ports

    def active_ip_interfaces(self, ip_ifs, tbinfo, ns_arg=DEFAULT_NAMESPACE, intf_num="all", ip_type="ipv4"):
        """
        Return a dict of active IP (Ethernet or PortChannel) interfaces, with
        interface and peer IPv4 address.

        Returns:
            Dict of Interfaces and their IPv4 address
        """
        active_ip_intf_cnt = 0
        mg_facts = self.get_extended_minigraph_facts(tbinfo, ns_arg)
        excluded_ports = self.get_backplane_ports()
        ip_ifaces = {}
        for k, v in list(ip_ifs.items()):
            if ((k.startswith("Ethernet") and (k not in excluded_ports) and
                 (not k.startswith("Ethernet-BP")) and not is_inband_port(k)) or
               (k.startswith("PortChannel") and not self.is_backend_portchannel(k, mg_facts))):
                if ip_type == "ipv4":
                    # Ping for some time to get ARP Re-learnt.
                    # We might have to tune it further if needed.
                    if (v["admin"] == "up" and v["oper_state"] == "up" and
                            self.ping_v4(v["peer_ipv4"], count=3, ns_arg=ns_arg)):
                        ip_ifaces[k] = {
                            "ipv4": v["ipv4"],
                            "peer_ipv4": v["peer_ipv4"],
                            "bgp_neighbor": v["bgp_neighbor"]
                        }
                        active_ip_intf_cnt += 1
                elif ip_type == "ipv6":
                    if (v["admin"] == "up" and v["oper_state"] == "up" and
                            self.ping_v6(v["peer_ipv6"], count=3, ns_arg=ns_arg)):
                        ip_ifaces[k] = {
                            "ipv6": v["ipv6"],
                            "peer_ipv6": v["peer_ipv6"],
                            "bgp_neighbor": v["bgp_neighbor"]
                        }
                        active_ip_intf_cnt += 1

                if isinstance(intf_num, int) and intf_num > 0 and active_ip_intf_cnt == intf_num:
                    break

        return ip_ifaces

    def show_syslog(self):
        """
        Show syslog config

        Args:
            dut (SonicHost): The target device
        Return: Syslog config like below
            [{
                "server": "2.2.2.2",
                "source": "1.1.1.1",
                "port": "514",
                "vrf": "default",
              },
              {
                "server": "3.3.3.3",
                "source": "4.4.4.4",
                "port": "514",
                "vrf": "mgmt",
              },
              ...
            ]
        """
        return self.show_and_parse('show syslog')

    def clear_acl_counters(self):
        """
        Clear ACL counters statistics.
        """
        self.command('aclshow -c')

    def get_acl_counter(self, acl_table_name, acl_rule_name,
                        timeout=ACL_COUNTERS_UPDATE_INTERVAL_IN_SEC * 2,
                        interval=ACL_COUNTERS_UPDATE_INTERVAL_IN_SEC):
        """
        Read ACL counter of specific ACL table and ACL rule.

        Args:
            acl_table_name (str): Name of ACL table.
            acl_rule_name (str): Name of ACL rule.
            timeout (int): Maximum time (in second) wait for ACL counter available.
            interval (int): Retry interval (in second) between read ACL counter.

        Return:
            packets_count (int): count of packets hit the specific ACL rule.
        """
        assert timeout >= 0 and interval > 0, (
            "Invalid arguments for ACL counter polling: timeout={}, interval={}. "
            "Timeout must be non-negative and interval must be positive."
        ).format(timeout, interval)
        # Validate arguments to avoid infinite loop
        while timeout >= 0:
            time.sleep(interval)  # Wait for orchagent to update the ACL counters
            timeout -= interval
            result = self.show_and_parse('aclshow -a')
            for rule in result:
                if acl_table_name == rule['table name'] and acl_rule_name == rule['rule name']:
                    try:
                        packets_count = int(rule['packets count'])
                        return packets_count
                    except ValueError:
                        if rule['packets count'] == 'N/A':
                            logging.warning("ACL counters are not ready yet, will retry after {} seconds"
                                            .format(interval))
                        else:
                            raise ValueError('Got invalid packets count "{}" for {}|{}'
                                             .format(acl_table_name, acl_rule_name, rule['packets count']))
        raise Exception("Failed to read acl counter for {}|{}".format(acl_table_name, acl_rule_name))

    def get_port_counters(self, in_json=True):
        cli = "portstat"
        if in_json:
            cli += " -j"
        res = self.shell(cli)['stdout']
        return re.sub(r"Last cached time was.*\d+\n", "", res)

    def add_acl_table(self, table_name, table_type, acl_stage=None, bind_ports=None, description=None):
        """
        Add ACL table via 'config acl add table' command.
        Command sample:
            config acl add table TEST_TABLE L3 -s ingress -p Ethernet0,Ethernet4 -d "Test ACL table"

        Args:
            table_name: name of new acl table
            table_type: type of the acl table
            acl_stage: acl stage, ingress or egress
            bind_ports: ports bind to the acl table
            description: description of the acl table
        """
        cmd = "config acl add table {} {}".format(table_name, table_type)

        if acl_stage:
            cmd += " -s {}".format(acl_stage)

        if bind_ports:
            if isinstance(bind_ports, list):
                bind_ports = ",".join(bind_ports)
            cmd += " -p {}".format(bind_ports)

        if description:
            cmd += " -d {}".format(description)

        self.command(cmd)

    def remove_acl_table(self, acl_table):
        """
        Remove acl table

        Args:
            acl_table: name of acl table to be removed
        """
        self.command("config acl remove table {}".format(acl_table))

    def del_member_from_vlan(self, vlan_id, member_name):
        """
        Del vlan member

        Args:
            vlan_id: id of vlan
            member_name: interface deled from vlan
        """
        self.command("config vlan member del {} {}".format(vlan_id, member_name))

    def add_member_to_vlan(self, vlan_id, member_name, is_tagged=True):
        """
        Add vlan member

        Args:
            vlan_id: id of vlan
            member_name: interface added to vlan
            is_tagged: True - add tagged member. False - add untagged member.
        """
        self.command("config vlan member add {} {} {}".format("" if is_tagged else "-u", vlan_id, member_name))

    def remove_ip_from_port(self, port, ip=None):
        """
        Remove ip addresses from port. If get ip from running config successfully, ignore arg ip provided

        Args:
            port: port name
            ip: IP address
        """
        ip_addresses = self.config_facts(host=self.hostname,
                                         source="running")["ansible_facts"].get("INTERFACE", {}).get(port, {})
        if ip_addresses:
            for ip in ip_addresses:
                self.command("config interface ip remove {} {}".format(port, ip))
        elif ip:
            self.command("config interface ip remove {} {}".format(port, ip))

    def remove_ip_addr_from_port(self, port, ip):
        """
        Remove ip addr from the port.
        :param port: port name
        :param ip: IP address
        """
        self.command("config interface ip remove {} {}".format(port, ip))

    def add_ip_addr_to_port(self, port, ip, gwaddr):
        """
        Add ip addr on the port.
        :param port: port name
        :param ip: IP address
        """
        self.command("config interface ip add {} {} {}".format(port, ip, gwaddr))

    def remove_ip_addr_from_vlan(self, vlan, ip):
        """
        Remove ip addr from the vlan.
        :param vlan: vlan name
        :param ip: IP address

        Example:
            config interface ip remove Vlan1000 192.168.0.0/24
        """
        self.command("config interface ip remove {} {}".format(vlan, ip))

    def add_ip_addr_to_vlan(self, vlan, ip):
        """
        Add ip addr to the vlan.
        :param vlan: vlan name
        :param ip: IP address

        Example:
            config interface ip add Vlan1000 192.168.0.0/24
        """
        self.command("config interface ip add {} {}".format(vlan, ip))

    def remove_vlan(self, vlan_id):
        """
        Remove vlan
        """
        self.command("config vlan del {}".format(vlan_id))

    def get_port_channel_status(self, port_channel_name):
        """
        Collect port channel information by command docker teamdctl

        Args:
            port_channel_name: name of port channel

        Returns:
            port channel status, key information example:
            {
                "ports": {
                    "Ethernet28": {
                        "runner": {
                            "selected": True,
                            "state": "current"
                        },
                        "link": {
                            "duplex": "full",
                            "speed": 10,
                            "up": True
                        }
                    }
                }
            }
        """
        commond_output = self.command("docker exec -i teamd teamdctl {} state dump".format(port_channel_name))
        json_info = json.loads(commond_output["stdout"])
        return json_info

    def links_status_down(self, ports):
        show_int_result = self.command("show interface status")
        for output_line in show_int_result['stdout_lines']:
            output_port = output_line.strip().split(' ')[0]
            # Only care about port that connect to current DUT
            if output_port in ports:
                # Either oper or admin status 'down' means link down
                # for SONiC OS, oper/admin status could only be up/down, so only 2 conditions here
                if 'down' in output_line:
                    logging.info("Interface {} is down on {}".format(output_port, self.hostname))
                    continue
                else:
                    logging.info("Interface {} is up on {}".format(output_port, self.hostname))
                    return False
        return True

    def links_status_up(self, ports):
        show_int_result = self.command("show interface status")
        for output_line in show_int_result['stdout_lines']:
            output_port = output_line.strip().split(' ')[0]
            # Only care about port that connect to current DUT
            if output_port in ports:
                # Either oper or admin status 'down' means link down
                if 'down' in output_line:
                    logging.info("Interface {} is down on {}".format(output_port, self.hostname))
                    return False
                logging.info("Interface {} is up on {}".format(output_port, self.hostname))
        return True

    def is_interface_status_up(self, interface):
        """
            Check if the status of a single interface is oper and admin up.
                Args:
                    interface: the interface to check
                Returns:
                    True if the interface is oper and admin up
        """
        output = self.shell('show interface status {}'.format(interface))
        return re.search('up +up', output['stdout_lines'][-1])

    def get_port_fec(self, portname):
        out = self.shell('sonic-db-cli -s CONFIG_DB HGET "PORT|{}" "fec"'.format(portname))
        assert_exit_non_zero(out)
        if out["stdout_lines"] and out["stdout_lines"][0] != "(nil)":
            return out["stdout_lines"][0]
        else:
            return None

    def set_port_fec(self, portname, state):
        if not state:
            state = 'none'
        res = self.shell('sudo config interface fec {} {}'.format(portname, state))
        return res['rc'] == 0

    def count_portlanes(self, portname):
        out = self.shell('sonic-db-cli -s CONFIG_DB HGET "PORT|{}" "lanes"'.format(portname))
        assert_exit_non_zero(out)
        lanes = out["stdout_lines"][0].split(',')
        return len(lanes)

    def get_sfp_type(self, portname):
        out = self.shell('sonic-db-cli -s STATE_DB HGET "TRANSCEIVER_INFO|{}" "type"'.format(portname))
        assert_exit_non_zero(out)
        sfp_type = re.search(r'[QO]?SFP-?[\d\w]{0,3}', out["stdout_lines"][0]).group()
        return sfp_type

    def get_switch_hash_capabilities(self):
        out = self.shell('show switch-hash capabilities --json')
        assert_exit_non_zero(out)
        return SonicHost._parse_hash_fields(out)

    def get_switch_hash_configurations(self):
        out = self.shell('show switch-hash global  --json')
        assert_exit_non_zero(out)
        return SonicHost._parse_hash_fields(out)

    def set_switch_hash_global(self, hash_type, fields, validate=True):
        cmd = 'config switch-hash global {}-hash'.format(hash_type)
        for field in fields:
            cmd += ' ' + field
        out = self.shell(cmd, module_ignore_errors=True)
        if validate:
            assert_exit_non_zero(out)
        return out

    def set_switch_hash_global_algorithm(self, hash_type, algorithm, validate=True):
        cmd = 'config switch-hash global {}-hash-algorithm {}'.format(hash_type, algorithm)
        out = self.shell(cmd, module_ignore_errors=True)
        if validate:
            assert_exit_non_zero(out)
        return out

    @staticmethod
    def _parse_hash_fields(cli_output):
        ecmp_hash_fields = []
        lag_hash_fields = []
        ecmp_hash_algorithm = lag_hash_algorithm = ''
        if "No configuration is present in CONFIG DB" in cli_output['stdout']:
            logger.info("No configuration is present in CONFIG DB")
        else:
            out_json = json.loads(cli_output['stdout'])
            ecmp_hash_fields = out_json["ecmp"]["hash_field"]
            lag_hash_fields = out_json["lag"]["hash_field"]
            ecmp_hash_algorithm = out_json["ecmp"]["algorithm"]
            lag_hash_algorithm = out_json["lag"]["algorithm"]
        return {'ecmp': ecmp_hash_fields,
                'lag': lag_hash_fields,
                'ecmp_algo': ecmp_hash_algorithm,
                'lag_algo': lag_hash_algorithm}

    def _run_ospf_vtysh(self, commands):
        command = 'docker exec bgp vtysh {}'.format(
            ' '.join('-c {}'.format(shlex.quote(item)) for item in commands)
        )
        result = self.shell(command, module_ignore_errors=True)
        if _ospf_vtysh_failed(result):
            result = dict(result)
            result['failed'] = True
        return result

    def _ospf_daemon_state(self, daemons):
        script = '; '.join(
            'if pgrep -x {0} >/dev/null; then echo {0}=running; '
            'else echo {0}=stopped; fi'.format(daemon)
            for daemon in daemons
        )
        result = self.shell(
            'docker exec bgp bash -lc {}'.format(shlex.quote(script)),
            module_ignore_errors=True,
        )
        states = _ospf_daemon_states(result.get('stdout', ''), daemons)
        if result.get('rc', 0) != 0 or len(states) != len(daemons):
            result = dict(result)
            result['failed'] = True
            result['msg'] = 'Unable to determine FRR daemon state: {}'.format(result)
        return result, states

    def get_ospf_state(self, bfd=False):
        """Snapshot OSPF configuration and fixture-managed FRR daemons."""
        daemons = ['ospfd'] + (['bfdd'] if bfd else [])
        daemon_result, daemon_states = self._ospf_daemon_state(daemons)
        if daemon_result.get('failed'):
            return daemon_result
        config_result = self._run_ospf_vtysh(['show running-config'])
        if config_result.get('failed'):
            return config_result
        configuration = _ospf_configuration_lines(config_result.get('stdout', ''))
        return {
            'rc': 0,
            'failed': False,
            'configured': bool(configuration),
            'configuration': configuration,
            'daemons': daemon_states,
        }

    def stop_ospf_daemons(self, daemons):
        """Stop only FRR daemons recorded as absent before fixture setup."""
        daemons = list(daemons)
        if not daemons:
            return {'rc': 0, 'failed': False, 'changed': False}
        assert set(daemons).issubset({'ospfd', 'bfdd'}), \
            'Unsupported fixture-managed FRR daemon(s): {}'.format(daemons)
        script = 'status=0; '
        script += '; '.join(
            'if pgrep -x {0} >/dev/null; then '
            'pkill -TERM -x {0} || status=1; '
            'for attempt in 1 2 3 4 5 6 7 8 9 10; do '
            'pgrep -x {0} >/dev/null || break; sleep 0.1; done; '
            'if pgrep -x {0} >/dev/null; then echo "failed to stop {0}" >&2; status=1; fi; '
            'fi'.format(daemon)
            for daemon in daemons
        )
        script += '; exit $status'
        return self.shell(
            'docker exec bgp bash -lc {}'.format(shlex.quote(script)),
            module_ignore_errors=True,
        )

    def add_static_route(self, prefix, nexthop, vrf=None):
        """Add an FRR static route used by routing protocol tests."""
        route = 'ip route {} {}'.format(prefix, nexthop)
        if vrf:
            route = '{} vrf {}'.format(route, vrf)
        return self._run_ospf_vtysh([
            'configure terminal',
            route,
            'do write',
            'end',
        ])

    def get_static_route_state(self, prefix, nexthop, vrf=None):
        """Return whether the exact route that the OSPF fixture would own exists."""
        route = 'ip route {} {}'.format(prefix, nexthop)
        if vrf:
            route = '{} vrf {}'.format(route, vrf)
        result = self._run_ospf_vtysh(['show running-config'])
        if result.get('failed'):
            return result
        return {
            'rc': 0,
            'failed': False,
            'exists': any(
                line.strip() == route for line in result.get('stdout', '').splitlines()
            ),
            'route': route,
        }

    def remove_static_route(self, prefix, nexthop, vrf=None):
        """Remove the static route added by :meth:`add_static_route`."""
        route = 'no ip route {} {}'.format(prefix, nexthop)
        if vrf:
            route = '{} vrf {}'.format(route, vrf)
        return self._run_ospf_vtysh([
            'configure terminal',
            route,
            'do write',
            'end',
        ])

    def configure_ospf(self, interfaces, router_id, area='0.0.0.0', bfd=False):
        """Configure FRR OSPF using the same intent accepted by EosHost.

        All supported neighbor backends redistribute their preexisting BGP
        RIB, originate its default route, and redistribute fixture-owned
        static routes.
        """
        daemons = ['ospfd']
        if bfd:
            daemons.append('bfdd')
        starts = ' && '.join(
            'if ! pgrep -x {0} >/dev/null; then /usr/lib/frr/{0} -d; fi'.format(daemon)
            for daemon in daemons
        )
        result = self.shell(
            'docker exec bgp bash -lc {}'.format(shlex.quote(starts)),
            module_ignore_errors=True,
        )
        if result.get('rc', 0) != 0:
            return result

        interface_options = [_ospf_interface_options(interface) for interface in interfaces]
        commands = [
            'configure terminal',
            'router ospf',
            'ospf router-id {}'.format(router_id),
        ]
        commands.extend(
            'network {} area {}'.format(network, area)
            for _, network, _ in interface_options
        )
        commands.extend([
            'redistribute bgp',
            'default-information originate',
            'redistribute static',
            'exit',
        ])
        for name, _, mtu_ignore in interface_options:
            commands.extend(['interface {}'.format(name)])
            if mtu_ignore:
                commands.append('ip ospf mtu-ignore')
            if bfd and not name.startswith('Loopback'):
                commands.append('ip ospf bfd')
            commands.append('exit')
        commands.extend(['do write', 'end'])
        return self._run_ospf_vtysh(commands)

    def remove_ospf(self, interfaces=None, area='0.0.0.0', bfd=False):
        """Remove fixture-owned OSPF state without creating explicit BFD peers."""
        commands = ['configure terminal']
        for interface in reversed(interfaces or []):
            name, _, mtu_ignore = _ospf_interface_options(interface)
            commands.append('interface {}'.format(name))
            if bfd and not name.startswith('Loopback'):
                commands.append('no ip ospf bfd')
            if mtu_ignore:
                commands.append('no ip ospf mtu-ignore')
            commands.append('exit')
        commands.extend(['no router ospf', 'do write', 'end'])
        return self._run_ospf_vtysh(commands)

    def get_counter_poll_status(self):
        result_dict = {}
        output = self.shell("counterpoll show")["stdout_lines"][2::]
        for line in output:
            counter_type, interval, status = re.split(r'\s\s+', line)
            interval = int(re.search(r'\d+', interval).group(0))
            result_dict[counter_type] = {}
            result_dict[counter_type]['interval'] = interval
            result_dict[counter_type]['status'] = status
        return result_dict

    def set_counter_poll_status(self, counter_type, status):
        """
        A function to config the status of counterpoll.
        """
        cmd = 'counterpoll {} {}'.format(COUNTER_TYPE_CLI_MAP[counter_type], status)
        self.shell(cmd)

    def set_counter_poll_interval(self, counter_type, interval, wait_for_new_interval=True):
        """
        A function to config the interval of counterpoll. The counter type should be a key of
        the 'counterpoll show' cli output.
        """
        origin_interval = self.get_counter_poll_status()[counter_type]['interval']
        cmd = 'counterpoll {} interval {}'.format(COUNTER_TYPE_CLI_MAP[counter_type], interval)
        self.shell(cmd)
        # Sleep for the old interval for the new interval to take effect
        if wait_for_new_interval:
            time.sleep(origin_interval / 1000 + 1)

    def config(self, lines=None, parents=None, module_ignore_errors=False, asic_id=DEFAULT_ASIC_ID):
        # Convert string inputs to lists
        if isinstance(lines, str):
            lines = [lines]
        if isinstance(parents, str):
            parents = [parents]

        lines = lines or []
        parents = parents or []
        # conf t, add parent commands, add lines, exit for all config contexts
        commands = ['configure terminal'] + parents + lines + ['exit'] * (len(parents) + 1)
        try:
            vtysh = "vtysh"
            if asic_id is not None:
                vtysh = "vtysh -n {}".format(asic_id)

            vtysh_cmd = "\n".join(commands)
            logger.info("sonic.config Executing vtysh commands: {}".format(vtysh_cmd))
            result = self.shell(f'{vtysh} -c "{vtysh_cmd}"')
            logger.info("sonic.config vtysh command result: {}".format(result))
            stderr, stdout = result.get('stderr', ''), result.get('stdout', '')
            if any(err in (stderr + stdout).lower() for err in ['error', 'invalid']):
                return {
                    'changed': False,
                    'failed': not module_ignore_errors,
                    'msg': 'Configuration error detected' if not module_ignore_errors
                    else 'Configuration error ignored',
                    'stderr': stderr,
                    'stdout': stdout
                }
            return {
                'changed': True,
                'failed': False,
                'msg': 'Configuration successfully applied',
                'stderr': stderr,
                'stdout': stdout
            }
        except Exception as e:
            return {
                'changed': False,
                'failed': not module_ignore_errors,
                'msg': str(e),
                'stderr': str(e),
                'stdout': ''
            }

    def check_bgp_session_state(self, neigh_ips, neigh_desc, state="established"):
        neigh_ips = [ip.lower() for ip in neigh_ips]
        neigh_ips_ok, neigh_desc_ok = [], []
        neigh_desc_available = False
        num_asics = int(self.facts["num_asic"])
        for neighbor_ip in neigh_ips:
            if num_asics == 1:
                nbinfo = self.get_bgp_neighbor_info(neighbor_ip, None)
                if 'bgpState' in nbinfo and nbinfo['bgpState'].lower() == "Established".lower():
                    neigh_ips_ok.append(neighbor_ip)
                if 'nbrDesc' in nbinfo:
                    neigh_desc_available = True
                    neigh_desc_ok.append(nbinfo['nbrDesc'])
            else:
                for asic in range(0, num_asics):
                    nbinfo = self.get_bgp_neighbor_info(neighbor_ip, asic)
                    if 'bgpState' in nbinfo and nbinfo['bgpState'].lower() == "Established".lower():
                        neigh_ips_ok.append(neighbor_ip)
                    if 'nbrDesc' in nbinfo:
                        neigh_desc_available = True
                        neigh_desc_ok.append(nbinfo['nbrDesc'])

        logging.info(
            f"neigh_ips_ok={neigh_ips_ok} neigh_desc_available={neigh_desc_available} "
            f"neigh_desc_ok={neigh_desc_ok}")
        if neigh_desc_available:
            return len(neigh_ips) == len(neigh_ips_ok) and len(neigh_desc) == len(neigh_desc_ok)
        return len(neigh_ips) == len(neigh_ips_ok)

    def get_frr_mgmt_framework_config(self):
        frr_config = self.shell(
            'sudo sonic-db-cli -s CONFIG_DB HGET "DEVICE_METADATA|localhost" '
            '"frr_mgmt_framework_config"'
        )['stdout'].strip()
        return frr_config == "true"

    def get_bgp_docker_names(self):
        bgp_docker_names = []
        if self.facts["num_asic"] == 1:
            bgp_docker_names.append("bgp")
        else:
            num_asics = self.facts["num_asic"]
            for asic in range(0, num_asics):
                bgp_docker_names.append("bgp{}".format(asic))
        return bgp_docker_names

    def kill_bgpd(self):
        bgp_names = self.get_bgp_docker_names()
        for bgp_name in bgp_names:
            try:
                result = self.command(f"sudo docker exec {bgp_name} supervisorctl stop bgpd")
                if result['rc'] == 0:
                    logging.info("Successfully stopped bgpd process on {}".format(self.hostname))
                else:
                    logging.error("Failed to stop bgpd process on {}: {}".format(self.hostname, result['stderr']))
                return result
            except Exception as e:
                logging.error(f"Error stopping bgpd process: {str(e)}")
                return {'rc': 1, 'stdout': '', 'stderr': str(e)}

    def start_bgpd(self):
        """Start the BGP daemon (bgpd) on the SONiC device."""
        bgp_names = self.get_bgp_docker_names()
        frr_config_mode = self.get_frr_mgmt_framework_config()
        for bgp_name in bgp_names:
            try:
                result = self.command(f"sudo docker exec {bgp_name} supervisorctl start bgpd")
                if result['rc'] != 0:
                    logging.error(f"Failed to start bgpd process on {self.hostname}: {result['stderr']}")
                    return result
                # restart bgpcfgd to apply back config (for non frr-mgmt-framework mode)
                if frr_config_mode is False:
                    time.sleep(10)
                    result = self.command(f"docker exec {bgp_name} supervisorctl restart bgpcfgd")
                    if result['rc'] != 0:
                        logging.error(f"Failed to restart bgpcfgd on {self.hostname}: {result['stderr']}")
                        return result

                return {'rc': 0, 'stdout': 'bgpd process started successfully', 'stderr': ''}
            except Exception as e:
                logging.error(f"Error starting bgpd process: {str(e)}")
                return {'rc': 1, 'stdout': '', 'stderr': str(e)}

    def is_file_existed(self, device_path: str) -> bool:
        """Check if device path exists. Returns True if exists, False otherwise."""
        res: ShellResult = self.shell(f"test -e {device_path}", module_ignore_errors=True)
        return True if res['rc'] == 0 else False

    def is_file_opened(self, device_path: str) -> bool:
        """Check if device path is not in use. Returns True if file is opened, False otherwise."""
        res: ShellResult = self.shell(f"sudo lsof {device_path}", module_ignore_errors=True)
        return True if res["stdout"] else False

    def get_serial_device_prefix(self) -> str:
        """
        Get the serial device prefix for the platform.

        Returns:
            str: The device prefix (e.g., "/dev/C0-", "/dev/ttyUSB")
        """
        # Reads udevprefix.conf from the platform directory to determine the correct device prefix
        # Falls back to /dev/ttyUSB if the config file doesn't exist
        script = '''
from sonic_py_common import device_info
import os

platform_path, _ = device_info.get_paths_to_platform_and_hwsku_dirs()
config_file = os.path.join(platform_path, "udevprefix.conf")

if os.path.exists(config_file):
    with open(config_file, 'r') as f:
        device_prefix = "/dev/" + f.readline().rstrip()
else:
    raise FileNotFoundError("Config file not found")

print(device_prefix)
'''
        cmd = f"python3 << 'EOF'\n{script}\nEOF"
        res: ShellResult = self.shell(cmd, module_ignore_errors=True)

        if res['rc'] != 0 or not res['stdout'].strip():
            logging.warning("Failed to get serial device prefix, using default /dev/ttyUSB")
            device_prefix = "/dev/ttyUSB"
        else:
            device_prefix = res['stdout'].strip()

        return device_prefix

    def _get_serial_device_path(self, port: int) -> str:
        """
        Get the full serial device path for a given port.

        Args:
            port: Port number (e.g., 1, 2)

        Returns:
            str: The full device path (e.g., "/dev/C0-1", "/dev/ttyUSB1")
        """
        device_prefix = self.get_serial_device_prefix()
        return f"{device_prefix}{port}"

    def set_loopback(self, port: int, baud_rate: int = 9600, flow_control: bool = False) -> None:
        """Set loopback on the specified port. Raises RuntimeError on failure."""
        if not self.is_console_switch():
            error_msg = "This operation is only supported on console switches"
            logging.error(error_msg)
            raise RuntimeError(error_msg)

        device_path = self._get_serial_device_path(port)

        # Check if device path exists and is not in use or raise error
        if not self.is_file_existed(device_path):
            error_msg = f"Device path {device_path} does not exist"
            logging.error(error_msg)
            raise RuntimeError(error_msg)
        if self.is_file_opened(device_path):
            error_msg = f"Device path {device_path} is already in use"
            logging.error(error_msg)
            raise RuntimeError(error_msg)

        # Set hardware flow control option
        crtscts_val = "1" if flow_control else "0"

        # Execute loopback command
        command = (
            f"sudo socat -d -d "
            f"FILE:{device_path},raw,echo=0,nonblock,b{baud_rate},crtscts={crtscts_val} "
            f"EXEC:'/bin/cat' "
            f"& echo $! "
        )

        res: ShellResult = self.shell(command, module_ignore_errors=True)
        if res.get('failed', False):
            error_msg = f"Failed to start socat on port {port}: {res.get('stderr', '')}"
            logging.error(error_msg)
            raise RuntimeError(error_msg)

        logging.info(f"Successfully started socat loopback on port {port}")

    def unset_loopback(self, port: int) -> None:
        """Unset loopback on the specified port. Raises RuntimeError on failure."""
        if not self.is_console_switch():
            error_msg = "This operation is only supported on console switches"
            logging.error(error_msg)
            raise RuntimeError(error_msg)

        # Find all related socat processes
        device_path = self._get_serial_device_path(port)
        if not self.is_file_existed(device_path):
            error_msg = f"Device path {device_path} does not exist"
            logging.error(error_msg)
            raise RuntimeError(error_msg)

        res: ShellResult = self.shell(f"pgrep -f 'socat .*{device_path}'", module_ignore_errors=True)
        pids = res['stdout'].strip().split('\n')

        # Kill all related socat processes
        for pid in pids:
            self.shell(f"sudo kill {pid}", module_ignore_errors=True)

        time.sleep(0.5)

        # Confirm all related processes for the port have stopped
        res: ShellResult = \
            self.shell(f"ps aux | grep 'socat .*{device_path}' | grep -v grep", module_ignore_errors=True)

        if res['stdout'].strip():
            error_msg = f"Failed to stop socat process for device path {device_path}"
            logging.error(error_msg)
            raise RuntimeError(error_msg)

        logging.info(f"Successfully stopped socat loopback on port {port}")

    def bridge(self, port1: int, port2: int, baud_rate: int = 9600, flow_control: bool = False) -> None:
        """Bridge two ports together. Raises RuntimeError on failure."""
        if not self.is_console_switch():
            error_msg = "This operation is only supported on console switches"
            logging.error(error_msg)
            raise RuntimeError(error_msg)

        device_path1 = self._get_serial_device_path(port1)
        device_path2 = self._get_serial_device_path(port2)

        # Check if both device paths exist and are not in use or raise error
        if not self.is_file_existed(device_path1):
            error_msg = f"Device path {device_path1} does not exist"
            logging.error(error_msg)
            raise RuntimeError(error_msg)
        if not self.is_file_existed(device_path2):
            error_msg = f"Device path {device_path2} does not exist"
            logging.error(error_msg)
            raise RuntimeError(error_msg)
        if self.is_file_opened(device_path1):
            error_msg = f"Device path {device_path1} is already in use"
            logging.error(error_msg)
            raise RuntimeError(error_msg)
        if self.is_file_opened(device_path2):
            error_msg = f"Device path {device_path2} is already in use"
            logging.error(error_msg)
            raise RuntimeError(error_msg)

        # Set hardware flow control option
        crtscts_val = "1" if flow_control else "0"

        # Execute bridge command
        command = (
            f"sudo socat -d -d "
            f"FILE:{device_path1},raw,echo=0,nonblock,b{baud_rate},crtscts={crtscts_val} "
            f"FILE:{device_path2},raw,echo=0,nonblock,b{baud_rate},crtscts={crtscts_val} "
            f"& echo $! "
        )

        res: ShellResult = self.shell(command, module_ignore_errors=True)
        if res.get('failed', False):
            error_msg = f"Failed to bridge ports {port1} and {port2}: {res.get('stderr', '')}"
            logging.error(error_msg)
            raise RuntimeError(error_msg)

        logging.info(f"Successfully bridged ports {port1} and {port2}")

    def unbridge(self, port1: int, port2: int) -> None:
        """Remove bridge between two ports. Raises RuntimeError on failure."""
        if not self.is_console_switch():
            error_msg = "This operation is only supported on console switches"
            logging.error(error_msg)
            raise RuntimeError(error_msg)

        device_path1 = self._get_serial_device_path(port1)
        device_path2 = self._get_serial_device_path(port2)

        if not self.is_file_existed(device_path1):
            error_msg = f"Device path {device_path1} does not exist"
            logging.error(error_msg)
            raise RuntimeError(error_msg)
        if not self.is_file_existed(device_path2):
            error_msg = f"Device path {device_path2} does not exist"
            logging.error(error_msg)
            raise RuntimeError(error_msg)

        # Find all related socat processes for both ports
        res: ShellResult = self.shell(
            f"pgrep -f 'socat .*{device_path1}.*{device_path2}|socat .*{device_path2}.*{device_path1}'",
            module_ignore_errors=True
        )
        pids = res['stdout'].strip().split('\n') if res['stdout'].strip() else []

        if not pids or pids == ['']:
            error_msg = f"No bridge found between {device_path1} and {device_path2}"
            logging.error(error_msg)
            raise RuntimeError(error_msg)

        # Kill all related socat processes
        for pid in pids:
            if pid:  # Skip empty strings
                self.shell(f"sudo kill {pid}", module_ignore_errors=True)

        time.sleep(0.5)

        # Confirm all related processes have stopped
        res: ShellResult = self.shell(
            f"ps aux | "
            f"grep -E 'socat.*{device_path1}.*{device_path2}|socat.*{device_path2}.*{device_path1}' | "
            f"grep -v grep",
            module_ignore_errors=True
        )

        if res['stdout'].strip():
            error_msg = f"Failed to stop bridge process between {device_path1} and {device_path2}"
            logging.error(error_msg)
            raise RuntimeError(error_msg)

        logging.info(f"Successfully unbridged ports {port1} and {port2}")

    def bridge_remote(
        self, port: int, remote_host: str, remote_port: int,
        baud_rate: int = 9600, flow_control: bool = False
    ) -> None:
        """Bridge a local serial port to a remote host's TCP port. Raises RuntimeError on failure."""
        if not self.is_console_switch():
            error_msg = "This operation is only supported on console switches"
            logging.error(error_msg)
            raise RuntimeError(error_msg)

        device_path = self._get_serial_device_path(port)

        # Check if device path exists and is not in use or raise error
        if not self.is_file_existed(device_path):
            error_msg = f"Device path {device_path} does not exist"
            logging.error(error_msg)
            raise RuntimeError(error_msg)
        if self.is_file_opened(device_path):
            error_msg = f"Device path {device_path} is already in use"
            logging.error(error_msg)
            raise RuntimeError(error_msg)

        # Set hardware flow control option
        crtscts_val = "1" if flow_control else "0"

        # Execute bridge command to remote host
        command = (
            f"sudo socat -d -d "
            f"FILE:{device_path},raw,echo=0,b{baud_rate},crtscts={crtscts_val} "
            f"TCP:{remote_host}:{remote_port} "
            f"& echo $! "
        )

        res: ShellResult = self.shell(command, module_ignore_errors=True)
        if res.get('failed', False):
            error_msg = f"Failed to bridge port {port} to {remote_host}:{remote_port}: {res.get('stderr', '')}"
            logging.error(error_msg)
            raise RuntimeError(error_msg)

        logging.info(f"Successfully bridged port {port} to {remote_host}:{remote_port}")

    def unbridge_remote(self, port: int) -> None:
        """Remove bridge from a local port to any remote host. Raises RuntimeError on failure."""
        if not self.is_console_switch():
            error_msg = "This operation is only supported on console switches"
            logging.error(error_msg)
            raise RuntimeError(error_msg)

        device_path = self._get_serial_device_path(port)

        if not self.is_file_existed(device_path):
            error_msg = f"Device path {device_path} does not exist"
            logging.error(error_msg)
            raise RuntimeError(error_msg)

        # Find all related socat processes for the port with TCP connection
        res: ShellResult = self.shell(
            f"pgrep -f 'socat .*{device_path}.*TCP:'",
            module_ignore_errors=True
        )
        pids = res['stdout'].strip().split('\n') if res['stdout'].strip() else []

        if not pids or pids == ['']:
            logging.info(f"No remote bridge found for port {port}, nothing to do")
            return

        # Kill all related socat processes
        for pid in pids:
            if pid:  # Skip empty strings
                self.shell(f"sudo kill {pid}", module_ignore_errors=True)

        time.sleep(0.5)

        # Confirm all related processes have stopped
        res: ShellResult = self.shell(
            f"ps aux | grep 'socat .*{device_path}.*TCP:' | grep -v grep",
            module_ignore_errors=True
        )

        if res['stdout'].strip():
            error_msg = f"Failed to stop remote bridge process for port {port}"
            logging.error(error_msg)
            raise RuntimeError(error_msg)

        logging.info(f"Successfully unbridged remote connection for port {port}")

    def cleanup_all_console_sessions(self) -> None:
        """Clean up all console sessions. Raises RuntimeError on failure."""
        if not self.is_console_switch():
            error_msg = "This operation is only supported on console switches"
            logging.error(error_msg)
            raise RuntimeError(error_msg)

        device_prefix = self.get_serial_device_prefix()
        pattern = f"{device_prefix}*"

        # Find all related serial port processes
        res: ShellResult = self.shell(f"sudo lsof -t {pattern}", module_ignore_errors=True)
        pids = res['stdout'].strip().split('\n')

        # Kill all related processes
        for pid in pids:
            self.shell(f"sudo kill {pid}", module_ignore_errors=True)

        # Check that no serial ports are in use
        res: ShellResult = self.shell(f"sudo lsof {pattern}", module_ignore_errors=True)
        if res['stdout'].strip() or res['stderr'].strip():
            error_msg = "Failed to clean up all console sessions: some ports are still in use"
            logging.error(error_msg)
            raise RuntimeError(error_msg)

        logging.info("Successfully cleaned up all console sessions")

    @staticmethod
    def parse_show_line_output(output: str) -> Dict[str, ConsoleLineStatus]:
        """
        Parse the output of 'show line -b' command.

        Example output:
          Line    Baud    Flow Control    PID    Start Time      Device    Oper State    State Duration
        ------  ------  --------------  -----  ------------  ----------  ------------  ----------------
             1    9600        Disabled      -             -   Terminal1       Unknown          3h20m26s
             2    9600        Disabled      -             -   Terminal2       Unknown          3h32m59s

        Returns:
            Dict[str, LineStatus]: {line_id: {'oper_state': str, 'state_duration': str}} for all lines
        """
        result: Dict[str, ConsoleLineStatus] = {}
        lines = output.strip().split('\n')

        # Find the header line to determine column positions
        header_line = None
        data_start = 0
        for i, line in enumerate(lines):
            if 'Line' in line and 'Oper State' in line:
                header_line = line
                data_start = i + 2  # Skip header and separator line
                break

        if header_line is None:
            return result

        # Parse data lines
        for line in lines[data_start:]:
            if not line.strip():
                continue

            # Split by multiple spaces to handle the tabular format
            parts = line.split()
            if len(parts) >= 8:
                # Line ID is the first column, Oper State is the 7th column (index 6)
                # State Duration is the 8th column (index 7)
                # Format: Line, Baud, Flow Control (2 words), PID, Start Time, Device, Oper State, State Duration
                line_id = parts[0]
                oper_state = parts[6]
                state_duration = parts[7]
                result[line_id] = ConsoleLineStatus(
                    oper_state=oper_state,
                    state_duration=state_duration
                )

        return result

    def get_console_line_statuses(self) -> Dict[str, ConsoleLineStatus]:
        """
        Get status of all configured console lines using 'show line -b' command.

        Returns:
            Dict[str, LineStatus]: {line_id: {'oper_state': str, 'state_duration': str}} for all lines
        """
        output = self.shell("show line -b")['stdout']
        return self.parse_show_line_output(output)

    def get_console_line_status(self, line_id: int) -> Optional[str]:
        """
        Get the oper_state of a specific console line.

        Args:
            line_id: Console line ID (e.g., 1, 2)

        Returns:
            str: Line status ('Up', 'Unknown') or None if not found
        """
        all_statuses = self.get_console_line_statuses()
        line_info = all_statuses.get(str(line_id))
        return line_info['oper_state'] if line_info else None

    def enable_console_heartbeat(self) -> None:
        """
        Enable console heartbeat on the DTE side.
        Starts console-monitor-dte service and enables heartbeat sending.
        """
        self.shell("sudo systemctl start console-monitor-dte")
        self.shell("sudo config console heartbeat enable")
        logging.info("console-monitor-dte service started and heartbeat enabled")

    def disable_console_heartbeat(self) -> None:
        """
        Disable console heartbeat on the DTE side.
        """
        self.shell("sudo config console heartbeat disable")
        logging.info("console heartbeat disabled")

    def get_mgmt_ip(self):
        """
        Gets the management IP address (v4 or v6) on eth0.
        Defaults to IPv4 on a dual stack configuration.
        """
        # For SmartSwitch DPU, the exposed mgmt IP is the switch mgmt IP with a NAT port
        # And it's IPv4 only
        if self.dut_basic_facts()['ansible_facts']['dut_basic_facts'].get("is_dpu"):
            return {"mgmt_ip": self.mgmt_ip, "version": "v4"}

        ipv4_regex = re.compile(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/\d+")
        ipv6_regex = re.compile(r"([a-fA-F0-9:]+)/\d+")

        # Use 'ip addr' instead of 'show ip[v6] interface' because the latter
        # filters out site-local v6 addresses (fec0::/10) that may legitimately
        # be configured as mgmt.
        mgmt_interface = self.shell(
            "ip -4 -o addr show eth0 scope global", module_ignore_errors=True
        )["stdout"]
        if mgmt_interface:
            match = ipv4_regex.search(mgmt_interface)
            if match:
                return {"mgmt_ip": match.group(1), "version": "v4"}

        # Exclude link-local (fe80::/10) — not routable, can't be the mgmt addr.
        mgmt_interface = self.shell(
            "ip -6 -o addr show eth0 | grep -v 'scope link'", module_ignore_errors=True
        )["stdout"]
        if mgmt_interface:
            match = ipv6_regex.search(mgmt_interface)
            if match:
                return {"mgmt_ip": match.group(1), "version": "v6"}

        assert False, "Failed to find duthost mgmt ip"  # noqa: F631


def assert_exit_non_zero(shell_output):
    if shell_output['rc'] != 0:
        raise Exception(shell_output['stderr'])
