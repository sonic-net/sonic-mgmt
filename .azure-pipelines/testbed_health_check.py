#!/usr/bin/env python3

"""Script for checking testbed health.

    Example:
        ./testbed_health_check.py -t vms01 -i ../ansible/str --tbfile ../ansible/testbed.yaml
        -o testbed_health_check_result_vms01 --log-level info

    It will log the basic testbed health check result to the console,
    if you specify an output file, it will write to it as well.
"""
import argparse
import logging
import os
import sys
import json
import yaml
from datetime import datetime
from netaddr import valid_ipv4, valid_ipv6

_self_dir = os.path.dirname(os.path.abspath(__file__))
base_path = os.path.realpath(os.path.join(_self_dir, ".."))
if base_path not in sys.path:
    sys.path.append(base_path)
ansible_path = os.path.realpath(os.path.join(_self_dir, "../ansible"))
if ansible_path not in sys.path:
    sys.path.append(ansible_path)

from devutil.devices.factory import init_host, init_localhost, init_sonichosts  # noqa: E402
from devutil.devices.ansible_hosts import HostsUnreachable, RunAnsibleModuleFailed  # noqa: E402
from devutil.devices.dpu_utils import (  # noqa: E402
    is_nat_enabled_for_dpu,
    enable_nat_for_dpuhosts as _enable_nat_for_dpuhosts,
)

logger = logging.getLogger(__name__)

ANSIBLE_POLL_INTERVAL_SECONDS = 5
CONFIG_DB_CHECK_TIMEOUT_SECONDS = 30
DUT_BASIC_FACTS_TIMEOUT_SECONDS = 120


def get_timestamp_utcnow():
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")


class ElastictestCommonResponse:
    def __init__(self, code: int, timestamp: str = get_timestamp_utcnow(), errmsg: list = None, data: object = None):
        """
        Initialize an instance of the ElastictestCommonResponse class.

        Args:
            code: int. The return code. '0' indicates success, while any other value indicates failure.
            timestamp: str. The timestamp when this response object was generated. Default is utcnow().
            errmsg: list. A list of error messages if the check failed.
            data: object. The check result.
        """
        self.code = code
        self.timestamp = timestamp
        self.errmsg = errmsg
        self.data = data


class TestbedCheckResult(ElastictestCommonResponse):
    pass


class SkipCurrentTestbed(Exception):
    pass


class TestbedUnhealthy(Exception):
    pass


class HostInitFailed(Exception):
    pass


class TestbedHealthChecker:
    """
    Testbed health check class
    """

    def __init__(self, inventory, testbed_name, testbed_file, log_verbosity, output_file: str = None):
        """

        Args:
            inventory: (str). inventory.
            testbed_name: (str). testbed name.
            testbed_file: (str). testbed file.
            log_verbosity: (str). log verbosity.
            output_file: (str, optional). The output file to store the health check results. Defaults to None.
        """

        self.localhost = None
        self.sonichosts = None
        self.duts_basic_facts = None
        self.is_multi_asic = False
        self.is_chassis = False
        self.generic_layouts = {}
        self.fanout_hosts = {}

        self.inventory = inventory
        self.testbed_name = testbed_name
        self.testbed_file = testbed_file
        self.log_verbosity = log_verbosity
        self.output_file = output_file
        self.is_snappi_testbed = 'rdma' in testbed_name or 'ixia' in testbed_name
        self.is_bmc_testbed = 'bmc' in testbed_name.lower()
        self.is_ocs_testbed = 'ocs' in testbed_name.lower()

        # DPU-related state
        self.dpu_hosts = []
        self.npu_hosts = []
        self.nat_enabled_hosts = []

        self.check_result = TestbedCheckResult(code=0, errmsg=[], data={})

    def _get_testbed_dut_names(self):
        """
        Get the list of DUT hostnames from the testbed file without connecting to them.

        Returns:
            list: List of DUT hostnames, or empty list if not found.
        """
        testbed_file_path = os.path.join(ansible_path, self.testbed_file)
        try:
            with open(testbed_file_path) as f:
                testbeds = yaml.safe_load(f.read())

            for testbed in testbeds:
                if testbed["conf-name"] == self.testbed_name:
                    return testbed.get("dut", [])
        except Exception as e:
            logger.error("Failed to read testbed file {}: {}".format(testbed_file_path, repr(e)))
        return []

    def _get_dut_basic_facts(self, sonichosts):
        """Gather DUT facts without waiting indefinitely for CONFIG_DB."""
        config_db_status = sonichosts.command(
            "sonic-db-cli CONFIG_DB GET CONFIG_DB_INITIALIZED",
            module_attrs={
                "async": CONFIG_DB_CHECK_TIMEOUT_SECONDS,
                "poll": ANSIBLE_POLL_INTERVAL_SECONDS,
            },
        )
        uninitialized_hosts = [
            hostname
            for hostname in sonichosts.hostnames
            if str(
                config_db_status.get(hostname, {}).get("stdout", "")
            ).strip() != "1"
        ]
        if uninitialized_hosts:
            raise HostInitFailed(
                "CONFIG_DB is not initialized on host(s): {}".format(
                    ", ".join(uninitialized_hosts)
                )
            )

        return sonichosts.dut_basic_facts(
            module_attrs={
                "async": DUT_BASIC_FACTS_TIMEOUT_SECONDS,
                "poll": ANSIBLE_POLL_INTERVAL_SECONDS,
            },
        )

    def init_hosts(self):

        logger.info("======================= init_hosts starts =======================")

        # Init localhost
        self.localhost = init_localhost(self.inventory, options={"verbosity": self.log_verbosity})
        if not self.localhost:
            raise HostInitFailed("localhost is None. Please check inventory.")

        # Get DUT names from testbed file first (without connecting)
        all_dut_names = self._get_testbed_dut_names()
        if not all_dut_names:
            raise HostInitFailed("No DUTs found in testbed file. Please check testbed name/file.")

        # Separate NPU and DPU hostnames based on 'dpu' in name
        npu_hostnames = [name for name in all_dut_names if "dpu" not in name.lower()]
        dpu_hostnames = [name for name in all_dut_names if "dpu" in name.lower()]

        logger.info("NPU hostnames: {}, DPU hostnames: {}".format(npu_hostnames, dpu_hostnames))

        # Initialize NPU hosts first (directly reachable)
        if npu_hostnames:
            npu_sonichosts = init_sonichosts(
                self.inventory, npu_hostnames,
                options={"verbosity": self.log_verbosity}
            )
            if not npu_sonichosts:
                raise HostInitFailed("Failed to initialize NPU hosts: {}".format(npu_hostnames))

            # Get basic facts from NPU hosts
            npu_basic_facts = self._get_dut_basic_facts(npu_sonichosts)
            self.duts_basic_facts = npu_basic_facts

            # Store NPU hosts
            for sonichost in npu_sonichosts:
                self.npu_hosts.append(sonichost)

            self.is_multi_asic = npu_basic_facts[npu_sonichosts[0].hostname][
                "ansible_facts"]["dut_basic_facts"]["is_multi_asic"]
            self.is_chassis = npu_basic_facts[npu_sonichosts[0].hostname][
                "ansible_facts"]["dut_basic_facts"]["is_chassis"]

        # Enable NAT for DPU hosts if there are any DPUs
        if dpu_hostnames:
            logger.info("DPU hosts detected. Enabling NAT before initializing DPU hosts.")
            self.enable_nat_for_dpuhosts(dpu_hostnames)

            # Initialize DPU hosts one-by-one; some DPUs may be offline
            reachable_dpu_hostnames = []
            for dpu_hostname in dpu_hostnames:
                try:
                    dpu_sh = init_sonichosts(
                        self.inventory, [dpu_hostname],
                        options={"verbosity": self.log_verbosity}
                    )
                    if not dpu_sh:
                        logger.warning("Failed to create SonicHosts for %s, skipping.", dpu_hostname)
                        continue
                    dpu_facts = self._get_dut_basic_facts(dpu_sh)
                    self.duts_basic_facts.update(dpu_facts)
                    for sonichost in dpu_sh:
                        self.dpu_hosts.append(sonichost)
                    reachable_dpu_hostnames.append(dpu_hostname)
                    logger.info("DPU host %s is reachable and initialized.", dpu_hostname)
                except (HostsUnreachable, RunAnsibleModuleFailed, HostInitFailed) as e:
                    logger.warning("DPU host %s is unreachable, skipping: %s", dpu_hostname, repr(e))

            if not reachable_dpu_hostnames:
                logger.warning("No DPU hosts are reachable. Continuing with NPU hosts only.")

            # Use only reachable hosts for the combined sonichosts
            all_reachable_names = npu_hostnames + reachable_dpu_hostnames
        else:
            all_reachable_names = npu_hostnames if npu_hostnames else all_dut_names

        # Combine all reachable hosts into sonichosts for compatibility
        self.sonichosts = init_sonichosts(
            self.inventory, all_reachable_names,
            options={"verbosity": self.log_verbosity}
        )
        if not self.sonichosts:
            raise HostInitFailed("sonichosts is None. Please check testbed name/file/inventory.")

        logger.info("======================= init_hosts ends =======================")

    def enable_nat_for_dpuhosts(self, dpu_hostnames=None):
        """Enable NAT on NPU hosts to make DPU hosts reachable.

        Delegates to :func:`devutil.devices.sonic.enable_nat_for_dpuhosts` and
        tracks which NPU hosts had NAT enabled in ``self.nat_enabled_hosts``.

        Args:
            dpu_hostnames: List of DPU hostname strings. If None, uses self.dpu_hosts.
        """
        if not dpu_hostnames and not self.dpu_hosts:
            logger.info("No DPU hosts found. Skipping NAT enablement.")
            return

        if dpu_hostnames is None:
            dpu_hostnames = [h.hostname for h in self.dpu_hosts]

        logger.info("======================= enable_nat_for_dpuhosts starts =======================")

        # Build a temporary SonicHosts-like list from self.npu_hosts
        _enable_nat_for_dpuhosts(self.npu_hosts, self.inventory, dpu_hostnames)

        # Track which NPU hosts now have NAT enabled
        for npu_host in self.npu_hosts:
            if npu_host.hostname not in self.nat_enabled_hosts and is_nat_enabled_for_dpu(npu_host):
                self.nat_enabled_hosts.append(npu_host.hostname)

        logger.info("======================= enable_nat_for_dpuhosts ends =======================")

    def pre_check(self):
        """
            Perform essential pre-check before checking testbeds health.
        """

        logger.info("======================= pre_check starts =======================")

        group = os.path.basename(self.inventory[0]) if self.inventory else None
        # Retrieve the connection graph facts of localhost
        conn_graph_facts = self.localhost.conn_graph_facts(hosts=self.sonichosts.hostnames,
                                                           filepath=os.path.join(ansible_path, "files"),
                                                           group=group)

        # Check hosts reachability
        hosts_reachable = True

        for sonichost in self.sonichosts:

            # Check sonichost reachability
            is_reachable, result = sonichost.reachable()
            logger.info(result)

            if not is_reachable:
                hosts_reachable = False
                logger.info("sonichost {} is unreachable.".format(sonichost.hostname))
                self.check_result.errmsg.append("sonichost {} is unreachable.".format(sonichost.hostname))
                self.check_result.data[sonichost.hostname] = result

            # Skip fanout connectivity check for DPU hosts - they don't have external connections
            if "dpu" in sonichost.hostname.lower():
                logger.info("Skipping fanout check for DPU host: {}".format(sonichost.hostname))
                continue

            dut_device_conn = conn_graph_facts["ansible_facts"]["device_conn"][sonichost.hostname]

            peer_devices = [dut_device_conn[port]["peerdevice"] for port in dut_device_conn]
            peer_devices = list(set(peer_devices))

            is_supervisor = (self.is_chassis and self.duts_basic_facts[
                sonichost.hostname]["ansible_facts"]["dut_basic_facts"]["is_supervisor"])
            if (is_reachable and not self.is_multi_asic and not is_supervisor
                    and not (self.is_snappi_testbed or self.is_bmc_testbed or self.is_ocs_testbed)):
                hwsku = self.duts_basic_facts[sonichost.hostname]["ansible_facts"]["dut_basic_facts"]["hwsku"]
                layout_state = sonichost.port_alias(
                    hwsku=hwsku, inspect_config=True, dut_name=sonichost.hostname,
                    module_attrs={"become": True, "async": DUT_BASIC_FACTS_TIMEOUT_SECONDS,
                                  "poll": ANSIBLE_POLL_INTERVAL_SECONDS},
                )["ansible_facts"]["generic_port_config_state"]
                if layout_state["config"] or layout_state["legacy"]:
                    self.generic_layouts[sonichost.hostname] = layout_state
                    if (layout_state["config"]
                            and set(layout_state["config"].get("fanout_config", {})) != set(peer_devices)):
                        raise HostInitFailed("Generic fanout expectations differ from current physical wiring")

            for fanout_hostname in peer_devices:
                # Check fanouthost reachability

                # Skip the ixia host health check
                if "ixia" in fanout_hostname:
                    logger.info("Skip ixia host {} health check.".format(fanout_hostname))
                    continue

                # Create fanouthost instance.
                fanouthost = init_host(inventories=self.inventory, host_pattern=fanout_hostname)

                # If sonic fannout, update ssh vars
                is_sonic = self.localhost.get_host_vars(fanout_hostname).get("os", "eos") == "sonic"

                if is_sonic:
                    for prefix in ("fanout_tacacs", "fanout_tacacs_sonic", "fanout_sonic"):
                        user = fanouthost.get_host_visible_var(fanouthost.hostname, prefix + "_user")
                        if user is not None:
                            password = fanouthost.get_host_visible_var(fanouthost.hostname, prefix + "_password")
                            if password is None:
                                raise HostInitFailed("Incomplete native fanout credentials for " + fanout_hostname)
                            fanouthost.vm.extra_vars.update(
                                {"ansible_ssh_user": user, "ansible_ssh_password": password})
                            break
                    else:
                        raise HostInitFailed("Missing native fanout credentials for " + fanout_hostname)
                else:
                    fanouthost.vm.extra_vars.pop("ansible_ssh_user", None)
                    fanouthost.vm.extra_vars.pop("ansible_ssh_password", None)

                is_reachable, result = fanouthost.reachable()
                self.fanout_hosts[fanout_hostname] = fanouthost

                logger.info(result)

                if not is_reachable:
                    hosts_reachable = False
                    logger.info("fanouthost {} is unreachable.".format(fanout_hostname))
                    self.check_result.errmsg.append("fanouthost {} is unreachable.".format(fanout_hostname))
                    self.check_result.data[fanout_hostname] = result

        if not hosts_reachable:
            raise HostsUnreachable(self.check_result.errmsg)

        # Verify management IP address exists (IPv4 or IPv6)
        config_db_file = "/etc/sonic/config_db.json"
        mgmt_ip_not_exists_hosts = []

        for sonichost in self.sonichosts:
            # Skip MGMT_INTERFACE check for DPU hosts - they use midplane IPs, not mgmt interface
            if "dpu" in sonichost.hostname.lower():
                logger.info(
                    "Skipping MGMT_INTERFACE check for DPU host: {}".format(sonichost.hostname)
                )
                continue

            rst = sonichost.shell(
                f"jq '.MGMT_INTERFACE' {config_db_file}",
                module_ignore_errors=True,
            ).get("stdout", None)
            device_hostname = sonichost.shell(
                f"jq '.DEVICE_METADATA.localhost.hostname' {config_db_file}"
            ).get("stdout", None)

            if not device_hostname or device_hostname == '"sonic"':
                raise RuntimeError(f"Device {sonichost.hostname} is not properly configured, "
                                   f"hostname is still: {device_hostname}")
            # If valid stdout (also check for "null" which jq returns when key doesn't exist)
            if rst is not None and rst.strip() != "" and rst.strip() != "null":
                mgmt_interface = json.loads(rst)
                mgmt_ip_exists = False
                # Use list() to make a copy of mgmt_interface.keys() to avoid
                for key in list(mgmt_interface):
                    key_parts = key.split("|", 1)
                    if len(key_parts) < 2:
                        continue
                    ip_addr = key_parts[1]
                    ip_addr_without_mask = ip_addr.split('/', 1)[0]
                    if ip_addr_without_mask and (valid_ipv4(ip_addr_without_mask) or valid_ipv6(ip_addr_without_mask)):
                        mgmt_ip_exists = True
                        break
                if not mgmt_ip_exists:
                    mgmt_ip_not_exists_hosts.append(sonichost.hostname)
                    logger.info("{} does not have mgmt IPv4/IPv6 address.".format(sonichost.hostname))
                    self.check_result.errmsg.append(
                        "{} does not have mgmt IPv4/IPv6 address.".format(sonichost.hostname)
                    )

        if len(mgmt_ip_not_exists_hosts) > 0:
            raise HostsUnreachable(self.check_result.errmsg)

        logger.info("======================= pre_check ends =======================")

    def run_check(self):
        try:

            self.init_hosts()

            self.pre_check()

            # Check if critical containers are running
            self.check_critical_containers_running()

            # Check bgp sessions
            self.check_bgp_session_state()

            # Check interfaces status
            self.check_interface_status_of_up_ports()

            logger.info("Check finished. Testbed is healthy.")

        except HostInitFailed as e:
            logger.info("Init hosts failed: {}".format(e))
            self.check_result.code = -1
            self.check_result.errmsg = ["Init hosts failed."]
            self.check_result.data = str(e)

        except SkipCurrentTestbed as e:
            # catch exception: SkipCurrentTestbed
            logger.info("Skip check current testbed health: {}".format(e))
            self.check_result.code = 0
            self.check_result.data = str(e)

        except TestbedUnhealthy as e:
            # catch exception: TestbedUnhealthy
            self.check_result.code = 1
            logger.info("Check finished. Testbed is unhealthy: {}".format(e))

        except HostsUnreachable as e:
            # catch exception: HostsUnreachable
            logger.info("Host unreachable: {}".format(e))
            self.check_result.code = 2
            if not self.check_result.errmsg:
                self.check_result.errmsg = ["Host unreachable"]
            if not self.check_result.data:
                self.check_result.data = str(e)

        except RunAnsibleModuleFailed as e:
            # catch exception: RunAnsibleModuleFailed
            logger.info("Run ansible module failed: {}".format(e))
            self.check_result.code = 3
            self.check_result.errmsg = ["Run ansible module failed."]
            self.check_result.data = str(e)

        except Exception as e:
            # catch other exceptions
            logger.info(repr(e))
            self.check_result.code = 4
            self.check_result.errmsg = [repr(e)]
            self.check_result.data = None

        finally:
            # If output file is specified, write result to it.
            if self.output_file:
                with open(self.output_file, "w") as f:
                    f.write(json.dumps(self.check_result.__dict__, separators=(",", ":")))

    def check_bgp_session_state(self, state="established"):
        """
        Check if the current BGP session state equals the target state.

        Args:
            state: str. The target state to compare the BGP session state against. Defaults to "established".
        """

        if self.is_snappi_testbed:
            logger.info("======================= skip check_bgp_session_state for snappi =======================")
            return

        if self.is_bmc_testbed:
            logger.info("======================= skip check_bgp_session_state for bmc =======================")
            return

        if self.is_ocs_testbed:
            logger.info("======================= skip check_bgp_session_state for ocs =======================")
            return

        def find_unexpected_bgp_neighbors(neigh_bgp_facts, expected_state, unexpected_neighbors):
            for k, v in list(neigh_bgp_facts['bgp_neighbors'].items()):
                if v['state'] != expected_state:
                    unexpected_neighbors.append(f"{k}, {v['state']}")

        failed = False
        bgp_facts_on_hosts = {}

        logger.info("======================= check_bgp_session_state starts =======================")

        for sonichost in self.sonichosts:
            if (self.is_chassis and
                    self.duts_basic_facts[sonichost.hostname]["ansible_facts"]["dut_basic_facts"]["is_supervisor"]):
                logger.info("Skip check_bgp_session_state on Supervisor.")
                continue

            # Skip BGP check for DPU hosts
            if "dpu" in sonichost.hostname.lower():
                logger.info("Skip check_bgp_session_state on DPU host: {}".format(sonichost.hostname))
                continue

            hostname = sonichost.hostname

            logger.info("----------------------- check_bgp_session_state on [{}] -----------------------".format(
                hostname))

            # Retrieve BGP facts for the Sonic host
            bgp_facts = {}
            if self.is_multi_asic:
                host_asics_list = self.duts_basic_facts[sonichost.hostname][
                    "ansible_facts"]["dut_basic_facts"]["asic_index_list"]

                for instance_id in host_asics_list:
                    bgp_facts[instance_id] = sonichost.bgp_facts(instance_id=instance_id)['ansible_facts']
            else:
                bgp_facts = sonichost.bgp_facts()['ansible_facts']

            bgp_facts_on_hosts[hostname] = bgp_facts

            # Detect neighbors that are intentionally admin-disabled and record in result data.
            if self.is_multi_asic:
                admin_down_neighbors = [
                    k
                    for facts in bgp_facts.values()
                    for k, v in facts.get('bgp_neighbors', {}).items()
                    if v.get('admin') == 'down'
                ]
            else:
                admin_down_neighbors = [
                    k for k, v in bgp_facts.get('bgp_neighbors', {}).items()
                    if v.get('admin') == 'down'
                ]
            if admin_down_neighbors:
                logger.info("Admin-down BGP neighbors detected on {}: {}".format(
                    hostname, admin_down_neighbors))
                self.check_result.data["has_bgp_admin_down"] = True

            # Check BGP session state for each neighbor
            neigh_not_ok = []
            if hostname in self.generic_layouts and not self.is_multi_asic and bgp_facts.get("bgp_neighbors"):
                neigh_not_ok.append("Generic has undeclared BGP neighbors")
            if self.is_multi_asic:
                for instance_id, facts in bgp_facts.items():
                    find_unexpected_bgp_neighbors(facts, state, neigh_not_ok)
            else:
                find_unexpected_bgp_neighbors(bgp_facts, state, neigh_not_ok)

            errlog = "BGP neighbors that not established on {}: {}".format(hostname, neigh_not_ok)

            logger.info(errlog)

            if len(neigh_not_ok) > 0:
                # Set failed to True if any BGP neighbors are not established
                failed = True
                # Add errlog to check result errmsg
                self.check_result.errmsg.append(errlog)

        # Set the check result
        self.check_result.data["bgp_facts_on_hosts"] = bgp_facts_on_hosts

        logger.info("======================= check_bgp_session_state ends =======================")

        if failed:
            raise TestbedUnhealthy(self.check_result.errmsg)

    def check_generic_port_layout(self, sonichost):
        """Check declared Generic ports and paired fanouts, including missing/admin-down ports."""
        state = self.generic_layouts[sonichost.hostname]
        if state["legacy"]:
            return {"health_errors": ["Legacy Generic lacks paired expectations; run add-topo and deploy-mg"]}
        layout = state["config"]
        errors = []
        if layout.get("deployment") != "active":
            errors.append("Generic paired deployment has not completed")
        dut_layout = {
            "hwsku": layout["hwsku"],
            "cages": {cage: value["brkout_mode"] for cage, value in layout["config"]["BREAKOUT_CFG"].items()},
            "ports": layout["config"]["PORT"],
            "interfaces": layout["config"].get("INTERFACE", {}),
        }
        attributes = {"become": True, "async": DUT_BASIC_FACTS_TIMEOUT_SECONDS,
                      "poll": ANSIBLE_POLL_INTERVAL_SECONDS}
        result = sonichost.fanout_port_config(layout=dut_layout, action="check", module_attrs=attributes)
        errors.extend("DUT: " + error for error in result["health_errors"])
        peers = {}
        for name, expected in layout["fanout_config"].items():
            if name not in self.fanout_hosts:
                errors.append("Missing declared fanout " + name)
                continue
            checked = self.fanout_hosts[name].fanout_port_config(
                layout=expected, action="check", module_attrs=attributes)
            peers[name] = checked
            errors.extend(name + ": " + error for error in checked["health_errors"])
        return {"dut": result, "fanouts": peers, "health_errors": errors}

    def check_interface_status_of_up_ports(self):
        """
        Check the status of up ports on a list of SonicHost objects representing the DUTs.
        """
        if self.is_snappi_testbed:
            logger.info("=================== skip check_interface_status_of_up_ports for snappi ===================")
            return

        if self.is_bmc_testbed:
            logger.info("=================== skip check_interface_status_of_up_ports for bmc ===================")
            return

        if self.is_ocs_testbed:
            logger.info("=================== skip check_interface_status_of_up_ports for ocs ===================")
            return

        failed = False
        interface_facts_on_hosts = {}

        logger.info("======================= check_interface_status_of_up_ports starts =======================")

        for sonichost in self.sonichosts:
            if (self.is_chassis and
                    self.duts_basic_facts[sonichost.hostname]["ansible_facts"]["dut_basic_facts"]["is_supervisor"]):
                logger.info("Skip check_interface_status_of_up_ports on Supervisor.")
                continue

            hostname = sonichost.hostname
            logger.info(
                "----------------------- check_interface_status_of_up_ports on [{}] -----------------------".format(
                    hostname))

            # 1. Retrieve the configuration facts for the DUT
            # 2. Get a list of up ports from the configuration facts
            # 3. Retrieve the interface facts for the up ports
            if self.is_multi_asic:
                host_asics_list = self.duts_basic_facts[sonichost.hostname][
                    "ansible_facts"]["dut_basic_facts"]["asic_index_list"]

                interface_facts = {}
                for asic_id in host_asics_list:
                    cfg_facts_of_asic = sonichost.config_facts(
                        host=hostname, source='running', namespace='asic{}'.format(asic_id)
                    )['ansible_facts']

                    ports = list(cfg_facts_of_asic.get('PORT', {}).items())

                    up_ports = [
                        p for p, v in ports if v.get('admin_status', None) == 'up'
                    ]

                    logger.info('up_ports: {}'.format(up_ports))
                    interface_facts_of_asic = sonichost.interface_facts(
                        up_ports=up_ports, namespace='asic{}'.format(asic_id)
                    )['ansible_facts']

                    interface_facts[asic_id] = interface_facts_of_asic
                    if hostname not in interface_facts_on_hosts:
                        interface_facts_on_hosts[hostname] = {}

                    interface_facts_on_hosts[hostname][asic_id] = interface_facts

                    errlog = 'ansible_interface_link_down_ports on asic{} of {}: {}'.format(
                        asic_id, hostname, interface_facts[asic_id]['ansible_interface_link_down_ports'])

                    logger.info(errlog)

                    # Check if there are any link down ports in the interface facts
                    if len(interface_facts[asic_id]['ansible_interface_link_down_ports']) > 0:
                        # Set failed to True if any BGP neighbors are not established
                        failed = True
                        # Add errlog to check result errmsg
                        self.check_result.errmsg.append(errlog)

                    if not ports:
                        failed = True
                        self.check_result.errmsg.append(f"Device has no ports on asic{asic_id}."
                                                        f"Please check 'show int status -n asic{asic_id}' ")
            else:
                cfg_facts = sonichost.config_facts(host=hostname, source='running')['ansible_facts']
                ports = list(cfg_facts.get('PORT', {}).items())

                if hostname in self.generic_layouts:
                    checked = self.check_generic_port_layout(sonichost)
                    self.check_result.data.setdefault("generic_port_layouts", {})[hostname] = checked
                    if checked["health_errors"]:
                        failed = True
                        self.check_result.errmsg.extend(checked["health_errors"])
                    expected = self.generic_layouts[hostname]["config"]
                    expected_ports = expected["config"]["PORT"] if expected else dict(ports)
                    up_ports = [p for p, value in expected_ports.items() if value.get("admin_status") == "up"]
                else:
                    up_ports = [p for p, v in ports if v.get('admin_status', None) == 'up']
                logger.info('up_ports: {}'.format(up_ports))
                interface_facts = sonichost.interface_facts(up_ports=up_ports)['ansible_facts']
                interface_facts_on_hosts[hostname] = interface_facts
                errlog = 'ansible_interface_link_down_ports on {}: {}'.format(
                    hostname, interface_facts['ansible_interface_link_down_ports'])

                logger.info(errlog)

                # Check if there are any link down ports in the interface facts
                if len(interface_facts['ansible_interface_link_down_ports']) > 0:
                    # Set failed to True if any BGP neighbors are not established
                    failed = True
                    # Add errlog to check result errmsg
                    self.check_result.errmsg.append(errlog)

                if not ports:
                    failed = True
                    self.check_result.errmsg.append("Device has no ports. Please check 'show int status' result")

        # Set the check result
        self.check_result.data["interface_facts_on_hosts"] = interface_facts_on_hosts

        logger.info("======================= check_interface_status_of_up_ports ends =======================")

        if failed:
            raise TestbedUnhealthy(self.check_result.errmsg)

    def check_critical_containers_running(self, critical_containers: list = None):
        """
        Check if critical containers are running on a list of SonicHost objects representing the DUTs.

        Args:
            critical_containers: list. A list of critical container names to check. Default is None.
        """

        # Set default critical containers to check
        if not critical_containers:
            if self.is_bmc_testbed:
                critical_containers = [
                    "gnmi",
                    "pmon",
                    "telemetry",
                    "sysmgr",
                    "redfish",
                    "acms",
                    "database"
                ]
            else:
                critical_containers = ["syncd", "swss", "bgp"]

        failed = False
        running_containers_facts_on_hosts = {}

        logger.info("======================= check_critical_containers_running starts =======================")

        for sonichost in self.sonichosts:
            host_asics_list = []
            if self.is_multi_asic:
                host_asics_list = self.duts_basic_facts[sonichost.hostname][
                    "ansible_facts"]["dut_basic_facts"]["asic_index_list"]

            hostname = sonichost.hostname
            logger.info(
                "----------------------- check_critical_containers_running on [{}] -----------------------".format(
                    hostname))

            # Get the list of running containers on the host
            running_containers = sonichost.shell(r"docker ps -f 'status=running' --format \{\{.Names\}\}")[
                'stdout_lines']

            running_containers_facts_on_hosts[hostname] = running_containers

            containers_to_check = critical_containers
            if self.is_multi_asic:
                if (self.is_chassis and
                        self.duts_basic_facts[sonichost.hostname]["ansible_facts"]["dut_basic_facts"]["is_supervisor"]):
                    containers_to_check = [
                        "{}{}".format(container, asic)
                        for asic in host_asics_list for container in critical_containers if container != "bgp"
                    ]
                else:
                    containers_to_check = [
                        "{}{}".format(container, asic)
                        for asic in host_asics_list for container in critical_containers
                    ]

            for critical_container in containers_to_check:

                # If the critical container is not running, add an error log
                if critical_container not in running_containers:
                    # Set failed to True if any critical containers not running
                    failed = True
                    # Log the error
                    errlog = "{} is not running on {}.".format(critical_container, hostname)
                    logger.info(errlog)
                    # Add errlog to check result errmsg
                    self.check_result.errmsg.append(errlog)

        self.check_result.data["running_containers_facts_on_hosts"] = running_containers_facts_on_hosts

        logger.info("======================= check_critical_containers_running ends =======================")

        if failed:
            raise TestbedUnhealthy(self.check_result.errmsg)


def setup_logging(args):
    _log_level_map = {
        "debug": logging.DEBUG,
        "info": logging.INFO,
        "warning": logging.WARNING,
        "error": logging.ERROR,
        "critical": logging.CRITICAL
    }
    logging.basicConfig(
        stream=sys.stdout,
        level=_log_level_map[args.log_level],
        format="%(asctime)s %(filename)s#%(lineno)d %(levelname)s - %(message)s"
    )


def main(args):
    logger.info("Setting up logging")
    setup_logging(args)

    logger.info("Checking")
    testbed_health_checker = TestbedHealthChecker(inventory=args.inventory, testbed_name=args.testbed_name,
                                                  testbed_file=args.tbfile, log_verbosity=args.verbosity,
                                                  output_file=args.output)
    testbed_health_checker.run_check()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        description="Tool for checking testbed health.")

    parser.add_argument(
        "-i", "--inventory",
        dest="inventory",
        nargs="+",
        help="Ansible inventory file")

    parser.add_argument(
        "-t", "--testbed-name",
        type=str,
        required=True,
        dest="testbed_name",
        help="Testbed name."
    )

    parser.add_argument(
        "--tbfile",
        type=str,
        dest="tbfile",
        default="testbed.yaml",
        help="Testbed definition file."
    )

    parser.add_argument(
        "-v", "--verbosity",
        type=int,
        dest="verbosity",
        default=2,
        help="Log verbosity (0-3)."
    )

    parser.add_argument(
        "--log-level",
        type=str,
        dest="log_level",
        choices=["debug", "info", "warning", "error", "critical"],
        default="debug",
        help="Loglevel"
    )

    parser.add_argument(
        "-o", "--output",
        type=str,
        dest="output",
        required=False,
        help="Output to the specified file."
    )

    args = parser.parse_args()
    main(args)
