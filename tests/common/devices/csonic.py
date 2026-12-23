"""
CsonicHost - A lightweight host class for cSONiC (docker-sonic-vs) neighbor containers.

Instead of SSH/Ansible, this class uses 'docker exec' on the VM host to run commands
inside the cSONiC container. This avoids the need for sshd, admin user, or mgmt IP
inside the container.
"""

import ipaddress
import json
import logging
import os
import re
import shlex
import subprocess
import time

from tests.common.devices.base import NeighborDevice

logger = logging.getLogger(__name__)


def _sonic_intf_name(name):
    """Translate topology/EOS Port-Channel spelling to SONiC spelling."""
    return name.replace('Port-Channel', 'PortChannel')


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


def _apply_intf_map(value, intf_map):
    """Translate logical interface tokens to this converged prime's names."""
    if not intf_map or value is None:
        return value

    token_map = {}
    for logical, actual in intf_map.items():
        actual = _sonic_intf_name(actual)
        token_map[logical] = actual
        token_map[_sonic_intf_name(logical)] = actual
    token_re = re.compile(
        r'(?<![A-Za-z0-9_-])(?:{})(?![A-Za-z0-9_-])'.format(
            '|'.join(re.escape(token) for token in sorted(
                token_map, key=len, reverse=True))))

    def _rewrite_text(text):
        # One regex pass avoids cascading when an actual converged name is also
        # an original name in the same logical peer's mapping.
        return token_re.sub(lambda match: token_map[match.group(0)], text)

    def _rewrite(item):
        if isinstance(item, str):
            return _rewrite_text(item)
        if isinstance(item, dict) and isinstance(item.get('command'), str):
            result = dict(item)
            result['command'] = _rewrite_text(item['command'])
            return result
        return item

    if isinstance(value, list):
        return [_rewrite(item) for item in value]
    return _rewrite(value)


_BGP_SHOW_RE = re.compile(
    r'^\s*(?:sudo\s+)?show\s+(ip|ipv6)\s+bgp(?:\s+(.*?))?\s*$',
    re.IGNORECASE,
)


def _vrf_scope_bgp_reads(value, vrf):
    """Scope legacy SONiC ``show * bgp`` commands to a logical peer VRF."""
    if not vrf or value is None:
        return value

    def _rewrite_text(text):
        command, separator, pipe = text.partition('|')
        match = _BGP_SHOW_RE.match(command)
        if not match:
            return text
        afi = 'ipv4' if match.group(1).lower() == 'ip' else 'ipv6'
        suffix = (match.group(2) or '').strip()
        if re.search(r'(^|\s)vrf\s+', suffix, re.IGNORECASE):
            return text
        if suffix.lower().startswith('summary'):
            scoped = 'vtysh -c "show bgp vrf {} {} {}"'.format(
                vrf, afi, suffix)
        elif re.match(r'^neighbors?\b', suffix, re.IGNORECASE):
            # FRR accepts per-neighbor detail queries at the VRF level, without
            # an intervening address-family.  The otherwise-canonical
            # ``<afi> unicast neighbors <peer>`` form is incomplete unless a
            # trailing detail subcommand is supplied.
            scoped = 'vtysh -c "show bgp vrf {} {}"'.format(vrf, suffix)
        else:
            scoped = 'vtysh -c "show bgp vrf {} {} unicast{}"'.format(
                vrf, afi, ' {}'.format(suffix) if suffix else '')
        return '{} |{}'.format(scoped, pipe) if separator else scoped

    def _rewrite(item):
        if isinstance(item, str):
            return _rewrite_text(item)
        if isinstance(item, dict) and isinstance(item.get('command'), str):
            result = dict(item)
            result['command'] = _rewrite_text(item['command'])
            return result
        return item

    if isinstance(value, list):
        return [_rewrite(item) for item in value]
    return _rewrite(value)


_VTYSH_CLEAR_RE = re.compile(
    r"(?P<prefix>(?:sudo\s+)?vtysh\s+-c\s+)(?P<quote>['\"])(?P<command>clear\s+bgp\s+)(?P<rest>.*?)(?P=quote)",
    re.IGNORECASE,
)
_VTYSH_ROUTER_RE = re.compile(
    r"(?P<prefix>-c\s+)(?P<quote>['\"])(?P<command>router\s+bgp\s+\d+)(?P=quote)",
    re.IGNORECASE,
)


def _vrf_scope_vtysh_mutations(value, vrf):
    """Confine legacy vtysh mutations to one converged logical-peer VRF."""
    if not vrf or value is None:
        return value

    def _rewrite_text(text):
        def _clear(match):
            rest = match.group('rest')
            if rest.lower().startswith('vrf '):
                return match.group(0)
            return "{}{}{}vrf {} {}{}".format(
                match.group('prefix'), match.group('quote'),
                match.group('command'), vrf, rest, match.group('quote'))

        def _router(match):
            command = match.group('command')
            if ' vrf ' in command.lower():
                return match.group(0)
            return "{}{}{} vrf {}{}".format(
                match.group('prefix'), match.group('quote'), command, vrf,
                match.group('quote'))

        text = _VTYSH_CLEAR_RE.sub(_clear, text)
        return _VTYSH_ROUTER_RE.sub(_router, text)

    def _rewrite(item):
        if isinstance(item, str):
            return _rewrite_text(item)
        if isinstance(item, dict) and isinstance(item.get('command'), str):
            result = dict(item)
            result['command'] = _rewrite_text(item['command'])
            return result
        return item

    if isinstance(value, list):
        return [_rewrite(item) for item in value]
    return _rewrite(value)


class CsonicHost(NeighborDevice):
    """
    A neighbor host running as a cSONiC (docker-sonic-vs) Docker container.

    Provides a command/shell interface compatible with SonicHost/EosHost by
    executing commands via 'docker exec' on the VM host rather than SSH.
    """

    def __init__(self, container_name, vm_host_ip=None, vm_host_user=None,
                 bgp_vrf=None, intf_map=None, bgp_prime_asn=None):
        """
        Args:
            container_name: Docker container name (e.g., 'csonic_vms6-1_VM0100')
            vm_host_ip: IP of the host running the container (default: localhost)
            vm_host_user: SSH user for the VM host (only needed if remote)
            bgp_vrf: Logical peer VRF when this is a converged prime
            intf_map: Original-to-converged interface mapping for that peer
            bgp_prime_asn: Prime ASN metadata (kept for host API parity)
        """
        self.container_name = container_name
        # Parallel helpers use ``hostname`` as their result-dictionary key.
        # Converged logical peers share one Docker container, so the container
        # name alone lets a later peer overwrite an earlier peer's result and
        # can hide a failure. Keep ``container_name`` as the execution target,
        # but give each VRF-scoped handle a stable, unique logical identity.
        self.hostname = ("{}:{}".format(container_name, bgp_vrf)
                         if bgp_vrf else container_name)
        self.vm_host_ip = vm_host_ip
        self.vm_host_user = vm_host_user
        self.bgp_vrf = bgp_vrf
        self.intf_map = intf_map
        self.bgp_prime_asn = bgp_prime_asn
        self.is_local = vm_host_ip is None or vm_host_ip in ('localhost', '127.0.0.1')

    def __str__(self):
        return '<CsonicHost {}>'.format(self.container_name)

    def __repr__(self):
        return self.__str__()

    def _interface_name(self, name):
        """Return the actual SONiC interface name for a logical peer name."""
        if not self.intf_map:
            return name
        topology_name = (name.replace('PortChannel', 'Port-Channel')
                         if name.startswith('PortChannel') else name)
        mapped = self.intf_map.get(
            name, self.intf_map.get(topology_name, name))
        return _sonic_intf_name(mapped)

    def _translate_command(self, command):
        command = _apply_intf_map(command, self.intf_map)
        command = _vrf_scope_bgp_reads(command, self.bgp_vrf)
        return _vrf_scope_vtysh_mutations(command, self.bgp_vrf)

    def __hash__(self):
        # CsonicHost is stored as the ['host'] value of a NeighborDevice and is
        # used interchangeably with EosHost/SonicHost, which are hashable plain
        # objects. CsonicHost inherits NeighborDevice(dict), which is unhashable,
        # so some tests (e.g. iface_loopback_action) that place neighbor hosts in
        # a set or use them as dict keys raise "unhashable type: 'CsonicHost'".
        # A converged prime exposes one logical host per VRF. Include that VRF
        # in the host key so those handles do not collapse in sets/dictionaries.
        if self.bgp_vrf:
            return hash((self.container_name, self.bgp_vrf))
        return hash(self.container_name)

    def __eq__(self, other):
        if not self.bgp_vrf:
            return (isinstance(other, CsonicHost)
                    and not other.bgp_vrf
                    and self.container_name == other.container_name)
        return (isinstance(other, CsonicHost)
                and (self.container_name, self.bgp_vrf)
                == (other.container_name, other.bgp_vrf))

    def __ne__(self, other):
        return not self.__eq__(other)

    def _docker_exec(self, cmd, **kwargs):
        """Run a command inside the Docker container via docker exec."""
        docker_cmd = ['docker', 'exec', self.container_name, 'bash', '-c', cmd]

        if not self.is_local:
            ssh_prefix = ['ssh', '-o', 'StrictHostKeyChecking=no',
                          '-o', 'UserKnownHostsFile=/dev/null']
            if self.vm_host_user:
                ssh_prefix.extend(['-l', self.vm_host_user])
            ssh_prefix.append(self.vm_host_ip)
            # Wrap docker command for remote execution
            remote_command = ' '.join(shlex.quote(c) for c in docker_cmd)
            docker_cmd = ssh_prefix + [remote_command]

        logger.debug("CsonicHost [%s] executing: %s", self.container_name, cmd)

        try:
            result = subprocess.run(
                docker_cmd,
                capture_output=True,
                text=True,
                timeout=kwargs.get('timeout', 30)
            )
            stdout = result.stdout.strip()
            stderr = result.stderr.strip()
            rc = result.returncode

            response = {
                'stdout': stdout,
                'stdout_lines': stdout.split('\n') if stdout else [],
                'stderr': stderr,
                'stderr_lines': stderr.split('\n') if stderr else [],
                'rc': rc,
                'failed': rc != 0 and not kwargs.get('module_ignore_errors', False),
            }

            if rc != 0 and not kwargs.get('module_ignore_errors', False):
                logger.warning("CsonicHost [%s] command failed (rc=%d): %s\nstderr: %s",
                               self.container_name, rc, cmd, stderr)

            return response

        except subprocess.TimeoutExpired:
            logger.error("CsonicHost [%s] command timed out: %s", self.container_name, cmd)
            return {
                'stdout': '',
                'stdout_lines': [],
                'stderr': 'Command timed out',
                'stderr_lines': ['Command timed out'],
                'rc': -1,
                'failed': True,
            }

    def command(self, cmd, **kwargs):
        """Run a command (compatible with Ansible command module interface)."""
        if not self.bgp_vrf and not self.intf_map:
            return self._docker_exec(cmd, **kwargs)
        return self._docker_exec(self._translate_command(cmd), **kwargs)

    def shell(self, cmd, **kwargs):
        """Run a shell command (compatible with Ansible shell module interface)."""
        if not self.bgp_vrf and not self.intf_map:
            return self._docker_exec(cmd, **kwargs)
        return self._docker_exec(self._translate_command(cmd), **kwargs)

    def run_command(self, cmd, **kwargs):
        """Run a single command inside the container and return its result."""
        if not self.bgp_vrf and not self.intf_map:
            return self._docker_exec(cmd, **kwargs)
        return self._docker_exec(self._translate_command(cmd), **kwargs)

    def run_command_list(self, cmds, **kwargs):
        """Run a list of commands inside the container, returning a result per command."""
        if not self.bgp_vrf and not self.intf_map:
            return [self._docker_exec(cmd, **kwargs) for cmd in cmds]
        return [self._docker_exec(cmd, **kwargs)
                for cmd in self._translate_command(cmds)]

    def shell_cmds(self, cmds=None, continue_on_fail=False, **kwargs):
        """Run a sequence of shell commands, one result per command.

        Mirrors the ``shell_cmds`` Ansible module (used against EosHost/SonicHost
        neighbors, e.g. ospf/conftest.py) so cSONiC neighbors accept the same
        call. Returns the module-compatible shape ``{'cmds': [...], 'results':
        [{'cmd','stdout','stderr','rc',...}], 'failed': bool}``. By default it
        stops at the first failing command (matching the module's
        ``continue_on_fail=False`` default) unless ``continue_on_fail`` is set.
        """
        cmds = cmds or []
        if self.bgp_vrf or self.intf_map:
            cmds = self._translate_command(cmds)
        results = []
        failed = False
        for cmd in cmds:
            res = self._docker_exec(cmd, module_ignore_errors=True)
            if not isinstance(res, dict):
                res = {'rc': 1, 'stderr': str(res)}
            rc = res.get('rc', 0)
            results.append({
                'cmd': cmd,
                'stdout': res.get('stdout', ''),
                'stdout_lines': res.get('stdout_lines', []),
                'stderr': res.get('stderr', ''),
                'stderr_lines': res.get('stderr_lines', []),
                'rc': rc,
                'err_msg': res.get('stderr', '') if rc != 0 else '',
            })
            if rc != 0:
                failed = True
                if not continue_on_fail:
                    break
        return {'cmds': cmds, 'results': results, 'failed': failed}

    def shutdown(self, ifname):
        """Shut down an interface.

        Mirrors ``SonicHost.shutdown`` (``config interface shutdown``) rather
        than a raw ``ip link`` change, since a cSONiC neighbor IS SONiC:
        driving the port through the SONiC CLI updates CONFIG_DB and lets the
        orchestration (portchannel/BGP) react correctly, which
        ``ip link set ... down`` would bypass.

        On the opt-in userspace OVS LAG backend teamd is stopped and the bond
        is built on the mapped kernel device (ethN), so the CONFIG_DB port
        alone does not stop LACP; additionally down the bond member.
        """
        ifname = self._interface_name(ifname)
        logger.info("CsonicHost [%s] shutting down %s", self.container_name, ifname)
        result = self._docker_exec("config interface shutdown {}".format(ifname),
                                   module_ignore_errors=True)
        self._set_ovs_bond_member_link(ifname, "down")
        return result

    def no_shutdown(self, ifname):
        """Bring up an interface.

        Mirrors ``SonicHost.no_shutdown`` (``config interface startup``); see
        :meth:`shutdown` for why the SONiC CLI is used instead of ``ip link``
        and why the userspace OVS LAG bond member is toggled as well.
        """
        ifname = self._interface_name(ifname)
        logger.info("CsonicHost [%s] bringing up %s", self.container_name, ifname)
        result = self._docker_exec("config interface startup {}".format(ifname),
                                   module_ignore_errors=True)
        self._set_ovs_bond_member_link(ifname, "up")
        return result

    def _ovs_bond_member(self, interface_name, bond):
        """Return the kernel device of interface_name that bond actually enslaves.

        The EthernetN -> ethN convention is duplicated from ``kernel_member()`` in
        ansible/roles/sonic/files/csonic_ovs_lag.py, which is the source of truth
        but ships into the container as an Ansible module and cannot be imported
        here; keep the two in sync. The regex only supplies the correspondence,
        so confirm the derived device against the bond's OVS member list and
        raise when it is absent rather than silently toggling EthernetN only.
        """
        match = re.fullmatch(r"Ethernet(\d+)", interface_name)
        if not match:
            raise Exception(
                "Unable to map unsupported cSONiC LAG member [{}] to a kernel device "
                "of bond [{}]".format(interface_name, bond))
        device = "eth{}".format(match.group(1))
        # ovs_portchannel() creates each PortChannel as its own bridge and puts the
        # members into a Port named '<PortChannel>-bond'.
        bridge = bond[:-len("-bond")]
        result = self._docker_exec("ovs-vsctl list-ifaces {}".format(bridge),
                                   module_ignore_errors=True)
        members = result['stdout_lines'] if result['rc'] == 0 else []
        if device not in members:
            raise Exception(
                "Interface [{}] maps to kernel device [{}], which is not a member of "
                "OVS bond [{}] (members: {}); refusing to toggle only [{}] because that "
                "would leave the bond member up and LACP active".format(
                    interface_name, device, bond, ",".join(members) or "none",
                    interface_name))
        return device

    def _set_ovs_bond_member_link(self, interface_name, state):
        """Bring the userspace OVS LAG bond member of interface_name up/down.

        No-op (returns None) on any other backend, so teamd-backed neighbors keep
        the SONiC-CLI-only behaviour.
        """
        bond = self._lacp_bond_for_member(interface_name)
        if bond is None:
            return None
        device = self._ovs_bond_member(interface_name, bond)
        logger.info("CsonicHost [%s] setting OVS bond [%s] member %s (%s) %s",
                    self.container_name, bond, device, interface_name, state)
        return self._docker_exec("ip link set {} {}".format(device, state))

    def get_route(self, prefix, vrf=None):
        """Get BGP route info for a prefix from FRR.

        Stock cSONiC keeps its historical default-instance command. A converged
        logical host scopes the same query to its runtime VRF.
        """
        afi = 'ipv6' if ipaddress.ip_network(prefix, strict=False).version == 6 else 'ipv4'
        effective_vrf = vrf or self.bgp_vrf
        if not effective_vrf:
            result = self._docker_exec(
                'vtysh -c "show bgp {} unicast {} json"'.format(afi, prefix),
                module_ignore_errors=True)
        else:
            result = self._docker_exec(
                'vtysh -c "show bgp vrf {} {} unicast {} json"'.format(
                    effective_vrf, afi, prefix),
                module_ignore_errors=True)
        if result.get('rc') != 0 or not result.get('stdout'):
            return {}
        try:
            data = json.loads(result['stdout'])
        except (json.JSONDecodeError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def get_port_channel_status(self, pc_name=None):
        """Get PortChannel status."""
        if pc_name:
            pc_name = self._interface_name(pc_name)
            result = self._docker_exec("teamdctl {} state dump".format(pc_name))
        else:
            result = self._docker_exec("show interfaces portchannel")
        if result['rc'] == 0 and result['stdout']:
            try:
                return json.loads(result['stdout'])
            except (json.JSONDecodeError, ValueError):
                return result['stdout']
        return {}

    def _lacp_bond_for_member(self, interface_name):
        """Return the OVS bond port of the PortChannel that has interface_name as a member.

        Only the userspace OVS LAG backend creates these bonds (``<PortChannel>-bond``);
        returns None when the member has no PortChannel or the bond does not exist.
        """
        result = self._docker_exec(
            "sonic-db-cli -s CONFIG_DB keys 'PORTCHANNEL_MEMBER|*|{}'".format(interface_name),
            module_ignore_errors=True)
        keys = result['stdout_lines'] if result['rc'] == 0 else []
        if not keys:
            return None
        bond = "{}-bond".format(keys[0].split('|')[1])
        result = self._docker_exec("ovs-vsctl --if-exists get Port {} name".format(bond),
                                   module_ignore_errors=True)
        if result['rc'] != 0 or not result['stdout']:
            return None
        return bond

    def get_interface_lacp_rate_mode(self, interface_name):
        """Return the LACP rate ('fast' or 'normal') of the LAG containing interface_name."""
        interface_name = self._interface_name(interface_name)
        bond = self._lacp_bond_for_member(interface_name)
        if bond is None:
            raise NotImplementedError(
                "LACP rate is only supported on cSONiC userspace OVS LAG members; "
                "{} is not one".format(interface_name))
        result = self._docker_exec(
            "ovs-vsctl --if-exists get Port {} other_config:lacp-time".format(bond),
            module_ignore_errors=True)
        # --if-exists makes an unset key succeed with empty output (= OVS default
        # 'slow'), so only a non-zero rc is a real failure (e.g. ovsdb-server or
        # ovs-vswitchd unavailable). Raise instead of reporting a bogus 'normal'.
        if result['rc'] != 0:
            raise Exception("Unable to get interface [{}] lacp rate from bond [{}]: {}".format(
                interface_name, bond, result['stderr']))
        return "fast" if result['stdout'].strip().strip('"') == "fast" else "normal"

    def set_interface_lacp_rate_mode(self, interface_name, mode):
        """Set the LACP rate of the LAG containing interface_name ('fast', or 'normal'/'slow')."""
        interface_name = self._interface_name(interface_name)
        if mode not in ("fast", "normal", "slow"):
            raise ValueError("Unsupported LACP rate mode: {}".format(mode))
        bond = self._lacp_bond_for_member(interface_name)
        if bond is None:
            raise NotImplementedError(
                "LACP rate is only supported on cSONiC userspace OVS LAG members; "
                "{} is not one".format(interface_name))
        lacp_time = "fast" if mode == "fast" else "slow"
        logger.info("CsonicHost [%s] setting LACP rate of %s (%s) to %s",
                    self.container_name, interface_name, bond, lacp_time)
        result = self._docker_exec(
            "ovs-vsctl set Port {} other_config:lacp-time={}".format(bond, lacp_time))
        if result['rc'] != 0:
            raise Exception("Unable to set interface [{}] lacp rate to [{}]: {}".format(
                interface_name, mode, result['stderr']))
        return result

    def _ospf_process(self):
        if not self.bgp_vrf:
            return 'router ospf'
        return 'router ospf vrf {}'.format(self.bgp_vrf)

    def _ospf_interface_options(self, interface):
        if isinstance(interface, dict):
            name = self._interface_name(_sonic_intf_name(interface['name']))
            return name, interface.get('network', name), bool(interface.get('mtu_ignore'))
        name = self._interface_name(_sonic_intf_name(interface))
        return name, name, False

    def _run_ospf_vtysh(self, commands):
        command = 'vtysh {}'.format(
            ' '.join('-c {}'.format(shlex.quote(item)) for item in commands)
        )
        result = self._docker_exec(command, module_ignore_errors=True)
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
        result = self._docker_exec(script, module_ignore_errors=True)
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
        return self._docker_exec(script, module_ignore_errors=True)

    def add_static_route(self, prefix, nexthop, vrf=None):
        """Add an FRR static route used by routing protocol tests."""
        effective_vrf = vrf or self.bgp_vrf
        route = 'ip route {} {}'.format(prefix, nexthop)
        if effective_vrf:
            route = '{} vrf {}'.format(route, effective_vrf)
        return self._run_ospf_vtysh([
            'configure terminal',
            route,
            'do write',
            'end',
        ])

    def get_static_route_state(self, prefix, nexthop, vrf=None):
        """Return whether the exact route that the OSPF fixture would own exists."""
        effective_vrf = vrf or self.bgp_vrf
        route = 'ip route {} {}'.format(prefix, nexthop)
        if effective_vrf:
            route = '{} vrf {}'.format(route, effective_vrf)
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
        effective_vrf = vrf or self.bgp_vrf
        route = 'no ip route {} {}'.format(prefix, nexthop)
        if effective_vrf:
            route = '{} vrf {}'.format(route, effective_vrf)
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
        result = self._docker_exec(starts, module_ignore_errors=True)
        if result.get('rc', 0) != 0:
            return result

        interface_options = [self._ospf_interface_options(interface) for interface in interfaces]
        commands = [
            'configure terminal',
            self._ospf_process(),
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
            commands.append('interface {}'.format(name))
            if mtu_ignore:
                commands.append('ip ospf mtu-ignore')
            if bfd and not name.startswith('Loopback'):
                commands.append('ip ospf bfd')
            commands.append('exit')
        commands.extend(['do write', 'end'])
        return self._run_ospf_vtysh(commands)

    def remove_ospf(self, interfaces=None, area='0.0.0.0', bfd=False):
        """Remove fixture-owned OSPF state without explicit BFD peers."""
        commands = ['configure terminal']
        for interface in reversed(interfaces or []):
            name, _, mtu_ignore = self._ospf_interface_options(interface)
            commands.append('interface {}'.format(name))
            if bfd and not name.startswith('Loopback'):
                commands.append('no ip ospf bfd')
            if mtu_ignore:
                commands.append('no ip ospf mtu-ignore')
            commands.append('exit')
        commands.extend(['no {}'.format(self._ospf_process()), 'do write', 'end'])
        return self._run_ospf_vtysh(commands)

    def config(self, lines=None, parents=None, **kwargs):
        """
        Configure via vtysh (loose compatibility with EOS config style).
        Translates config lines to vtysh commands.

        Config-mode commands (e.g. ``router bgp``, ``bgp graceful-restart``)
        must run inside FRR's configuration mode; vtysh rejects them with
        ``% Unknown command`` when issued at the enable prompt. We therefore
        prepend ``configure terminal`` so ``parents`` and ``lines`` are applied
        in config context, matching how EosHost.config()/SonicHost config work.
        """
        if not lines:
            return {}

        if not self.bgp_vrf and not self.intf_map:
            cmds = ['configure terminal']
            if parents:
                for p in parents:
                    cmds.append(p)
            for line in lines:
                cmds.append(line)

            vtysh_cmd = "vtysh"
            for c in cmds:
                vtysh_cmd += " -c '{}'".format(c)
            return self._docker_exec(vtysh_cmd, **kwargs)

        lines = self._translate_command(lines)
        parents = self._translate_command(parents)
        if parents and not isinstance(parents, list):
            parents = [parents]
        cmds = ['configure terminal']
        if parents:
            for parent in parents:
                if (self.bgp_vrf and re.match(r'^\s*router\s+bgp\s+\d+\s*$', parent)):
                    parent = '{} vrf {}'.format(parent.rstrip(), self.bgp_vrf)
                cmds.append(parent)
        for line in lines:
            cmds.append(line)

        vtysh_cmd = "vtysh"
        for c in cmds:
            vtysh_cmd += " -c '{}'".format(c)
        return self._docker_exec(vtysh_cmd, **kwargs)

    def kill_bgpd(self):
        """Stop the BGP daemon inside the cSONiC container.

        Mirrors SonicHost.kill_bgpd (supervisorctl stop bgpd) so GR tests can
        take the neighbor's bgpd down and bring it back.
        """
        return self._docker_exec("supervisorctl stop bgpd", module_ignore_errors=True)

    def start_bgpd(self):
        """Start the BGP daemon inside the cSONiC container.

        Stock peers retain the existing bgpcfgd path. Converged logical peers
        use an independent frrcfgd path and verify their runtime VRF.
        """
        if not self.bgp_vrf:
            result = self._docker_exec("supervisorctl start bgpd", module_ignore_errors=True)
            if result.get('rc', 1) != 0:
                return result
            # Wait for bgpd to actually be RUNNING before restarting bgpcfgd, rather
            # than relying on timing luck.
            deadline = time.time() + 30
            while time.time() < deadline:
                status = self._docker_exec("supervisorctl status bgpd", module_ignore_errors=True)
                if 'RUNNING' in str(status.get('stdout', '')):
                    break
                time.sleep(2)
            else:
                logger.warning("CsonicHost [%s] start_bgpd: bgpd did not reach RUNNING "
                               "within timeout; restarting bgpcfgd anyway", self.container_name)
            cfg = self._docker_exec("supervisorctl restart bgpcfgd", module_ignore_errors=True)
            if cfg.get('rc', 1) != 0:
                logger.warning("CsonicHost [%s] start_bgpd: bgpcfgd restart failed rc=%s stderr=%s",
                               self.container_name, cfg.get('rc'), cfg.get('stderr', ''))
            return result

        result = self._docker_exec("supervisorctl start bgpd", module_ignore_errors=True)
        if result.get('rc', 1) != 0:
            return result
        deadline = time.time() + 30
        while time.time() < deadline:
            status = self._docker_exec("supervisorctl status bgpd", module_ignore_errors=True)
            if 'RUNNING' in str(status.get('stdout', '')):
                break
            time.sleep(2)
        else:
            logger.warning("CsonicHost [%s] start_bgpd: bgpd did not reach RUNNING "
                           "within timeout; restarting frrcfgd anyway", self.container_name)

        cfg = self._docker_exec("supervisorctl restart frrcfgd", module_ignore_errors=True)
        if cfg.get('rc', 1) != 0:
            logger.warning("CsonicHost [%s] start_bgpd: frrcfgd restart failed rc=%s stderr=%s",
                           self.container_name, cfg.get('rc'), cfg.get('stderr', ''))
            return cfg

        deadline = time.time() + 30
        while time.time() < deadline:
            vrf_status = self._docker_exec(
                "vtysh -c 'show bgp vrf {} summary json'".format(self.bgp_vrf),
                module_ignore_errors=True)
            try:
                summary = json.loads(vrf_status.get('stdout') or '{}')
            except (json.JSONDecodeError, ValueError):
                summary = {}
            if vrf_status.get('rc', 1) == 0 and any(
                    name in ('ipv4Unicast', 'ipv6Unicast')
                    and isinstance(details, dict)
                    for name, details in summary.items()):
                return result
            time.sleep(2)
        return {
            'rc': 1,
            'failed': True,
            'stdout': '',
            'stderr': 'BGP VRF {} did not reappear after restarting frrcfgd'.format(
                self.bgp_vrf),
        }

    def _bgp_summary_peers(self, afi, vrf):
        """Return the FRR BGP summary peers dict for an address family.

        Runs ``show bgp vrf <vrf> <afi> summary json`` via vtysh and returns the
        per-neighbor ``peers`` mapping (keyed by neighbor IP). Returns an empty
        dict if BGP/FRR is not answering or the address family is absent.
        """
        cmd = "vtysh -c 'show bgp vrf {} {} summary json'".format(vrf, afi)
        result = self._docker_exec(cmd, module_ignore_errors=True)
        if result.get('rc') != 0 or not result.get('stdout'):
            return {}
        try:
            data = json.loads(result['stdout'])
        except (json.JSONDecodeError, ValueError):
            return {}
        # FRR nests the summary under an address-family key
        # ("ipv4Unicast"/"ipv6Unicast") rather than EOS's vrfs.<vrf>.peers.
        af_key = 'ipv4Unicast' if afi == 'ipv4' else 'ipv6Unicast'
        return data.get(af_key, {}).get('peers', {}) or {}

    def check_bgp_session_state(self, neigh_ips, neigh_desc=None,
                                state="established", vrf="default"):
        """Check whether the given BGP neighbors are in the target state.

        Mirrors ``EosHost.check_bgp_session_state`` so cSONiC neighbors can be
        used interchangeably by tests (e.g. bgp/test_bgp_gr_helper.py). State is
        read from FRR via vtysh JSON. FRR's summary does not populate a peer
        ``description`` field, so neighbor descriptions are matched only when
        FRR reports one; otherwise the check passes on IP/state alone.

        @param neigh_ips: list of BGP neighbor IPs to verify
        @param neigh_desc: optional list of expected neighbor descriptions
        @param state: target peer state (default "established")
        @param vrf: explicit VRF; defaults to this logical peer's VRF, then default
        @return: True if all neigh_ips are in the target state
        """
        if self.bgp_vrf and vrf == "default":
            vrf = self.bgp_vrf
        neigh_ips = [ip.lower() for ip in neigh_ips]
        neigh_desc = neigh_desc or []
        neigh_ips_ok = []
        neigh_desc_ok = []
        neigh_desc_available = False

        peers = {}
        # Merge both address families. Distinct v4/v6 neighbor IPs make key
        # collisions unexpected, but use update() for both so we never silently
        # drop a v6 peer just because a same-string key appeared under v4.
        for afi in ('ipv4', 'ipv6'):
            for k, v in self._bgp_summary_peers(afi, vrf).items():
                peers[k.lower()] = v

        if not peers:
            # Empty here means either FRR/vtysh did not answer / JSON failed to
            # parse, or no peers are established yet. Under wait_until both look
            # the same, so log so a genuine FRR error is distinguishable from
            # slow convergence.
            logger.warning("CsonicHost [%s] check_bgp_session_state: no peers from "
                           "BGP summary (FRR not answering, parse failure, or none "
                           "established yet)", self.container_name)
            return False

        for k, v in list(peers.items()):
            peer_state = str(v.get('state', '')).lower()
            if peer_state == state.lower():
                if k.lower() in neigh_ips:
                    neigh_ips_ok.append(k.lower())
                desc = v.get('description')
                if desc:
                    neigh_desc_available = True
                    if desc in neigh_desc:
                        neigh_desc_ok.append(desc)

        logger.info("CsonicHost [%s] check_bgp_session_state: neigh_ips_ok=%s "
                    "neigh_desc_available=%s neigh_desc_ok=%s",
                    self.container_name, str(neigh_ips_ok),
                    str(neigh_desc_available), str(neigh_desc_ok))

        if neigh_desc_available and neigh_desc:
            return (len(set(neigh_ips)) == len(set(neigh_ips_ok))
                    and len(neigh_desc) == len(neigh_desc_ok))
        return len(set(neigh_ips)) == len(set(neigh_ips_ok))

    def _bgp_neighbors_json(self, afi, vrf=None):
        """Return FRR's BGP neighbors mapping, optionally scoped to a VRF."""
        effective_vrf = vrf or self.bgp_vrf
        if effective_vrf:
            show = 'show bgp vrf {} {} unicast neighbors json'.format(
                effective_vrf, afi)
        else:
            show = 'show ip bgp neighbors json' if afi == 'ipv4' \
                else 'show bgp ipv6 neighbors json'
        result = self._docker_exec("vtysh -c '{}'".format(show),
                                   module_ignore_errors=True)
        if result.get('rc') != 0 or not result.get('stdout'):
            return {}
        try:
            data = json.loads(result['stdout'])
        except (json.JSONDecodeError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def minigraph_facts(self, host=None, **kwargs):
        """Synthesize minigraph-style BGP facts for this cSONiC neighbor.

        Mirrors the ``minigraph_facts`` Ansible module for the fields tests
        consume from a *neighbor* (e.g. ospf/conftest.py reads
        ``minigraph_bgp`` and matches ``name == duthost.hostname`` to recover the
        DUT's peer address/ASN as seen by this neighbor). A cSONiC neighbor has
        no minigraph XML, so we derive the peer list from FRR: each BGP peer
        yields ``name`` (FRR's advertised peer ``hostname``), ``addr`` (peer IP)
        and ``asn`` (peer ``remoteAs``). Peers whose hostname FRR reports as
        ``Unknown`` (e.g. exabgp route injectors) are still included with that
        name, so only real DUT-facing sessions match ``duthost.hostname``.

        @param host: accepted for signature parity with the Ansible module
                     (callers pass ``host=<hostname>``); unused here.
        @return: dict with a ``minigraph_bgp`` list of {name, addr, asn} entries.
        """
        bgp_sessions = []
        seen = set()
        for afi in ('ipv4', 'ipv6'):
            for ip, info in self._bgp_neighbors_json(afi, self.bgp_vrf).items():
                key = ip.lower() if isinstance(ip, str) else ip
                if not isinstance(info, dict) or key in seen:
                    continue
                seen.add(key)
                remote_as = info.get('remoteAs')
                try:
                    asn = int(remote_as) if remote_as is not None else None
                except (TypeError, ValueError):
                    logger.warning("CsonicHost [%s] minigraph_facts: could not parse "
                                   "remoteAs=%r for peer %s; setting asn=None",
                                   self.container_name, remote_as, ip)
                    asn = None
                bgp_sessions.append({
                    'name': info.get('hostname'),
                    'addr': ip,
                    'asn': asn,
                })
        return {'minigraph_bgp': sorted(bgp_sessions, key=lambda x: str(x['addr']))}

    def fetch(self, src=None, dest=None, **kwargs):
        """
        Copy a file out of the cSONiC container to the local controller, mimicking
        the Ansible ``fetch`` module closely enough for techsupport collection.

        For a local VM host this uses ``docker cp``; for a remote VM host the file
        is first copied to the host's /tmp via ``docker cp`` over SSH and then
        pulled back with ``scp``.
        """
        if not src or not dest:
            return {'failed': True, 'msg': 'fetch requires src and dest'}

        dest_dir = os.path.join(dest, self.container_name)
        os.makedirs(dest_dir, exist_ok=True)
        local_dest = os.path.join(dest_dir, os.path.basename(src))

        try:
            if self.is_local:
                cp_cmd = ['docker', 'cp',
                          '{}:{}'.format(self.container_name, src), local_dest]
                result = subprocess.run(cp_cmd, capture_output=True, text=True,
                                        timeout=kwargs.get('timeout', 120))
            else:
                remote_tmp = '/tmp/{}_{}'.format(self.container_name, os.path.basename(src))
                ssh_base = ['ssh', '-o', 'StrictHostKeyChecking=no',
                            '-o', 'UserKnownHostsFile=/dev/null']
                target = self.vm_host_ip
                if self.vm_host_user:
                    target = '{}@{}'.format(self.vm_host_user, self.vm_host_ip)
                subprocess.run(ssh_base + [target,
                               'docker cp {}:{} {}'.format(self.container_name, src, remote_tmp)],
                               capture_output=True, text=True, timeout=kwargs.get('timeout', 120))
                scp_base = ['scp', '-o', 'StrictHostKeyChecking=no',
                            '-o', 'UserKnownHostsFile=/dev/null',
                            '{}:{}'.format(target, remote_tmp), local_dest]
                result = subprocess.run(scp_base, capture_output=True, text=True,
                                        timeout=kwargs.get('timeout', 120))

            rc = result.returncode
            return {
                'failed': rc != 0,
                'rc': rc,
                'dest': local_dest,
                'stderr': result.stderr.strip(),
            }
        except subprocess.TimeoutExpired:
            logger.error("CsonicHost [%s] fetch timed out: %s", self.container_name, src)
            return {'failed': True, 'msg': 'fetch timed out', 'dest': local_dest}
