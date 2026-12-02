#!/usr/bin/python

import subprocess
import logging
import json
import os
import shlex
import traceback

from ansible.module_utils.basic import AnsibleModule

DOCUMENTATION = '''
module: vlan_port
version_added: "0.1"
author: Guohan Lu (gulv@microsoft.com)
short_description: Get/Create/Remove vlan tunnel port in the test server for physical DUT
'''

EXAMPLES = '''
- name: Set front panel port for vlan tunnel
  vlan_port:
    external_port: "{{ external_port }}"
    vlan_ids: "{{ device_vlan_list }}"
    cmd: "list"
'''

DOCUMENTATION = '''
    - external_port: external port
    - vlan_ids:      vlan list
    - ptf_name:      optional target PTF container for already-bound VLANs
    - reconcile_ptf_names: align reused VLAN names with single-DUT Generic PTF indices
'''

CMD_DEBUG_FNAME = '/tmp/vlan_port.cmds.txt'


logging.basicConfig(
    filename=CMD_DEBUG_FNAME,
    level=logging.DEBUG,
    format="%(asctime)s %(levelname)-8s %(message)s"
)


class VlanPort(object):
    def __init__(self, external_port, vlan_ids, ptf_name=None, reconcile_ptf_names=False):
        self.external_port = external_port
        self.vlan_ids = vlan_ids
        self.ptf_name = ptf_name
        self.reconcile_ptf_names = reconcile_ptf_names

        return

    def up_external_port(self):
        if VlanPort.iface_exists(self.external_port):
            VlanPort.iface_up(self.external_port)

        return

    def create_vlan_port(self, port, vlan_id):
        vlan_port = "%s.%d" % (port, vlan_id)
        existing_vlan_intf = VlanPort.get_vlan_intf(port, vlan_id)
        if existing_vlan_intf == vlan_port:
            VlanPort.iface_up(vlan_port)
            return
        elif existing_vlan_intf is not None:
            self.destroy_vlan_port(existing_vlan_intf)
        elif VlanPort.iface_exists(vlan_port):
            raise ValueError("Interface %s exists but is not VLAN %d on %s" % (vlan_port, vlan_id, port))

        try:
            VlanPort.cmd('ip link add link %s name %s type vlan id %d' % (port, vlan_port, vlan_id))
        except Exception as detail:
            # Allow benign races where another process created the interface.
            if VlanPort.get_vlan_intf(port, vlan_id) == vlan_port:
                logging.debug("VLAN interface %s already exists after add failure: %s", vlan_port, detail)
            else:
                raise
        VlanPort.iface_up(vlan_port)

        return

    def destroy_vlan_port(self, vlan_port):
        if VlanPort.iface_exists(vlan_port):
            VlanPort.iface_down(vlan_port)
            VlanPort.cmd('ip link del %s' % vlan_port)

        return

    def create_vlan_ports(self):
        pid = None
        if self.ptf_name is not None:
            pid = int(VlanPort.cmd(
                "docker inspect --type container --format '{{.State.Pid}}' %s" % shlex.quote(self.ptf_name)).strip())
            if pid <= 0:
                raise ValueError("Target PTF container %s is not running" % self.ptf_name)
            namespace = os.readlink("/proc/%d/ns/net" % pid)
            if namespace == os.readlink("/proc/self/ns/net"):
                raise ValueError("Target PTF container uses the server network namespace")
        if self.reconcile_ptf_names:
            if pid is None:
                raise ValueError("PTF name reconciliation requires a target container")
            self.reconcile_vlan_port_names(pid, namespace)
        for vlan_id in self.vlan_ids.values():
            if pid is not None:
                if os.readlink("/proc/%d/ns/net" % pid) != namespace:
                    raise ValueError("Target PTF network namespace changed")
                existing = VlanPort.get_vlan_intf(self.external_port, vlan_id, pid=pid)
                if existing is not None:
                    vlan_port = "%s.%d" % (self.external_port, vlan_id)
                    if VlanPort.iface_exists(vlan_port):
                        raise ValueError("VLAN %d is in the PTF but root interface %s also exists" %
                                         (vlan_id, vlan_port))
                    logging.info("Reusing VLAN %s/%d in target PTF %s as %s",
                                 self.external_port, vlan_id, self.ptf_name, existing)
                    continue
            self.create_vlan_port(self.external_port, vlan_id)

    def reconcile_vlan_port_names(self, pid, namespace):
        def run(*arguments):
            if os.readlink("/proc/%d/ns/net" % pid) != namespace:
                raise ValueError("Target PTF network namespace changed")
            return VlanPort.cmd("nsenter -t %d -n %s" %
                                (pid, " ".join(shlex.quote(str(value)) for value in arguments)))

        requests, targets, vids = [], set(), set()
        for index, vlan_id in self.vlan_ids.items():
            index, vlan_id = int(index), int(vlan_id)
            target = "eth%d" % index
            if index < 0 or len(target) > 15 or not 1 <= vlan_id <= 4094:
                raise ValueError("Invalid Generic PTF port index or VLAN mapping")
            if target in targets or vlan_id in vids:
                raise ValueError("Duplicate Generic PTF endpoint or VLAN mapping")
            targets.add(target)
            vids.add(vlan_id)
            existing = VlanPort.get_vlan_intf(self.external_port, vlan_id, pid=pid)
            if existing is not None and VlanPort.iface_exists("%s.%d" % (self.external_port, vlan_id)):
                raise ValueError("VLAN %d exists in both the root and PTF namespaces" % vlan_id)
            requests.append((existing, target))

        links = json.loads(run("ip", "-j", "link", "show"))
        if not isinstance(links, list) or any(
                not isinstance(row, dict) or not isinstance(row.get("ifname"), str)
                or not isinstance(row.get("flags"), list) for row in links):
            raise ValueError("Invalid target PTF interface metadata")
        interfaces = {row["ifname"]: row for row in links}
        owned = {name for name, _ in requests if name is not None}
        if targets & (set(interfaces) - owned):
            raise ValueError("Generic PTF target name collision with an unrelated interface")
        if owned - set(interfaces):
            raise ValueError("Target PTF VLAN interfaces changed during reconciliation")

        moves, reserved = [], set(interfaces) | targets
        number = 0
        for existing, target in requests:
            if existing is None or existing == target:
                continue
            temporary = "vlan_tmp%d" % number
            while temporary in reserved:
                number += 1
                temporary = "vlan_tmp%d" % number
            reserved.add(temporary)
            moves.append((existing, temporary, target, "UP" in interfaces[existing]["flags"]))

        staged, completed, disabled = [], [], []
        try:
            # Vacate every source name before assigning targets, including cyclic swaps.
            for existing, temporary, target, was_up in moves:
                if was_up:
                    run("ip", "link", "set", "dev", existing, "down")
                    disabled.append(existing)
                run("ip", "link", "set", "dev", existing, "name", temporary)
                staged.append((existing, temporary, target, was_up))
            for existing, temporary, target, was_up in staged:
                run("ip", "link", "set", "dev", temporary, "name", target)
                completed.append((existing, temporary, target, was_up))
            for _, _, target, was_up in completed:
                if was_up:
                    run("ip", "link", "set", "dev", target, "up")
        except Exception as error:
            rollback = []
            for _, temporary, target, _ in reversed(completed):
                rollback.extend([
                    ("ip", "link", "set", "dev", target, "down"),
                    ("ip", "link", "set", "dev", target, "name", temporary),
                ])
            rollback.extend(("ip", "link", "set", "dev", temporary, "name", existing)
                            for existing, temporary, _, _ in reversed(staged))
            rollback.extend(("ip", "link", "set", "dev", existing, "up") for existing in disabled)
            failures = []
            for arguments in rollback:
                try:
                    run(*arguments)
                except Exception as restore_error:
                    failures.append(str(restore_error))
            detail = "; rollback failed: " + "; ".join(failures) if failures else ""
            raise RuntimeError("PTF VLAN name reconciliation failed: %s%s" % (error, detail)) from error

    def remove_vlan_ports(self):
        for vlan_id in self.vlan_ids.values():
            vlan_port = "%s.%d" % (self.external_port, vlan_id)
            existing_vlan_intf = VlanPort.get_vlan_intf(self.external_port, vlan_id)
            if existing_vlan_intf is not None:
                self.destroy_vlan_port(existing_vlan_intf)
            else:
                self.destroy_vlan_port(vlan_port)

    @staticmethod
    def ifconfig(cmdline):
        out = VlanPort.cmd(cmdline)

        ifaces = set()

        rows = out.split('\n')
        for row in rows:
            if len(row) == 0:
                continue
            terms = row.split()
            if not row[0].isspace():
                ifaces.add(terms[0].rstrip(':'))

        return ifaces

    @staticmethod
    def iface_up(iface_name, pid=None):
        return VlanPort.iface_updown(iface_name, 'up', pid)

    @staticmethod
    def iface_down(iface_name, pid=None):
        return VlanPort.iface_updown(iface_name, 'down', pid)

    @staticmethod
    def iface_exists(iface_name):
        try:
            iface = VlanPort.ifconfig("ifconfig -a %s" % iface_name)
        except Exception:
            iface = None
        return bool(iface)

    @staticmethod
    def get_vlan_intf(port, vlan_id, pid=None):
        command = 'cat /proc/net/vlan/config'
        if pid is not None:
            if not os.path.exists('/proc/net/vlan/config'):
                return None
            command = 'nsenter -t %d -n %s' % (pid, command)
        out = VlanPort.cmd(command, ignore_error=pid is None)
        if not out.strip():
            logging.debug(
                "VLAN config /proc/net/vlan/config is unavailable or empty; 8021q module may not be loaded")
            return None

        lines = out.splitlines()
        for line in lines:
            if '|' not in line:
                continue

            items = [item.strip() for item in line.split('|')]
            if len(items) != 3:
                continue

            vlan_intf = items[0]
            config_vlan_id = items[1]
            config_port = items[2]

            if config_port != port:
                continue

            try:
                if int(config_vlan_id) == int(vlan_id):
                    return vlan_intf
            except ValueError:
                continue

        return None

    @staticmethod
    def iface_updown(iface_name, state, pid):
        if pid is None:
            return VlanPort.cmd('ip link set %s %s' % (iface_name, state))
        else:
            return VlanPort.cmd('nsenter -t %s -n ip link set %s %s' % (pid, iface_name, state))

    @staticmethod
    def cmd(cmdline, ignore_error=False):
        logging.debug("CMD: %s", cmdline)
        process = subprocess.Popen(  # nosemgrep: subprocess-shell-true
            cmdline, stdout=subprocess.PIPE,
            stdin=subprocess.PIPE, stderr=subprocess.PIPE, shell=True)  # nosemgrep: subprocess-shell-true
        stdout, stderr = process.communicate()
        ret_code = process.returncode

        if ret_code != 0 and not ignore_error:
            raise Exception("ret_code=%d, error message=%s. cmd=%s" %
                            (ret_code, stderr, cmdline))

        if ret_code == 0:
            logging.info("OUTPUT: %s", stdout)
        else:
            logging.error("ERR: %s", stderr)

        return stdout.decode('utf-8')


def main():

    module = AnsibleModule(argument_spec=dict(
        cmd=dict(required=True, choices=['create', 'remove', 'list']),
        external_port=dict(required=True, type='str'),
        vlan_ids=dict(required=True, type='dict'),
        ptf_name=dict(type='str'),
        reconcile_ptf_names=dict(type='bool', default=False),
    ))

    # log separator
    logging.info(
        "--------------------------------------------------------------------")

    cmd = module.params['cmd']
    external_port = module.params['external_port']
    vlan_ids = module.params['vlan_ids']

    fp_ports = {}

    vp = VlanPort(external_port, vlan_ids, ptf_name=module.params['ptf_name'],
                  reconcile_ptf_names=module.params.get('reconcile_ptf_names', False))
    try:
        vp.up_external_port()
        if cmd == "create":
            vp.create_vlan_ports()
        elif cmd == "remove":
            vp.remove_vlan_ports()

        fp_port_templ = external_port + ".%s"
        for a_port_index, vid in vlan_ids.items():
            fp_ports[a_port_index] = fp_port_templ % vid

        module.exit_json(changed=False, ansible_facts={
                         'dut_fp_ports': fp_ports})
    except Exception as detail:
        module.fail_json(msg="ERROR: %s, TRACEBACK: %s" %
                         (repr(detail), traceback.format_exc()))


if __name__ == "__main__":
    main()
