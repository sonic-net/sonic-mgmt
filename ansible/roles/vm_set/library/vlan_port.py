#!/usr/bin/python

import subprocess
import logging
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
'''

CMD_DEBUG_FNAME = '/tmp/vlan_port.cmds.txt'


logging.basicConfig(
    filename=CMD_DEBUG_FNAME,
    level=logging.DEBUG,
    format="%(asctime)s %(levelname)-8s %(message)s"
)


class VlanPort(object):
    def __init__(self, external_port, vlan_ids, ptf_name=None):
        self.external_port = external_port
        self.vlan_ids = vlan_ids
        self.ptf_name = ptf_name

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

    def ptf_network_namespace(self):
        if not self.ptf_name:
            raise ValueError("A target PTF container is required")
        pid = int(VlanPort.cmd(
            "docker inspect --type container --format '{{.State.Pid}}' %s" % shlex.quote(self.ptf_name)).strip())
        if pid <= 0:
            raise ValueError("Target PTF container %s is not running" % self.ptf_name)
        namespace = os.readlink("/proc/%d/ns/net" % pid)
        if namespace == os.readlink("/proc/self/ns/net"):
            raise ValueError("Target PTF container uses the server network namespace")
        return pid, namespace

    def list_ptf_ports(self):
        pid, namespace = self.ptf_network_namespace()
        allowed = {int(vid) for vid in self.vlan_ids.values()}
        mapping = {}
        for name, vid in self.get_vlan_interfaces(self.external_port, pid).items():
            if vid not in allowed:
                continue
            index = name[3:]
            if not name.startswith("eth") or not index.isdigit() or str(int(index)) != index:
                raise ValueError("Unexpected Generic PTF VLAN interface name: " + name)
            if vid in mapping.values():
                raise ValueError("Duplicate Generic PTF VLAN interface for VLAN %d" % vid)
            mapping[index] = vid
        if os.readlink("/proc/%d/ns/net" % pid) != namespace:
            raise ValueError("Target PTF network namespace changed")
        return mapping

    def create_vlan_ports(self):
        if self.ptf_name is None:
            for vlan_id in self.vlan_ids.values():
                self.create_vlan_port(self.external_port, vlan_id)
            return
        pid, namespace = self.ptf_network_namespace()
        desired = {}
        for index, vlan_id in self.vlan_ids.items():
            index, vid = int(index), int(vlan_id)
            target = "eth%d" % index
            if index < 0 or len(target) > 15 or not 1 <= vid <= 4094:
                raise ValueError("Invalid Generic PTF port index or VLAN mapping")
            if target in desired or vid in desired.values():
                raise ValueError("Duplicate Generic PTF endpoint or VLAN mapping")
            desired[target] = vid
        existing = self.get_vlan_interfaces(self.external_port, pid)
        if (VlanPort.ifconfig("nsenter -t %d -n ifconfig -a" % pid) - set(existing)) & set(desired):
            raise ValueError("Generic PTF target name collision with an unrelated interface")
        reused = set()
        for name, vid in existing.items():
            vlan_port = "%s.%d" % (self.external_port, vid)
            if desired.get(name) == vid and not VlanPort.iface_exists(vlan_port):
                reused.add(vid)
                continue
            if os.readlink("/proc/%d/ns/net" % pid) != namespace:
                raise ValueError("Target PTF network namespace changed")
            VlanPort.iface_down(name, pid=pid)
            VlanPort.cmd("nsenter -t %d -n ip link del %s" % (pid, shlex.quote(name)))
        if os.readlink("/proc/%d/ns/net" % pid) != namespace:
            raise ValueError("Target PTF network namespace changed")
        for vid in desired.values():
            if vid not in reused:
                self.create_vlan_port(self.external_port, vid)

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
        return next((name for name, vid in VlanPort.get_vlan_interfaces(port, pid).items()
                     if vid == int(vlan_id)), None)

    @staticmethod
    def get_vlan_interfaces(port, pid=None):
        command = 'cat /proc/net/vlan/config'
        if pid is not None:
            if not os.path.exists('/proc/net/vlan/config'):
                return {}
            command = 'nsenter -t %d -n %s' % (pid, command)
        out = VlanPort.cmd(command, ignore_error=pid is None)
        if not out.strip():
            logging.debug(
                "VLAN config /proc/net/vlan/config is unavailable or empty; 8021q module may not be loaded")
            return {}

        interfaces = {}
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
                interfaces[vlan_intf] = int(config_vlan_id)
            except ValueError:
                continue

        return interfaces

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
        cmd=dict(required=True, choices=['create', 'remove', 'list', 'list_ptf']),
        external_port=dict(required=True, type='str'),
        vlan_ids=dict(required=True, type='dict'),
        ptf_name=dict(type='str'),
    ))

    # log separator
    logging.info(
        "--------------------------------------------------------------------")

    cmd = module.params['cmd']
    external_port = module.params['external_port']
    vlan_ids = module.params['vlan_ids']

    fp_ports = {}

    vp = VlanPort(external_port, vlan_ids, ptf_name=module.params['ptf_name'])
    try:
        if cmd == "list_ptf":
            module.exit_json(changed=False, ptf_vlan_map=vp.list_ptf_ports())
            return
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
