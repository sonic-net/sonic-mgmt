from collections import defaultdict
from dataclasses import dataclass
import logging
from typing import Optional

from tests.common.devices.sonic import SonicHost
from tests.common.devices.onyx import OnyxHost
from tests.common.devices.ixia import IxiaHost
from tests.common.devices.eos import EosHost
from tests.common.devices.aos import AosHost
from tests.common.devices.juniper import JuniperHost

logger = logging.getLogger(__name__)


@dataclass
class SerialPortMapping():
    dut_name: str
    dut_port: int
    baud_rate: int
    flow_control: bool


class FanoutHost(object):
    """
    @summary: Class for Fanout switch

    For running ansible module on the Fanout switch
    """

    def __init__(self, ansible_adhoc, os, hostname, device_type, user, passwd,
                 eos_shell_user=None, eos_shell_passwd=None):
        self.hostname = hostname
        self.type = device_type
        self.host_to_fanout_port_map = {}
        self.fanout_to_host_port_map = {}
        self.serial_port_map: defaultdict[int, Optional[SerialPortMapping]] = defaultdict(lambda: None)

        if os == 'sonic':
            self.os = os
            self.fanout_port_alias_to_name = {}
            self.host = SonicHost(ansible_adhoc, hostname,
                                  ssh_user=user,
                                  ssh_passwd=passwd)
        elif os == 'onyx':
            self.os = os
            self.host = OnyxHost(ansible_adhoc, hostname, user, passwd)
        elif os == 'ixia':
            # TODO: add ixia chassis abstraction
            self.os = os
            self.host = IxiaHost(ansible_adhoc, os, hostname, device_type)
        elif os == 'aos':
            self.os = os
            self.host = AosHost(ansible_adhoc, hostname, user, passwd)
        elif os == 'junos':
            self.os = os
            self.host = JuniperHost(ansible_adhoc, hostname, user, passwd)
        else:
            # Use eos host if the os type is unknown
            self.os = 'eos'
            self.host = EosHost(ansible_adhoc, hostname, user, passwd,
                                shell_user=eos_shell_user, shell_passwd=eos_shell_passwd)
            # Check eos fanout reachability by running show command
            self.host.get_version()

    def __getattr__(self, module_name):
        return getattr(self.host, module_name)

    def get_fanout_os(self):
        return self.os

    def get_fanout_type(self):
        return self.type

    def shutdown(self, interface_name):
        """
        Shuts down the given interface.

        If a list of interfaces is provided, checks if the host object has
        a method that can shut down multiple interfaces at once. If no
        such method is found, an AttributeError is raised
        """
        if isinstance(interface_name, list):
            if self.os == 'sonic':
                interface_name = [self.fanout_port_alias_to_name.get(name, name) for name in interface_name]
            shutdown_multiple = getattr(self.host, "shutdown_multiple", None)
            if callable(shutdown_multiple):
                return shutdown_multiple(interface_name)
            else:
                raise AttributeError("Host of type {} does not contain a"
                                     "'shutdown_multiple' method"
                                     .format(type(self.host)))
        if self.os == 'sonic':
            if interface_name in list(self.fanout_port_alias_to_name.keys()):
                return self.host.shutdown(self.fanout_port_alias_to_name[interface_name])
        if self.os == 'junos':
            return self.host.shutdown(interface_name)

        return self.host.shutdown(interface_name)

    def no_shutdown(self, interface_name):
        """
        Starts up the given interface.

        If a list of interfaces is provided, checks if the host object has
        a method that can startup multiple interfaces at once. If no
        such method is found, an AttributeError is raised
        """
        if isinstance(interface_name, list):
            if self.os == 'sonic':
                interface_name = [self.fanout_port_alias_to_name.get(name, name) for name in interface_name]
            no_shutdown_multiple = getattr(self.host, "no_shutdown_multiple", None)
            if callable(no_shutdown_multiple):
                return no_shutdown_multiple(interface_name)
            else:
                raise AttributeError("Host of type {} does not contain a"
                                     "'no_shutdown_multiple' method"
                                     .format(type(self.host)))

        if self.os == 'sonic':
            if interface_name in list(self.fanout_port_alias_to_name.keys()):
                return self.host.no_shutdown(self.fanout_port_alias_to_name[interface_name])
        if self.os == 'junos':
            return self.host.no_shutdown(interface_name)

        return self.host.no_shutdown(interface_name)

    def check_intf_link_state(self, interface_name):
        return self.host.check_intf_link_state(interface_name)

    def __str__(self):
        return "{ os: '%s', hostname: '%s', device_type: '%s' }" % (self.os, self.hostname, self.type)

    def __repr__(self):
        return self.__str__()

    def add_port_map(self, host_port, fanout_port):
        """
            Fanout switch is build from the connection graph of the
            DUT. So each fanout switch instance is relevant to the
            DUT instance in the test. As result the port mapping is
            unique from the DUT perspective. However, this function
            need update when supporting multiple DUT

            host_port is a encoded string of <host name>|<port name>,
            e.g. sample_host|Ethernet0.
        """
        self.host_to_fanout_port_map[host_port] = fanout_port
        self.fanout_to_host_port_map[fanout_port] = host_port

    def add_serial_port_map(self, host_name: str, host_port: int, fanout_port: int, baud_rate: int, flow_control: bool):
        """
            Record serial port mapping information for a given fanout port.
            Mapping information can be access via self.serial_port_map[fanout_port]
        """

        self.serial_port_map[fanout_port] = SerialPortMapping(
            dut_name=host_name,
            dut_port=host_port,
            baud_rate=baud_rate,
            flow_control=flow_control
        )

    def exec_template(self, ansible_root, ansible_playbook, inventory, **kwargs):
        return self.host.exec_template(ansible_root, ansible_playbook, inventory, **kwargs)

    def get_supported_speeds(self, interface_name):
        """Get supported speeds for a given interface

        Args:
            interface_name (str): Interface name

        Returns:
            list: A list of supported speed strings or None
        """
        return self.host.get_supported_speeds(interface_name)

    def set_auto_negotiation_mode(self, interface_name, mode):
        """Set auto negotiation mode for a given interface

        Args:
            interface_name (str): Interface name
            mode (boolean): True to enable auto negotiation else disable

        Returns:
            boolean: False if the operation is not supported else True
        """
        return self.host.set_auto_negotiation_mode(interface_name, mode)

    def get_auto_negotiation_mode(self, interface_name):
        """Get auto negotiation mode for a given interface

        Args:
            interface_name (str): Interface name

        Returns:
            boolean: True if auto negotiation mode is enabled else False. Return None if
            the auto negotiation mode is unknown or unsupported.
        """
        return self.host.get_auto_negotiation_mode(interface_name)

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
        return self.host.set_speed(interface_name, speed)

    def get_speed(self, interface_name):
        """Get interface speed

        Args:
            interface_name (str): Interface name

        Returns:
            str: SONiC style interface speed value. E.g, 1G=1000, 10G=10000, 100G=100000.
        """
        return self.host.get_speed(interface_name)

    def links_status_down(self, ports):
        """Get interface status
        Args:
            ports (set): Interfaces on one fanout
        Returns:
            True: if all interfaces are down
            False: if any interface is up
        """
        return self.host.links_status_down(ports)

    def links_status_up(self, ports):
        """Get interface status
        Args:
            ports (set): Interfaces on one fanout
        Returns:
            True: if all interfaces are up
            False: if any interface is down
        """
        return self.host.links_status_up(ports)

    def set_port_fec(self, interface_name, mode):
        self.host.set_port_fec(interface_name, mode)

    def is_lldp_disabled(self):
        """Check global LLDP status on the device
        Returns:
            True: if LLDP is disabled
            False: if LLDP is enabled
        """
        return self.host.is_lldp_disabled()
