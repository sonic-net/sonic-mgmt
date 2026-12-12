"""
Base class for console connection of SONiC devices
"""

import logging
import paramiko

from netmiko.cisco_base_connection import CiscoBaseConnection

from .line_watch import LineWatch, PortInUseException

try:
    from netmiko.ssh_exception import NetMikoAuthenticationException
except ImportError:
    from netmiko.exceptions import NetMikoAuthenticationException

# For interactive shell
import sys
import socket
import termios
import tty
import select

logger = logging.getLogger(__name__)

# All supported console types
# Console login via telnet (mad console)
CONSOLE_TELNET = "console_telnet"
# Console login via SSH (digi)
CONSOLE_SSH = "console_ssh"
# Console login via SSH, then login to devices by 'menu ports'
CONSOLE_SSH_MENU_PORTS = "console_ssh_menu_ports"
# Console login via SSH based on port
CONSOLE_SSH_TO_PORT = "console_ssh_to_port"
# Console login via SSH, no stage 2 login (Digi Config Menu)
CONSOLE_SSH_DIGI_CONFIG = "console_ssh_digi_config"
# Console login via SSH, no stage 2 login (SONiC switch config)
CONSOLE_SSH_SONIC_CONFIG = "console_ssh_sonic_config"
# Console login via SSH, no stage 2 login (Cisco switch config)
CONSOLE_SSH_CISCO_CONFIG = "console_ssh_cisco_config"
# Console login via conserver
CONSOLE_CONSERVER = "console_conserver"
# Console login via SSH to Raritan
CONSOLE_SSH_RARITAN_CONFIG = "console_ssh_to_port_raritan_config"


def _parse_disconnect(self, m):
    """Replaces paramiko's Transport._parse_disconnect.

    paramiko's only logs the reason a server gives for disconnecting, so a login the server
    refuses fails with "Authentication failed: transport shut down or saw EOF". Cisco IOS console
    servers refuse a busy line that way, with "Requested line is busy!". Like paramiko does when
    the server refuses a channel, the reason is saved as the transport's exception, which the
    waiting login then raises.
    """
    code = m.get_int()
    desc = m.get_text()
    self._log(logging.INFO, "Disconnect (code {:d}): {}".format(code, desc))
    # Only during the login, where paramiko raises an AuthenticationException anyway: the same
    # exception, with the server's reason. Before and after the login nothing is saved, so
    # paramiko raises what it always did.
    if self.auth_handler is not None and not self.auth_handler.is_authenticated():
        with self.lock:
            self.saved_exception = paramiko.AuthenticationException(
                "Server disconnected (code {:d}): {}".format(code, desc))


paramiko.Transport._parse_disconnect = _parse_disconnect


class BaseConsoleConn(CiscoBaseConnection):

    def __init__(self, **kwargs):
        self.logger = logging.getLogger(__name__)
        # Clear additional args before passing to BaseConsoleConn
        all_passwords = kwargs['console_password']
        key_to_rm = [
            "console_username",
            "console_password",
            "console_host",
            "console_port",
            "sonic_username",
            "sonic_password",
            "console_type",
            "console_device",
            "direct_ssh_port",
        ]
        for key in key_to_rm:
            if key in kwargs:
                del kwargs[key]

        # netmiko's fast_cli=True default silently sets global_delay_factor
        # to 0.1, which shrinks login polling budgets too tightly for
        # serial-console getty timing. Default it off; callers can still
        # opt in via kwargs.
        kwargs.setdefault('fast_cli', False)

        # Allow legacy KEX and host key algorithms for older console servers
        # (e.g. Cisco SSH-2.0-Cisco-1.25) that only support legacy crypto.
        # paramiko 5.x removed these from _preferred_kex, _kex_info,
        # _preferred_keys, _key_info, and RSAKey.HASHES.
        try:
            from paramiko.kex_group14 import KexGroup14SHA256
            from paramiko.kex_gex import KexGexSHA256
            from paramiko.rsakey import RSAKey
            from hashlib import sha1 as _sha1
            from cryptography.hazmat.primitives.hashes import SHA1

            # Reconstruct legacy KEX classes from existing SHA256 variants
            class _KexGroup14SHA1(KexGroup14SHA256):
                name = "diffie-hellman-group14-sha1"
                hash_algo = _sha1

            class _KexGexSHA1(KexGexSHA256):
                name = "diffie-hellman-group-exchange-sha1"
                hash_algo = _sha1

            _legacy_kex = {
                "diffie-hellman-group14-sha1": _KexGroup14SHA1,
                "diffie-hellman-group-exchange-sha1": _KexGexSHA1,
            }
            for kex_name, kex_cls in _legacy_kex.items():
                if kex_name not in paramiko.Transport._preferred_kex:
                    paramiko.Transport._preferred_kex += (kex_name,)
                if kex_name not in paramiko.Transport._kex_info:
                    paramiko.Transport._kex_info[kex_name] = kex_cls

            # Re-enable ssh-rsa host key support
            if "ssh-rsa" not in paramiko.Transport._preferred_keys:
                paramiko.Transport._preferred_keys += ("ssh-rsa",)
            if "ssh-rsa" not in paramiko.Transport._key_info:
                paramiko.Transport._key_info["ssh-rsa"] = RSAKey
            if "ssh-rsa" not in RSAKey.HASHES:
                RSAKey.HASHES["ssh-rsa"] = SHA1
        except Exception as e:
            logger.debug("Could not re-enable legacy SSH algorithms for console: %s", e)

        for i in range(0, len(all_passwords)):
            kwargs['password'] = all_passwords[i]
            # Every read while connecting goes through the watch first; see read_channel().
            self.line_watch = LineWatch()
            try:
                super(BaseConsoleConn, self).__init__(**kwargs)
            except NetMikoAuthenticationException as e:
                # Cisco IOS console servers refuse a busy line while authenticating the login;
                # the reason they give ends netmiko's error (see _parse_disconnect).
                if "Requested line is busy" in str(e):
                    raise PortInUseException("Console server refused the session: Requested line is busy") from e
                if i == len(all_passwords) - 1:
                    raise e
            else:
                break
        # Connected: from here on, what the line shows is the caller's to read.
        self.line_watch = None

    def read_channel(self):
        """Read as netmiko does; while connecting, the line watch sees each new chunk first."""
        # netmiko hands out again the text read_until_pattern() kept in _read_buffer; the rest is new.
        kept = self._read_buffer
        output = super(BaseConsoleConn, self).read_channel()
        if self.line_watch is not None:
            self.line_watch.feed(output[len(kept):])
        return output

    def set_base_prompt(self, pri_prompt_terminator='#',
                        alt_prompt_terminator='$', delay_factor=1):
        return super(BaseConsoleConn, self).set_base_prompt(
            pri_prompt_terminator=pri_prompt_terminator,
            alt_prompt_terminator=alt_prompt_terminator,
            delay_factor=delay_factor)

    def write_and_poll(self, command, pattern):
        """
        Write a command to terminal and poll until expected pattern is found or timeout
        """
        self.write_channel(command + self.RETURN)
        self.read_until_pattern(pattern=pattern)

    def disable_paging(self, command="", delay_factor=1):
        # not supported
        pass

    def find_prompt(self, delay_factor=1, **kwargs):
        return super(BaseConsoleConn, self).find_prompt(delay_factor, **kwargs)

    def clear_buffer(self):
        # todo
        super(BaseConsoleConn, self).clear_buffer()

    def enable(self):
        # not support config mode for now
        pass

    def config_mode(self):
        # not support config mode for now
        pass

    def exit_config_mode(self, exit_config, pattern):
        # not support config mode for now
        pass

    def cleanup(self):
        super(BaseConsoleConn, self).cleanup()

    def disconnect(self):
        super(BaseConsoleConn, self).disconnect()

    def posix_shell(self):
        oldtty = termios.tcgetattr(sys.stdin)
        try:
            tty.setraw(sys.stdin.fileno())
            tty.setcbreak(sys.stdin.fileno())
            self.remote_conn.settimeout(0.0)

            while True:
                r, w, e = select.select([self.remote_conn, sys.stdin], [], [])
                if self.remote_conn in r:
                    try:
                        x = self.remote_conn.recv(1024)
                        if len(x) == 0:
                            sys.stdout.write("\r\n*** EOF\r\n")
                            break

                        x = x.decode('ISO-8859-9')
                        sys.stdout.write(x)
                        sys.stdout.flush()
                    except socket.timeout:
                        pass
                if sys.stdin in r:
                    x = sys.stdin.read(1)
                    if len(x) == 0:
                        break
                    self.remote_conn.send(x)

        finally:
            termios.tcsetattr(sys.stdin, termios.TCSADRAIN, oldtty)
