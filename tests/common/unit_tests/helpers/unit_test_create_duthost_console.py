"""Unit tests for create_duthost_console(): a busy console line is cleared once, then logged in to.

The DUT's console line is on a Cisco IOS console server. While someone else holds the line, the
server refuses the login with "Requested line is busy!", which netmiko reports as an authentication
error ending with that reason. Only netmiko's connect and the clear are faked; ConsoleHost and the
console connection classes are real. An attach (attach_only) goes through the same steps.

Follows the repo unit-test convention (unit_test_*.py, run with --noconftest).
"""
import sys
from pathlib import Path
from unittest import mock

import pytest

_REPO_ROOT = str(Path(__file__).resolve().parents[4])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from netmiko.cisco_base_connection import CiscoBaseConnection  # noqa: E402
from netmiko.exceptions import NetMikoAuthenticationException  # noqa: E402

from tests.common.connections.base_console_conn import CONSOLE_SSH_CISCO_CONFIG  # noqa: E402
from tests.common.connections.ssh_console_conn import SSHConsoleConn  # noqa: E402
from tests.common.helpers import dut_utils  # noqa: E402

PARAMS = dict(console_type="console_ssh", console_host="cs", console_port="27", sonic_username="admin",
              sonic_password=["pw"], console_username="u", console_password=["p"], console_device=None,
              console_direct_ssh_port=None)
GRAPH = {
    "device_console_info": {"dut": {"ManagementIp": "cs/24", "AuthType": ""}},
    "device_console_link": {"dut": {"ConsolePort": {"peerport": "27", "type": "ssh", "proxy": "u", "peerdevice": None,
                                                    "direct_ssh_port": None, "menu_type": "cisco_config"}}},
}
CREDS = {"console_enable_passwd": {"console_ssh": "en"}}
BUSY = ("Authentication to device failed.\n\nCommon causes of this problem are:\n"
        "1. Invalid username and password\n2. Incorrect SSH-key file\n3. Connecting to the wrong device\n\n"
        "Device settings: _ssh cs:22\n\n\nServer disconnected (code 2):  Requested line is busy!")


class _Line(object):
    """The DUT's console line; while it is held, the console server refuses the login as busy."""

    def __init__(self, held, freed_by_clear=True):
        self.held = held
        self.freed_by_clear = freed_by_clear
        self.logins = 0
        self.attaches = 0
        self.clears = []

    def login(self, attach_only):
        if attach_only:
            self.attaches += 1
        else:
            self.logins += 1
        if self.held:
            raise NetMikoAuthenticationException(BUSY)

    def clear(self, **kwargs):
        self.clears.append(kwargs)
        if self.freed_by_clear:
            self.held = False


def _connect(line, creds=CREDS, localhost=None, console_params=PARAMS, **kwargs):
    def netmiko_connect(conn, **conn_kwargs):
        line.login(conn.attach_only)

    duthost = mock.Mock(hostname="dut")
    # dut_utils' logger is mocked: the repo's log format needs a field only its conftest adds.
    with mock.patch.object(CiscoBaseConnection, "__init__", netmiko_connect), \
            mock.patch.object(dut_utils, "duthost_clear_console_port", side_effect=line.clear), \
            mock.patch.object(dut_utils, "logger"), \
            mock.patch.object(dut_utils.time, "sleep"):
        return dut_utils.create_duthost_console(duthost, localhost, GRAPH, creds, console_params=console_params,
                                                **kwargs)


def test_busy_line_is_cleared_then_logged_in():
    line = _Line(held=True)
    assert isinstance(_connect(line), SSHConsoleConn)
    assert line.logins == 2
    assert line.clears == [dict(menu_type=CONSOLE_SSH_CISCO_CONFIG, console_host="cs", console_port="27",
                                console_username="u", console_password=["p"], enable_password="en")]


def test_busy_line_is_cleared_only_once():
    line = _Line(held=True, freed_by_clear=False)
    with pytest.raises(Exception, match="Failed to set up connection to console port"):
        _connect(line)
    assert len(line.clears) == 1
    assert line.logins == 4    # the busy try, then all 3 tries again


def test_busy_line_is_not_cleared_with_clear_port_false():
    line = _Line(held=True)
    with pytest.raises(Exception, match="Failed to set up connection to console port"):
        _connect(line, clear_port=False)
    assert line.clears == []
    assert line.logins == 3


def test_free_line_is_not_cleared():
    line = _Line(held=False)
    assert isinstance(_connect(line), SSHConsoleConn)
    assert line.logins == 1
    assert line.clears == []


def test_busy_line_is_cleared_then_attached_to():
    line = _Line(held=True)
    assert isinstance(_connect(line, attach_only=True), SSHConsoleConn)
    assert (line.attaches, line.logins) == (2, 0)
    assert len(line.clears) == 1


def test_attach_reads_the_console_logins_from_the_host_variables():
    # No creds and no console_params: an attach needs no DUT login, so creds_on_dut() is not needed.
    localhost = mock.Mock()
    localhost.host.options = {"variable_manager": mock.Mock(_hostvars={"dut": {
        "console_login": {"console_ssh": {"user": "u", "passwd": ["p"], "enable_passwd": "en"}}}})}
    line = _Line(held=True)
    console = _connect(line, creds=None, localhost=localhost, console_params=None, attach_only=True, attempts=1)
    assert isinstance(console, SSHConsoleConn)
    assert line.attaches == 2
    assert line.clears == [dict(menu_type=CONSOLE_SSH_CISCO_CONFIG, console_host="cs", console_port="27",
                                console_username="u", console_password=["p"], enable_password="en")]
