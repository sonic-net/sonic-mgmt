"""Unit tests for the EOS SFTP fallback."""

import importlib.util
import os
import stat
import sys
import types
from unittest.mock import Mock, patch
import pytest


_TEST_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(_TEST_DIR))
)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

if "retry" not in sys.modules and importlib.util.find_spec("retry") is None:
    _retry_stub = types.ModuleType("retry")
    _retry_stub.retry = lambda *args, **kwargs: (lambda func: func)
    sys.modules["retry"] = _retry_stub

from tests.common.devices.eos import EosHost  # noqa: E402


def _make_sftp_host():
    host = EosHost.__new__(EosHost)
    host.hostname = "fanout"
    host.mgmt_ip = "10.0.0.1"
    host.eos_user = "admin"
    host.eos_passwd = "password"
    return host


def test_open_ssh_client_delegates_to_paramiko_ssh():
    host = _make_sftp_host()
    client = Mock()
    util_mod = types.ModuleType("tests.common.utilities")
    util_mod.paramiko_ssh = Mock(return_value=client)

    with patch.dict(sys.modules, {"tests.common.utilities": util_mod}):
        assert host._open_ssh_client() is client

    util_mod.paramiko_ssh.assert_called_once_with(
        "10.0.0.1", "admin", "password")


def test_copy_file_to_remote_directory(tmp_path):
    src = tmp_path / "pfc_gen.py"
    src.write_bytes(b"print('pfc')\n")
    host = _make_sftp_host()
    client = Mock()
    sftp = client.open_sftp.return_value
    sftp.stat.return_value.st_mode = stat.S_IFDIR

    with patch.object(EosHost, "_open_ssh_client", return_value=client):
        remote_path = host.copy_file(str(src), "/mnt/flash")

    assert remote_path == "/mnt/flash/pfc_gen.py"
    sftp.put.assert_called_once_with(
        str(src), "/mnt/flash/pfc_gen.py")
    sftp.close.assert_called_once_with()
    client.close.assert_called_once_with()


def test_copy_file_to_explicit_remote_file_path(tmp_path):
    src = tmp_path / "pfc_gen.py"
    src.write_bytes(b"print('pfc')\n")
    host = _make_sftp_host()
    client = Mock()
    sftp = client.open_sftp.return_value
    sftp.stat.side_effect = IOError("No such file")

    with patch.object(EosHost, "_open_ssh_client", return_value=client):
        remote_path = host.copy_file(str(src), "/mnt/flash/pfc_gen.py")

    assert remote_path == "/mnt/flash/pfc_gen.py"
    sftp.put.assert_called_once_with(
        str(src), "/mnt/flash/pfc_gen.py")
    sftp.close.assert_called_once_with()
    client.close.assert_called_once_with()


def test_copy_file_raises_when_local_file_missing(tmp_path):
    missing_src = tmp_path / "missing.py"
    host = _make_sftp_host()

    with patch.object(EosHost, "_open_ssh_client") as open_ssh:
        with pytest.raises(RuntimeError, match="Local file does not exist"):
            host.copy_file(str(missing_src), "/mnt/flash/pfc_gen.py")

    open_ssh.assert_not_called()


def test_copy_file_closes_handles_on_put_error(tmp_path):
    src = tmp_path / "pfc_gen.py"
    src.write_bytes(b"print('pfc')\n")
    host = _make_sftp_host()
    client = Mock()
    sftp = client.open_sftp.return_value
    sftp.stat.side_effect = IOError("No such file")
    sftp.put.side_effect = IOError("Transfer failed")

    with patch.object(EosHost, "_open_ssh_client", return_value=client):
        with pytest.raises(IOError, match="Transfer failed"):
            host.copy_file(str(src), "/mnt/flash/pfc_gen.py")

    sftp.close.assert_called_once_with()
    client.close.assert_called_once_with()
