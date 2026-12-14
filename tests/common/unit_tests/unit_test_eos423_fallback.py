"""Unit tests for EOS hosts with pre-Ansible-3.8 Python."""

import importlib.util
import os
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


def make_host():
    host = EosHost.__new__(EosHost)
    host.hostname = "fanout"
    host._ansible_python_compatible = None
    return host


def test_run_bash_command_parses_integer_return_code():
    host = make_host()
    host.eos_command = Mock(return_value={"stdout": ["", "output", 0]})

    assert host.run_bash_command("true") == (0, "output")


def test_run_bash_command_parses_escaped_return_code():
    host = make_host()
    host.eos_command = Mock(
        return_value={"stdout": ["", "output", "\x1b[?2004l\n0"]})

    assert host.run_bash_command("true") == (0, "output")


def test_run_bash_command_raises_when_return_code_missing():
    host = make_host()
    host.eos_command = Mock(
        return_value={"stdout": ["", "output", "unexpected"]})

    with pytest.raises(
            RuntimeError, match="Unable to parse EOS bash return code"):
        host.run_bash_command("true")


def test_ansible_python_compatibility_is_cached():
    host = make_host()
    with patch.object(
            host, "run_bash_command",
            return_value=(0, "Python 3.7\n3.7")) as run_bash:
        assert host.has_compatible_ansible_python() is False
        assert host.has_compatible_ansible_python() is False

    run_bash.assert_called_once()


def test_ansible_python_compatibility_true_for_38_and_newer():
    host = make_host()
    with patch.object(
            host, "run_bash_command",
            return_value=(0, "3.9")) as run_bash:
        assert host.has_compatible_ansible_python() is True
        assert host.has_compatible_ansible_python() is True

    run_bash.assert_called_once()


@pytest.mark.parametrize(
    "bash_result",
    [
        (1, "3.11"),
        (0, "not-a-version"),
        (0, ""),
    ],
)
def test_ansible_python_compatibility_false_on_error_or_bad_output(
        bash_result):
    host = make_host()
    with patch.object(host, "run_bash_command", return_value=bash_result):
        assert host.has_compatible_ansible_python() is False
