"""Offline tests for command authorization during TACACS+ failover."""

import ast
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


pytestmark = [pytest.mark.topology("any")]

SOURCE = Path(__file__).resolve().parents[1]
REJECTED = '/usr/bin/cat authorize failed by TACACS+ with given arguments, not executing\n'
NO_SERVER = '/usr/bin/cat not authorized by TACACS+ with given arguments, not executing\n'


@pytest.fixture
def check_cat():
    clock = SimpleNamespace(now=0)

    def advance(seconds):
        clock.now += seconds

    namespace = {"pytest": pytest, "logger": Mock(), "TIMEOUT_LIMIT": 120,
                 "time": SimpleNamespace(monotonic=lambda: clock.now, sleep=advance)}
    # Load just the command checks without importing hardware fixtures.
    for file_name, name in (("utils.py", "ssh_run_command"), ("test_authorization.py", "check_cat_rejected_by_tacacs")):
        path = SOURCE / file_name
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        node = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name)
        exec(compile(ast.Module(body=[node], type_ignores=[]), str(path), "exec"), namespace)
    return namespace["check_cat_rejected_by_tacacs"]


def _client(*responses):
    results = []
    for code, output in responses:
        stdout = StringIO(output)
        stdout.channel = SimpleNamespace(recv_exit_status=Mock(return_value=code))
        results.append((None, stdout, StringIO()))
    return SimpleNamespace(exec_command=Mock(side_effect=results))


def test_retries_no_server_until_server_rejects(check_cat):
    """A temporary connection miss must be followed by an actual rejection."""
    client = _client((1, NO_SERVER), (1, REJECTED))

    check_cat(client, retry_timeout=10)

    assert client.exec_command.call_count == 2


@pytest.mark.parametrize(
    "retry_timeout, responses, expected_calls, error",
    [
        (2, [(1, NO_SERVER), (1, NO_SERVER), (1, REJECTED)], 2, "server to reject cat"),
        (0, [(1, NO_SERVER), (1, REJECTED)], 1, "server to reject cat"),
        (10, [(1, "unexpected response"), (1, REJECTED)], 1, "unexpected response"),
        (10, [(0, NO_SERVER), (1, REJECTED)], 1, "exit code: 0"),
    ],
)
def test_fails_without_a_server_rejection(check_cat, retry_timeout, responses, expected_calls, error):
    """Only the no-server outcome may be retried, and only before the deadline."""
    client = _client(*responses)

    with pytest.raises(pytest.fail.Exception, match=error):
        check_cat(client, retry_timeout=retry_timeout)

    assert client.exec_command.call_count == expected_calls
