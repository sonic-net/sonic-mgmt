"""Offline regressions: pytest --noconftest tests/tacacs/unit_tests/unit_test_ssh_run_command.py.

The unit_test_ prefix keeps this fake-channel suite out of CI impacted-area DUT
scheduling. Run it explicitly with --noconftest to avoid lab autouse fixtures.
"""

import importlib.util
from pathlib import Path
import sys
import threading
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock

import pytest


pytestmark = [pytest.mark.topology("any")]

SOURCE = Path(__file__).resolve().parents[1] / "utils.py"
WINDOW = 2 * 1024 * 1024


def _stub(name, **attrs):
    module = ModuleType(name)
    module.__dict__.update(attrs)
    return module


def _pytest_assert(condition, message=None):
    if not condition:
        pytest.fail(message)


@pytest.fixture
def utils(monkeypatch):
    stubs = {
        "tests.common.errors": _stub("tests.common.errors", RunAnsibleModuleFail=Exception),
        "tests.common.helpers.assertions": _stub("tests.common.helpers.assertions",
                                                 pytest_assert=_pytest_assert),
        "tests.common.helpers.tacacs.tacacs_helper": _stub("tests.common.helpers.tacacs.tacacs_helper",
                                                           start_tacacs_server=None),
        "tests.common.utilities": _stub("tests.common.utilities", wait_until=None, paramiko_ssh=None),
        "ansible.errors": _stub("ansible.errors", AnsibleConnectionFailure=Exception),
    }
    for name, module in stubs.items():
        monkeypatch.setitem(sys.modules, name, module)
    spec = importlib.util.spec_from_file_location("tacacs_utils", SOURCE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def clock(utils, monkeypatch):
    clock = SimpleNamespace(now=0.)

    def sleep(seconds):
        clock.now += seconds

    monkeypatch.setattr(utils, "time", SimpleNamespace(monotonic=lambda: clock.now, sleep=sleep))
    return clock


class Channel:
    """Paramiko-like channel replaying (time, action, value) events.

    "out"/"err" queue data behind a receive window: the remote side only sends
    more once the reader drains it, as sshd does when Paramiko stops reading.
    """

    def __init__(self, clock, events, fail_recv=None, fail_close=None):
        self.clock = clock
        self.events = sorted(events, key=lambda event: event[0])
        self.pending = {"out": [], "err": []}
        self.buffers = {"out": b"", "err": b""}
        self.exit_status = None
        self.eof_received = False
        self.closed = False
        self.fail_recv = fail_recv
        self.fail_close = fail_close

    def _advance(self):
        while self.events and self.events[0][0] <= self.clock.now:
            _, action, value = self.events.pop(0)
            if action in self.pending:
                self.pending[action].append(value)
            elif action == "exit":
                self.exit_status = value
            elif action == "eof":
                self.eof_received = True
        for stream, chunks in self.pending.items():
            while chunks and len(self.buffers[stream]) < WINDOW:
                self.buffers[stream] += chunks.pop(0)

    def _ready(self, stream):
        self._advance()
        return bool(self.buffers[stream])

    def _recv(self, stream, size):
        if self.fail_recv:
            raise self.fail_recv
        data, self.buffers[stream] = self.buffers[stream][:size], self.buffers[stream][size:]
        self._advance()
        return data

    def recv_ready(self):
        return self._ready("out")

    def recv_stderr_ready(self):
        return self._ready("err")

    def recv(self, size):
        return self._recv("out", size)

    def recv_stderr(self, size):
        return self._recv("err", size)

    def exit_status_ready(self):
        self._advance()
        return self.exit_status is not None

    def recv_exit_status(self):
        assert self.exit_status is not None, "recv_exit_status() would block"
        return self.exit_status

    def close(self):
        self.closed = True
        if self.fail_close is not None:
            raise self.fail_close

    def settimeout(self, timeout):
        self.timeout = timeout

    def exec_command(self, command):
        self.command = command


class Transport:
    def __init__(self, channel):
        self.channel = channel

    def is_active(self):
        return True

    def open_session(self, timeout=None):
        self.open_timeout = timeout
        return self.channel


class Client:
    def __init__(self, channel):
        self.transport = Transport(channel)

    def get_transport(self):
        return self.transport


@pytest.mark.parametrize("stream", ["out", "err"])
def test_continuous_output_drain_obeys_deadline(utils, clock, stream):
    class ContinuousChannel(Channel):
        def _ready(self, ready_stream):
            return ready_stream == stream

        def _recv(self, recv_stream, size):
            clock.now += 0.1
            return b"x"

    channel = ContinuousChannel(clock, [])

    with pytest.raises(pytest.fail.Exception, match="timed out after 0.3s"):
        utils.ssh_run_command(Client(channel), "show continuous", timeout=0.3)

    assert channel.closed
    assert clock.now >= 0.3


def test_read_that_crosses_deadline_cannot_return_success(utils, clock):
    class SlowReadChannel(Channel):
        def _recv(self, stream, size):
            clock.now += 1
            return super()._recv(stream, size)

    channel = SlowReadChannel(clock, [(0., "out", b"late\n"), (0., "exit", 0), (0., "eof", None)])

    with pytest.raises(pytest.fail.Exception, match="timed out after 0.5s"):
        utils.ssh_run_command(Client(channel), "show late", timeout=0.5)

    assert channel.closed


def test_exec_request_ack_is_inside_timeout(utils):
    class PendingExecChannel:
        def __init__(self):
            self.closed = False
            self.exec_started = threading.Event()
            self.exec_released = threading.Event()

        def settimeout(self, timeout):
            self.timeout = timeout

        def exec_command(self, command):
            self.exec_started.set()
            self.exec_released.wait()

        def close(self):
            self.closed = True
            self.exec_released.set()

    channel = PendingExecChannel()

    with pytest.raises(pytest.fail.Exception, match="timed out after 0.5s"):
        utils.ssh_run_command(Client(channel), "show no-ack", timeout=0.5)

    assert channel.exec_started.is_set()
    assert channel.closed


def test_large_output_is_drained_without_deadlock(utils, clock):
    chunk = b"x" * 65535 + b"\n"
    count = 200
    events = [(0., "out", chunk) for _ in range(count)]
    events += [(0., "err", b"warning\n"), (0., "exit", 0), (0., "eof", None)]
    channel = Channel(clock, events)

    exit_code, stdout, stderr = utils.ssh_run_command(Client(channel), "show large")

    assert exit_code == 0
    assert stdout.read() == (chunk * count).decode()
    assert stderr.readlines() == ["warning\n"]
    assert channel.closed


def test_output_after_exit_status_is_not_lost(utils, clock):
    events = [(0., "out", b"first\n"), (0., "exit", 0),
              (0.5, "out", b"last\n"), (0.7, "err", b"trailing error\n"), (1.0, "eof", None)]
    channel = Channel(clock, events)

    exit_code, stdout, stderr = utils.ssh_run_command(Client(channel), "show tail")

    assert exit_code == 0
    assert stdout.readlines() == ["first\n", "last\n"]
    assert stderr.readlines() == ["trailing error\n"]


def test_missing_eof_times_out_instead_of_returning_partial_output(utils, clock):
    channel = Channel(clock, [(0., "out", b"partial\n"), (0., "exit", 0)])

    with pytest.raises(pytest.fail.Exception, match="timed out after 5s"):
        utils.ssh_run_command(Client(channel), "show hang", timeout=5)

    assert channel.closed
    assert 5 <= clock.now < 6


def test_channel_error_propagates_without_waiting_for_timeout(utils, clock):
    channel = Channel(clock, [(0., "out", b"data\n")], fail_recv=EOFError("connection dropped"))

    with pytest.raises(EOFError, match="connection dropped"):
        utils.ssh_run_command(Client(channel), "show drop")

    assert clock.now == 0


@pytest.mark.parametrize(
    "fail_recv, expected_error, message",
    [
        pytest.param(None, pytest.fail.Exception, "Command timed out after 5s: show failure", id="timeout"),
        pytest.param(EOFError("connection dropped"), EOFError, "connection dropped", id="receive-error"),
    ],
)
def test_close_error_preserves_command_failure(utils, clock, monkeypatch, fail_recv, expected_error, message):
    logger = Mock()
    monkeypatch.setattr(utils, "logger", logger)
    close_error = utils.paramiko.SSHException("close failed")
    channel = Channel(clock, [(0., "out", b"partial\n")], fail_recv=fail_recv, fail_close=close_error)

    with pytest.raises(expected_error, match=message):
        utils.ssh_run_command(Client(channel), "show failure", timeout=5)

    assert channel.closed
    logger.warning.assert_called_once_with("Failed to close SSH channel after command failure: %s", close_error)


def test_close_error_propagates_after_command_completion(utils, clock):
    channel = Channel(clock, [(0., "exit", 0), (0., "eof", None)],
                      fail_close=utils.paramiko.SSHException("close failed"))

    with pytest.raises(utils.paramiko.SSHException, match="close failed"):
        utils.ssh_run_command(Client(channel), "show complete")


def test_verify_reports_exit_code_and_output(utils, clock):
    events = [(0., "out", b"out\n"), (0., "err", b"denied\n"), (0., "exit", 1), (0., "eof", None)]
    channel = Channel(clock, events)

    with pytest.raises(pytest.fail.Exception, match="exit code: 1, stdout: out\n, stderr: denied\n"):
        utils.ssh_run_command(Client(channel), "show denied", verify=True)
