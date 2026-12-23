"""
Unit tests for the link-up timing helpers of ``TestPvst`` in test_stp_pvst.py.

The portfast checks time a port from link up to FORWARDING. On hardware the
link itself can take seconds to come up or drop again shortly after, and that
must not be read as a spanning tree fault. The helpers are run here against a
scripted port state and a virtual clock.

The two methods, the module constants and ``wait_until`` are taken from the
shipping source with ``ast`` and executed on their own, because importing the
test module or ``tests.common`` pulls in paramiko, scapy and ansible.

Run with::

    python3 -m pytest --noconftest tests/stp/unit_tests/unit_test_pvst_link_timing.py -v
"""
import ast
import logging
import sys
import traceback
from pathlib import Path

import pytest

# tests/pytest.ini formats logs with %(funcNamewithModule)s, added by a plugin
# --noconftest does not load. Supply it here or any log call in the code under
# test dies in the formatter.
_ORIGINAL_RECORD_FACTORY = logging.getLogRecordFactory()


def _record_factory(*args, **kwargs):
    record = _ORIGINAL_RECORD_FACTORY(*args, **kwargs)
    record.funcNamewithModule = "%s.%s" % (record.module, record.funcName)
    return record


logging.setLogRecordFactory(_record_factory)

_STP_DIR = Path(__file__).resolve().parents[1]
_TESTS_DIR = _STP_DIR.parent
_TEST_MODULE = _STP_DIR / "test_stp_pvst.py"
_UTILITIES = _TESTS_DIR / "common" / "utilities.py"
_ASSERTIONS = _TESTS_DIR / "common" / "helpers" / "assertions.py"

_METHODS = ("_seconds_to_forwarding_after_link_up", "_wait_link_steady")


class FakeClock:
    """A `time` module whose clock only moves when someone sleeps."""

    def __init__(self):
        self.now = 0.0

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def _function(path, name):
    tree = ast.parse(path.read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise LookupError(name)


def _load(clock):
    """Build a class holding the two shipping methods, bound to `clock`."""
    namespace = {"time": clock, "sys": sys, "traceback": traceback, "pytest": pytest,
                 "logger": logging.getLogger("pvst_link_timing")}
    exec(compile(_ASSERTIONS.read_text(), str(_ASSERTIONS), "exec"), namespace)

    module = ast.Module(body=[_function(_UTILITIES, "wait_until")], type_ignores=[])
    exec(compile(module, str(_UTILITIES), "exec"), namespace)

    tree = ast.parse(_TEST_MODULE.read_text())
    constants = [n for n in tree.body if isinstance(n, ast.Assign)
                 and all(isinstance(t, ast.Name) and t.id.isupper() for t in n.targets)]
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "TestPvst")
    methods = [n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name in _METHODS]
    assert len(methods) == len(_METHODS)
    holder = ast.ClassDef(name="Timing", bases=[], keywords=[], body=methods, decorator_list=[])
    module = ast.Module(body=constants + [holder], type_ignores=[])
    exec(compile(ast.fix_missing_locations(module), str(_TEST_MODULE), "exec"), namespace)
    return namespace


class ScriptedPort:
    """Answers get_port_state from a timeline of (from_second, state)."""

    def __init__(self, timing_cls, clock, timeline):
        self.clock = clock
        self.timeline = sorted(timeline)
        self.timing = timing_cls()
        self.timing.get_port_state = self.get_port_state

    def get_port_state(self, duthost, vlan_id, port):
        state = "DISABLED"
        for start, value in self.timeline:
            if self.clock.now >= start:
                state = value
        return state


@pytest.fixture
def env():
    clock = FakeClock()
    namespace = _load(clock)

    def make(timeline):
        return ScriptedPort(namespace["Timing"], clock, timeline)

    make.link_up_limit = namespace["LINK_UP_LIMIT"]
    return make


def _to_forwarding(env, timeline, limit):
    port = env(timeline)
    return port.timing._seconds_to_forwarding_after_link_up(None, 1000, "Ethernet40", limit)


def test_prompt_link_portfast_times_from_link_up(env):
    took = _to_forwarding(env, [(1, "LISTENING"), (3, "LEARNING"), (5, "FORWARDING")], 10)
    assert took == pytest.approx(4, abs=0.5)


def test_slow_link_up_is_not_counted(env):
    # The link takes 10 s to come up; portfast then forwards 4 s later.
    took = _to_forwarding(env, [(10, "LISTENING"), (12, "LEARNING"), (14, "FORWARDING")], 10)
    assert took == pytest.approx(4, abs=0.5)


def test_link_drop_restarts_the_clock(env):
    # Up, down again 4 s later for 7 s, then up and forwarding in 4 s.
    timeline = [(1, "LISTENING"), (3, "LEARNING"), (5, "DISABLED"),
                (12, "LISTENING"), (14, "LEARNING"), (16, "FORWARDING")]
    took = _to_forwarding(env, timeline, 10)
    assert took == pytest.approx(4, abs=0.5)


def test_slow_transition_is_still_caught(env):
    # A port that takes two full forward delays fails the fast limit.
    took = _to_forwarding(env, [(1, "LISTENING"), (16, "LEARNING"), (31, "FORWARDING")], 10)
    assert took is None


def test_slow_transition_is_measured_under_the_slow_limit(env):
    took = _to_forwarding(env, [(1, "LISTENING"), (16, "LEARNING"), (31, "FORWARDING")], 60)
    assert took == pytest.approx(30, abs=0.5)


def test_link_up_late_in_the_window_is_still_timed(env):
    # The link comes up 2 s before the overall deadline and forwards 4 s later.
    up = env.link_up_limit + 10 - 2
    took = _to_forwarding(env, [(up, "LISTENING"), (up + 4, "FORWARDING")], 10)
    assert took == pytest.approx(4, abs=0.5)


def test_link_that_never_comes_up_blames_the_link(env):
    with pytest.raises(pytest.fail.Exception, match="the link, not spanning tree"):
        _to_forwarding(env, [], 10)


def test_steady_waits_out_a_drop(env):
    port = env([(0, "FORWARDING"), (2, "DISABLED"), (4, "FORWARDING")])
    port.timing._wait_link_steady(None, 1000, "Ethernet40", hold=5)
    assert port.clock.now >= 9


def test_steady_fails_on_a_link_that_keeps_dropping(env):
    timeline = [(t, "FORWARDING" if t % 4 == 0 else "DISABLED") for t in range(0, 400, 2)]
    port = env(timeline)
    with pytest.raises(pytest.fail.Exception, match="never held FORWARDING"):
        port.timing._wait_link_steady(None, 1000, "Ethernet40", hold=5)
