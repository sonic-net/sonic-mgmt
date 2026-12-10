# Copyright 2026 Nexthop Systems Inc. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""
Unit tests for the rif_port_down fixture in tests/drop_packets/drop_packets.py.

Setup shuts a fanout port and checks the DUT logs oper-down (LogAnalyzer).
A finalizer turns the port back on. These tests cover the setup failure paths:
- fanout port stays up: fail as a testbed problem, not as LogAnalyzerError,
  and the finalizer turns the port back on without expecting a DUT oper-up log;
- fanout port goes down but the DUT log check fails: LogAnalyzerError still
  propagates, and the finalizer turns the port back on.

Follows the repo unit-test convention (unit_test_*.py, unittest.mock).
"""

import os
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..")))

import tests.drop_packets.drop_packets as drop_packets  # noqa: E402
from tests.common.plugins.loganalyzer.loganalyzer import LogAnalyzerError  # noqa: E402

RIF_IFACE = "Ethernet0"
FANOUT_INTF = "Ethernet4"


class FakeLogAnalyzer:
    """Raises LogAnalyzerError on exit when `fail` is set and the DUT didn't log the event."""

    dut_logs_event = True
    instances = []

    def __init__(self, **kwargs):
        self.fail = True
        self.expect_regex = []
        FakeLogAnalyzer.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        if self.fail and not FakeLogAnalyzer.dut_logs_event:
            raise LogAnalyzerError("expected_missing_match")


@pytest.fixture
def env(monkeypatch):
    FakeLogAnalyzer.dut_logs_event = True
    FakeLogAnalyzer.instances = []
    fanout = MagicMock()
    fanout.hostname = "fanout1"
    fanout.os = "sonic"
    fanout.check_intf_link_state.return_value = False  # port is down
    dut = MagicMock(hostname="dut")
    dut.check_intf_link_state.return_value = False  # port is down
    e = SimpleNamespace(fanout=fanout, dut=dut, sleeps=[], wait_timeouts=[])

    def fake_wait_until(timeout, interval, delay, cond):
        e.wait_timeouts.append(timeout)
        return cond()

    monkeypatch.setattr(drop_packets, "LogAnalyzer", FakeLogAnalyzer)
    monkeypatch.setattr(drop_packets, "fanout_switch_port_lookup", lambda *a: (fanout, FANOUT_INTF))
    monkeypatch.setattr(drop_packets.time, "sleep", e.sleeps.append)
    monkeypatch.setattr(drop_packets, "wait_until", fake_wait_until)
    return e


class FakeRequest:
    def __init__(self):
        self.finalizers = []

    def addfinalizer(self, fn):
        self.finalizers.append(fn)

    def finalize(self):
        for fn in reversed(self.finalizers):
            fn()


def _setup(env, request):
    gen = drop_packets.rif_port_down.__wrapped__(
        duthosts={"dut": env.dut},
        enum_rand_one_per_hwsku_frontend_hostname="dut",
        setup={
            "rif_members": {RIF_IFACE: None},
            "mg_facts": {
                "minigraph_neighbors": {RIF_IFACE: {"name": "ARISTA01"}},
                "minigraph_bgp": [{"name": "ARISTA01", "addr": "10.0.0.1"}],
            },
        },
        fanouthosts={},
        request=request,
    )
    return gen, next(gen)


def test_happy_path_polls_fanout_then_dut(env):
    request = FakeRequest()
    gen, ip_dst = _setup(env, request)
    assert ip_dst == "10.0.0.1"
    env.fanout.shutdown.assert_called_once_with(FANOUT_INTF)
    env.fanout.no_shutdown.assert_not_called()
    assert FakeLogAnalyzer.instances[0].fail is True
    # Polls fanout, then DUT, each up to PORT_STATE_UPDATE_INTERNAL; no fixed 30s sleep.
    assert env.wait_timeouts == [drop_packets.PORT_STATE_UPDATE_INTERNAL] * 2
    env.dut.check_intf_link_state.assert_called_with(RIF_IFACE)
    assert drop_packets.PORT_STATE_UPDATE_INTERNAL not in env.sleeps

    with pytest.raises(StopIteration):
        next(gen)
    request.finalize()
    env.fanout.no_shutdown.assert_called_once_with(FANOUT_INTF)


def test_fanout_stays_up_fails_as_testbed_problem(env):
    env.fanout.check_intf_link_state.return_value = True
    FakeLogAnalyzer.dut_logs_event = False  # the DUT link never went down, nor comes back up
    request = FakeRequest()

    with pytest.raises(pytest.fail.Exception, match="testbed/environment problem"):
        _setup(env, request)
    env.dut.check_intf_link_state.assert_not_called()
    # The finalizer reuses the LogAnalyzer instance; its fail flag is restored.
    assert FakeLogAnalyzer.instances[0].fail is True
    # No LogAnalyzerError from the finalizer: it skips the oper-up log check.
    request.finalize()
    env.fanout.no_shutdown.assert_called_once_with(FANOUT_INTF)


def test_dut_log_check_fails_still_restores_port(env):
    env.dut.check_intf_link_state.return_value = True  # fanout went down, DUT port didn't
    FakeLogAnalyzer.dut_logs_event = False
    request = FakeRequest()

    with pytest.raises(LogAnalyzerError):
        _setup(env, request)
    FakeLogAnalyzer.dut_logs_event = True
    request.finalize()
    env.fanout.no_shutdown.assert_called_once_with(FANOUT_INTF)


def test_fanout_without_link_state_sleeps_full_interval(env):
    env.fanout.host = MagicMock(spec=[])  # e.g. AOS: no check_intf_link_state
    env.fanout.os = "aos"

    _, ip_dst = _setup(env, FakeRequest())
    assert ip_dst == "10.0.0.1"
    env.fanout.check_intf_link_state.assert_not_called()
    assert env.wait_timeouts == []
    assert drop_packets.PORT_STATE_UPDATE_INTERNAL in env.sleeps
    env.fanout.no_shutdown.assert_not_called()
