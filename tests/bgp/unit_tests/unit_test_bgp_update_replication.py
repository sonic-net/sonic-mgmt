"""Offline regression tests for the prefix-count checks in test_bgp_update_replication.

The production test body and its wait-condition helpers are loaded from the real source file;
only the DUT-facing pieces (wait_until, measure_stats, the BGP summary query and the route
injector) are replaced with recording fakes.
"""

import ast
import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest


TESTS_DIR = Path(__file__).resolve().parents[2]
MODULE_PATH = TESTS_DIR / "bgp" / "test_bgp_update_replication.py"
ASSERTIONS_PATH = TESTS_DIR / "common" / "helpers" / "assertions.py"
PRODUCTION_NAMES = {
    "_check_pfx_received",
    "_check_pfx_withdrawn",
    "test_bgp_update_replication",
}

NUM_ROUTES = 10_000
INTERVALS = [1, 2, 3]
CYCLES = len(INTERVALS) * 20


def _load_pytest_assert():
    spec = importlib.util.spec_from_file_location("_assertions_under_test", ASSERTIONS_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.pytest_assert


class Harness:
    """Runs the production test body with scripted wait results and prefix counts."""

    def __init__(self, received_wait=True, received_count=NUM_ROUTES,
                 withdrawn_wait=True, withdrawn_count=0):
        self.events = []
        self.received_wait = received_wait
        self.received_count = received_count
        self.withdrawn_wait = withdrawn_wait
        self.withdrawn_count = withdrawn_count
        self.phase = None

        injector = SimpleNamespace(
            ip="10.0.0.1",
            announce_routes_batch=lambda routes: self._announce(),
            withdraw_routes_batch=lambda routes: self._withdraw(),
        )
        self.bgp_peers = [injector] + [SimpleNamespace(ip=f"10.0.0.{i}") for i in range(2, 5)]

        namespace = {
            "PEER_COUNT": 16,
            "WAIT_TIMEOUT": 120,
            "logger": SimpleNamespace(info=lambda *a, **k: None),
            "pytest": pytest,
            "pytest_assert": _load_pytest_assert(),
            "tabulate": lambda *a, **k: "",
            "generate_routes": lambda **kwargs: [],
            "is_ipv6_only_topology": lambda tbinfo: False,
            "is_neighbor_sessions_established": lambda duthost, peers: True,
            "wait_until": self._wait_until,
            "measure_stats": self._measure_stats,
            "_get_injector_pfx_count": self._get_injector_pfx_count,
            "BGPNeighbor": object,
            "list": list,
        }
        tree = ast.parse(MODULE_PATH.read_text())
        selected = [
            node for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name in PRODUCTION_NAMES
        ]
        for node in selected:
            # Fixture-decorated helpers are not used here; strip decorators defensively.
            node.decorator_list = []
        exec(compile(ast.Module(body=selected, type_ignores=[]), str(MODULE_PATH), "exec"), namespace)
        self.namespace = namespace

    def _announce(self):
        self.phase = "announce"
        self.events.append("announce")

    def _withdraw(self):
        self.phase = "withdraw"
        self.events.append("withdraw")

    def _wait_until(self, timeout, interval, delay, condition, *args):
        if self.phase == "announce":
            assert condition is self.namespace["_check_pfx_received"]
            assert args[-1] == NUM_ROUTES
            self.events.append("wait_received")
            return self.received_wait
        if self.phase == "withdraw":
            assert condition is self.namespace["_check_pfx_withdrawn"]
            self.events.append("wait_withdrawn")
            return self.withdrawn_wait
        self.events.append("wait_sessions")
        return True

    def _measure_stats(self, duthost, is_ipv6=False):
        self.events.append("measure")
        return {"n": len(self.events)}

    def _get_injector_pfx_count(self, duthost, is_ipv6, injector_ip):
        self.events.append("pfx_query")
        return self.received_count if self.phase == "announce" else self.withdrawn_count

    def run(self):
        self.namespace["test_bgp_update_replication"](
            duthosts={"dut": object()},
            enum_rand_one_per_hwsku_frontend_hostname="dut",
            tbinfo={},
            setup_bgp_peers=self.bgp_peers,
            setup_duthost_intervals=INTERVALS,
        )

    def count(self, name):
        return self.events.count(name)


def _assert_query_follows_measure(events, wait_name):
    """Every post-timeout query must come after the measure_stats() that follows the wait."""
    positions = [i for i, e in enumerate(events) if e == wait_name]
    assert positions
    for pos in positions:
        assert events[pos + 1:pos + 3] == ["measure", "pfx_query"], events[pos:pos + 4]


def test_all_cycles_run_when_waits_succeed():
    harness = Harness()
    harness.run()

    assert harness.count("announce") == CYCLES
    assert harness.count("withdraw") == CYCLES
    assert harness.count("wait_received") == CYCLES
    assert harness.count("wait_withdrawn") == CYCLES
    # initial + after announce + after withdraw per cycle + final
    assert harness.count("measure") == 2 + 2 * CYCLES


def test_no_redundant_query_when_waits_succeed():
    harness = Harness()
    harness.run()

    assert harness.count("pfx_query") == 0


@pytest.mark.parametrize("count", [NUM_ROUTES, NUM_ROUTES + 1])
def test_announcement_timeout_passes_if_count_converged_late(count):
    harness = Harness(received_wait=False, received_count=count)
    harness.run()

    assert harness.count("pfx_query") == CYCLES
    _assert_query_follows_measure(harness.events, "wait_received")


@pytest.mark.parametrize("count", [-1, 0, NUM_ROUTES - 1])
def test_announcement_timeout_fails_if_count_is_short(count):
    harness = Harness(received_wait=False, received_count=count)

    with pytest.raises(pytest.fail.Exception) as exc_info:
        harness.run()

    assert (f"All routes have not been received: pfxRcd '{count}', expected: '{NUM_ROUTES}'"
            in str(exc_info.value))
    assert harness.count("pfx_query") == 1
    assert harness.count("withdraw") == 0
    _assert_query_follows_measure(harness.events, "wait_received")


def test_withdrawal_timeout_passes_if_count_converged_late():
    harness = Harness(withdrawn_wait=False, withdrawn_count=0)
    harness.run()

    assert harness.count("pfx_query") == CYCLES
    _assert_query_follows_measure(harness.events, "wait_withdrawn")


@pytest.mark.parametrize("count", [-1, 1, NUM_ROUTES])
def test_withdrawal_timeout_fails_if_routes_remain(count):
    # -1 is what _get_injector_pfx_count() reports for an unusable summary; it is not 0.
    harness = Harness(withdrawn_wait=False, withdrawn_count=count)

    with pytest.raises(pytest.fail.Exception) as exc_info:
        harness.run()

    assert f"All withdrawals have not been received: pfxRcd '{count}', expected: '0'" in str(exc_info.value)
    assert harness.count("pfx_query") == 1
    assert harness.count("wait_withdrawn") == 1
    _assert_query_follows_measure(harness.events, "wait_withdrawn")
