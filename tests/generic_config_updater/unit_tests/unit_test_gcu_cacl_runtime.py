"""Offline unit and negative-control tests for GCU CACL runtime optimization."""

import ast
import difflib
import logging
from pathlib import Path
import threading
import time
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


REPO_ROOT = Path(__file__).parents[3]
GU_UTILS_PATH = REPO_ROOT / "tests/common/gu_utils.py"
TEST_CACL_PATH = REPO_ROOT / "tests/generic_config_updater/test_cacl.py"


def _pytest_assert(condition, message=""):
    if not condition:
        pytest.fail(message)


def _load_nodes(path, names, namespace):
    """Load selected top-level defs/classes/assignments without DUT imports."""
    tree = ast.parse(path.read_text())
    selected = []
    found = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in names:
            selected.append(node)
            found.add(node.name)
        elif isinstance(node, ast.Assign):
            targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
            if any(t in names for t in targets):
                selected.append(node)
                found.update(t for t in targets if t in names)
    assert found == set(names), f"Missing symbols in {path}: {set(names) - found}"
    mod = ast.Module(body=selected, type_ignores=[])
    exec(compile(mod, str(path), "exec"), namespace)
    return namespace


def _load_gu_utils_harness():
    ns = {
        "json": __import__("json"),
        "logging": logging,
        "time": time,
        "logger": logging.getLogger("test_gu_utils"),
        "get_gcu_timeout": lambda duthost: 2,
    }
    return _load_nodes(GU_UTILS_PATH, {"_wait_for_async_result", "apply_patch"}, ns)


def _load_cacl_harness(
    create_checkpoint=None,
    delete_checkpoint=None,
    rollback_or_reload=None,
    wait_until=None,
):
    def _default_wait_until(timeout, interval, delay, condition, *args, **kwargs):
        return bool(condition(*args, **kwargs))

    ns = {
        "difflib": difflib,
        "logging": logging,
        "pytest": pytest,
        "logger": logging.getLogger("test_cacl"),
        "pytest_assert": _pytest_assert,
        "create_checkpoint": create_checkpoint or Mock(),
        "delete_checkpoint": delete_checkpoint or Mock(),
        "rollback_or_reload": rollback_or_reload or Mock(),
        "wait_until": wait_until or _default_wait_until,
        "_get_redfish_feature_state": lambda dut: getattr(dut, "redfish_state", "disabled"),
    }
    return _load_nodes(
        TEST_CACL_PATH,
        {
            "_CACL_STATE_DELIMITER",
            "get_cacl_state",
            "_CaclBaselineCache",
            "check_original_and_current_cacl_state",
            "setup_env",
        },
        ns,
    )


class _EventAsyncResult:
    """Thread-backed AsyncResult double supporting wait(timeout), ready(), get()."""

    def __init__(self, delay_s, result=None, error=None):
        self._event = threading.Event()
        self._result = result
        self._error = error
        if delay_s is not None:
            timer = threading.Timer(delay_s, self._event.set)
            timer.daemon = True
            timer.start()

    def ready(self):
        return self._event.is_set()

    def wait(self, timeout=None):
        self._event.wait(timeout)

    def get(self):
        if self._error is not None:
            raise self._error
        return self._result


class _NoWaitAsyncResult:
    """AsyncResult double without wait() to test fallback polling."""

    def __init__(self, ready_after_calls=2, result=None):
        self._calls = 0
        self._ready_after = ready_after_calls
        self._result = result

    def ready(self):
        self._calls += 1
        return self._calls >= self._ready_after

    def get(self):
        return self._result


class _FakeDut:
    def __init__(self, hostname="dut-bmc", bmc=True, redfish_state="disabled", shell_fn=None):
        self.hostname = hostname
        self._bmc = bmc
        self.redfish_state = redfish_state
        self._shell_fn = shell_fn
        self.shell_calls = []

    def is_bmc(self):
        return self._bmc

    def shell(self, cmd, **kwargs):
        self.shell_calls.append(cmd)
        if self._shell_fn is not None:
            return self._shell_fn(cmd, **kwargs)
        return {"rc": 0, "stdout": ""}


def _make_state_output(rules, tables, delimiter="__SONIC_MGMT_CACL_STATE_SPLIT__"):
    return {"rc": 0, "stdout": "\n".join(list(rules) + [delimiter] + list(tables))}


# --- gu_utils._wait_for_async_result & apply_patch tests ---


def test_wait_for_async_result_wakes_immediately():
    ns = _load_gu_utils_harness()
    async_res = _EventAsyncResult(delay_s=0.05, result={"rc": 0, "stdout": "Patch applied successfully"})

    t0 = time.monotonic()
    completed = ns["_wait_for_async_result"](async_res, timeout=10, log_interval=10)
    elapsed = time.monotonic() - t0

    assert completed is True
    assert elapsed < 1.0, f"Expected immediate wake-up, took {elapsed:.3f}s"


def test_wait_for_async_result_timeout_enforced():
    ns = _load_gu_utils_harness()
    async_res = _EventAsyncResult(delay_s=None)  # never completes

    t0 = time.monotonic()
    completed = ns["_wait_for_async_result"](async_res, timeout=0.15, log_interval=10)
    elapsed = time.monotonic() - t0

    assert completed is False
    assert elapsed >= 0.14


def test_wait_for_async_result_fallback_without_wait_method():
    ns = _load_gu_utils_harness()
    async_res = _NoWaitAsyncResult(ready_after_calls=3, result={"rc": 0})

    assert ns["_wait_for_async_result"](async_res, timeout=2, log_interval=10) is True


def test_apply_patch_returns_result_and_cleans_pool():
    ns = _load_gu_utils_harness()
    pool = Mock()
    expected = {"rc": 0, "stdout": "Patch applied successfully"}
    async_res = _EventAsyncResult(delay_s=0.02, result=expected)
    duthost = Mock()
    duthost.shell.return_value = (pool, async_res)

    out = ns["apply_patch"](duthost, [{"op": "add", "path": "/x", "value": 1}], "/tmp/patch.json")

    assert out == expected
    duthost.copy.assert_called_once()
    pool.terminate.assert_called_once()
    pool.join.assert_called_once()


def test_apply_patch_raises_timeout_and_cleans_pool():
    ns = _load_gu_utils_harness()
    ns["get_gcu_timeout"] = lambda duthost: 0.12
    pool = Mock()
    async_res = _EventAsyncResult(delay_s=None)
    duthost = Mock()
    duthost.shell.return_value = (pool, async_res)

    with pytest.raises(TimeoutError, match="Command execution timeout"):
        ns["apply_patch"](duthost, [{"op": "add", "path": "/x", "value": 1}], "/tmp/patch.json")

    pool.terminate.assert_called_once()
    pool.join.assert_called_once()


def test_apply_patch_propagates_worker_exception_and_cleans_pool():
    ns = _load_gu_utils_harness()
    pool = Mock()
    async_res = _EventAsyncResult(delay_s=0.01, error=RuntimeError("ssh transport error"))
    duthost = Mock()
    duthost.shell.return_value = (pool, async_res)

    with pytest.raises(RuntimeError, match="ssh transport error"):
        ns["apply_patch"](duthost, [{"op": "add", "path": "/x", "value": 1}], "/tmp/patch.json")

    pool.terminate.assert_called_once()
    pool.join.assert_called_once()


# --- test_cacl.get_cacl_state & check_original_and_current_cacl_state tests ---


def test_get_cacl_state_parses_rules_and_tables_in_single_shell_call():
    ns = _load_cacl_harness()
    rules = ["-P INPUT ACCEPT", "-A INPUT -p tcp --dport 22 -j ACCEPT"]
    tables = ["NTP_ACL", "SNMP_ACL", "SSH_ONLY"]
    dut = _FakeDut(shell_fn=lambda cmd, **kw: _make_state_output(rules, tables))

    got_rules, got_tables = ns["get_cacl_state"](dut, "")

    assert got_rules == rules
    assert got_tables == tables
    assert len(dut.shell_calls) == 1


def test_get_cacl_state_handles_empty_tables_and_fails_on_error_or_missing_delimiter():
    ns = _load_cacl_harness()
    dut_empty = _FakeDut(shell_fn=lambda cmd, **kw: _make_state_output(["-P INPUT ACCEPT"], []))
    got_rules, got_tables = ns["get_cacl_state"](dut_empty, "")
    assert got_rules == ["-P INPUT ACCEPT"]
    assert got_tables == []

    dut_rc = _FakeDut(shell_fn=lambda cmd, **kw: {"rc": 1, "stdout": ""})
    with pytest.raises(pytest.fail.Exception):
        ns["get_cacl_state"](dut_rc, "")

    dut_bad_delim = _FakeDut(shell_fn=lambda cmd, **kw: {"rc": 0, "stdout": "-P INPUT ACCEPT"})
    with pytest.raises(pytest.fail.Exception, match="Missing CACL state delimiter"):
        ns["get_cacl_state"](dut_bad_delim, "")


def test_check_original_and_current_cacl_state_detects_iptables_or_table_mismatch():
    ns = _load_cacl_harness()
    orig_rules = ["-P INPUT ACCEPT", "-A INPUT -j ACCEPT"]
    orig_tables = ["SSH_ONLY", "SNMP_ACL"]

    dut_match = _FakeDut(shell_fn=lambda cmd, **kw: _make_state_output(orig_rules, orig_tables))
    assert ns["check_original_and_current_cacl_state"](dut_match, orig_rules, orig_tables, "") is True

    dut_bad_rules = _FakeDut(shell_fn=lambda cmd, **kw: _make_state_output(["-P INPUT DROP"], orig_tables))
    assert ns["check_original_and_current_cacl_state"](dut_bad_rules, orig_rules, orig_tables, "") is False

    dut_bad_tables = _FakeDut(shell_fn=lambda cmd, **kw: _make_state_output(orig_rules, ["SSH_ONLY"]))
    assert ns["check_original_and_current_cacl_state"](dut_bad_tables, orig_rules, orig_tables, "") is False


# --- _CaclBaselineCache & setup_env lifecycle / negative-control tests ---


def _run_setup_env(ns, cache, dut, node_name="test_cacl_tc1_acl_table_suite", prefix=""):
    import inspect
    req = SimpleNamespace(node=SimpleNamespace(originalname=node_name))
    fn = ns["setup_env"]
    raw_fn = getattr(fn, "__wrapped__", fn)
    if "request" in inspect.signature(raw_fn).parameters:
        gen = raw_fn(req, {dut.hostname: dut}, dut.hostname, None, prefix, cache)
    else:
        gen = raw_fn({dut.hostname: dut}, dut.hostname, None, prefix, cache)
    next(gen)
    return gen


def test_setup_env_reuses_verified_checkpoint_across_clean_tests_and_deletes_on_module_teardown():
    create_cp = Mock()
    delete_cp = Mock()
    rollback = Mock()
    ns = _load_cacl_harness(
        create_checkpoint=create_cp,
        delete_checkpoint=delete_cp,
        rollback_or_reload=rollback,
    )
    rules = ["-P INPUT ACCEPT"]
    tables = ["SSH_ONLY"]
    dut = _FakeDut(shell_fn=lambda cmd, **kw: _make_state_output(rules, tables))
    cache = ns["_CaclBaselineCache"]()

    for _ in range(3):
        gen = _run_setup_env(ns, cache, dut)
        with pytest.raises(StopIteration):
            next(gen)

    # Checkpoint created once, rolled back on every test, verified on every test,
    # and NOT deleted until module teardown.
    assert create_cp.call_count == 1
    assert rollback.call_count == 3
    assert delete_cp.call_count == 0
    # 1 initial setup snapshot + 3 teardown verification snapshots = 4 total shell calls
    assert len(dut.shell_calls) == 4

    # Module teardown deletes the active checkpoint.
    cache.invalidate(delete_remote=True)
    assert delete_cp.call_count == 1
    assert cache.checkpoint_active is False


def test_setup_env_invalidates_and_recreates_checkpoint_on_redfish_state_change():
    create_cp = Mock()
    delete_cp = Mock()
    rollback = Mock()
    ns = _load_cacl_harness(
        create_checkpoint=create_cp,
        delete_checkpoint=delete_cp,
        rollback_or_reload=rollback,
    )
    dut = _FakeDut(
        redfish_state="disabled",
        shell_fn=lambda cmd, **kw: _make_state_output(["-P INPUT ACCEPT"], ["SSH_ONLY"]),
    )
    cache = ns["_CaclBaselineCache"]()

    gen1 = _run_setup_env(ns, cache, dut)
    with pytest.raises(StopIteration):
        next(gen1)
    assert create_cp.call_count == 1
    assert delete_cp.call_count == 0

    # Simulate cacl_protocol[REDFISH] enabling FEATURE.redfish before next test.
    dut.redfish_state = "enabled"
    gen2 = _run_setup_env(ns, cache, dut)
    with pytest.raises(StopIteration):
        next(gen2)

    assert delete_cp.call_count == 1
    assert create_cp.call_count == 2
    assert rollback.call_count == 2


def test_setup_env_invalidates_cache_when_rollback_fails():
    create_cp = Mock()
    delete_cp = Mock(
        side_effect=[
            pytest.fail.Exception("Failed to find the checkpoint file: test"),
            RuntimeError("checkpoint gone"),
            None,
        ]
    )
    rollback = Mock(
        side_effect=[
            pytest.fail.Exception("config rollback failed 1"),
            pytest.fail.Exception("config rollback failed 2"),
            None,
        ]
    )
    ns = _load_cacl_harness(
        create_checkpoint=create_cp,
        delete_checkpoint=delete_cp,
        rollback_or_reload=rollback,
    )
    dut = _FakeDut(shell_fn=lambda cmd, **kw: _make_state_output(["-P INPUT ACCEPT"], ["SSH_ONLY"]))
    cache = ns["_CaclBaselineCache"]()

    # First test: rollback fails AND delete_checkpoint raises pytest.fail.Exception (BaseException);
    # original rollback failure must still propagate and cache must be invalidated.
    gen1 = _run_setup_env(ns, cache, dut)
    with pytest.raises(pytest.fail.Exception, match="config rollback failed 1"):
        next(gen1)

    assert cache.checkpoint_active is False
    assert cache.verified_clean is False

    # Second test: rollback fails AND delete_checkpoint raises RuntimeError;
    # original rollback failure must still propagate and cache must be invalidated.
    gen2 = _run_setup_env(ns, cache, dut)
    with pytest.raises(pytest.fail.Exception, match="config rollback failed 2"):
        next(gen2)

    assert cache.checkpoint_active is False
    assert cache.verified_clean is False

    # Third test: must capture fresh snapshot + checkpoint and succeed cleanly.
    gen3 = _run_setup_env(ns, cache, dut)
    with pytest.raises(StopIteration):
        next(gen3)

    assert create_cp.call_count == 3
    assert delete_cp.call_count == 2
    assert rollback.call_count == 3


def test_setup_env_invalidates_cache_when_post_rollback_verification_fails():
    create_cp = Mock()
    delete_cp = Mock()
    rollback = Mock()
    responses = [
        _make_state_output(["-P INPUT ACCEPT"], ["SSH_ONLY"]),  # test 1 setup
        _make_state_output(["-P INPUT DROP"], ["SSH_ONLY"]),    # test 1 teardown mismatch
        _make_state_output(["-P INPUT ACCEPT"], ["SSH_ONLY"]),  # test 2 fresh setup
        _make_state_output(["-P INPUT ACCEPT"], ["SSH_ONLY"]),  # test 2 teardown match
    ]
    idx = {"i": 0}

    def _shell(cmd, **kw):
        out = responses[idx["i"]]
        idx["i"] += 1
        return out

    ns = _load_cacl_harness(
        create_checkpoint=create_cp,
        delete_checkpoint=delete_cp,
        rollback_or_reload=rollback,
    )
    dut = _FakeDut(shell_fn=_shell)
    cache = ns["_CaclBaselineCache"]()

    gen1 = _run_setup_env(ns, cache, dut)
    with pytest.raises(pytest.fail.Exception, match="don't match the original ones"):
        next(gen1)

    assert cache.checkpoint_active is False
    assert cache.verified_clean is False
    assert delete_cp.call_count == 1

    gen2 = _run_setup_env(ns, cache, dut)
    with pytest.raises(StopIteration):
        next(gen2)

    assert create_cp.call_count == 2


# --- Source-contract negative controls ---


def test_cacl_preserves_all_scenarios_protocols_and_negative_windows():
    src = TEST_CACL_PATH.read_text()
    tree = ast.parse(src)
    func_names = {node.name for node in tree.body if isinstance(node, ast.FunctionDef)}

    for required in (
        "test_cacl_tc1_acl_table_suite",
        "test_cacl_tc2_acl_rule_test",
        "test_cacl_tc3_acl_all",
        "test_cacl_redfish_feature_gating",
    ):
        assert required in func_names, f"Missing required test function: {required}"

    # All 5 cacl_protocol parameters preserved.
    assert 'params=["SSH", "NTP", "SNMP", "EXTERNAL_CLIENT", "REDFISH"]' in src
    # Negative observation window in test_cacl_redfish_feature_gating preserved.
    assert "pytest_assert(not wait_until(10, 2, 0, redfish_rule_present)" in src
    # caclmgrd UPDATE_DELAY_SECS stabilization sleep preserved.
    assert "time.sleep(1)" in src
