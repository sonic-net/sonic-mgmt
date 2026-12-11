import ast
import fnmatch
import logging
import re
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


SOURCE = Path(__file__).resolve().parents[3] / "qos" / "qos_sai_base.py"


def pytest_assert(condition, message):
    assert condition, message


@pytest.fixture
def lookup():
    # Execute the real methods without importing the integration-test dependencies.
    tree = ast.parse(SOURCE.read_text())
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "QosSaiBase")
    cls.bases = []
    cls.body = [node for node in cls.body if isinstance(node, ast.FunctionDef)
                and node.name in ("__getBufferProfile", "__computeBufferThreshold")]
    namespace = {"re": re, "six": SimpleNamespace(PY2=False, text_type=str), "logger": logging.getLogger(__name__),
                 "pytest_assert": pytest_assert, "check_qos_db_fv_reference_with_table": lambda dut: dut.reference}
    exec(compile(ast.Module(body=[cls], type_ignores=[]), str(SOURCE), "exec"), namespace)
    instance = namespace["QosSaiBase"]()
    instance.isBufferInApplDb = lambda dut: dut.db == "0"
    instance._QosSaiBase__updateVoidRoidParams = Mock()
    return instance._QosSaiBase__getBufferProfile


def make_dut(db, bindings, reference=False, voq=False):
    table = "BUFFER_QUEUE_TABLE" if db == "0" else "BUFFER_QUEUE"
    separator = ":" if db == "0" else "|"
    profile_prefix = "BUFFER_PROFILE_TABLE:" if db == "0" else "BUFFER_PROFILE|"
    pool_prefix = "BUFFER_POOL_TABLE:" if db == "0" else "BUFFER_POOL|"
    port = "dut:Asic0:Ethernet32" if voq else "Ethernet32"
    entries = {table + separator + port + separator + key: {"profile": profile_prefix + profile
               if reference else profile} for key, profile in bindings.items()}
    entries[profile_prefix + "q_lossy_profile"] = {
        "pool": pool_prefix + "egress_lossy_pool" if reference else "egress_lossy_pool",
        "dynamic_th": "3", "size": "0"}
    entries[pool_prefix + "egress_lossy_pool"] = {"size": "54540288"}

    def run_redis_cmd(argv):
        assert argv[:3] == ["redis-cli", "-n", db]
        command, key = argv[3:5]
        if command == "KEYS":
            return [name for name in entries if fnmatch.fnmatchcase(name, key)]
        value = entries.get(key, {})
        if command == "HGET":
            return [value[argv[5]]] if value.get(argv[5]) else []
        assert command == "HGETALL"
        return [item for pair in value.items() for item in pair]

    dut = SimpleNamespace(
        db=db, reference=reference, entries=entries,
        run_redis_cmd=Mock(side_effect=run_redis_cmd),
        sonichost=SimpleNamespace(
            facts={"switch_type": "voq" if voq else "switch", "platform": "x86_64-mlnx_msn4700-r0"},
            is_multi_asic=False, hostname="dut"))
    return dut, table, separator, profile_prefix


@pytest.mark.parametrize("db", ["0", "4"])
@pytest.mark.parametrize("reference", [False, True])
@pytest.mark.parametrize("queue,range_key", [
    ("0", "0-2"), ("1", "0-2"), ("2", "0-2"), ("5", "5-6"), ("6", "5-6")])
def test_queue_range_returns_real_threshold(lookup, db, reference, queue, range_key):
    dut, table, _, prefix = make_dut(db, {range_key: "q_lossy_profile"}, reference)
    profile = lookup(dut, "202605", table, "Ethernet32", queue)
    assert profile["profileName"] == prefix + "q_lossy_profile"
    assert profile["static_th"] == 48480256


@pytest.mark.parametrize("db", ["0", "4"])
@pytest.mark.parametrize("key", ["1", "0-2"])
def test_existing_key_needs_no_range_search(lookup, db, key):
    dut, table, _, _ = make_dut(db, {key: "q_lossy_profile", "0-3": "other_profile"})
    assert lookup(dut, "202605", table, "Ethernet32", key)["static_th"] == 48480256
    assert not any(call.kwargs["argv"][3] == "KEYS" for call in dut.run_redis_cmd.call_args_list)


@pytest.mark.parametrize("db", ["0", "4"])
@pytest.mark.parametrize("bindings", [{}, {"5-6": "q_lossy_profile"},
                                      {"0-2": "q_lossy_profile", "1-3": "other_profile"},
                                      {"bad-range": "q_lossy_profile", "2-0": "q_lossy_profile"}])
def test_missing_or_ambiguous_queue_fails(lookup, db, bindings):
    dut, table, _, _ = make_dut(db, bindings)
    with pytest.raises(AssertionError, match="Expected one buffer queue range"):
        lookup(dut, "202605", table, "Ethernet32", "1")


def test_range_without_profile_binding_fails(lookup):
    dut, table, separator, _ = make_dut("0", {})
    dut.entries[table + separator + "Ethernet32:0-2"] = {}
    with pytest.raises(AssertionError, match="Missing buffer profile binding"):
        lookup(dut, "202605", table, "Ethernet32", "1")


def test_missing_profile_contents_fail(lookup):
    dut, table, _, _ = make_dut("0", {"0-2": "missing_profile"})
    with pytest.raises(AssertionError, match="empty or missing"):
        lookup(dut, "202605", table, "Ethernet32", "1")


def test_absent_lossless_pg_keeps_compatibility_profile(lookup):
    dut, _, _, _ = make_dut("0", {})
    profile = lookup(dut, "202605", "BUFFER_PG_TABLE", "Ethernet32", "3-4")
    assert profile["profileName"] == "BUFFER_PROFILE_TABLE:pg_lossless_0_0m_profile"
    assert profile["static_th"] == "0"


def test_voq_system_port_range(lookup):
    dut, table, _, _ = make_dut("0", {"0-2": "q_lossy_profile"}, voq=True)
    assert lookup(dut, "202605", table, "Ethernet32", "1")["static_th"] == 48480256
