"""Check that MATCH test teardown and lease handling never lose or touch state they do not own.

Run inside the sonic-mgmt container with::

    python3 -m pytest --noconftest --confcutdir=tests/common/unit_tests \
        tests/common/unit_tests/unit_test_dhcp_server_match_common.py -v
"""

import ast
import os
import random
import re
import shlex
from pathlib import Path
from unittest.mock import Mock

import pytest

MODULE_PATH = Path(__file__).resolve().parents[2] / "dhcp_server" / "dhcp_server_match_common.py"
FUNCTIONS = ["_restore_match_state", "_read_kea_lease_rows", "get_kea_leases",
             "is_test_mac", "cleanup_test_leases", "new_client_mac"]
OWN_MAC, FOREIGN_MAC = "02:dc:00:00:00:01", "02:dc:00:00:00:02"
REPLACED_MAC = "02:dc:00:00:00:03"


def _assert(condition, message="assertion failed"):
    assert condition, message


def _wait_until(timeout, interval, delay, condition, *args):
    return any(condition(*args) for _ in range(3))


@pytest.fixture
def helpers():
    tree = ast.parse(MODULE_PATH.read_text())
    nodes = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in FUNCTIONS]
    namespace = {
        "os": os, "random": random, "shlex": shlex, "pytest": pytest, "logger": Mock(),
        "pytest_assert": _assert, "wait_until": _wait_until, "_TEST_MACS": set(), "TEST_MAC_PREFIX": "02:dc",
        "DHCP_SERVER_CONTAINER": "dhcp_server", "KEA_PROGRAM": "kea", "KEA_LEASE_FILE": "/var/lib/kea/kea-lease.csv",
        "LEASE_READ_TIMEOUT": 1,
    }
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(MODULE_PATH), "exec"), namespace)
    return namespace


def test_tables_are_restored_when_relay_restore_fails(helpers):
    for name in ("_restore_dhcp_tables", "cleanup_test_leases", "_wait_for_original_pools", "_restore_saved_config"):
        helpers[name] = Mock()
    helpers["_restore_relay_flag"] = Mock(side_effect=RuntimeError("dhcp_relay is not ready"))
    duthost = Mock()
    with pytest.raises(pytest.fail.Exception, match="relay agent: dhcp_relay is not ready"):
        helpers["_restore_match_state"](duthost, {"DHCP_SERVER_IPV4": {}}, {}, True, "/tmp/saved")
    helpers["_restore_dhcp_tables"].assert_called_once_with(duthost, {"DHCP_SERVER_IPV4": {}})
    for name in ("cleanup_test_leases", "_wait_for_original_pools", "_restore_saved_config"):
        helpers[name].assert_called_once()


def test_failed_lease_read_is_not_an_empty_database(helpers):
    duthost = Mock()
    duthost.shell.return_value = {"rc": 1, "stdout_lines": [], "stderr": "container is restarting"}
    with pytest.raises(AssertionError, match="container is restarting"):
        helpers["get_kea_leases"](duthost)
    assert duthost.shell.call_count == 3


def _lease_row(ip, mac):
    return "{},{},,600,2000000000,1,0,0,,0,,0".format(ip, mac)


def _cleanup(helpers, rows, state_macs):
    kea_rows = {"rows": rows}
    commands = []

    def shell(cmd, module_ignore_errors=False):
        commands.append(cmd)
        if "supervisorctl stop" in cmd:
            dropped = re.findall(r"02:dc(?::[0-9a-f]{2}){4}", cmd)
            kea_rows["rows"] = [row for row in kea_rows["rows"] if row.split(",")[1] not in dropped]
        if "STATE_DB KEYS" in cmd:
            return {"rc": 0, "stdout_lines": ["DHCP_SERVER_IPV4_LEASE|Vlan1000|" + mac for mac in state_macs]}
        return {"rc": 0, "stdout_lines": list(kea_rows["rows"])}

    helpers["get_kea_config_hash"] = Mock(return_value="hash")
    helpers["_state_db_prefix_lease_keys"] = lambda dut: dut.shell("STATE_DB KEYS")["stdout_lines"]
    helpers["cleanup_test_leases"](Mock(shell=shell))
    return kea_rows["rows"], commands


def test_cleanup_deletes_only_leases_of_macs_generated_by_this_run(helpers):
    helpers["_TEST_MACS"].add(OWN_MAC)
    rows, commands = _cleanup(helpers, [_lease_row("192.0.2.10", OWN_MAC), _lease_row("192.0.2.11", FOREIGN_MAC)],
                              (OWN_MAC, FOREIGN_MAC))
    kea_cleanup = next(cmd for cmd in commands if "supervisorctl stop" in cmd)
    state_del = next(cmd for cmd in commands if "STATE_DB DEL" in cmd)
    assert OWN_MAC in kea_cleanup and FOREIGN_MAC not in kea_cleanup
    assert OWN_MAC in state_del and FOREIGN_MAC not in state_del
    assert rows == [_lease_row("192.0.2.11", FOREIGN_MAC)]


def test_cleanup_drops_older_test_rows_of_a_reused_address(helpers):
    helpers["_TEST_MACS"].update((OWN_MAC, REPLACED_MAC))
    rows, _ = _cleanup(helpers, [_lease_row("192.0.2.10", REPLACED_MAC), _lease_row("192.0.2.10", OWN_MAC)], ())
    assert rows == []


def test_new_client_mac_is_tracked_for_cleanup(helpers):
    mac = helpers["new_client_mac"]()
    assert mac.startswith("02:dc:") and helpers["is_test_mac"](mac.upper())
