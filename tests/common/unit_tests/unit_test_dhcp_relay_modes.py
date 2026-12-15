"""Exercise DHCP relay mode selection without a testbed."""

import ast
from contextlib import ExitStack, contextmanager
import ipaddress
import json
from pathlib import Path
import shlex
from unittest.mock import Mock, call

import pytest


TESTS = Path(__file__).resolve().parents[2]


def load_functions(path, names, namespace):
    tree = ast.parse(path.read_text())
    functions = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    for function in functions:
        if function.name in {"enable_sonic_dhcpv4_relay_agent", "native_only_host"}:
            function.decorator_list = []
    exec(compile(ast.Module(body=functions, type_ignores=[]), str(path), "exec"), namespace)


def check(condition, message="Relay check failed"):
    assert condition, message


@pytest.fixture
def relay_helpers():
    namespace = {
        "contextmanager": contextmanager,
        "ExitStack": ExitStack,
        "ipaddress": ipaddress,
        "json": json,
        "shlex": shlex,
        "pytest": pytest,
        "pytest_assert": check,
        "create_checkpoint": Mock(),
        "delete_checkpoint": Mock(),
        "rollback_or_reload": Mock(),
        "restart_dhcp_service": Mock(),
        "wait_until": lambda timeout, interval, delay, predicate: predicate(),
    }
    load_functions(TESTS / "common" / "utilities.py", {"is_ipv4_address"}, namespace)
    load_functions(TESTS / "common" / "dhcp_relay_utils.py", {
        "_validate_relay_types", "_dhcp_server_feature_enabled", "_relay_types_after_sonic_disable",
        "wait_dhcp_relay_ready", "sonic_dhcpv4_flag_config_and_unconfig", "preserve_dhcpv4_relay_config",
        "configured_dhcpv4_relay_type", "dhcpv4_relay_agent_installed",
        "use_isc_dhcpv4_relay", "configure_sonic_dhcpv4_relay", "enable_sonic_dhcpv4_relay_agent",
        "sonic_dhcp_relay_config", "require_dhcpv4_relay_agent",
    }, namespace)
    load_functions(TESTS / "dhcp_relay" / "test_dhcp_relay_migration.py", {
        "native_only_host", "apply_json",
    }, namespace)
    return namespace


def test_uninstalled_isc_is_skipped_before_config_changes(relay_helpers):
    dut = Mock()
    dut.shell.side_effect = [{"rc": 1}, {"rc": 0}]
    request = Mock(keywords={}, fixturenames=[])
    request.getfixturevalue.return_value = "isc-relay-agent"

    fixture = relay_helpers["enable_sonic_dhcpv4_relay_agent"](dut, request)
    with pytest.raises(pytest.skip.Exception):
        next(fixture)

    relay_helpers["create_checkpoint"].assert_not_called()
    relay_helpers["restart_dhcp_service"].assert_not_called()


@pytest.mark.parametrize("selector", [None, "True", "False"])
def test_isc_restores_temporary_fields_before_checkpoint_rollback(relay_helpers, selector):
    dut = Mock()
    dut.shell.return_value = {"rc": 0, "stdout_lines": ["dhcp-relay:dhcp4relay RUNNING"]}
    dut.get_running_config_facts.return_value = {
        "DEVICE_METADATA": {"localhost": {} if selector is None else {"has_sonic_dhcpv4_relay": selector}},
        "VLAN": {"Vlan1000": {"vlanid": "1000"}},
        "DHCPV4_RELAY": {"Vlan1000": {"dhcpv4_servers": ["192.0.2.10"]}},
    }
    dut.get_feature_status.return_value = ({"dhcp_server": "disabled"}, True)
    request = Mock(keywords={}, fixturenames=[])
    request.getfixturevalue.return_value = "isc-relay-agent"

    field = '"DEVICE_METADATA|localhost" "has_sonic_dhcpv4_relay"'
    restore_selector = f"hdel {field}" if selector is None else f"hset {field} {selector}"

    def check_restored_fields(duthost, checkpoint):
        dut.shell.assert_has_calls([
            call("sonic-db-cli CONFIG_DB hset 'VLAN|Vlan1000' dhcp_servers@ 192.0.2.10"),
            call(f'sonic-db-cli CONFIG_DB hset {field} "False"'),
            call(f"sonic-db-cli CONFIG_DB {restore_selector}"),
            call("sonic-db-cli CONFIG_DB hdel 'VLAN|Vlan1000' dhcp_servers@"),
        ])

    relay_helpers["rollback_or_reload"].side_effect = check_restored_fields
    fixture = relay_helpers["enable_sonic_dhcpv4_relay_agent"](dut, request)
    next(fixture)
    fixture.close()

    relay_helpers["restart_dhcp_service"].assert_has_calls([call(dut, ["isc"]), call(dut, ["sonic"])])
    relay_helpers["rollback_or_reload"].assert_called_once_with(dut, "dhcpv4_relay_before_test")


def test_isc_case_recovers_ipv4_helpers_with_an_existing_ipv6_helper(relay_helpers):
    dut = Mock()
    dut.get_running_config_facts.return_value = {
        "VLAN": {
            "Vlan1000": {"dhcp_servers": ["2001:db8::1"]},
            "Vlan1001": {"dhcp_servers": ["2001:db8::2", "192.0.2.30"]},
        },
        "DHCPV4_RELAY": {
            "Vlan1000": {"dhcpv4_servers": ["192.0.2.10", "192.0.2.11"]},
            "Vlan1001": {"dhcpv4_servers": ["192.0.2.20"]},
        },
    }
    dut.get_feature_status.return_value = ({"dhcp_server": "disabled"}, True)

    with relay_helpers["use_isc_dhcpv4_relay"](dut):
        assert dut.shell.call_args_list == [
            call("sonic-db-cli CONFIG_DB hset 'VLAN|Vlan1000' dhcp_servers@ 2001:db8::1,192.0.2.10,192.0.2.11"),
            call('sonic-db-cli CONFIG_DB hset "DEVICE_METADATA|localhost" "has_sonic_dhcpv4_relay" "False"'),
        ]

    assert dut.shell.call_args_list[2:] == [
        call('sonic-db-cli CONFIG_DB hdel "DEVICE_METADATA|localhost" "has_sonic_dhcpv4_relay"'),
        call("sonic-db-cli CONFIG_DB hset 'VLAN|Vlan1000' dhcp_servers@ 2001:db8::1"),
    ]


def test_isc_readiness_rejects_running_native_agent(relay_helpers):
    dut = Mock()
    dut.shell.return_value = {"stdout_lines": ["dhcprelayd RUNNING", "dhcp-relay:dhcp4relay RUNNING"]}

    with pytest.raises(AssertionError):
        relay_helpers["wait_dhcp_relay_ready"](dut, ["isc"])


def test_native_only_mode_does_not_write_the_transition_flag(relay_helpers):
    dut = Mock()
    dut.shell.return_value = {"rc": 1}

    relay_helpers["configure_sonic_dhcpv4_relay"](dut)

    dut.shell.assert_called_once_with("docker exec dhcp_relay test -x /usr/sbin/dhcrelay", module_ignore_errors=True)
    relay_helpers["restart_dhcp_service"].assert_called_once_with(dut, ["sonic"])


def test_native_only_checkpoint_restore_waits_for_native_relay(relay_helpers):
    dut = Mock()
    dut.shell.side_effect = [{"stdout_lines": ["dhcprelayd RUNNING"]}, {"rc": 1}]

    with relay_helpers["preserve_dhcpv4_relay_config"](dut):
        pass

    relay_helpers["rollback_or_reload"].assert_called_once()
    relay_helpers["restart_dhcp_service"].assert_called_once_with(dut, ["sonic"])


def test_native_image_without_either_relay_fails_before_config_changes(relay_helpers):
    dut = Mock()
    dut.stat.return_value = {"stat": {"exists": False}}
    dut.shell.return_value = {"rc": 1}
    request = Mock(keywords={}, fixturenames=[])
    request.getfixturevalue.return_value = "sonic-relay-agent"

    fixture = relay_helpers["enable_sonic_dhcpv4_relay_agent"](dut, request)
    with pytest.raises(pytest.fail.Exception, match="No DHCPv4 relay executable"):
        next(fixture)
    relay_helpers["create_checkpoint"].assert_not_called()
    relay_helpers["restart_dhcp_service"].assert_not_called()


def test_old_isc_only_image_skips_native_cases(relay_helpers):
    dut = Mock()
    dut.stat.return_value = {"stat": {"exists": False}}
    dut.shell.side_effect = [{"rc": 1}, {"rc": 0}]

    with pytest.raises(pytest.skip.Exception, match="sonic DHCPv4 relay is not installed"):
        relay_helpers["require_dhcpv4_relay_agent"](dut, "sonic")


def test_switch_to_native_on_an_isc_default_image(relay_helpers):
    dut = Mock()
    dut.shell.return_value = {"stdout_lines": ["isc-dhcpv4-relay-Vlan1000 RUNNING"], "rc": 0}

    relay_helpers["configure_sonic_dhcpv4_relay"](dut)

    dut.shell.assert_has_calls([
        call("docker exec dhcp_relay test -x /usr/sbin/dhcrelay", module_ignore_errors=True),
        call("docker exec dhcp_relay supervisorctl status", module_ignore_errors=True),
        call('sonic-db-cli CONFIG_DB hset "DEVICE_METADATA|localhost" "has_sonic_dhcpv4_relay" "True"'),
    ])
    relay_helpers["restart_dhcp_service"].assert_called_once_with(dut, ["sonic"])


def test_ipv6_event_finds_vlan_without_isc():
    ns = {}
    load_functions(TESTS / "gnmi" / "events" / "event_utils.py", {"find_test_vlan"}, ns)
    dut = Mock()
    dut.shell.return_value = {"stdout_lines": ["dhcp-relay:dhcp4relay RUNNING", "dhcp-relay:dhcp6relay RUNNING"]}
    dut.get_running_config_facts.return_value = {"DHCP_RELAY": {"Vlan1000": {"dhcpv6_servers": ["2001:db8::1"]}}}
    dut.get_vlan_brief.return_value = {"Vlan1000": {"interface_ipv6": ["2001:db8:1::1/64"]}}

    assert ns["find_test_vlan"](dut, ipv6=True) == {
        "vlan": "Vlan1000",
        "dhcp6relay_process": "dhcp-relay:dhcp6relay",
        "ipv6_address": "2001:db8:1::1/64",
    }


def test_isc_case_does_not_skip_an_image_without_either_relay(relay_helpers):
    dut = Mock()
    dut.shell.return_value = {"rc": 1}
    with pytest.raises(pytest.fail.Exception, match="No DHCPv4 relay executable"):
        relay_helpers["require_dhcpv4_relay_agent"](dut, "isc")


@pytest.mark.parametrize("isc_present", [False, True])
def test_native_only_image_missing_native_relay_fails_even_if_isc_exists(relay_helpers, isc_present):
    dut = Mock()
    dut.stat.return_value = {"stat": {"exists": True}}
    dut.shell.side_effect = [{"rc": 1}, {"rc": 0 if isc_present else 1}]
    with pytest.raises(pytest.fail.Exception, match="Native-only image is missing"):
        relay_helpers["require_dhcpv4_relay_agent"](dut, "sonic")
    relay_helpers["create_checkpoint"].assert_not_called()
    relay_helpers["restart_dhcp_service"].assert_not_called()
    assert dut.shell.call_count == 1


def test_migration_cases_skip_previous_images(relay_helpers):
    dut = Mock()
    dut.stat.return_value = {"stat": {"exists": False}}
    with pytest.raises(pytest.skip.Exception, match="not supported by this image"):
        relay_helpers["native_only_host"](dut)
    dut.shell.assert_not_called()


def test_native_only_contract_rejects_shipped_isc(relay_helpers):
    dut = Mock()
    dut.stat.return_value = {"stat": {"exists": True}}
    dut.shell.return_value = {"rc": 0}
    with pytest.raises(AssertionError, match="still contains ISC"):
        relay_helpers["native_only_host"](dut)


@pytest.mark.parametrize("stage", ["copy", "shell"])
def test_migration_case_removes_temporary_file_after_failure(relay_helpers, stage):
    dut = Mock()
    dut.tempfile.return_value = {"path": "/tmp/relay-migration-test.json"}
    getattr(dut, stage).side_effect = RuntimeError("injected failure")
    with pytest.raises(RuntimeError, match="injected failure"):
        relay_helpers["apply_json"](dut, "config load -y", {})
    dut.file.assert_called_once_with(path="/tmp/relay-migration-test.json", state="absent")
