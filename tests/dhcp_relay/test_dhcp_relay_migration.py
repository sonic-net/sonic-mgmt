"""Exercise native-only relay configuration paths on the installed image."""

import copy
import json
import shlex

import pytest

from tests.common.dhcp_relay_utils import (
    dhcpv4_relay_agent_installed,
    preserve_dhcpv4_relay_config,
    require_dhcpv4_relay_agent,
    wait_dhcp_relay_ready,
)
from tests.common.helpers.assertions import pytest_assert


pytestmark = [
    pytest.mark.topology("t0", "m0"),
    pytest.mark.disable_loganalyzer,  # Invalid imports and patches are intentional.
]


@pytest.fixture
def native_only_host(duthost):
    if not duthost.stat(path="/usr/share/sonic/dhcpv4-relay-native-only")["stat"]["exists"]:
        pytest.skip("Native-only relay migration is not supported by this image")
    require_dhcpv4_relay_agent(duthost, "sonic")
    pytest_assert(not dhcpv4_relay_agent_installed(duthost, "isc"), "Native-only image still contains ISC relay")
    return duthost


@pytest.fixture
def relay_config(native_only_host):
    config = native_only_host.get_running_config_facts()
    for vlan, row in config.get("DHCPV4_RELAY", {}).items():
        if row.get("dhcpv4_servers"):
            break
    else:
        pytest.skip("No external DHCPv4 relay is configured")
    with preserve_dhcpv4_relay_config(native_only_host):
        yield native_only_host, config, vlan, copy.deepcopy(row)


def apply_json(duthost, command, data):
    path = duthost.tempfile(state="file", suffix=".json")["path"]
    try:
        duthost.copy(content=json.dumps(data), dest=path)
        return duthost.shell(command + " " + shlex.quote(path), module_ignore_errors=True)
    finally:
        duthost.file(path=path, state="absent")


def test_migration_readiness_matches_current_boot(native_only_host):
    boot = native_only_host.command("cat /proc/sys/kernel/random/boot_id")["stdout"].strip()
    values = {}
    for field in ("state", "boot_id"):
        values[field] = native_only_host.command(
            "sonic-db-cli STATE_DB HGET 'DHCP_RELAY_MIGRATION|STATE' " + field)["stdout"].strip()
    pytest_assert(values == {"state": "ready", "boot_id": boot}, "Relay conversion is not ready for this boot")
    wait_dhcp_relay_ready(native_only_host, ["sonic"])


def test_native_fragment_with_metadata_preserves_helpers(relay_config):
    duthost, config, vlan, row = relay_config
    hop_count = "8" if row.get("max_hop_count") != "8" else "7"
    result = apply_json(duthost, "config load -y", {
        "DEVICE_METADATA": {"localhost": {"hostname": config["DEVICE_METADATA"]["localhost"]["hostname"]}},
        "DHCPV4_RELAY": {vlan: {"max_hop_count": hop_count}},
    })
    pytest_assert(result["rc"] == 0, result.get("stdout", "") + result.get("stderr", ""))
    row["max_hop_count"] = hop_count
    pytest_assert(duthost.get_running_config_facts()["DHCPV4_RELAY"][vlan] == row,
                  "Partial native import lost helpers or options")


def test_legacy_fragment_replaces_options_and_keeps_other_vlans(relay_config):
    duthost, config, vlan, row = relay_config
    helpers = list(reversed(row["dhcpv4_servers"]))
    result = apply_json(duthost, "config load -y", {
        "DEVICE_METADATA": {"localhost": {"has_sonic_dhcpv4_relay": "true"}},
        "VLAN": {vlan: {"dhcp_servers": helpers}},
        "DHCPV4_RELAY": {vlan: {"dhcpv4_servers": ["198.51.100.254"], "max_hop_count": "2"}},
    })
    pytest_assert(result["rc"] == 0, result.get("stdout", "") + result.get("stderr", ""))
    expected = copy.deepcopy(config["DHCPV4_RELAY"])
    expected[vlan] = {"dhcpv4_servers": helpers, "max_hop_count": "10", "agent_relay_mode": "discard"}
    actual = duthost.get_running_config_facts()
    pytest_assert(actual["DHCPV4_RELAY"] == expected,
                  "Legacy import used dormant native options or changed another VLAN")
    pytest_assert("dhcp_servers" not in actual["VLAN"][vlan], "Converted IPv4 helpers remain in the legacy field")


def test_invalid_helper_import_preserves_running_config(relay_config):
    duthost, config, vlan, _ = relay_config
    result = apply_json(duthost, "config load -y", {"VLAN": {vlan: {"dhcp_servers": ["invalid"]}}})
    pytest_assert(result["rc"] != 0, "Invalid helper import unexpectedly succeeded")
    pytest_assert(duthost.get_running_config_facts() == config, "Rejected import changed running configuration")


def test_gcu_cannot_remove_downgrade_compatibility_field(relay_config):
    duthost, config, _, _ = relay_config
    path = "/DEVICE_METADATA/localhost/has_sonic_dhcpv4_relay"
    pytest_assert(config["DEVICE_METADATA"]["localhost"].get("has_sonic_dhcpv4_relay") == "True",
                  "Native-only image is missing its downgrade compatibility value")
    result = apply_json(duthost, "config apply-patch", [{"op": "remove", "path": path}])
    pytest_assert(result["rc"] != 0, "GCU removed the downgrade compatibility field")
    pytest_assert(duthost.get_running_config_facts() == config, "Rejected patch changed running configuration")
