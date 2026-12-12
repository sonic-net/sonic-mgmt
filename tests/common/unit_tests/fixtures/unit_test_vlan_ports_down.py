"""Exercise VLAN port restoration with real pytest fixture teardown."""

import ast
from pathlib import Path

import pytest

pytest_plugins = ["pytester"]


def vlan_ports_setup_source():
    source_path = Path(__file__).resolve().parents[3] / "vlan" / "test_vlan_ports_down.py"
    fixture = next(node for node in ast.parse(source_path.read_text(encoding="utf-8")).body
                   if isinstance(node, ast.FunctionDef) and node.name == "vlan_ports_setup")
    return ast.unparse(fixture)


@pytest.mark.parametrize("failure", ["shutdown", "startup"])
def test_vlan_ports_restored_after_failure(pytester, failure):
    """Attempt independent restores after a shutdown or startup error."""
    pytester.makeconftest(
        "from functools import partial\n"
        "from unittest.mock import Mock\n"
        "import pytest\n"
        "logger = Mock()\n"
        "time = Mock()\n"
        f"failure = {failure!r}\n"
        + vlan_ports_setup_source() + """

@pytest.fixture(scope="module")
def rand_one_dut_hostname():
    return "dut"

@pytest.fixture(scope="module")
def duthosts():
    ports = {"Ethernet0": "up", "Ethernet4": "up", "Ethernet8": "up", "Ethernet12": "down"}
    dut = Mock(is_multi_asic=False)
    dut.get_vlan_brief.return_value = {"Vlan1000": {"members": list(ports)}}
    dut.get_interfaces_status.return_value = {
        port: {"admin": status} for port, status in ports.items()
    }
    def shell(command):
        with open("commands.txt", "a") as commands:
            commands.write(command + "\\n")
        if command.endswith(failure + " Ethernet4"):
            raise RuntimeError("injected " + failure + " failure")
    dut.shell.side_effect = shell
    return {"dut": dut}
""")
    pytester.makepyfile(
        "def test_ports(vlan_ports_setup):\n"
        "    assert vlan_ports_setup == ('Vlan1000', None)\n"
    )
    result = pytester.runpytest_subprocess("-q")
    result.assert_outcomes(passed=int(failure == "startup"), errors=1)
    assert f"injected {failure} failure" in result.stdout.str()
    commands = (pytester.path / "commands.txt").read_text().splitlines()
    restored = {command.split()[-1] for command in commands if " startup " in command}
    expected = {"Ethernet0", "Ethernet4", "Ethernet8"} if failure == "startup" else {"Ethernet0", "Ethernet4"}
    assert restored == expected
    assert all("Ethernet12" not in command for command in commands)


def test_vlan_ports_down_on_multi_asic(pytester):
    """Use the VLAN of one ASIC and toggle its members with one namespaced command per action."""
    pytester.makeconftest(
        "from functools import partial\n"
        "from unittest.mock import Mock\n"
        "import pytest\n"
        "logger = Mock()\n"
        "time = Mock()\n"
        + vlan_ports_setup_source() + """

@pytest.fixture(scope="module")
def rand_one_dut_hostname():
    return "dut"

@pytest.fixture(scope="module")
def duthosts():
    asic0 = Mock(namespace="asic0", cli_ns_option="-n asic0")
    asic0.config_facts.return_value = {"ansible_facts": {}}
    asic1 = Mock(namespace="asic1", cli_ns_option="-n asic1")
    asic1.config_facts.return_value = {"ansible_facts": {"VLAN_MEMBER": {
        "Vlan1100": {"Ethernet0": {}, "Ethernet4": {}, "Ethernet8": {}}}}}
    dut = Mock(is_multi_asic=True, frontend_asics=[asic0, asic1])
    dut.get_interfaces_status.side_effect = lambda namespace: {
        "asic1": {"Ethernet0": {"admin": "up"}, "Ethernet4": {"admin": "up"}, "Ethernet8": {"admin": "down"}}
    }[namespace]
    def shell(command):
        with open("commands.txt", "a") as commands:
            commands.write(command + "\\n")
    dut.shell.side_effect = shell
    return {"dut": dut}
""")
    pytester.makepyfile(
        "def test_ports(vlan_ports_setup):\n"
        "    assert vlan_ports_setup[0] == 'Vlan1100'\n"
        "    assert vlan_ports_setup[1].namespace == 'asic1'\n"
    )
    result = pytester.runpytest_subprocess("-q")
    result.assert_outcomes(passed=1)
    assert (pytester.path / "commands.txt").read_text().splitlines() == [
        "sudo config interface -n asic1 shutdown Ethernet0,Ethernet4",
        "sudo config interface -n asic1 startup Ethernet0,Ethernet4",
    ]
