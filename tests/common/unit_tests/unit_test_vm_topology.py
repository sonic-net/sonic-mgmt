"""Unit tests for VM topology address configuration."""

import importlib.util
from pathlib import Path
from unittest.mock import Mock

import ansible.module_utils
import pytest


@pytest.fixture
def vm_topology_class(monkeypatch):
    ansible_dir = Path(__file__).resolve().parents[3] / "ansible"
    module_utils_path = [str(ansible_dir / "module_utils"), *ansible.module_utils.__path__]
    monkeypatch.setattr(ansible.module_utils, "__path__", module_utils_path)
    module_path = ansible_dir / "roles" / "vm_set" / "library" / "vm_topology.py"
    spec = importlib.util.spec_from_file_location("vm_topology", module_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.VMTopology


@pytest.mark.parametrize("ptf_initialized", [True, False], ids=["ptf", "keysight"])
def test_docker_management_without_pid_fails_before_interface_check(vm_topology_class, monkeypatch, ptf_initialized):
    topology = vm_topology_class([], {}, 0, 0, {}, None)
    if ptf_initialized:
        topology.pid = None

    # A successful ifconfig represents a same-named interface on the host.
    process = Mock(returncode=0)
    process.communicate.return_value = (b"", b"")
    popen = Mock(return_value=process)
    monkeypatch.setattr("subprocess.Popen", popen)

    with pytest.raises(RuntimeError, match="without a container PID"):
        topology.add_mgmt_port_to_docker("br1", "192.0.2.2/24", None, mgmt_ipv6_addr="2001:db8::2/64")

    popen.assert_not_called()


def test_flush_addresses_requires_namespace(vm_topology_class, monkeypatch):
    run_command = Mock()
    monkeypatch.setattr(vm_topology_class, "cmd", run_command)

    with pytest.raises(ValueError, match="A Docker PID or network namespace is required"):
        vm_topology_class.flush_intf_addrs("mgmt")

    run_command.assert_not_called()
