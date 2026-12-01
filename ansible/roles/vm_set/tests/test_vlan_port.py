import ast
import logging
from pathlib import Path
import shlex
import subprocess
import traceback
from types import ModuleType, SimpleNamespace

import pytest


@pytest.fixture
def vlan_module():
    source = Path(__file__).parents[1] / "library" / "vlan_port.py"
    tree = ast.parse(source.read_text())
    nodes = [node for node in tree.body if isinstance(node, (ast.ClassDef, ast.FunctionDef))]
    module = ModuleType("tested_vlan_port")
    module.__dict__.update(logging=logging, shlex=shlex, subprocess=subprocess, traceback=traceback)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(source), "exec"), module.__dict__)
    return module


@pytest.fixture
def network(vlan_module, monkeypatch):
    class Network:
        def __init__(self):
            self.root = {}
            self.ptf = {}
            self.commands = []
            self.pid = 1234
            self.namespace = "net:[2]"
            self.namespace_reads = 0
            self.changed_namespace = False
            self.read_error = False
            self.race = None
            self.proc_available = True

        def readlink(self, path):
            if path == "/proc/self/ns/net":
                return "net:[1]"
            assert path == "/proc/1234/ns/net"
            self.namespace_reads += 1
            if self.changed_namespace and self.namespace_reads > 1:
                return "net:[3]"
            return self.namespace

        def cmd(self, command, ignore_error=False):
            self.commands.append(command)
            arguments = shlex.split(command)
            rows = self.root
            if arguments[:2] == ["docker", "inspect"]:
                assert arguments[-1] == "ptf_example"
                return str(self.pid)
            if arguments[:1] == ["nsenter"]:
                assert arguments[:5] == ["nsenter", "-t", "1234", "-n", "cat"]
                if self.read_error:
                    assert not ignore_error
                    raise RuntimeError("namespace read failed")
                arguments = arguments[4:]
                rows = self.ptf
            if arguments == ["cat", "/proc/net/vlan/config"]:
                return "VLAN Dev name | VLAN ID | Device\n" + "".join(
                    "%s | %d | %s\n" % (name, value[1], value[0]) for name, value in rows.items())
            if arguments[:2] == ["ifconfig", "-a"]:
                name = arguments[2]
                if name in self.root or name == "ens4f1":
                    return name + ": flags=UP\n"
                raise RuntimeError("No such device")
            if arguments[:4] == ["ip", "link", "add", "link"]:
                name, value = arguments[6], (arguments[4], int(arguments[10]))
                if self.race is not None:
                    self.root[name] = self.race
                    raise RuntimeError("VLAN device already exists")
                if value in self.root.values() or value in self.ptf.values():
                    raise RuntimeError("VLAN device already exists")
                self.root[name] = value
                return ""
            if arguments[:3] == ["ip", "link", "del"]:
                del self.root[arguments[3]]
                return ""
            if arguments[:3] == ["ip", "link", "set"]:
                assert arguments[3] in self.root or arguments[3] == "ens4f1"
                return ""
            raise AssertionError("Unexpected command: " + command)

    value = Network()
    monkeypatch.setattr(vlan_module.VlanPort, "cmd", staticmethod(value.cmd))
    vlan_module.os = SimpleNamespace(
        readlink=value.readlink, path=SimpleNamespace(exists=lambda path: value.proc_available))
    return value


def create(vlan_module, ptf=True):
    operation = vlan_module.VlanPort("ens4f1", {"0": 4007})
    operation.ptf_name = "ptf_example" if ptf else None
    operation.create_vlan_ports()


def test_reuses_vlan_renamed_and_moved_into_target_ptf(vlan_module, network):
    network.ptf["eth0"] = ("ens4f1", 4007)
    create(vlan_module)
    assert network.root == {}
    assert network.ptf == {"eth0": ("ens4f1", 4007)}
    assert not any(command.startswith("ip link") for command in network.commands)


def test_reuses_matching_root_vlan_without_recreation(vlan_module, network):
    network.root["ens4f1.4007"] = ("ens4f1", 4007)
    create(vlan_module)
    assert network.root == {"ens4f1.4007": ("ens4f1", 4007)}
    assert not any(command.startswith(("ip link add", "ip link del")) for command in network.commands)


@pytest.mark.parametrize("ptf", [True, False])
def test_missing_vlan_is_still_created(vlan_module, network, ptf):
    create(vlan_module, ptf=ptf)
    assert network.root == {"ens4f1.4007": ("ens4f1", 4007)}


@pytest.mark.parametrize("foreign", [("ens4f0", 4007), ("ens4f1", 4008)])
def test_other_parent_or_vid_in_ptf_is_not_reused(vlan_module, network, foreign):
    network.ptf["eth0"] = foreign
    create(vlan_module)
    assert network.root == {"ens4f1.4007": ("ens4f1", 4007)}
    assert network.ptf == {"eth0": foreign}


def test_namespace_read_error_is_not_treated_as_missing_vlan(vlan_module, network):
    network.read_error = True
    with pytest.raises(RuntimeError, match="namespace read failed"):
        create(vlan_module)
    assert network.root == {}


@pytest.mark.parametrize("invalid", ["stopped", "host-network", "changed"])
def test_invalid_target_namespace_is_rejected(vlan_module, network, invalid):
    if invalid == "stopped":
        network.pid = 0
    elif invalid == "host-network":
        network.namespace = "net:[1]"
    else:
        network.changed_namespace = True
    with pytest.raises(ValueError, match="not running|server network namespace|namespace changed"):
        create(vlan_module)
    assert network.root == {}


def test_root_name_collision_does_not_delete_an_unrelated_interface(vlan_module, network):
    network.root["ens4f1.4007"] = ("ens4f0", 4007)
    with pytest.raises(ValueError, match="is not VLAN"):
        create(vlan_module)
    assert network.root == {"ens4f1.4007": ("ens4f0", 4007)}


@pytest.mark.parametrize("raced,accepted", [(("ens4f1", 4007), True), (("ens4f0", 4007), False)])
def test_creation_race_requires_the_exact_parent_vid(vlan_module, network, raced, accepted):
    network.race = raced
    if accepted:
        create(vlan_module)
    else:
        with pytest.raises(RuntimeError, match="already exists"):
            create(vlan_module)
    assert network.root == {"ens4f1.4007": raced}


def test_module_passes_target_ptf_and_keeps_native_facts(vlan_module, network, monkeypatch):
    network.ptf["eth0"] = ("ens4f1", 4007)
    arguments = {"cmd": "create", "external_port": "ens4f1", "vlan_ids": {"0": 4007},
                 "ptf_name": "ptf_example"}
    result = {}

    def exit_json(**fields):
        result.update(fields)
        raise SystemExit(0)

    def fail_json(**fields):
        raise AssertionError(fields)

    module = SimpleNamespace(params=arguments, exit_json=exit_json, fail_json=fail_json)
    monkeypatch.setattr(vlan_module, "AnsibleModule", lambda **kwargs: module, raising=False)
    with pytest.raises(SystemExit) as exited:
        vlan_module.main()
    assert exited.value.code == 0, result
    assert result["ansible_facts"]["dut_fp_ports"] == {"0": "ens4f1.4007"}
    assert network.root == {}
