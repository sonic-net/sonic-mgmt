import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock


MODULE_PATH = Path(__file__).resolve().parents[2] / "kubesonic" / "test_k8s_join_disjoin.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("test_k8s_join_disjoin_under_test", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeVmHost:
    def __init__(self, sysctl_values=None, on_minikube=None, on_sysctl_write=None):
        self.mgmt_ip = "10.212.74.239"
        self.sysctls = dict(sysctl_values or {})
        self.on_minikube = on_minikube
        self.on_sysctl_write = on_sysctl_write
        self.write_cmds = []

    def shell(self, cmd, module_ignore_errors=False):
        cmd_s = cmd.strip()
        if cmd_s.startswith("sysctl -n "):
            key = cmd_s.split()[-1]
            if key in self.sysctls:
                return {"rc": 0, "stdout": self.sysctls[key] + "\n"}
            return {"rc": 255, "stdout": ""}
        if cmd_s.startswith("sysctl -w "):
            self.write_cmds.append(cmd_s)
            if self.on_sysctl_write:
                self.on_sysctl_write(cmd_s)
            for token in cmd_s.split()[2:]:
                k, v = token.split("=", 1)
                self.sysctls[k] = v
            return {"rc": 0, "stdout": ""}
        if "minikube start" in cmd_s:
            if self.on_minikube:
                self.on_minikube(self)
            return {"rc": 0, "stdout": ""}
        raise AssertionError(f"Unexpected shell command: {cmd_s}")


class TestKubesonicBridgeNfSysctls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load_module()

    def test_restores_all_to_zero_when_br_netfilter_loaded_by_minikube(self):
        def load_br_netfilter(host):
            for k in self.mod.BRIDGE_NF_SYSCTLS:
                host.sysctls[k] = "1"

        vmhost = FakeVmHost(sysctl_values={}, on_minikube=load_br_netfilter)
        self.mod.setup_k8s_master(vmhost, {})

        self.assertEqual(len(vmhost.write_cmds), 1)
        for k in self.mod.BRIDGE_NF_SYSCTLS:
            self.assertEqual(vmhost.sysctls[k], "0")

    def test_restores_only_modified_sysctls_and_preserves_preexisting_values(self):
        def flip_ip6tables(host):
            host.sysctls["net.bridge.bridge-nf-call-ip6tables"] = "1"

        initial = {
            "net.bridge.bridge-nf-call-arptables": "1",
            "net.bridge.bridge-nf-call-iptables": "0",
            "net.bridge.bridge-nf-call-ip6tables": "0",
        }
        vmhost = FakeVmHost(sysctl_values=initial, on_minikube=flip_ip6tables)
        self.mod.setup_k8s_master(vmhost, {})

        self.assertEqual(vmhost.write_cmds, ["sysctl -w net.bridge.bridge-nf-call-ip6tables=0"])
        self.assertEqual(vmhost.sysctls, initial)

    def test_noop_when_values_unchanged(self):
        initial = {k: "0" for k in self.mod.BRIDGE_NF_SYSCTLS}
        vmhost = FakeVmHost(sysctl_values=initial)
        self.mod.setup_k8s_master(vmhost, {})

        self.assertEqual(vmhost.write_cmds, [])

    def test_restores_even_when_minikube_start_fails(self):
        def fail_after_load(host):
            for k in self.mod.BRIDGE_NF_SYSCTLS:
                host.sysctls[k] = "1"
            raise RuntimeError("minikube start failed")

        vmhost = FakeVmHost(sysctl_values={}, on_minikube=fail_after_load)
        with self.assertRaisesRegex(RuntimeError, "minikube start failed"):
            self.mod.setup_k8s_master(vmhost, {})

        self.assertEqual(len(vmhost.write_cmds), 1)
        for k in self.mod.BRIDGE_NF_SYSCTLS:
            self.assertEqual(vmhost.sysctls[k], "0")

    def test_preserves_original_error_when_restore_also_fails(self):
        def fail_after_load(host):
            host.sysctls["net.bridge.bridge-nf-call-ip6tables"] = "1"
            raise RuntimeError("minikube start failed")

        def fail_write(_cmd):
            raise OSError("ssh dropped")

        vmhost = FakeVmHost(sysctl_values={}, on_minikube=fail_after_load, on_sysctl_write=fail_write)
        with self.assertRaisesRegex(RuntimeError, "minikube start failed"):
            self.mod.setup_k8s_master(vmhost, {})

    def test_propagates_restore_error_when_minikube_start_succeeds(self):
        def load_br_netfilter(host):
            host.sysctls["net.bridge.bridge-nf-call-ip6tables"] = "1"

        def fail_write(_cmd):
            raise OSError("sysctl write failed")

        vmhost = FakeVmHost(sysctl_values={}, on_minikube=load_br_netfilter, on_sysctl_write=fail_write)
        with self.assertRaisesRegex(OSError, "sysctl write failed"):
            self.mod.setup_k8s_master(vmhost, {})

    def test_skips_restore_when_br_netfilter_stays_unloaded(self):
        vmhost = SimpleNamespace(mgmt_ip="10.212.74.239", shell=MagicMock(return_value={"rc": 255, "stdout": ""}))
        self.mod.setup_k8s_master(vmhost, {})
        called_cmds = [c.args[0].strip() for c in vmhost.shell.call_args_list]
        self.assertFalse(any(cmd.startswith("sysctl -w") for cmd in called_cmds))
