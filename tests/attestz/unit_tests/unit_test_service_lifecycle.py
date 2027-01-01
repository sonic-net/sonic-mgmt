"""Offline service regression harness; run directly, without SONiC conftest.

    python3 tests/attestz/unit_tests/unit_test_service_lifecycle.py

Loads production function/fixture bodies via AST. Simulates Docker/Ansible/DUT
APIs. Local effects include directory/file creation, chmod, copies, replacement,
symlinks, reads and removal, plus bounded sh/mkdir/rm/test/chmod/find/printf
execution for snapshot/restore and presence probing. Normalization controls model
Ansible argv expansion and CR/LF stripping before/after these local subprocesses.
Never contacts a Docker daemon, network service, inventory host, or DUT.
Requires PyYAML, an unprivileged controlled environment, trusted temporary parent
and system executables (including compatible find and POSIX sh/printf), and an
owner-supplied whole-harness execution budget.
Local shell commands have a 10-second subprocess bound; this is not a sandbox.
Live owner validation is still needed.
"""

import ast
from collections import UserDict
from collections.abc import Mapping
from contextlib import contextmanager, ExitStack
from copy import deepcopy
import errno
import json
import logging
import os
from pathlib import Path
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import traceback
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch
import uuid

import yaml

SOURCE = Path(__file__).resolve().parents[1] / "test_attestz_service.py"
ROLE = SOURCE.parents[2] / "ansible/roles/vm_set/tasks/control_attestz_service.yml"
DATA = "/var/lib/sonic-attestz"


def require(condition, message="check failed"):
    if not condition:
        raise AssertionError(message)


class PytestFailure(BaseException):
    """Model pytest.fail.Exception outside Exception, without importing pytest."""


def fail(message):
    raise PytestFailure(message)


fail.Exception = PytestFailure


class PollClock:
    def __init__(self):
        self.now = 0
        self.sleeps = []

    def time(self):
        return self.now

    def monotonic(self):
        return self.now

    def sleep(self, duration):
        self.sleeps.append(duration)
        self.now += duration


def load_production():
    tree = ast.parse(SOURCE.read_text())
    nodes = [node for node in tree.body if isinstance(node, ast.FunctionDef) or (
        isinstance(node, ast.ClassDef) and node.name == "RemoteOutcomeUnavailable"
    ) or (
        isinstance(node, ast.Assign)
        and all(isinstance(t, ast.Name) and t.id.isupper() for t in node.targets)
    )]
    namespace = dict(globals(), pytest_assert=require, logger=logging.getLogger(__name__),
                     contextmanager=contextmanager, ExitStack=ExitStack, deepcopy=deepcopy,
                     shlex=shlex, uuid=uuid, Mapping=Mapping, errno=errno)
    namespace["pytest"] = SimpleNamespace(fixture=lambda **kw: lambda f: f, fail=fail, skip=fail)
    # Load the actual exception-catching loop, not a one-shot model. Only its
    # clock is inert; this preserves retry/terminal-catch semantics without waits.
    utilities = SOURCE.parents[1] / "common/utilities.py"
    polling = [n for n in ast.parse(utilities.read_text()).body
               if isinstance(n, ast.FunctionDef) and n.name == "wait_until"]
    require(len(polling) == 1)
    namespace["time"] = PollClock()
    namespace["sys"], namespace["traceback"] = sys, traceback
    exec(compile(ast.Module(body=polling, type_ignores=[]), str(utilities), "exec"), namespace)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(SOURCE), "exec"), namespace)
    return namespace


class VMHost:
    """Fail-closed host fake: unknown commands raise, never fall through to Docker."""

    hostname = "inventory-vmhost"
    mgmt_ip = "192.0.2.10"

    def __init__(self, root):
        self.root = root
        self.data = root / "data"
        self.data.mkdir(mode=0o700)
        (self.data / "certs").mkdir()
        for name in ("ownerca.crt", "vendorca.crt", "vendorca.key"):
            (self.data / "certs" / name).write_text("synthetic fixture data")
        self.agent = root / "agent"
        self.agent.write_text("synthetic agent, not executable")
        self.manifest = self.data / "pcr_manifest.json"
        self.original = b'{ "devices": {"other": {"0": ["ff"]}, "default": {"0": ["ab"]}}, "keep": 7 }\n'
        self.manifest.write_bytes(self.original)
        self.manifest.chmod(0o640)
        self.spec = {
            "Id": "exact-container-id", "State": {"Running": True},
            "HostConfig": {"NetworkMode": "bridge"},
            "Config": {"Env": ["ENROLLZ_PORT=9998", "ATTESTZ_PORT=9999"]},
            "NetworkSettings": {"Ports": {
                "9998/tcp": [{"HostIp": "0.0.0.0", "HostPort": "32101"}],
                "9999/tcp": [{"HostIp": "0.0.0.0", "HostPort": "32102"}],
            }},
        }
        self.events = []
        self.deadlines = []
        self.timeout_action = None
        self.timeout_stage = None
        self.readiness_results = []
        self.exists = True
        self.ready = True
        self.restore_fails = False

    def mapped(self, path):
        if path == "/usr/local/bin/sonic-attestz-agent":
            return str(self.agent)
        return path.replace(DATA, str(self.data))

    def command(self, argv, **kwargs):
        require(argv[:2] == ["/usr/bin/timeout", "--kill-after=5s"])
        self.deadlines.append(tuple(argv))
        argv = argv[3:]
        self.events.append(tuple(argv))
        require(argv[0] == "docker", "Unexpected non-Docker host command")
        action = argv[1]
        rc, output = 0, ""
        if action == self.timeout_action:
            self.timeout_action = None
            return {"rc": 124, "stdout": ""}
        if action == "info":
            pass
        elif action == "image":
            pass
        elif action == "inspect":
            rc = 0 if self.exists else 1
            output = json.dumps([self.spec]) if self.exists else ""
        elif action == "run":
            self.exists = True
        elif action == "rm":
            self.exists = False
        elif action == "cp":
            stage = "readback" if ":" in argv[2] else "upload"
            if self.timeout_stage == stage:
                self.timeout_stage = None
                return {"rc": 124, "stdout": ""}

            def path(value):
                return self.mapped(value.split(":", 1)[1]) if ":" in value else value
            shutil.copyfile(path(argv[2]), path(argv[3]))
        elif action == "exec":
            offset = 5 if argv[2:4] == ["--user", "0"] else 3
            require(argv[offset - 1] == self.spec["Id"], "Operation did not pin the container ID")
            require(argv[offset:offset + 2] == ["/usr/bin/timeout", "--kill-after=5s"])
            require(int(argv[offset + 2][:-1]) + 10 == int(self.deadlines[-1][2][:-1]))
            command = argv[offset + 3:]
            if command[0] == "/bin/bash":
                rc = self.readiness_results.pop(0) if self.readiness_results else (0 if self.ready else 1)
            elif command[:2] == ["sh", "-c"] and "chown --reference=" in command[2]:
                if self.timeout_stage == "publish":
                    self.timeout_stage = None
                    return {"rc": 124, "stdout": ""}
                # No privileged chown in this offline fake; check/publish the file.
                staged = self.data / ".sonic-mgmt-manifest-backup/updated"
                staged.chmod(0o600)
                staged.replace(self.manifest)
            else:
                # Execute trusted production snapshot/restore/presence commands
                # (sh includes find/printf/test) on local temporary files, not a
                # security sandbox. Paths remain
                # positional shell data; never splice temp paths into shell text.
                require(command[0] in ("mkdir", "sh", "rm", "test", "chmod"))
                if self.restore_fails and command[:2] == ["sh", "-c"] and "mv -f" in command[2]:
                    return {"rc": 1, "stdout": ""}
                if command[:2] == ["sh", "-c"] and "printf '%b'" in command[2]:
                    # The encoded script is unchanged. Virtualize only the fixed
                    # shell-data path; raw substitution would inject temp-path
                    # spaces/quotes into the outer program instead of one arg.
                    command = list(command)
                    command[2] = command[2].replace(shlex.quote(DATA), shlex.quote(str(self.data)))
                command = [self.mapped(word) for word in command]
                require(all(DATA not in word for word in command))
                executable = shutil.which(command[0], path=os.defpath)
                require(executable, "Trusted system executable unavailable")
                command[0] = executable
                result = subprocess.run(command, capture_output=True, text=True, check=False,
                                        timeout=10, env={"PATH": os.defpath, "LC_ALL": "C"})
                rc, output = result.returncode, result.stdout
        else:
            raise AssertionError(f"Unexpected Docker action: {argv}")
        return {"rc": rc, "stdout": output}

    def tempfile(self, **kwargs):
        return {"path": tempfile.mkdtemp(dir=self.root, prefix="vmhost-transfer-")}

    def file(self, path, state=None, mode=None):
        require(Path(path).is_relative_to(self.root))
        if state == "absent":
            shutil.rmtree(path)
        elif mode:
            os.chmod(path, int(mode, 8))

    def fetch(self, src, dest, flat):
        require(flat)
        self.events.append(("fetch", src, dest))
        shutil.copyfile(src, dest)

    def copy(self, content, dest, mode):
        self.events.append(("copy", dest))
        Path(dest).write_text(content)
        os.chmod(dest, int(mode, 8))


class NormalizingVMHost:
    """Model retained core2.16 command/basic preprocessing, not the whole runtime.

    basic.run_command expands each argv with expandvars then expanduser; command
    defaults strip_empty_ends=True. stdin is not involved. The delegate performs
    the actual local shell/filesystem work, never Docker or Ansible execution.
    """

    def __init__(self, delegate):
        self.delegate = delegate
        self.calls = []
        self.raw_suffix = ""

    def __getattr__(self, name):
        return getattr(self.delegate, name)

    def command(self, argv, **kwargs):
        expanded = [os.path.expanduser(os.path.expandvars(arg)) for arg in argv]
        self.calls.append((list(argv), expanded, dict(kwargs)))
        result = self.delegate.command(argv=expanded, **kwargs)
        result = dict(result)
        for field in ("stdout", "stderr"):
            if isinstance(result.get(field), str):
                result[field] = (result[field] + self.raw_suffix).rstrip("\r\n")
        return result


class DUT:
    hostname = "dut"
    mgmt_ip = "192.0.2.20"

    def __init__(self):
        self.started = False
        self.events = []
        self.created_dirs = []
        self.removed_dirs = []
        self.existing_dirs = set()
        self.removal_attempts = []
        self.verification_calls = []
        self.removal_result = {"rc": 0, "stdout": ""}
        self.leave_directory = False
        self.mktemp_result = None
        self.directory_stat = {"isdir": True, "islnk": False, "uid": 0, "mode": "0700"}
        self.fail_copy = False
        self.fail_kill = False

    def shell(self, command, **kwargs):
        self.events.append(command)
        words = shlex.split(command)
        if words[:3] == ["sudo", "sh", "-c"]:
            require(len(words) == 4 and words[3].startswith("nohup "))
            self.started = True
            return {"rc": 0, "stdout": "12345"}
        if command.startswith("sudo kill "):
            if self.fail_kill:
                raise RuntimeError("injected DUT kill failure")
            self.started = False
        if "tpm2_pcrread" in command:
            return {"rc": 0, "stdout": "\n".join(f"{i}: 0x{'0' * 64}" for i in range(8))}
        return {"rc": 0, "stdout": "ok"}

    def command(self, argv, **kwargs):
        self.events.append(("command", tuple(argv)))
        if argv[:3] == ["sudo", "mktemp", "-d"]:
            require(argv == ["sudo", "mktemp", "-d", "--", "/tmp/sonic-attestz-svc.XXXXXXXXXX"])
            if self.mktemp_result is not None:
                return self.mktemp_result
            path = f"/tmp/sonic-attestz-svc.{len(self.created_dirs):010d}"
            self.created_dirs.append(path)
            self.existing_dirs.add(path)
            return {"rc": 0, "stdout": path + "\n"}
        if argv[:4] == ["sudo", "rm", "-rf", "--"]:
            require(argv[4] in self.created_dirs, "Attempt to remove an unowned DUT directory")
            self.removal_attempts.append(argv[4])
            result = self.removal_result
            if isinstance(result, Exception):
                raise result
            if (isinstance(result, dict) and type(result.get("rc")) is int and result["rc"] == 0
                    and result.get("failed", False) is False and result.get("skipped", False) is False
                    and result.get("unreachable", False) is False and not self.leave_directory):
                self.removed_dirs.append(argv[4])
                self.existing_dirs.remove(argv[4])
            return result
        if argv[:4] == ["sudo", "chmod", "0700", "--"]:
            require(any(argv[4] == path + "/sonic-attestz-agent" for path in self.created_dirs))
            return {"rc": 0, "stdout": ""}
        raise AssertionError(f"Unexpected DUT command: {argv}")

    def stat(self, path, follow, **kwargs):
        self.events.append(("stat", path, follow))
        require(path in self.created_dirs, "Stat must target this invocation's returned directory")
        require(follow is False)
        if kwargs:
            self.verification_calls.append((path, follow, dict(kwargs)))
            require(kwargs == {"get_checksum": False, "get_mime": False, "get_attributes": False,
                               "module_ignore_errors": True})
            if hasattr(self, "verification_result"):
                if isinstance(self.verification_result, Exception):
                    raise self.verification_result
                return self.verification_result
        if path not in self.existing_dirs:
            return {"stat": {"exists": False}}
        return {"stat": dict(self.directory_stat, exists=True)}

    def copy(self, src, dest, mode, owner, group):
        require(Path(src).exists())
        require(mode == "0600")
        require((owner, group) == ("root", "root"))
        require(str(Path(dest).parent) in self.created_dirs)
        self.events.append(("copy", src, dest))
        if self.fail_copy:
            raise RuntimeError("injected DUT copy failure")


class ServiceLifecycleTests(unittest.TestCase):
    def setUp(self):
        clean = {k: v for k, v in os.environ.items() if not k.startswith("SONIC_ATTESTZ_")}
        self.environment = patch.dict(os.environ, clean, clear=True)
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.directory = tempfile.TemporaryDirectory(prefix="offline attestz ' $;-")
        self.addCleanup(self.directory.cleanup)
        self.vm = VMHost(Path(self.directory.name))
        self.dut = DUT()
        self.ns = load_production()
        self.ns["_tcp_open"] = lambda host, port: port != 4321 or self.dut.started
        # All existing fixture controls remain offline; low-level socket behavior
        # is tested separately with patched sockets, never a real connection.
        self.ns["_dut_port_closed"] = lambda host, port, timeout: not self.dut.started
        self.ns["_call_enroll_device"] = lambda *args: [{"status_code": 0}]
        self.ns["_call_attest_device"] = lambda *args: [{
            "status_code": 9, "status_message": "PCR mismatches in indices [0]",
        }]

    def fixture(self):
        return self.ns["attestz_service_env"](
            {"dut": self.dut}, "dut", {"group-name": "vmset", "conf-name": "different"}, self.vm
        )

    def test_reuse_negative_restores_exact_bytes_metadata_and_keeps_container(self):
        before = self.vm.manifest.stat()
        fixture = self.fixture()
        env = next(fixture)
        self.ns["test_sonic_attestz_service_tampered_pcr_rejected"](env)
        during = json.loads(self.vm.manifest.read_text())
        original = json.loads(self.vm.original)
        self.assertEqual(during["devices"]["other"], original["devices"]["other"])
        self.assertEqual(during["devices"]["default"], original["devices"]["default"])
        self.assertEqual(during["keep"], 7)
        self.assertEqual(during["devices"][self.dut.mgmt_ip]["0"], ["1" + "0" * 63])
        fixture.close()
        after = self.vm.manifest.stat()
        self.assertEqual(self.vm.manifest.read_bytes(), self.vm.original)
        self.assertEqual((stat.S_IMODE(after.st_mode), after.st_uid, after.st_gid, after.st_mtime_ns),
                         (stat.S_IMODE(before.st_mode), before.st_uid, before.st_gid, before.st_mtime_ns))
        self.assertIn(("docker", "inspect", "attestz_vmset"), self.vm.events)
        self.assertTrue(self.vm.exists)
        self.assertFalse(any(event[:2] == ("docker", "rm") for event in self.vm.events))
        self.assertTrue(any(event[0] == "fetch" for event in self.vm.events))
        self.assertFalse(Path(env["remote_workdir"]).exists())
        self.assertFalse(Path(env["workdir"]).exists())

    def test_setup_failure_restores_manifest_and_cleans_transfers(self):
        def failed_enrollment(*args):
            self.vm.manifest.write_text("setup modified manifest")
            raise RuntimeError("injected setup failure")
        self.ns["_call_enroll_device"] = failed_enrollment
        with self.assertRaisesRegex(RuntimeError, "injected setup failure"):
            next(self.fixture())
        self.assertEqual(self.vm.manifest.read_bytes(), self.vm.original)
        self.assertFalse(list(self.vm.root.glob("vmhost-transfer-*")))
        self.assertTrue(self.vm.exists)

    def test_negative_assertion_failure_restores_original_absence(self):
        self.vm.manifest.unlink()
        self.ns["_call_attest_device"] = lambda *args: [{"status_code": 0, "status_message": ""}]
        fixture = self.fixture()
        env = next(fixture)
        try:
            with self.assertRaisesRegex(AssertionError, "FAILED_PRECONDITION"):
                self.ns["test_sonic_attestz_service_tampered_pcr_rejected"](env)
        finally:
            fixture.close()
        self.assertFalse(self.vm.manifest.exists())

    def test_restore_failure_retains_backup_but_cleans_transfer_dirs(self):
        fixture = self.fixture()
        env = next(fixture)
        self.vm.restore_fails = True
        with self.assertRaisesRegex(AssertionError, "VM host command failed"):
            fixture.close()
        self.assertTrue((self.vm.data / ".sonic-mgmt-manifest-backup/original").exists())
        self.assertFalse(Path(env["remote_workdir"]).exists())
        self.assertFalse(Path(env["workdir"]).exists())
        self.assertTrue(self.vm.exists)

    def test_concurrent_manifest_lock_does_not_destroy_first_snapshot(self):
        preserve = self.ns["_preserve_manifest"]
        with preserve(self.vm, self.vm.spec["Id"]):
            with self.assertRaises(AssertionError):
                with preserve(self.vm, self.vm.spec["Id"]):
                    self.fail("Second writer admitted")
            self.assertTrue((self.vm.data / ".sonic-mgmt-manifest-backup/original").exists())
        self.assertEqual(self.vm.manifest.read_bytes(), self.vm.original)

    def test_on_demand_cleanup_and_container_readiness_failure(self):
        self.vm.exists = False
        self.vm.ready = False
        with self.assertRaisesRegex(AssertionError, "own listeners"):
            next(self.fixture())
        self.assertTrue(any(e[:2] == ("docker", "run") for e in self.vm.events))
        self.assertTrue(any(e[:3] == ("docker", "rm", "-fv") for e in self.vm.events))
        self.assertFalse(self.vm.exists)
        self.assertFalse(list(self.vm.root.glob("vmhost-transfer-*")))

    def test_ports_use_environment_and_published_bindings_not_defaults(self):
        self.vm.spec["Config"]["Env"] = ["ENROLLZ_PORT=8888", "ATTESTZ_PORT=8889"]
        ports = self.vm.spec["NetworkSettings"]["Ports"]
        ports["8888/tcp"] = ports.pop("9998/tcp")
        ports["8889/tcp"] = ports.pop("9999/tcp")
        self.assertEqual(self.ns["_service_ports"](self.vm.spec), [(8888, 32101), (8889, 32102)])
        with patch.dict(os.environ, SONIC_ATTESTZ_ENROLLZ_PORT="32101"):
            self.ns["_service_ports"](self.vm.spec)
        with patch.dict(os.environ, SONIC_ATTESTZ_ENROLLZ_PORT="9998"):
            with self.assertRaisesRegex(AssertionError, "does not match"):
                self.ns["_service_ports"](self.vm.spec)
        self.vm.spec["HostConfig"]["NetworkMode"] = "host"
        with self.assertRaisesRegex(AssertionError, "Redeploy"):
            self.ns["_service_ports"](self.vm.spec)

    def test_stopped_managed_container_is_not_replaced(self):
        self.vm.spec["State"]["Running"] = False
        with self.assertRaisesRegex(AssertionError, "not running"):
            next(self.fixture())
        self.assertFalse(any(e[:2] == ("docker", "run") for e in self.vm.events))

    def test_empty_partial_or_malformed_pcrs_fail_and_zero_digest_changes(self):
        for pcrs in ({}, {"0": ["0" * 64]}):
            with self.subTest(pcrs=pcrs):
                self.ns["_read_dut_pcrs"] = lambda *args, pcrs=pcrs: pcrs
                with self.assertRaisesRegex(AssertionError, "complete"):
                    self.ns["_validated_pcrs"](self.dut, "SHA256")
        pcrs = {str(i): ["0" * 64] for i in range(8)}
        updated = self.ns["_tamper_pcr_zero"](pcrs)
        self.assertNotEqual(updated["0"], pcrs["0"])
        self.assertEqual(updated["1"], pcrs["1"])
        malformed = SimpleNamespace(shell=lambda *a, **kw: {"rc": 0, "stdout": "0: " + "z" * 64})
        self.assertEqual(load_production()["_read_dut_pcrs"](malformed, "SHA256"), {})

    def test_vmhost_address_selected_without_runner_gateway_guess(self):
        self.assertEqual(self.ns["_sut_host"](self.vm), self.vm.mgmt_ip)
        with patch.dict(os.environ, SONIC_ATTESTZ_SUT_HOST="192.0.2.99"):
            with patch.object(socket, "getaddrinfo", side_effect=lambda name, *a: [(0, 0, 0, "", (name, 0))]):
                with self.assertRaisesRegex(AssertionError, "inventory VM host"):
                    self.ns["_sut_host"](self.vm)

    def test_remote_deadline_propagation(self):
        fixture = self.fixture()
        env = next(fixture)
        self.ns["_update_container_pcr_manifest"](env, {str(i): ["0" * 64] for i in range(8)})
        fixture.close()
        self.ns["_ensure_image"](self.vm, "synthetic-image")
        self.ns["_run"](self.vm, ["docker", "rm", "-fv", "synthetic-owned-name"])
        for command in self.vm.deadlines:
            raw = command[3:]
            if raw[1] in ("info", "inspect", "image"):
                self.assertEqual(command[2], "15s")
            elif raw[1] == "exec":
                offset = 5 if raw[2:4] == ("--user", "0") else 3
                inner = raw[offset:offset + 3]
                is_readiness = raw[offset + 3] == "/bin/bash"
                self.assertEqual(inner, ("/usr/bin/timeout", "--kill-after=5s",
                                         "10s" if is_readiness else "120s"))
                self.assertEqual(command[2], "20s" if is_readiness else "130s")
            else:
                self.assertEqual(command[2], "120s")
        # Force image inspection miss to exercise the pull's 120-second budget.
        recorder = SimpleNamespace(hostname="vmhost", calls=[])

        def command(argv, **kwargs):
            recorder.calls.append(argv)
            return {"rc": 1 if argv[4] == "image" else 0}

        recorder.command = command
        self.assertTrue(self.ns["_ensure_image"](recorder, "synthetic-image"))
        self.assertEqual(recorder.calls[-1][:5],
                         ["/usr/bin/timeout", "--kill-after=5s", "120s", "docker", "pull"])

    def test_unchecked_timeout_is_not_absence_and_reports_budget(self):
        self.vm.timeout_action = "inspect"
        with self.assertRaisesRegex(TimeoutError, "rc=124.*budget=15s.*indeterminate"):
            self.ns["_inspect_container"](self.vm, "attestz_vmset")
        for rc in (125, 126, 127):
            host = SimpleNamespace(hostname="vmhost", command=lambda **kwargs: {"rc": rc})
            with self.assertRaisesRegex(AssertionError, "deadline/command unavailable"):
                self.ns["_run"](host, ["docker", "info"], check=False, timeout=15)

    def check_update_stage_timeout(self, stage):
        fixture = self.fixture()
        env = next(fixture)
        self.vm.timeout_stage = stage
        with self.assertRaisesRegex(TimeoutError, "rc=124"):
            self.ns["_update_container_pcr_manifest"](env, {"0": ["0" * 64]})
        self.assertIsNone(self.vm.timeout_stage, "Stage-specific timeout did not fire")
        self.assertTrue(env["manifest_recovery"]["uncertain"])
        backup = self.vm.data / ".sonic-mgmt-manifest-backup"
        self.assertTrue((backup / "original").exists())
        self.assertEqual((backup / "updated").exists(), stage == "publish")
        self.assertEqual((Path(env["remote_workdir"]) / "manifest.json").exists(), stage != "readback")

        def material():
            return {str(p): (p.read_bytes(), p.stat().st_mode, p.stat().st_mtime_ns)
                    for root in (self.vm.root, Path(env["workdir"]))
                    for p in root.rglob("*") if p.is_file()}

        before, events, deadlines = material(), list(self.vm.events), list(self.vm.deadlines)
        # Simulate the next test using the same module fixture BEFORE teardown.
        with self.assertRaisesRegex(TimeoutError, "owner reconciliation required"):
            self.ns["_update_container_pcr_manifest"](env, {"0": ["f" * 64]})
        self.assertEqual(self.vm.events, events)
        self.assertEqual(self.vm.deadlines, deadlines)
        self.assertEqual(material(), before)
        self.assertTrue(env["manifest_recovery"]["uncertain"])
        fixture.close()  # pytest finalizes without throwing the test-body error
        self.assertTrue((backup / "original").exists())
        self.assertFalse(any("manifest-restore" in event for event in self.vm.events))
        self.assertTrue(Path(env["remote_workdir"]).exists())
        self.assertFalse(Path(env["workdir"]).exists())
        self.assertTrue(self.vm.exists)

    def test_readback_timeout_blocks_second_update_without_mutation(self):
        self.check_update_stage_timeout("readback")

    def test_upload_timeout_blocks_second_update_without_mutation(self):
        self.check_update_stage_timeout("upload")

    def test_publish_timeout_blocks_second_update_without_mutation(self):
        self.check_update_stage_timeout("publish")

    def test_actual_poller_terminal_first_then_success_never_admits_fixture(self):
        original_run = self.ns["_run"]
        observed = []

        def record_exception(*args, **kwargs):
            try:
                return original_run(*args, **kwargs)
            except (Exception, PytestFailure) as error:
                observed.append(error)
                raise

        def pytest_assert(condition, message):
            if not condition:
                fail(message)

        self.ns["_run"] = record_exception
        self.ns["pytest_assert"] = pytest_assert
        for rc in (124, 137, 125, 126, 127):
            with self.subTest(rc=rc):
                self.vm.readiness_results = [rc, 0]
                events_before = len(self.vm.events)
                staging_before = set(self.vm.root.glob("vmhost-transfer-*"))
                observed.clear()
                expected = TimeoutError if rc in (124, 137) else PytestFailure
                with self.assertRaises(expected) as caught:
                    next(self.fixture())
                self.assertEqual(len(observed), 1)
                self.assertIs(caught.exception, observed[0], "Original exception was replaced")
                self.assertIn(f"rc={rc}", str(caught.exception))
                readiness = [e for e in self.vm.events[events_before:] if "/bin/bash" in e]
                self.assertEqual(len(readiness), 1, "Terminal readiness must not retry")
                self.assertEqual(self.vm.readiness_results, [0], "Later success was consumed")
                self.assertFalse(self.ns["time"].sleeps)
                self.assertFalse((self.vm.data / ".sonic-mgmt-manifest-backup").exists())
                self.assertFalse(any(isinstance(e, tuple) or "nohup" in e or "rm -rf" in e
                                     for e in self.dut.events), "DUT agent staging was admitted")
                new_staging = set(self.vm.root.glob("vmhost-transfer-*")) - staging_before
                self.assertEqual(len(new_staging), 1 if rc in (124, 137) else 0,
                                 "Timeout identity must reach recovery-sensitive cleanup")

    def test_actual_poller_retries_ordinary_not_ready(self):
        self.vm.readiness_results = [1, 0]
        self.assertTrue(self.ns["_wait_container_ready"](self.vm, self.vm.spec["Id"], [(9998, 32101)]))
        self.assertEqual(self.vm.readiness_results, [])
        self.assertEqual(self.ns["time"].sleeps, [1])

    def test_restore_timeout_retains_backup_and_remote_staging(self):
        fixture = self.fixture()
        env = next(fixture)
        self.vm.timeout_action = "exec"
        with self.assertRaisesRegex(TimeoutError, "rc=124.*budget=120s"):
            fixture.close()
        self.assertTrue((self.vm.data / ".sonic-mgmt-manifest-backup/original").exists())
        self.assertTrue(Path(env["remote_workdir"]).exists())
        self.assertFalse(Path(env["workdir"]).exists())
        self.assertTrue(self.vm.exists)

    def test_cleanup_timeout_does_not_block_independent_local_cleanup(self):
        self.vm.exists = False
        fixture = self.fixture()
        env = next(fixture)
        self.vm.timeout_action = "rm"
        with self.assertRaisesRegex(TimeoutError, "rc=124"):
            fixture.close()
        self.assertFalse(Path(env["workdir"]).exists())

    def test_dut_staging_unique_across_fixture_runs(self):
        paths = []
        for _ in range(2):
            fixture = self.fixture()
            env = next(fixture)
            paths.append(env["agent_dir"])
            self.assertEqual(self.dut.created_dirs, paths)
            self.assertEqual(self.dut.removed_dirs, paths[:-1])
            fixture.close()
            self.assertEqual(self.dut.removed_dirs, paths)
        self.assertNotEqual(paths[0], paths[1])
        self.assertEqual(self.vm.manifest.read_bytes(), self.vm.original)
        self.assertTrue(self.vm.exists)

    def test_dut_staging_paths_permissions_and_quoted_startup(self):
        self.dut.hostname = "dut' ; $HOME $(not-a-command)"
        fixture = self.fixture()
        env = next(fixture)
        path = env["agent_dir"]
        commands = [event[1] for event in self.dut.events if isinstance(event, tuple) and event[0] == "command"]
        self.assertEqual(commands[0], ("sudo", "mktemp", "-d", "--", "/tmp/sonic-attestz-svc.XXXXXXXXXX"))
        self.assertIn(("stat", path, False), self.dut.events)
        self.assertEqual(self.dut.directory_stat, {"isdir": True, "islnk": False, "uid": 0, "mode": "0700"})
        self.assertEqual([event[2] for event in self.dut.events if isinstance(event, tuple) and event[0] == "copy"],
                         [f"{path}/{name}" for name in
                          ("sonic-attestz-agent", "ownerca.crt", "vendorca.crt", "vendorca.key")])
        self.assertIn(("sudo", "chmod", "0700", "--", path + "/sonic-attestz-agent"), commands)
        starts = [shlex.split(event) for event in self.dut.events
                  if isinstance(event, str) and shlex.split(event)[:3] == ["sudo", "sh", "-c"]]
        self.assertEqual(len(starts), 1)
        agent, redirect = starts[0][3].split(" >", 1)
        self.assertEqual(shlex.split(agent), [
            "nohup", path + "/sonic-attestz-agent", "--listen=0.0.0.0:4321", "--tpm_path=/dev/tpmrm0",
            "--owner_ca_cert=" + path + "/ownerca.crt", "--vendor_ca_cert=" + path + "/vendorca.crt",
            "--vendor_ca_key=" + path + "/vendorca.key", "--card_serial=" + self.dut.hostname,
            "--san_ips=127.0.0.1," + self.dut.mgmt_ip, "--san_dns=localhost," + self.dut.hostname,
            "--iak_hash_algo=SHA256", "--alsologtostderr",
            "--eventlog_path=/sys/kernel/security/tpm0/binary_bios_measurements",
        ])
        self.assertEqual(redirect, shlex.quote(path + "/agent.log") + " 2>&1 < /dev/null & echo $!")
        self.assertFalse(self.dut.removed_dirs)
        fixture.close()
        self.assertEqual(self.dut.removed_dirs, [path])
        self.assertIn(("command", ("sudo", "rm", "-rf", "--", path)), self.dut.events)

    def test_dut_directory_creation_failure_never_cleans_unowned_path(self):
        self.dut.mktemp_result = {"rc": 1, "stdout": "/tmp/sonic-attestz-svc.attacker00\n"}
        with self.assertRaisesRegex(AssertionError, "Failed to create private DUT"):
            next(self.fixture())
        self.assertFalse(self.dut.created_dirs)
        self.assertFalse(self.dut.removed_dirs)
        self.assertFalse(any(isinstance(e, tuple) and e[0] in ("stat", "copy") for e in self.dut.events))
        self.assertFalse(self.dut.started)
        self.assertEqual(self.vm.manifest.read_bytes(), self.vm.original)
        self.assertFalse(list(self.vm.root.glob("vmhost-transfer-*")))
        self.assertTrue(self.vm.exists)

    def test_dut_invalid_mktemp_identity_never_stages_or_cleans(self):
        for path in ("/tmp/sonic-attestz-svc-test", "/", "relative", "/tmp/sonic-attestz-svc.123456789/",
                     "/tmp/sonic-attestz-svc.1234567890/../victim", "/tmp/sonic-attestz-svc.12345;6789",
                     "/tmp/sonic-attestz-svc.1234567890\n/tmp/other"):
            with self.subTest(path=path):
                self.dut.mktemp_result = {"rc": 0, "stdout": path}
                with self.assertRaisesRegex(AssertionError, "single expected private directory"):
                    next(self.fixture())
                self.assertFalse(self.dut.removed_dirs)
                self.assertFalse(any(isinstance(e, tuple) and e[0] in ("stat", "copy") for e in self.dut.events))
        self.assertEqual(self.vm.manifest.read_bytes(), self.vm.original)

    def test_dut_directory_requires_root_private_nonsymlink_identity(self):
        for invalid in ({"uid": 1000}, {"mode": "0777"}, {"islnk": True}, {"isdir": False}):
            with self.subTest(invalid=invalid):
                self.dut.directory_stat = dict(isdir=True, islnk=False, uid=0, mode="0700")
                self.dut.directory_stat.update(invalid)
                with self.assertRaisesRegex(AssertionError, "nonsymlink root-owned mode-0700"):
                    next(self.fixture())
                self.assertFalse(self.dut.removed_dirs)
                self.assertFalse(any(isinstance(e, tuple) and e[0] == "copy" for e in self.dut.events))
                self.assertFalse(self.dut.started)
        self.assertEqual(self.vm.manifest.read_bytes(), self.vm.original)

    def test_dut_copy_failure_cleans_only_successfully_created_directory(self):
        self.dut.fail_copy = True
        with self.assertRaisesRegex(RuntimeError, "injected DUT copy failure"):
            next(self.fixture())
        self.assertEqual(len(self.dut.created_dirs), 1)
        self.assertEqual(self.dut.removed_dirs, self.dut.created_dirs)
        self.assertFalse(self.dut.started)
        self.assertEqual(self.vm.manifest.read_bytes(), self.vm.original)
        self.assertFalse(list(self.vm.root.glob("vmhost-transfer-*")))
        self.assertTrue(self.vm.exists)

    def test_dut_kill_failure_still_cleans_own_directory_and_restores_manifest(self):
        fixture = self.fixture()
        env = next(fixture)
        self.dut.fail_kill = True
        with self.assertRaisesRegex(RuntimeError, "injected DUT kill failure"):
            fixture.close()
        self.assertEqual(self.dut.removed_dirs, [env["agent_dir"]])
        self.assertEqual(self.vm.manifest.read_bytes(), self.vm.original)
        self.assertFalse(Path(env["workdir"]).exists())
        self.assertFalse(Path(env["remote_workdir"]).exists())
        self.assertTrue(self.vm.exists)

    def check_cleanup_failure(self, expected, verify_attempted):
        fixture = self.fixture()
        env = next(fixture)
        self.ns["_update_container_pcr_manifest"](env, {"0": ["0" * 64]})
        with self.assertRaisesRegex(RuntimeError, expected) as caught:
            fixture.close()
        self.assertIn(self.dut.hostname, str(caught.exception))
        self.assertIn(env["agent_dir"], str(caught.exception))
        self.assertNotIn("raw-output-sentinel", str(caught.exception))
        self.assertEqual(self.dut.removal_attempts, [env["agent_dir"]])
        self.assertEqual(len(self.dut.verification_calls), 1 if verify_attempted else 0)
        self.assertEqual(self.vm.manifest.read_bytes(), self.vm.original)
        self.assertFalse((self.vm.data / ".sonic-mgmt-manifest-backup").exists())
        self.assertFalse(Path(env["remote_workdir"]).exists())
        self.assertFalse(Path(env["workdir"]).exists())
        self.assertTrue(self.vm.exists)
        return env

    def test_dut_cleanup_nonzero_or_failed_result_reports_failure(self):
        for result in ({"rc": 1}, {"rc": 0, "failed": True}, {"rc": 0, "skipped": True},
                       {"rc": 0, "unreachable": True}):
            with self.subTest(result=result):
                self.dut = DUT()
                self.dut.removal_result = dict(result, stdout="raw-output-sentinel", stderr="raw-output-sentinel")
                env = self.check_cleanup_failure("removal failed or result invalid", False)
                self.assertIn(env["agent_dir"], self.dut.existing_dirs)
                self.assertFalse(self.dut.removed_dirs)

    def test_dut_cleanup_malformed_removal_result_not_success(self):
        for result in (None, [], {}, {"rc": "0"}, {"rc": False}, {"rc": 0, "failed": None}):
            with self.subTest(result=result):
                self.dut = DUT()
                self.dut.removal_result = result
                self.check_cleanup_failure("removal failed or result invalid", False)

    def test_dut_cleanup_failed_or_malformed_stat_not_absence(self):
        for result in (None, [], {}, {"stat": None}, {"stat": {}},
                       {"stat": {"exists": 0}}, {"stat": {"exists": "false"}},
                       {"failed": True, "stat": {"exists": False}},
                       {"skipped": True, "stat": {"exists": False}},
                       {"unreachable": True, "stat": {"exists": False}},
                       {"rc": 1, "stat": {"exists": False}}):
            with self.subTest(result=result):
                self.dut = DUT()
                self.dut.verification_result = result
                self.check_cleanup_failure("absence not confirmed", True)

    def test_dut_cleanup_remaining_path_reports_failure_without_retry(self):
        self.dut.leave_directory = True
        env = self.check_cleanup_failure("absence not confirmed", True)
        self.assertIn(env["agent_dir"], self.dut.existing_dirs)
        self.assertFalse(self.dut.removed_dirs)

    def test_dut_cleanup_unavailable_results_report_safe_diagnostic(self):
        for operation in ("remove", "verify"):
            with self.subTest(operation=operation):
                self.dut = DUT()
                if operation == "remove":
                    self.dut.removal_result = RuntimeError("raw-output-sentinel")
                else:
                    self.dut.verification_result = RuntimeError("raw-output-sentinel")
                self.check_cleanup_failure("unavailable", operation == "verify")

    def test_dut_cleanup_success_requires_owned_path_absence_check(self):
        fixture = self.fixture()
        env = next(fixture)
        self.assertIn(env["agent_dir"], self.dut.existing_dirs)
        fixture.close()
        self.assertNotIn(env["agent_dir"], self.dut.existing_dirs)
        self.assertEqual(self.dut.removal_attempts, [env["agent_dir"]])
        self.assertEqual(self.dut.removed_dirs, [env["agent_dir"]])
        self.assertEqual(self.dut.verification_calls, [(env["agent_dir"], False, {
            "get_checksum": False, "get_mime": False, "get_attributes": False, "module_ignore_errors": True,
        })])
        self.assertEqual(self.vm.manifest.read_bytes(), self.vm.original)
        self.assertFalse(Path(env["workdir"]).exists())

    def test_dut_cleanup_failure_still_removes_test_owned_container(self):
        self.vm.exists = False
        self.dut.removal_result = {"rc": 1}
        fixture = self.fixture()
        env = next(fixture)
        with self.assertRaisesRegex(RuntimeError, "removal failed or result invalid"):
            fixture.close()
        self.assertFalse(self.vm.exists)
        self.assertTrue(any(event[:3] == ("docker", "rm", "-fv") for event in self.vm.events))
        self.assertFalse(Path(env["workdir"]).exists())
        self.assertFalse(Path(env["remote_workdir"]).exists())

    def test_run_unavailable_results_fail_closed_checked_and_unchecked(self):
        invalid = (None, [], "raw-output-sentinel", {}, {"rc": None}, {"rc": False}, {"rc": True},
                   {"rc": "0"}, {"rc": 0.0}, {"rc": 0, "unreachable": True}, {"rc": 1, "unreachable": True},
                   {"rc": 0, "skipped": True}, {"rc": 0, "failed": True}, {"rc": 0, "failed": None},
                   {"rc": 1, "failed": "true"}, {"rc": 0, "exception": "raw-output-sentinel"})
        for check in (True, False):
            for result in invalid:
                with self.subTest(check=check, result=result):
                    host = SimpleNamespace(hostname="vmhost", command=lambda result=result, **kw: result)
                    with self.assertRaises(self.ns["RemoteOutcomeUnavailable"]) as caught:
                        self.ns["_run"](host, ["docker", "info"], check=check)
                    self.assertNotIn("raw-output-sentinel", str(caught.exception))
                    self.assertIn("owner", str(caught.exception).lower())

    def test_run_accepts_userdict_and_preserves_known_rc_policy(self):
        for check in (True, False):
            result = UserDict(rc=0, failed=False, stdout="synthetic")
            host = SimpleNamespace(hostname="vmhost", command=lambda result=result, **kw: result)
            self.assertIs(self.ns["_run"](host, ["docker", "info"], check=check), result)
            result = UserDict(rc=1, failed=True)
            host.command = lambda result=result, **kw: result
            if check:
                with self.assertRaisesRegex(AssertionError, "rc=1"):
                    self.ns["_run"](host, ["docker", "info"], check=True)
            else:
                self.assertIs(self.ns["_run"](host, ["docker", "info"], check=False), result)
            for rc in (124, 137, 125, 126, 127):
                result = UserDict(rc=rc, failed=True)
                host.command = lambda result=result, **kw: result
                expected = TimeoutError if rc in (124, 137) else AssertionError
                with self.assertRaises(expected) as caught:
                    self.ns["_run"](host, ["docker", "info"], check=check)
                self.assertNotIsInstance(caught.exception, self.ns["RemoteOutcomeUnavailable"])
                self.assertIn(f"rc={rc}", str(caught.exception))

    def test_run_ordinary_exceptions_are_safe_but_interrupts_propagate(self):
        for check in (True, False):
            for error in (RuntimeError("raw-output-sentinel"), KeyError("raw-output-sentinel"),
                          ConnectionError("raw-output-sentinel")):
                host = SimpleNamespace(hostname="vmhost", command=lambda **kw: None)
                with patch.object(host, "command", side_effect=error):
                    with self.assertRaises(self.ns["RemoteOutcomeUnavailable"]) as caught:
                        self.ns["_run"](host, ["docker", "info"], check=check)
                self.assertTrue(caught.exception.__suppress_context__)
                self.assertNotIn("raw-output-sentinel", str(caught.exception))
            for error in (KeyboardInterrupt(), SystemExit(), PytestFailure("interrupted")):
                with patch.object(host, "command", side_effect=error):
                    with self.assertRaises(type(error)) as caught:
                        self.ns["_run"](host, ["docker", "info"], check=check)
                self.assertIs(caught.exception, error)

    def test_inspect_bad_payload_is_not_container_absence(self):
        for payload in ({"rc": 0}, {"rc": 0, "stdout": "raw-output-sentinel"},
                        {"rc": 0, "stdout": "[]"}, {"rc": 0, "stdout": "[null]"}):
            host = SimpleNamespace(hostname="vmhost", command=lambda payload=payload, **kw: payload)
            with self.assertRaises(self.ns["RemoteOutcomeUnavailable"]) as caught:
                self.ns["_inspect_container"](host, "synthetic")
            self.assertNotIn("raw-output-sentinel", str(caught.exception))

    def test_inspect_requires_nonblank_string_identity(self):
        for record in ({}, {"State": {"Running": True}}, {"Id": ""}, {"Id": "   "},
                       {"Id": None}, {"Id": False}, {"Id": 42}, {"Id": []}, {"Id": {}}):
            with self.subTest(record=record):
                payload = {"rc": 0, "stdout": json.dumps([record])}
                host = SimpleNamespace(hostname="vmhost", command=lambda payload=payload, **kw: payload)
                with self.assertRaises(self.ns["RemoteOutcomeUnavailable"]):
                    self.ns["_inspect_container"](host, "synthetic")
        record = {"Id": "usable-nonhex-identity"}
        host = SimpleNamespace(hostname="vmhost",
                               command=lambda record=record, **kw: {"rc": 0, "stdout": json.dumps([record])})
        self.assertEqual(self.ns["_inspect_container"](host, "synthetic"), record)

    def test_inspect_known_nonzero_retains_legacy_none_policy(self):
        host = SimpleNamespace(hostname="vmhost", command=lambda **kw: {"rc": 1, "failed": True})
        self.assertIsNone(self.ns["_inspect_container"](host, "synthetic"))

    def test_initial_bad_identity_default_and_explicit_selection_fail_before_setup(self):
        command = self.vm.command
        for explicit in (False, True):
            with self.subTest(explicit=explicit):
                events_before = len(self.vm.events)

                def missing_identity(argv, **kwargs):
                    result = command(argv, **kwargs)
                    return {"rc": 0, "stdout": "[{}]"} if argv[3:5] == ["docker", "inspect"] else result

                overrides = {"SONIC_ATTESTZ_CONTAINER": "explicit-service"} if explicit else {}
                with patch.dict(os.environ, overrides), patch.object(self.vm, "command", side_effect=missing_identity):
                    with self.assertRaises(self.ns["RemoteOutcomeUnavailable"]):
                        next(self.fixture())
                events = self.vm.events[events_before:]
                self.assertEqual([e[1] for e in events], ["info", "inspect"])
                self.assertEqual(events[-1][-1], "explicit-service" if explicit else "attestz_vmset")
                self.assertFalse(self.dut.created_dirs)
                self.assertFalse(any(isinstance(e, tuple) and e[0] == "copy" for e in self.dut.events))
                self.assertFalse(list(self.vm.root.glob("vmhost-transfer-*")))

    def test_postcreate_bad_identity_retains_owned_container_and_remote_staging(self):
        self.vm.exists = False
        command = self.vm.command
        mkdtemp = tempfile.mkdtemp
        local_dirs = []

        def track_local(*args, **kwargs):
            path = mkdtemp(*args, **kwargs)
            if kwargs.get("prefix") == "sonic-attestz-svc-":
                local_dirs.append(path)
            return path

        def missing_postcreate_identity(argv, **kwargs):
            result = command(argv, **kwargs)
            if argv[3:5] == ["docker", "inspect"] and result["rc"] == 0:
                return {"rc": 0, "stdout": "[{}]"}
            return result

        with patch.object(tempfile, "mkdtemp", side_effect=track_local):
            with patch.object(self.vm, "command", side_effect=missing_postcreate_identity):
                with self.assertRaises(self.ns["RemoteOutcomeUnavailable"]):
                    next(self.fixture())
        self.assertTrue(any(e[:2] == ("docker", "run") for e in self.vm.events))
        self.assertTrue(self.vm.exists)
        self.assertFalse(any(e[:2] == ("docker", "rm") for e in self.vm.events))
        self.assertTrue(list(self.vm.root.glob("vmhost-transfer-*")))
        self.assertEqual(len(local_dirs), 1)
        self.assertFalse(Path(local_dirs[0]).exists())
        self.assertFalse(self.dut.created_dirs)
        self.assertFalse((self.vm.data / ".sonic-mgmt-manifest-backup").exists())

    def test_publication_response_loss_retains_recovery_and_blocks_next_update(self):
        # Execute the fake publication first, THEN lose its response: uncertainty
        # must hold even though the daemon-side write already took effect.
        fixture = self.fixture()
        env = next(fixture)
        command = self.vm.command

        def lost_reply(argv, **kwargs):
            result = command(argv, **kwargs)
            if "manifest-publish" in argv:
                raise ConnectionError("raw-output-sentinel")
            return result

        with patch.object(self.vm, "command", side_effect=lost_reply):
            with self.assertRaises(self.ns["RemoteOutcomeUnavailable"]):
                self.ns["_update_container_pcr_manifest"](env, {"0": ["a" * 64]})
        self.assertEqual(json.loads(self.vm.manifest.read_text())["devices"][self.dut.mgmt_ip], {"0": ["a" * 64]})
        self.assertEqual(env["manifest_recovery"], {"uncertain": True, "outcome_unavailable": True})
        backup = self.vm.data / ".sonic-mgmt-manifest-backup"
        original = (backup / "original").read_bytes()
        manifest = self.vm.manifest.read_bytes()
        events = list(self.vm.events)
        with self.assertRaisesRegex(TimeoutError, "owner reconciliation"):
            self.ns["_update_container_pcr_manifest"](env, {"0": ["b" * 64]})
        self.assertEqual(self.vm.events, events)
        fixture.close()
        self.assertEqual((backup / "original").read_bytes(), original)
        self.assertEqual(self.vm.manifest.read_bytes(), manifest)
        self.assertFalse(any("manifest-restore" in e for e in self.vm.events))
        self.assertTrue(Path(env["remote_workdir"]).exists())
        self.assertFalse(Path(env["workdir"]).exists())
        self.assertTrue(self.vm.exists)

    def test_unavailable_readiness_stops_actual_poller(self):
        command = self.vm.command
        readiness = []

        def unavailable_first(argv, **kwargs):
            if "/bin/bash" in argv:
                readiness.append(tuple(argv))
                if len(readiness) == 1:
                    return {"unreachable": True}
            return command(argv, **kwargs)

        with patch.object(self.vm, "command", side_effect=unavailable_first):
            with self.assertRaises(self.ns["RemoteOutcomeUnavailable"]):
                next(self.fixture())
        self.assertEqual(len(readiness), 1)
        self.assertFalse(self.ns["time"].sleeps)
        self.assertFalse(self.dut.created_dirs)
        self.assertTrue(list(self.vm.root.glob("vmhost-transfer-*")))

    def test_owned_container_not_removed_after_unavailable_publication(self):
        self.vm.exists = False
        fixture = self.fixture()
        env = next(fixture)
        command = self.vm.command

        def malformed_reply(argv, **kwargs):
            result = command(argv, **kwargs)
            return {"failed": True} if "manifest-publish" in argv else result

        with patch.object(self.vm, "command", side_effect=malformed_reply):
            with self.assertRaises(self.ns["RemoteOutcomeUnavailable"]):
                self.ns["_update_container_pcr_manifest"](env, {"0": ["a" * 64]})
        fixture.close()
        self.assertTrue(self.vm.exists)
        self.assertFalse(any(e[:2] == ("docker", "rm") for e in self.vm.events))
        self.assertTrue((self.vm.data / ".sonic-mgmt-manifest-backup/original").exists())
        self.assertTrue(Path(env["remote_workdir"]).exists())
        self.assertFalse(Path(env["workdir"]).exists())

    def test_lost_create_reply_does_not_race_container_removal(self):
        self.vm.exists = False
        command = self.vm.command

        def lost_reply(argv, **kwargs):
            result = command(argv, **kwargs)
            return None if argv[3:5] == ["docker", "run"] else result

        with patch.object(self.vm, "command", side_effect=lost_reply):
            with self.assertRaises(self.ns["RemoteOutcomeUnavailable"]):
                next(self.fixture())
        self.assertTrue(self.vm.exists)
        self.assertFalse(any(e[:2] == ("docker", "rm") for e in self.vm.events))
        self.assertTrue(list(self.vm.root.glob("vmhost-transfer-*")))

    def test_snapshot_and_restore_response_loss_preserve_recovery(self):
        for stage in ("lock", "manifest-snapshot", "manifest-restore"):
            with self.subTest(stage=stage):
                # Isolate each scenario: recovery is intentionally left in place.
                with tempfile.TemporaryDirectory(dir=self.vm.root) as directory:
                    host = VMHost(Path(directory))
                    command = host.command
                    recovery = {}

                    def lost_reply(argv, command=command, stage=stage, **kwargs):
                        result = command(argv, **kwargs)
                        matches = "mkdir" in argv if stage == "lock" else stage in argv
                        return {"unreachable": True} if matches else result

                    with patch.object(host, "command", side_effect=lost_reply):
                        with self.assertRaises(self.ns["RemoteOutcomeUnavailable"]):
                            with self.ns["_preserve_manifest"](host, host.spec["Id"], recovery):
                                pass
                    self.assertTrue(recovery["uncertain"])
                    self.assertTrue(recovery["outcome_unavailable"])
                    self.assertTrue((host.data / ".sonic-mgmt-manifest-backup").exists())
                    self.assertFalse(any(e[-3:] == ("rm", "-r", DATA + "/.sonic-mgmt-manifest-backup")
                                         for e in host.events))

    def test_manifest_probe_existing_preserves_all_unrelated_fields(self):
        fixture = self.fixture()
        env = next(fixture)
        before = json.loads(self.vm.manifest.read_text())
        self.ns["_update_container_pcr_manifest"](env, {"0": ["a" * 64]})
        expected = deepcopy(before)
        expected["devices"][self.dut.mgmt_ip] = {"0": ["a" * 64]}
        self.assertEqual(json.loads(self.vm.manifest.read_text()), expected)
        self.assertTrue(any("manifest-presence" in event for event in self.vm.events))
        fixture.close()
        self.assertEqual(self.vm.manifest.read_bytes(), self.vm.original)

    def test_manifest_probe_explicit_absence_initializes_only_selected_device(self):
        self.vm.manifest.unlink()
        fixture = self.fixture()
        env = next(fixture)
        self.assertFalse(self.ns["_container_manifest_present"](self.vm, self.vm.spec["Id"]))
        self.ns["_update_container_pcr_manifest"](env, {"0": ["a" * 64]})
        self.assertEqual(json.loads(self.vm.manifest.read_text()),
                         {"devices": {self.dut.mgmt_ip: {"0": ["a" * 64]}}})
        fixture.close()
        self.assertFalse(self.vm.manifest.exists())

    def test_manifest_probe_known_failure_stops_before_recovery_can_write(self):
        fixture = self.fixture()
        env = next(fixture)
        command = self.vm.command
        calls = []

        def failed_probe_then_recovered(argv, **kwargs):
            calls.append(tuple(argv))
            if "manifest-presence" in argv:
                return {"rc": 1, "stdout": "ABSENT", "failed": True}
            return command(argv, **kwargs)

        events = list(self.vm.events)
        with patch.object(self.vm, "command", side_effect=failed_probe_then_recovered):
            with self.assertRaisesRegex(AssertionError, "rc=1"):
                self.ns["_update_container_pcr_manifest"](env, {"0": ["a" * 64]})
        self.assertEqual(len(calls), 1, "No follow-on command may exploit a recovered Docker daemon")
        self.assertIn("manifest-presence", calls[0])
        self.assertEqual(self.vm.events, events, "No fetch/copy/staging/publication on failed probe")
        self.assertEqual(self.vm.manifest.read_bytes(), self.vm.original)
        self.assertFalse((Path(env["remote_workdir"]) / "manifest.json").exists())
        self.assertFalse((self.vm.data / ".sonic-mgmt-manifest-backup/updated").exists())
        self.assertFalse(env["manifest_recovery"].get("uncertain", False))
        fixture.close()
        self.assertEqual(self.vm.manifest.read_bytes(), self.vm.original)

    def test_manifest_probe_exact_tokens_only(self):
        for token in (None, "", "ABSENT\n", "absent", " ABSENT", "ABSENT\nextra", "PRESENT\nABSENT", 0, []):
            with self.subTest(token=token):
                host = SimpleNamespace(hostname="vmhost", command=lambda token=token, **kw: {"rc": 0, "stdout": token})
                with self.assertRaises(self.ns["RemoteOutcomeUnavailable"]):
                    self.ns["_container_manifest_present"](host, "synthetic")
        host = SimpleNamespace(hostname="vmhost", command=lambda **kw: {"rc": 0})
        with self.assertRaises(self.ns["RemoteOutcomeUnavailable"]):
            self.ns["_container_manifest_present"](host, "synthetic")
        for token, expected in (("ABSENT", False), ("PRESENT", True)):
            host = SimpleNamespace(hostname="vmhost", command=lambda token=token, **kw: UserDict(rc=0, stdout=token))
            self.assertIs(self.ns["_container_manifest_present"](host, "synthetic"), expected)

    def test_manifest_probe_unavailable_and_timeout_keep_uncertainty(self):
        for response in ({"rc": 0}, {"rc": 0, "stdout": "unknown\n"}, {"unreachable": True},
                         {"rc": 124}, {"rc": 137}):
            with self.subTest(response=response):
                with tempfile.TemporaryDirectory(dir=self.directory.name) as root:
                    self.vm = VMHost(Path(root))
                    self.dut = DUT()
                    fixture = self.fixture()
                    env = next(fixture)
                    command = self.vm.command
                    events = list(self.vm.events)

                    def failed_probe(argv, response=response, command=command, **kwargs):
                        return response if "manifest-presence" in argv else command(argv, **kwargs)

                    with patch.object(self.vm, "command", side_effect=failed_probe):
                        with self.assertRaises(TimeoutError):
                            self.ns["_update_container_pcr_manifest"](env, {"0": ["a" * 64]})
                    self.assertTrue(env["manifest_recovery"]["uncertain"])
                    with self.assertRaisesRegex(TimeoutError, "owner reconciliation"):
                        self.ns["_update_container_pcr_manifest"](env, {"0": ["b" * 64]})
                    self.assertEqual(self.vm.events, events)
                    fixture.close()
                    self.assertTrue((self.vm.data / ".sonic-mgmt-manifest-backup/original").exists())
                    self.assertFalse(any("manifest-restore" in event for event in self.vm.events))
                    self.assertTrue(Path(env["remote_workdir"]).exists())
                    self.assertFalse(Path(env["workdir"]).exists())
                    self.assertEqual(self.vm.manifest.read_bytes(), self.vm.original)

    def test_manifest_probe_rejects_directory_and_dangling_symlink(self):
        self.vm.manifest.unlink()
        self.vm.manifest.mkdir()
        try:
            with self.assertRaisesRegex(AssertionError, "rc=1"):
                self.ns["_container_manifest_present"](self.vm, self.vm.spec["Id"])
        finally:
            self.vm.manifest.rmdir()
        self.vm.manifest.symlink_to(self.vm.root / "missing-target")
        try:
            with self.assertRaisesRegex(AssertionError, "rc=1"):
                self.ns["_container_manifest_present"](self.vm, self.vm.spec["Id"])
        finally:
            self.vm.manifest.unlink()

    def test_manifest_probe_rejects_missing_or_symlink_data_directory(self):
        real_data = self.vm.data
        for replacement in (self.vm.root / "missing-data", self.vm.root / "symlink-data"):
            with self.subTest(replacement=replacement.name):
                if replacement.name == "symlink-data":
                    replacement.symlink_to(real_data, target_is_directory=True)
                self.vm.data = replacement
                try:
                    with self.assertRaisesRegex(AssertionError, "rc=1"):
                        self.ns["_container_manifest_present"](self.vm, self.vm.spec["Id"])
                finally:
                    self.vm.data = real_data
                    if replacement.is_symlink():
                        replacement.unlink()

    def test_manifest_probe_rejects_inaccessible_file_and_directory(self):
        # Owner execution requires an unprivileged process; no root bypass of -r/-x.
        self.vm.manifest.chmod(0)
        try:
            with self.assertRaisesRegex(AssertionError, "rc=1"):
                self.ns["_container_manifest_present"](self.vm, self.vm.spec["Id"])
        finally:
            self.vm.manifest.chmod(0o640)
        self.vm.data.chmod(0)
        try:
            with self.assertRaisesRegex(AssertionError, "rc=1"):
                self.ns["_container_manifest_present"](self.vm, self.vm.spec["Id"])
        finally:
            self.vm.data.chmod(0o700)

    def test_manifest_writer_survives_module_entry_expansion(self):
        for entry in (None, "", "nonempty-collision"):
            with self.subTest(entry=entry):
                fixture = self.fixture()
                env = next(fixture)
                normalized = NormalizingVMHost(self.vm)
                env["vmhost"] = normalized
                before = json.loads(self.vm.manifest.read_text())
                module_env = dict(os.environ)
                module_env.pop("entry", None)
                if entry is not None:
                    module_env["entry"] = entry
                with patch.dict(os.environ, module_env, clear=True):
                    self.assertTrue(self.ns["_container_manifest_present"](normalized, self.vm.spec["Id"]))
                    self.ns["_update_container_pcr_manifest"](env, {"0": ["a" * 64]})
                expected = deepcopy(before)
                expected["devices"][self.dut.mgmt_ip] = {"0": ["a" * 64]}
                self.assertEqual(json.loads(self.vm.manifest.read_text()), expected)
                probes = [call for call in normalized.calls if "manifest-presence" in call[0]]
                self.assertEqual(len(probes), 2)
                for original, expanded, kwargs in probes:
                    self.assertEqual(original, expanded, "Module preprocessing altered probe transport")
                    self.assertNotIn("expand_argument_vars", kwargs, "Do not require a 2.16-only keyword")
                    self.assertTrue(any("printf '%b'" in arg for arg in original))
                    self.assertFalse(any("$entry" in arg or '"$1"' in arg for arg in original))
                fixture.close()
                self.assertEqual(self.vm.manifest.read_bytes(), self.vm.original)

    def test_manifest_absence_survives_module_entry_expansion(self):
        for entry in (None, "", "nonempty-collision"):
            with self.subTest(entry=entry):
                self.vm.manifest.unlink()
                fixture = self.fixture()
                env = next(fixture)
                normalized = NormalizingVMHost(self.vm)
                env["vmhost"] = normalized
                module_env = dict(os.environ)
                module_env.pop("entry", None)
                if entry is not None:
                    module_env["entry"] = entry
                with patch.dict(os.environ, module_env, clear=True):
                    self.assertFalse(self.ns["_container_manifest_present"](normalized, self.vm.spec["Id"]))
                    self.ns["_update_container_pcr_manifest"](env, {"0": ["a" * 64]})
                self.assertEqual(json.loads(self.vm.manifest.read_text()),
                                 {"devices": {self.dut.mgmt_ip: {"0": ["a" * 64]}}})
                fixture.close()
                self.assertFalse(self.vm.manifest.exists())
                self.vm.manifest.write_bytes(self.vm.original)

    def test_manifest_received_token_after_command_crlf_normalization(self):
        normalized = NormalizingVMHost(self.vm)
        normalized.raw_suffix = "\r\n"
        self.assertTrue(self.ns["_container_manifest_present"](normalized, self.vm.spec["Id"]))
        self.vm.manifest.unlink()
        self.assertFalse(self.ns["_container_manifest_present"](normalized, self.vm.spec["Id"]))

    def test_normalization_model_expands_named_argv_not_inner_container_environment(self):
        # Ground the model itself through its real command method without running
        # the old defective probe; the delegate here records preprocessing only.
        delegate = SimpleNamespace(command=lambda **kwargs: {"rc": 0, "stdout": "PRESENT\r\n"})
        for entry, expected in ((None, '$entry'), ("", ""), ("collision", "collision")):
            with self.subTest(entry=entry):
                normalized = NormalizingVMHost(delegate)
                module_env = dict(os.environ)
                module_env.pop("entry", None)
                if entry is not None:
                    module_env["entry"] = entry
                with patch.dict(os.environ, module_env, clear=True):
                    result = normalized.command(argv=["synthetic", 'test -z "$entry"'])
                self.assertEqual(normalized.calls[0][1][1], f'test -z "{expected}"')
                self.assertEqual(result["stdout"], "PRESENT")

    def test_required_image_pull_failure_fails_not_skips_and_cleans_transfers(self):
        self.vm.exists = False
        self.ns["_ensure_image"] = Mock(return_value=False)
        self.ns["pytest"].skip = Mock(side_effect=RuntimeError("unexpected skip"))
        with self.assertRaisesRegex(AssertionError, "could not be acquired"):
            next(self.fixture())
        self.ns["_ensure_image"].assert_called_once_with(self.vm, self.ns["DEFAULT_IMAGE"])
        self.ns["pytest"].skip.assert_not_called()
        self.assertFalse(any(e[:2] == ("docker", "run") for e in self.vm.events))
        self.assertFalse(self.dut.created_dirs)
        self.assertFalse(list(self.vm.root.glob("vmhost-transfer-*")))

    def test_required_image_acquisition_unavailable_remains_terminal(self):
        self.vm.exists = False
        error = self.ns["RemoteOutcomeUnavailable"]("indeterminate image pull")
        self.ns["_ensure_image"] = Mock(side_effect=error)
        with self.assertRaises(self.ns["RemoteOutcomeUnavailable"]) as caught:
            next(self.fixture())
        self.assertIs(caught.exception, error)
        self.assertFalse(any(e[:2] == ("docker", "run") for e in self.vm.events))
        self.assertTrue(list(self.vm.root.glob("vmhost-transfer-*")))

    def test_closure_accepts_refusal_but_not_open_socket(self):
        probe = load_production()["_dut_port_closed"]
        with patch.object(socket, "create_connection", return_value=MagicMock()) as connect:
            self.assertFalse(probe("192.0.2.20", 54321, 0.25))
            connect.assert_called_once_with(("192.0.2.20", 54321), timeout=0.25)
        refused = ConnectionRefusedError(errno.ECONNREFUSED, "refused")
        with patch.object(socket, "create_connection", side_effect=refused):
            self.assertTrue(probe("192.0.2.20", 54321, 0.25))

    def test_closure_unreachable_timeout_or_other_socket_error_is_not_closed(self):
        probe = load_production()["_dut_port_closed"]
        for error in (OSError(errno.EHOSTUNREACH, "raw-output-sentinel"),
                      OSError(errno.ENETUNREACH, "raw-output-sentinel"),
                      OSError(errno.ECONNRESET, "raw-output-sentinel"),
                      OSError(errno.ETIMEDOUT, "raw-output-sentinel"),
                      TimeoutError("raw-output-sentinel"), OSError("raw-output-sentinel")):
            with self.subTest(error=type(error).__name__, errno=error.errno):
                with patch.object(socket, "create_connection", side_effect=error):
                    with self.assertRaisesRegex(RuntimeError, "closure unavailable") as caught:
                        probe("192.0.2.20", 54321, 0.25)
                self.assertNotIn("raw-output-sentinel", str(caught.exception))
        with patch.object(socket, "create_connection") as connect:
            with self.assertRaisesRegex(RuntimeError, "numeric IPv4"):
                probe("unresolved.invalid", 54321, 0.25)
            connect.assert_not_called()

    def test_closure_wait_retries_only_open_and_uses_configured_port(self):
        probe = Mock(side_effect=[False, False, True])
        self.ns["_dut_port_closed"] = probe
        self.ns["_wait_dut_port_closed"]("192.0.2.20", 54321, timeout=2)
        self.assertEqual(probe.call_count, 3)
        self.assertEqual(self.ns["time"].now, 1)
        self.assertTrue(all(call.args[:2] == ("192.0.2.20", 54321) for call in probe.call_args_list))
        self.assertTrue(all(0 < call.args[2] <= 1 for call in probe.call_args_list))

    def test_closure_wait_timeout_is_bounded_and_unavailable_is_terminal(self):
        self.ns["_dut_port_closed"] = Mock(return_value=False)
        with self.assertRaisesRegex(RuntimeError, "closure not confirmed within 2s"):
            self.ns["_wait_dut_port_closed"]("192.0.2.20", 54321, timeout=2)
        self.assertEqual(self.ns["time"].now, 2)
        self.assertEqual(self.ns["_dut_port_closed"].call_count, 4)
        error = RuntimeError("closure unavailable")
        self.ns["_dut_port_closed"] = Mock(side_effect=error)
        with self.assertRaises(RuntimeError) as caught:
            self.ns["_wait_dut_port_closed"]("192.0.2.20", 54321, timeout=2)
        self.assertIs(caught.exception, error)
        self.ns["_dut_port_closed"].assert_called_once()
        self.assertEqual(self.ns["time"].now, 2)

    def test_closure_failure_preserves_independent_teardown(self):
        for unavailable in (False, True):
            with self.subTest(unavailable=unavailable):
                fixture = self.fixture()
                env = next(fixture)
                self.ns["_update_container_pcr_manifest"](env, {"0": ["a" * 64]})
                self.ns["_dut_port_closed"] = Mock(
                    side_effect=RuntimeError("closure unavailable") if unavailable else None, return_value=False)
                expected = "closure unavailable" if unavailable else "closure not confirmed"
                with self.assertRaisesRegex(RuntimeError, expected):
                    fixture.close()
                self.assertIn(env["agent_dir"], self.dut.removed_dirs)
                self.assertEqual(self.vm.manifest.read_bytes(), self.vm.original)
                self.assertFalse(Path(env["remote_workdir"]).exists())
                self.assertFalse(Path(env["workdir"]).exists())
                self.assertTrue(self.vm.exists)
                self.ns["_dut_port_closed"] = lambda host, port, timeout: not self.dut.started

    def test_owned_agent_kill_precedes_port_check_and_cleanup_uses_configured_port(self):
        self.ns["DEFAULT_DUT_PORT"] = 54321
        self.ns["_tcp_open"] = lambda host, port: port != 54321 or self.dut.started
        fixture = self.fixture()
        env = next(fixture)

        def closed(host, port, timeout):
            self.assertFalse(self.dut.started)
            self.assertTrue(any(isinstance(e, str) and e.startswith("sudo kill ") for e in self.dut.events))
            self.assertEqual((host, port), (self.dut.mgmt_ip, 54321))
            self.assertNotIn(env["agent_dir"], self.dut.removed_dirs)
            return True

        self.ns["_dut_port_closed"] = closed
        fixture.close()
        self.assertIn(env["agent_dir"], self.dut.removed_dirs)

    def test_role_persistent_default_parent_guards_without_adoption(self):
        tasks = yaml.safe_load(ROLE.read_text())
        defaults = tasks[0]["set_fact"]
        self.assertEqual(defaults["attestz_data_dir"],
                         "{{ attestz_data_dir | default('/var/lib/sonic-attestz-services/' ~ vm_set_name) }}")
        parent = next(t for t in tasks if t["name"] == "Validate persistent default parent")
        self.assertEqual(parent["when"], "attestz_data_dir == ('/var/lib/sonic-attestz-services/' ~ vm_set_name)")
        block = parent["block"]
        self.assertEqual(block[0]["assert"]["that"], ["vm_set_name is match('^[A-Za-z0-9_][A-Za-z0-9_.-]*$')"])
        for register, prefix in (("attestz_var_lib", "/var/lib"),
                                 ("attestz_parent", "/var/lib/sonic-attestz-services")):
            self.assertEqual(next(t["stat"] for t in block if t.get("register") == register),
                             {"path": prefix, "follow": False})
            guards = next(t["assert"]["that"] for t in block if "assert" in t
                          and f"{register}.stat.isdir | default(false)" in t["assert"]["that"])
            self.assertEqual(guards, [
                f"{register}.stat.isdir | default(false)",
                f"not ({register}.stat.islnk | default(false))",
                f"{register}.stat.uid | default(-1) == 0",
                f"{register}.stat.gid | default(-1) == 0",
                f"{register}.stat.mode | default('') in ['0700', '0750', '0755']",
            ])
        creation = next(t for t in block if "command" in t)
        self.assertEqual(creation["command"]["argv"],
                         ["mkdir", "--mode=0755", "--", "/var/lib/sonic-attestz-services"])
        self.assertEqual(creation["when"], ['attestz_service_action == "start"', 'not attestz_parent.stat.exists'])
        self.assertTrue(creation["become"])
        self.assertEqual(creation["become_user"], "root")
        self.assertFalse(any("file" in t or "copy" in t for t in block), "No reownership/adoption of existing parent")
        starts = [t for t in tasks if t.get("name") == "Start docker-sonic-attestz test-infra service container"]
        self.assertEqual(len(starts), 1, "Expected exactly one named service start task")
        self.assertIn("block", starts[0])
        self.assertIsInstance(starts[0]["block"], list)
        self.assertTrue(starts[0]["block"], "Service start block must not be empty")
        self.assertEqual(starts[0].get("when"), 'attestz_service_action == "start"')
        start = starts[0]["block"]
        container = next(t["docker_container"] for t in start if "docker_container" in t)
        self.assertEqual(container["restart_policy"], "unless-stopped")
        self.assertEqual(container["volumes"], ["{{ attestz_data_dir }}:/var/lib/sonic-attestz"])
        marker = next(t for t in start if "copy" in t)
        self.assertEqual(marker["when"], "not attestz_data_stat.stat.exists")
        refusal = next(t for t in tasks if t["name"] == "Refuse to adopt or delete an unowned service data directory")
        self.assertIn("attestz_owner_stat.stat.isreg | default(false)", refusal["assert"]["that"])
        self.assertIn("attestz_owner_stat.stat.uid | default(-1) == 0", refusal["assert"]["that"])
        self.assertIn("attestz_owner_stat.stat.mode | default('') == '0600'", refusal["assert"]["that"])
        self.assertEqual(refusal["when"], "attestz_data_stat.stat.exists")

    def test_role_rejects_implicit_data_mount_migration(self):
        tasks = yaml.safe_load(ROLE.read_text())
        inspect = next(t for t in tasks if t["name"] == "Inspect existing service before changing its data path")
        guard = next(t for t in tasks if t["name"] == "Refuse implicit service data migration")
        parent = next(t for t in tasks if t["name"] == "Validate persistent default parent")
        self.assertEqual(inspect["docker_container_info"], {"name": "{{ attestz_container_name }}"})
        self.assertEqual(inspect["when"], 'attestz_service_action == "start"')
        self.assertEqual(guard["when"], ['attestz_service_action == "start"',
                                         'attestz_existing_service.exists | default(false)'])
        self.assertEqual(guard["assert"]["that"], [
            "attestz_existing_service.container.Mounts | "
            + "selectattr('Destination', 'equalto', '/var/lib/sonic-attestz') | "
            + "map(attribute='Source') | list == [attestz_data_dir]",
            "attestz_existing_service.container.Mounts | "
            + "selectattr('Destination', 'equalto', '/var/lib/sonic-attestz') | "
            + "map(attribute='Type') | list == ['bind']",
        ])
        self.assertLess(tasks.index(inspect), tasks.index(guard))
        self.assertLess(tasks.index(guard), tasks.index(parent))

    def test_service_documentation_matches_lifecycle_and_recovery_contract(self):
        readme = (SOURCE.parent / "README_service.md").read_text()
        self.assertIn("/var/lib/sonic-attestz-services/<vm_set_name>", readme)
        self.assertIn("No automatic adoption, deletion or migration", readme)
        self.assertIn("Never blindly remove it to rerun", readme)
        self.assertIn("no queued/running Docker", readme)
        self.assertIn("If neither remains", readme)
        self.assertIn("vmhost", readme)
        self.assertIn("DUT", readme)
        self.assertIn("ELF", readme)
        self.assertIn("does not pin `GOARCH`", " ".join(readme.split()))
        self.assertIn("not credential revocation", readme)
        self.assertIn("ECONNREFUSED", readme)
        self.assertNotIn("have not been executed for this", readme)
        self.assertNotIn("No current controls were executed", readme)
        self.assertIn("connect-topo", readme)
        connect = SOURCE.parents[2] / "ansible/testbed_connect_topo.yml"
        plays = yaml.safe_load(connect.read_text())
        self.assertTrue(any(role.get("role") == "vm_set" and role.get("vm_set_action") == "add_topo"
                            for play in plays for role in play.get("roles", []) if isinstance(role, dict)))

    @staticmethod
    def wire_message(field, payload):
        """Independent short length-delimited envelope for decoder controls."""
        require(0 < field < 16 and len(payload) < 128)
        return bytes([(field << 3) | 2, len(payload)]) + payload

    def test_wire_reported_missing_card_payload_is_rejected_before_yield(self):
        reported = bytes.fromhex("0a01")
        with self.assertRaisesRegex(ValueError, "Truncated protobuf length-delimited"):
            self.ns["_decode_card_results"](reported)
        fields = self.ns["_parse_fields"](reported)
        with self.assertRaisesRegex(ValueError, "Truncated protobuf length-delimited"):
            next(fields)

    def test_wire_truncated_lengths_at_each_consumed_message_depth(self):
        for malformed in (b"\x12\x01", b"\x12\x03ab", b"\x12\x80", b"\x12\xff\x7f"):
            messages = (malformed, self.wire_message(1, malformed),
                        self.wire_message(1, self.wire_message(2, malformed)))
            for depth, message in enumerate(messages):
                with self.subTest(depth=depth, malformed=malformed):
                    with self.assertRaisesRegex(ValueError, "Truncated protobuf"):
                        self.ns["_decode_card_results"](message)

    def test_wire_truncated_fixed_fields_at_each_consumed_depth(self):
        for tag, width, label in ((0x1d, 4, "fixed32"), (0x19, 8, "fixed64")):
            for size in range(width):
                malformed = bytes([tag]) + b"x" * size
                messages = (malformed, self.wire_message(1, malformed),
                            self.wire_message(1, self.wire_message(2, malformed)))
                for depth, message in enumerate(messages):
                    with self.subTest(label=label, size=size, depth=depth):
                        with self.assertRaisesRegex(ValueError, "Truncated protobuf " + label):
                            self.ns["_decode_card_results"](message)
                with self.assertRaisesRegex(ValueError, "Truncated protobuf " + label):
                    next(self.ns["_parse_fields"](malformed))

    def test_wire_varint_truncation_overflow_and_valid_boundaries(self):
        for malformed in (b"", b"\x80", b"\xff" * 9):
            with self.subTest(malformed=malformed):
                with self.assertRaisesRegex(ValueError, "Truncated protobuf varint"):
                    self.ns["_decode_varint"](malformed, 0)
        for malformed in (b"\x80" * 10, b"\xff" * 9 + b"\x02", b"\x80" * 10 + b"\x00"):
            with self.subTest(malformed=malformed):
                with self.assertRaisesRegex(ValueError, "exceeds 64 bits"):
                    self.ns["_decode_varint"](malformed, 0)
        for wire, expected in ((b"\x00", 0), (b"\x7f", 127), (b"\x80\x01", 128),
                               (b"\x80\x00", 0), (b"\x80" * 9 + b"\x00", 0),
                               (b"\xff" * 9 + b"\x01", (1 << 64) - 1)):
            with self.subTest(wire=wire):
                self.assertEqual(self.ns["_decode_varint"](wire, 0), (expected, len(wire)))
                self.assertEqual(self.ns["_decode_varint"](b"prefix" + wire + b"tail", 6),
                                 (expected, 6 + len(wire)))

    def test_wire_varint_failures_at_tag_value_and_length_positions(self):
        for malformed in (b"\x80", b"\x08", b"\x08\x80", b"\x12\x80", b"\x08" + b"\x80" * 10):
            messages = (malformed, self.wire_message(1, malformed),
                        self.wire_message(1, self.wire_message(2, malformed)))
            for depth, message in enumerate(messages):
                with self.subTest(depth=depth, malformed=malformed):
                    with self.assertRaises(ValueError):
                        self.ns["_decode_card_results"](message)

    def test_wire_empty_messages_and_omitted_zero_defaults_remain_valid(self):
        expected = [{"control_card_role": 0, "status_code": 0, "status_message": ""}]
        self.assertEqual(self.ns["_decode_card_results"](b""), [])
        self.assertEqual(list(self.ns["_parse_fields"](b"")), [])
        for wire in (b"\x0a\x00", b"\x0a\x02\x12\x00", b"\x0a\x04\x12\x02\x08\x00",
                     b"\x0a\x06\x12\x04\x08\x00\x12\x00"):
            with self.subTest(wire=wire):
                self.assertEqual(self.ns["_decode_card_results"](wire), expected)
        self.assertEqual(self.ns["_decode_card_results"](b"\x0a\x02\x08\x01"),
                         [{"control_card_role": 1, "status_code": 0, "status_message": ""}])

    def test_wire_exact_boundaries_and_supported_unknown_fields(self):
        unknown = b"\x18\x96\x01\x22\x02xy\x2dABCD\x31abcdefgh"
        self.assertEqual(list(self.ns["_parse_fields"](unknown)),
                         [(3, 0, 150), (4, 2, b"xy"), (5, 5, b"ABCD"), (6, 1, b"abcdefgh")])
        self.assertEqual(list(self.ns["_parse_fields"](b"\x0a\x00\x12\x02ab")),
                         [(1, 2, b""), (2, 2, b"ab")])
        status = b"\x08\x09" + self.wire_message(2, b"not ready") + unknown
        card = b"\x08\x01" + self.wire_message(2, status) + unknown
        response = self.wire_message(1, card) + unknown
        self.assertEqual(self.ns["_decode_card_results"](response),
                         [{"control_card_role": 1, "status_code": 9, "status_message": "not ready"}])
        ok = self.wire_message(1, b"\x08\x01" + self.wire_message(2, b"\x08\x00" + unknown) + unknown)
        self.assertEqual(self.ns["_decode_card_results"](ok + response), [
            {"control_card_role": 1, "status_code": 0, "status_message": ""},
            {"control_card_role": 1, "status_code": 9, "status_message": "not ready"},
        ])

    def test_wire_truncated_tail_does_not_return_partial_card_results(self):
        valid_card = b"\x0a\x02\x08\x01"
        for tail in (b"\x0a\x01", b"\x1dabc", b"\x19abcdefg", b"\x18\x80"):
            with self.subTest(tail=tail):
                with self.assertRaises(ValueError):
                    self.ns["_decode_card_results"](valid_card + tail)

    def test_role_private_owned_directory_and_identity_bound_readiness(self):
        tasks = yaml.safe_load(ROLE.read_text())
        starts = [t for t in tasks if t.get("name") == "Start docker-sonic-attestz test-infra service container"]
        self.assertEqual(len(starts), 1, "Expected exactly one named service start task")
        self.assertIn("block", starts[0])
        self.assertIsInstance(starts[0]["block"], list)
        self.assertTrue(starts[0]["block"], "Service start block must not be empty")
        self.assertEqual(starts[0].get("when"), 'attestz_service_action == "start"')
        start = starts[0]["block"]
        stop = next(t["block"] for t in tasks if t.get("when") == 'attestz_service_action == "stop"')
        directory = next(t["file"] for t in start if "file" in t)
        self.assertEqual((directory["mode"], directory["owner"], directory["group"]),
                         ("0700", "10001", "10001"))
        container = next(t["docker_container"] for t in start if "docker_container" in t)
        self.assertEqual(container["network_mode"], "bridge")
        self.assertEqual(len(container["published_ports"]), 2)
        readiness = [t for t in start if t.get("register") == "attestz_ready"]
        self.assertEqual(len(readiness), 1, "Readiness must select exactly one task")
        ready = readiness[0]["command"]["argv"]
        self.assertEqual(ready[:3], ["/usr/bin/timeout", "--kill-after=5s", "20s"])
        self.assertEqual(ready[3:6], ["docker", "exec", "{{ attestz_started.container.Id }}"])
        self.assertEqual(ready[6:9], ["/usr/bin/timeout", "--kill-after=5s", "10s"])
        self.assertIn("124, 125, 126, 127, 137", readiness[0]["until"])
        self.assertEqual(readiness[0]["failed_when"], "attestz_ready.rc != 0")
        creation = [t for t in start if t.get("command", {}).get("argv", [None])[0] == "mkdir"]
        self.assertEqual(len(creation), 1, "Directory creation must be exclusive and unique")
        self.assertEqual(creation[0]["command"]["argv"],
                         ["mkdir", "--mode=0700", "--", "{{ attestz_data_dir }}"])
        self.assertEqual(creation[0]["when"], "not attestz_data_stat.stat.exists")
        self.assertIn("docker_container", stop[0])
        self.assertNotIn("ignore_errors", stop[0])
        self.assertEqual(stop[1]["file"]["state"], "absent")
        self.assertTrue(any("attestz_owner.content | b64decode == attestz_container_name"
                            in t.get("assert", {}).get("that", []) for t in tasks))


if __name__ == "__main__":
    require(os.geteuid() != 0, "Run only as an unprivileged user in a controlled environment")
    unittest.main(verbosity=2)
