"""Offline gNMI test-profile regressions. Run with pytest --noconftest."""

import ast
from contextlib import contextmanager
from pathlib import Path
import shlex
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest


TESTS = Path(__file__).resolve().parents[3]
TLS_DIR = "/etc/sonic/telemetry/zmq-gnmi-test"
GNMI_KEY = "GNMI|gnmi"
CERTS_KEY = "GNMI|certs"


def load(path, names, namespace):
    source = TESTS / path
    tree = ast.parse(source.read_text())
    tree.body = [node for node in tree.body if getattr(node, "name", None) in names]
    assert {node.name for node in tree.body} == set(names)
    exec(compile(tree, str(source), "exec"), namespace)


class ProfileTest:
    def __init__(self, fixture):
        self.tables = {GNMI_KEY: {}, CERTS_KEY: {}}
        self.dut = Mock(hostname="dut", mgmt_ip="192.0.2.1")
        self.listener = True
        self.failures = {}
        self.dut.tempfile.return_value = {"path": TLS_DIR}
        self.dut.service.side_effect = self.service
        self.dut.is_service_fully_started.return_value = True
        self.dut.shell.side_effect = self.shell
        self.ptf = Mock()
        self.ptf.stat.return_value = {"stat": {"exists": True}}
        self.wait = Mock(side_effect=lambda _timeout, _interval, _delay, check, *args: check(*args))

        namespace = {
            "pytest": pytest,
            "py_assert": lambda condition, message=None: None if condition else pytest.fail(message),
            "contextmanager": contextmanager,
            "gnmi_container": lambda host: "gnmi",
            "GNMIEnvironment": Mock(GNMI_MODE=1, return_value=SimpleNamespace(
                gnmi_config_table="GNMI", gnmi_container="gnmi")),
            "wait_until": self.wait,
            "wait_tcp_connection": Mock(return_value=True),
            "CONFIG_DB": "CONFIG_DB",
            "SonicAsic": type("SonicAsic", (), {}),
            "shlex": shlex,
            "ast": ast,
        }
        load("common/helpers/sonic_db.py", {"_run_sonic_db_cli", "redis_hgetall", "redis_hset", "redis_hdel"},
             namespace)
        load("common/helpers/gnmi_streaming_helper.py",
             {"_restore_gnmi_profile", "temporary_gnmi_profile", "setup_gnmi_streaming_context"}, namespace)
        load("zmq/conftest.py", {"setup_gnmi_tls"}, namespace)
        if fixture == "zmq":
            self.context = contextmanager(namespace["setup_gnmi_tls"].__wrapped__)({"dut": self.dut}, "dut", None)
        else:
            self.context = namespace["setup_gnmi_streaming_context"](False, self.dut, Mock(), self.ptf, "/gnxi/")

    def service(self, name, state):
        assert name == "gnmi"
        if state != "stopped":
            self.listener = True
        error = self.failures.pop((state, name), None)
        if error:
            raise error
        if state == "stopped":
            self.listener = False

    def shell(self, command, **kwargs):
        if command == "systemctl reset-failed gnmi":
            return {"rc": 0, "stdout": ""}
        args = shlex.split(command)
        if "--authenticate" in args:
            assert args[:5] == ["sonic-db-cli", "-s", "--authenticate", "CONFIG_DB", "--"]
            verb, key, *fields = args[5:]
            assert verb in ("HSET", "HDEL")
        else:
            assert args[:4] == ["sonic-db-cli", "-s", "CONFIG_DB", "HGETALL"]
            verb, key = args[3:]
            fields = []
        response = self.failures.pop((verb, key), None)
        if isinstance(response, Exception):
            raise response
        if response is not None:
            return response
        if verb == "HGETALL":
            return {"rc": 0, "stdout": repr(self.tables[key])}
        if verb == "HSET":
            self.tables[key].update(zip(fields[::2], fields[1::2]))
        else:
            for field in fields:
                self.tables[key].pop(field, None)
        return {"rc": 0, "stdout": "1"}


@pytest.mark.parametrize("fixture", ["zmq", "streaming"])
@pytest.mark.parametrize("original", [
    {GNMI_KEY: {}, CERTS_KEY: {}},
    {GNMI_KEY: {"port": "8080", "user_auth": "password,jwt"}, CERTS_KEY: {}},
    {GNMI_KEY: {"port": "8080", "client_auth": "false", "user_auth": "cert"}, CERTS_KEY: {}},
    {GNMI_KEY: {"port": "", "user_auth": ""}, CERTS_KEY: {}},
    {GNMI_KEY: {"port": "50052", "client_auth": "true", "user_auth": "password"},
     CERTS_KEY: {"server_crt": "/original.crt", "ca_crt": "/original-ca.crt", "other": "keep"}},
])
def test_explicit_tls_and_exact_config_restore(fixture, original):
    state = ProfileTest(fixture)
    state.tables.update({table: dict(fields) for table, fields in original.items()})
    with state.context:
        assert state.tables[GNMI_KEY]["client_auth"] == "false"
        assert state.tables[GNMI_KEY]["user_auth"] == "none"
        assert state.listener
        if fixture == "zmq":
            assert state.tables[CERTS_KEY]["server_crt"] == TLS_DIR + "/server.crt"
            assert state.tables[CERTS_KEY]["server_key"] == TLS_DIR + "/server.key"
            assert state.tables[CERTS_KEY]["ca_crt"] == ""
            argv = state.dut.command.call_args.kwargs["argv"]
            assert argv[:3] == ["openssl", "req", "-x509"]
            assert argv[argv.index("-keyout") + 1] == TLS_DIR + "/server.key"
            assert argv[argv.index("-out") + 1] == TLS_DIR + "/server.crt"
            state.dut.wait_for.assert_called_once_with(port=8080, state="started", timeout=60)
            state.dut.file.assert_not_called()
        else:
            assert state.tables[GNMI_KEY]["port"] == (original[GNMI_KEY].get("port") or "50052")
            assert state.tables[CERTS_KEY]["ca_crt"] == "/etc/sonic/telemetry/dsmsroot.cer"
    assert state.tables == original
    assert state.listener
    assert state.dut.service.call_args_list == [
        call(name="gnmi", state="restarted"), call(name="gnmi", state="stopped"), call(name="gnmi", state="started"),
    ]
    if fixture == "zmq":
        state.dut.file.assert_called_once_with(path=TLS_DIR, state="absent")


@pytest.mark.parametrize("fixture", ["zmq", "streaming"])
@pytest.mark.parametrize("key", [GNMI_KEY, CERTS_KEY])
@pytest.mark.parametrize("response", [{"rc": 1, "stdout": ""}, {"rc": 0, "stdout": "{broken"}])
def test_untrusted_snapshot_stops_setup_before_writes(fixture, key, response):
    state = ProfileTest(fixture)
    state.tables[GNMI_KEY]["user_auth"] = "password"
    state.failures["HGETALL", key] = response
    with pytest.raises(RuntimeError, match=f"Redis hash.*{key.replace('|', '[|]')}"):
        with state.context:
            pytest.fail("fixture yielded after a failed snapshot")
    assert state.tables[GNMI_KEY] == {"user_auth": "password"}
    assert state.listener
    assert all("HGETALL" in cmd.args[0] for cmd in state.dut.shell.call_args_list)
    state.dut.tempfile.assert_not_called()
    state.dut.service.assert_not_called()


@pytest.mark.parametrize("fixture", ["zmq", "streaming"])
@pytest.mark.parametrize("failure_point", ["write", "restart", "body"])
def test_setup_or_body_failure_restores_profile(fixture, failure_point):
    state = ProfileTest(fixture)
    state.tables[GNMI_KEY]["user_auth"] = "password,jwt"
    if failure_point == "write":
        state.failures["HSET", CERTS_KEY] = {"rc": 1, "stdout": ""}
    elif failure_point == "restart":
        state.failures["restarted", "gnmi"] = RuntimeError("restart failed")
    fixture_yielded = False
    with pytest.raises(RuntimeError, match="Failed to configure|restart failed|body failed"):
        with state.context:
            fixture_yielded = True
            if failure_point == "body":
                raise RuntimeError("body failed")
    assert fixture_yielded == (failure_point == "body")
    assert state.tables == {GNMI_KEY: {"user_auth": "password,jwt"}, CERTS_KEY: {}}
    assert state.listener
    state.dut.service.assert_called_with(name="gnmi", state="started")
    if fixture == "zmq":
        state.dut.file.assert_called_once_with(path=TLS_DIR, state="absent")


@pytest.mark.parametrize("failure_point", ["command", "wait_for"])
def test_zmq_preparation_failure_removes_credentials(failure_point):
    state = ProfileTest("zmq")
    getattr(state.dut, failure_point).side_effect = RuntimeError("setup failed")
    with pytest.raises(RuntimeError, match="setup failed"):
        with state.context:
            pytest.fail("fixture yielded after setup failed")
    assert state.tables == {GNMI_KEY: {}, CERTS_KEY: {}}
    assert state.listener
    if failure_point == "command":
        state.dut.service.assert_not_called()
    state.dut.file.assert_called_once_with(path=TLS_DIR, state="absent")


@pytest.mark.parametrize("fixture", ["zmq", "streaming"])
@pytest.mark.parametrize("operation,response,reason", [
    ("HSET", {"rc": 1, "stdout": ""}, "could not restore saved fields"),
    ("HDEL", OSError("Redis unavailable"), "could not remove temporary fields"),
    ("HSET", {"rc": 0, "stdout": "1"}, "restored fields do not match"),
    ("HGETALL", {"rc": 1, "stdout": ""}, "could not verify restoration"),
])
def test_restore_failure_attempts_remaining_cleanup_and_keeps_listener_stopped(fixture, operation, response, reason):
    state = ProfileTest(fixture)
    state.tables[GNMI_KEY]["user_auth"] = "password"
    state.tables[CERTS_KEY]["server_crt"] = "/original.crt"
    with pytest.raises(RuntimeError, match=reason):
        with state.context:
            state.failures[operation, GNMI_KEY] = response
    assert state.tables[CERTS_KEY] == {"server_crt": "/original.crt"}
    if operation == "HSET":
        assert state.tables[GNMI_KEY] == {"user_auth": "none"}
    else:
        assert state.tables[GNMI_KEY]["user_auth"] == "password"
    assert not state.listener
    assert call(name="gnmi", state="started") not in state.dut.service.call_args_list
    if fixture == "zmq":
        state.dut.file.assert_called_once_with(path=TLS_DIR, state="absent")


@pytest.mark.parametrize("fixture", ["zmq", "streaming"])
@pytest.mark.parametrize("failure", ["stopped", "started", "readiness"])
def test_failed_recovery_leaves_listener_stopped(fixture, failure):
    state = ProfileTest(fixture)
    state.tables[GNMI_KEY]["user_auth"] = "password"
    with pytest.raises(RuntimeError, match="could not (stop|start) gnmi"):
        with state.context:
            if failure == "readiness":
                state.dut.is_service_fully_started.return_value = False
            else:
                state.failures[failure, "gnmi"] = OSError("service failed")
    assert state.tables == {GNMI_KEY: {"user_auth": "password"}, CERTS_KEY: {}}
    assert not state.listener
    state.dut.service.assert_called_with(name="gnmi", state="stopped")
    if fixture == "zmq":
        state.dut.file.assert_called_once_with(path=TLS_DIR, state="absent")
