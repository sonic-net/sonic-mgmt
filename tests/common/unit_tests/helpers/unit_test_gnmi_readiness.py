"""Offline regressions for the gNMI server readiness wait (sonic-mgmt#26737), not DUT tests.

Run with python3 -m pytest --noconftest --confcutdir=tests/common/unit_tests \
    tests/common/unit_tests/helpers/unit_test_gnmi_readiness.py -v
"""

import ast
import os
import subprocess
import sys
import traceback
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


TESTS_DIR = Path(__file__).resolve().parents[3]
COMMON_DIR = TESTS_DIR / "common"


def _load_functions(path, names, namespace):
    tree = ast.parse(path.read_text())
    nodes = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    for node in nodes:
        node.decorator_list = []
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), "exec"), namespace)


def _assert(condition, message):
    if not condition:
        pytest.fail(message)


@pytest.fixture
def server():
    # Run the real wait_until and wait_for_gnmi_server with a clock that charges each failed
    # external Capabilities probe, against a server that answers from ready_at on.
    clock = SimpleNamespace(now=0.0)

    def advance(seconds):
        clock.now += seconds

    state = SimpleNamespace(ready_at=0, attempts=[], commands=[], timeout_next=False)

    def run_probe(command, **kwargs):
        state.commands.append((command, kwargs))
        state.attempts.append(clock.now)
        if state.timeout_next:
            state.timeout_next = False
            advance(kwargs["timeout"])
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])
        if clock.now < state.ready_at:
            advance(6)
            return SimpleNamespace(returncode=1, stdout="", stderr="failed to connect to all addresses")
        return SimpleNamespace(returncode=0, stdout="Capabilities succeeded", stderr="")

    logger = Mock()
    dump_gnmi_log = Mock()
    dump_system_status = Mock()
    namespace = {
        "logger": logger, "pytest": pytest, "sys": sys, "traceback": traceback, "os": os,
        "subprocess": SimpleNamespace(run=run_probe, TimeoutExpired=subprocess.TimeoutExpired),
        "__file__": str(COMMON_DIR / "helpers" / "gnmi_utils.py"),
        "time": SimpleNamespace(time=lambda: clock.now, sleep=advance),
        "pytest_assert": _assert,
        "dump_gnmi_log": dump_gnmi_log,
        "dump_system_status": dump_system_status,
        "GNMIEnvironment": Mock(return_value=SimpleNamespace(gnmi_port=50052)),
    }
    _load_functions(COMMON_DIR / "utilities.py", ["wait_until"], namespace)
    _load_functions(COMMON_DIR / "helpers" / "gnmi_utils.py", ["wait_for_gnmi_server"], namespace)
    state.wait = namespace["wait_for_gnmi_server"]
    state.dut = SimpleNamespace(mgmt_ip="10.0.0.1")
    state.dump_gnmi_log = dump_gnmi_log
    state.dump_system_status = dump_system_status
    return state


def test_retries_until_server_accepts_certs(server):
    server.ready_at = 20
    pygnmi_module_before = sys.modules.get("tests.common.pygnmi_client")

    server.wait(server.dut, "/tmp/gnmi_certificates")
    assert sys.modules.get("tests.common.pygnmi_client") is pygnmi_module_before
    assert server.attempts == [0, 9, 18, 27]
    command, kwargs = server.commands[0]
    assert command[:2] == [sys.executable, "-c"]
    assert "PygnmiClient" in command[2]
    assert command[3:] == [
        "10.0.0.1",
        "50052",
        "/tmp/gnmi_certificates/gnmiCA.pem",
        "/tmp/gnmi_certificates/gnmiclient.crt",
        "/tmp/gnmi_certificates/gnmiclient.key",
    ]
    assert kwargs == {
        "cwd": str(TESTS_DIR.parent),
        "capture_output": True,
        "text": True,
        "timeout": 10,
        "check": False,
    }


def test_fails_when_server_never_accepts_certs(server):
    server.ready_at = float("inf")

    with pytest.raises(pytest.fail.Exception, match="gNMI server did not accept the client certs"):
        server.wait(server.dut, "/tmp/gnmi_certificates", timeout=30)
    assert server.attempts == [0, 9, 18, 27]
    server.dump_gnmi_log.assert_called_once_with(server.dut)
    server.dump_system_status.assert_called_once_with(server.dut)


def test_default_cert_dir_is_working_directory(server):
    server.wait(server.dut)
    assert server.commands[0][0][5] == os.path.abspath("gnmiCA.pem")


def test_retries_after_probe_process_timeout(server):
    server.timeout_next = True

    server.wait(server.dut, "/tmp/gnmi_certificates")

    assert server.attempts == [0, 13]


@pytest.fixture
def apply_certs():
    # The real gnmi_setup.apply_certs() with its DUT-side helpers mocked.
    namespace = {"gu_utils": Mock(), "logger": Mock(), "apply_cert_config": Mock(),
                 "wait_for_gnmi_server": Mock(), "GNMI_SERVER_READY_TIMEOUT": 150}
    _load_functions(COMMON_DIR / "gnmi_setup.py", ["apply_certs"], namespace)
    return SimpleNamespace(run=namespace["apply_certs"], wait=namespace["wait_for_gnmi_server"],
                           apply_cert_config=namespace["apply_cert_config"], gu_utils=namespace["gu_utils"],
                           dut=SimpleNamespace(mgmt_ip="10.0.0.1"))


def test_apply_certs_waits_for_server_with_cert_path(apply_certs):
    apply_certs.run(apply_certs.dut, "before-applying-gnmi-certs", "/tmp/gnmi_certificates")
    apply_certs.gu_utils.create_checkpoint.assert_called_once_with(
        apply_certs.dut, "before-applying-gnmi-certs")
    apply_certs.apply_cert_config.assert_called_once_with(apply_certs.dut)
    apply_certs.wait.assert_called_once_with(apply_certs.dut, "/tmp/gnmi_certificates", timeout=150)


def test_apply_certs_without_cert_path_does_not_wait(apply_certs):
    apply_certs.run(apply_certs.dut, "before-applying-gnmi-certs")
    apply_certs.gu_utils.create_checkpoint.assert_called_once_with(
        apply_certs.dut, "before-applying-gnmi-certs")
    apply_certs.apply_cert_config.assert_called_once_with(apply_certs.dut)
    apply_certs.wait.assert_not_called()


def test_apply_certs_can_use_checkpoint_created_by_caller(apply_certs):
    apply_certs.run(
        apply_certs.dut,
        "before-applying-gnmi-certs",
        "/tmp/gnmi_certificates",
        create_checkpoint=False,
    )
    apply_certs.gu_utils.create_checkpoint.assert_not_called()
    apply_certs.apply_cert_config.assert_called_once_with(apply_certs.dut)


@pytest.fixture
def session_fixture():
    # The session-scoped setup_gnmi_server fixture from tests/conftest.py, undecorated.
    gnmi_setup = SimpleNamespace(
        create_certificates=Mock(),
        copy_certificates_to_dut=Mock(),
        gu_utils=SimpleNamespace(create_checkpoint=Mock()),
        apply_certs=Mock(),
        remove_certs=Mock(),
    )
    options = {"--disable_sai_validation": False, "--gnmi_insecure": False}
    request = SimpleNamespace(config=SimpleNamespace(getoption=options.get))
    namespace = {"gnmi_setup": gnmi_setup, "logger": Mock(), "pathlib": __import__("pathlib")}
    _load_functions(TESTS_DIR / "conftest.py", ["setup_gnmi_server"], namespace)
    dut = SimpleNamespace(mgmt_ip="10.0.0.1")

    def run():
        return namespace["setup_gnmi_server"](request, Mock(), dut, None)

    return SimpleNamespace(gnmi_setup=gnmi_setup, run=run, dut=dut)


def test_session_setup_restores_dut_when_apply_certs_fails(session_fixture):
    session_fixture.gnmi_setup.apply_certs.side_effect = pytest.fail.Exception("not ready")

    with pytest.raises(pytest.fail.Exception, match="not ready"):
        next(session_fixture.run())
    session_fixture.gnmi_setup.gu_utils.create_checkpoint.assert_called_once_with(
        session_fixture.dut, "before-applying-gnmi-certs")
    session_fixture.gnmi_setup.remove_certs.assert_called_once_with(
        session_fixture.dut, "before-applying-gnmi-certs")
    session_fixture.gnmi_setup.apply_certs.assert_called_once_with(
        session_fixture.dut, "before-applying-gnmi-certs", Path("/tmp/gnmi_certificates"),
        create_checkpoint=False)


def test_session_setup_does_not_rollback_when_checkpoint_creation_fails(session_fixture):
    session_fixture.gnmi_setup.gu_utils.create_checkpoint.side_effect = pytest.fail.Exception("checkpoint failed")

    with pytest.raises(pytest.fail.Exception, match="checkpoint failed"):
        next(session_fixture.run())
    session_fixture.gnmi_setup.apply_certs.assert_not_called()
    session_fixture.gnmi_setup.remove_certs.assert_not_called()


def test_session_setup_waits_with_cert_path_and_restores_on_teardown(session_fixture):
    fixture = session_fixture.run()

    dut, cert_path = next(fixture)
    session_fixture.gnmi_setup.apply_certs.assert_called_once_with(
        dut, "before-applying-gnmi-certs", cert_path, create_checkpoint=False)
    session_fixture.gnmi_setup.gu_utils.create_checkpoint.assert_called_once_with(
        dut, "before-applying-gnmi-certs")
    session_fixture.gnmi_setup.remove_certs.assert_not_called()
    with pytest.raises(StopIteration):
        next(fixture)
    session_fixture.gnmi_setup.remove_certs.assert_called_once_with(dut, "before-applying-gnmi-certs")


def test_vxlan_setup_cleans_up_when_readiness_fails():
    """A pytest failure during setup must still restore the DUT and testbed."""
    cleanup = Mock()
    duthost = SimpleNamespace(
        hostname="dut-1",
        shell=Mock(),
        config_facts=Mock(return_value={"ansible_facts": {"port_index_map": {}}}),
    )
    ptfhost = Mock()
    localhost = Mock()
    namespace = {
        "CONFIG_DB_PATH": "/etc/sonic/config_db.json",
        "ecmp_utils": SimpleNamespace(Constants={}),
        "logger": Mock(),
        "cleanup": cleanup,
        "setup_gnmi_server": Mock(side_effect=pytest.fail.Exception("readiness timeout")),
        "pytest": pytest,
    }
    _load_functions(
        TESTS_DIR / "vxlan" / "test_vxlan_vnet_bgp_subintf.py",
        ["common_setup_and_teardown"],
        namespace,
    )
    tbinfo = {"duts_map": {"dut-1": 0}, "topo": {"ptf_map": {"0": {}}}}
    fixture = namespace["common_setup_and_teardown"](
        tbinfo, {"dut-1": duthost}, "dut-1", ptfhost, Mock(), localhost
    )

    with pytest.raises(pytest.fail.Exception, match="Setup failed"):
        next(fixture)

    cleanup.assert_called_once_with(duthost, ptfhost, localhost, None, None)
