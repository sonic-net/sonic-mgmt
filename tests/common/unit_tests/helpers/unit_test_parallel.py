"""Exercise worker failure transport without importing Ansible."""

import ast
import multiprocessing
from pathlib import Path
import traceback

import pytest


SOURCE = Path(__file__).resolve().parents[2] / "helpers" / "parallel.py"
TREE = ast.parse(SOURCE.read_text(encoding="utf-8"))
TREE.body = [node for node in TREE.body if isinstance(node, ast.ClassDef) and node.name == "SonicProcess"]
CONTEXT = multiprocessing.get_context("fork")
NAMESPACE = {"Process": CONTEXT.Process, "Pipe": CONTEXT.Pipe, "traceback": traceback, "pytest": pytest}
exec(compile(TREE, str(SOURCE), "exec"), NAMESPACE)
SonicProcess = NAMESPACE["SonicProcess"]


def _worker(outcome, ready=None, release=None):
    if ready is not None:
        ready.set()
        assert release.wait(5), "Parent did not release worker"
    if outcome == "pytest":
        pytest.fail("worker readiness failed")
    if outcome == "ordinary":
        raise RuntimeError("worker readiness failed")


@pytest.mark.parametrize("outcome, error_type", [
    ("success", None),
    ("pytest", AssertionError),
    ("ordinary", RuntimeError),
])
def test_worker_failure_transport(outcome, error_type):
    """Keep polling safe before forwarding the worker's eventual result."""
    ready, release = CONTEXT.Event(), CONTEXT.Event()
    worker = SonicProcess(target=_worker, args=(outcome, ready, release))
    worker.start()
    try:
        assert ready.wait(5), "Worker did not start"
        assert worker.exception is None
        release.set()
        worker.join(timeout=5)
        assert not worker.is_alive()
        error = worker.exception
        if error_type is None:
            assert worker.exitcode == 0
            assert error is None
        else:
            assert worker.exitcode != 0
            assert error is not None
            exception, backtrace = error
            assert isinstance(exception, error_type)
            assert str(exception) == "worker readiness failed"
            assert "Traceback" in backtrace
            assert "_worker" in backtrace
            assert "worker readiness failed" in backtrace
    finally:
        if worker.is_alive():
            worker.terminate()
            worker.join()
        worker._pconn.close()
        worker._cconn.close()
        worker.close()


@pytest.mark.parametrize("error", [
    pytest.skip.Exception("skip"),
    pytest.xfail.Exception("xfail"),
    KeyboardInterrupt(),
    SystemExit(3),
])
def test_worker_keeps_control_flow_exceptions_unhandled(error):
    """Do not turn skips, interrupts or process exits into captured failures."""
    def raise_error():
        raise error

    worker = SonicProcess(target=raise_error)
    try:
        with pytest.raises(type(error)):
            worker.run()
        assert worker.exception is None
    finally:
        worker._pconn.close()
        worker._cconn.close()
