"""Exercise worker failure transport without importing Ansible."""

import ast
import datetime
import fcntl
import logging
import math
import multiprocessing
from multiprocessing.connection import wait as wait_for_connections
import os
from pathlib import Path
import runpy
import signal
import threading
import time
import traceback

import pytest
from psutil import wait_procs


SOURCE = Path(__file__).resolve().parents[2] / "helpers" / "parallel.py"
TREE = ast.parse(SOURCE.read_text(encoding="utf-8"))
TREE.body = [
    node for node in TREE.body
    if isinstance(node, (ast.ClassDef, ast.FunctionDef))
    and node.name in ("SonicProcess", "parallel_run", "fix_logging_handler_fork_lock")
]
CONTEXT = multiprocessing.get_context("fork")
NAMESPACE = {
    "Process": CONTEXT.Process, "Pipe": CONTEXT.Pipe, "Manager": CONTEXT.Manager,
    "datetime": datetime, "logging": logging, "math": math, "os": os,
    "pytest": pytest, "signal": signal, "time": time, "traceback": traceback,
    "wait_procs": wait_procs, "wait_for_connections": wait_for_connections,
    "logger": logging.getLogger(__name__),
    "pt_assert": runpy.run_path(str(SOURCE.with_name("assertions.py")))["pytest_assert"],
    "_forked_handlers": set(), "_forked_handlers_lock": threading.Lock(),
}
exec(compile(TREE, str(SOURCE), "exec"), NAMESPACE)
SonicProcess = NAMESPACE["SonicProcess"]
parallel_run = NAMESPACE["parallel_run"]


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


def _exercise_parallel_run(outcome, timeout):
    os.setsid()

    def work(node, results):
        if outcome == "large_failure":
            capacity = fcntl.fcntl(multiprocessing.current_process()._cconn.fileno(), fcntl.F_GETPIPE_SZ)
            pytest.fail("large worker failure: " + "x" * (capacity * 2))
        if outcome == "timeout":
            CONTEXT.Event().wait()
        results[node] = "completed"

    if outcome == "large_failure":
        with pytest.raises(pytest.fail.Exception, match="large worker failure"):
            parallel_run(work, (), {}, ["dut"], timeout=timeout)
    elif outcome == "timeout":
        assert parallel_run(work, (), {}, ["dut"], timeout=timeout) == {"work--dut": {"failed": True}}
    else:
        assert parallel_run(work, (), {}, ["a", "b", "c"], concurrent_tasks=2) == {
            "a": "completed", "b": "completed", "c": "completed",
        }


@pytest.mark.parametrize("outcome, timeout", [
    ("large_failure", None),
    ("large_failure", 1),
    ("timeout", 0.1),
    ("success", None),
])
def test_parallel_run_drains_reports_and_preserves_timeout(outcome, timeout):
    """Receive oversized failures without hanging, while retaining success and timeout results."""
    runner = CONTEXT.Process(target=_exercise_parallel_run, args=(outcome, timeout))
    runner.start()
    try:
        runner.join(timeout=10)
        assert not runner.is_alive(), "parallel_run hung"
        assert runner.exitcode == 0
    finally:
        # Kill only this test's process group, including workers left behind by a regression.
        try:
            os.killpg(runner.pid, signal.SIGKILL)
        except ProcessLookupError:
            if runner.is_alive():
                runner.kill()
        runner.join()
        runner.close()
