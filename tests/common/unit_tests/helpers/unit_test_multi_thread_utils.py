"""Regression tests for thread-pool cleanup after worker failures."""

import runpy
import time
from pathlib import Path

import pytest


# Load the helper alone; importing tests.common also loads testbed dependencies.
helper_file = Path(__file__).resolve().parents[2] / "helpers" / "multi_thread_utils.py"
helper_definitions = runpy.run_path(str(helper_file))
SafeThreadPoolExecutor = helper_definitions["SafeThreadPoolExecutor"]


@pytest.mark.parametrize("error_type", [ValueError, pytest.fail.Exception])
def test_worker_failure_finishes_other_tasks_and_closes_pool(error_type):
    """Report the failure only after other tasks finish and the pool closes."""
    executor = SafeThreadPoolExecutor(max_workers=2)

    def fail_immediately():
        raise error_type("worker failed")

    def slow_task():
        time.sleep(0.1)
        return "completed"

    try:
        with pytest.raises(RuntimeError, match="worker failed"):
            with executor:
                executor.submit(fail_immediately)
                other_task = executor.submit(slow_task)

        assert other_task.ready()
        assert other_task.get() == "completed"
        with pytest.raises(ValueError, match="Pool not running"):
            executor.submit(lambda: None)
    finally:
        executor.shutdown()


def test_successful_workers_return_results_and_shut_down():
    """Keep normal result collection and pool shutdown unchanged."""
    with SafeThreadPoolExecutor(max_workers=2) as executor:
        results = [executor.submit(lambda value: value * 2, value) for value in (1, 2)]

    assert [result.get() for result in results] == [2, 4]
