"""
Shared assertions that a PTF test-case timeout ends a probe run.

Each assertion reads Timeout off the module under test, so the class raised is the
one that module's own handler names.
"""

import sys
from unittest.mock import MagicMock, patch

import pytest

# Import test utilities
sys.path.insert(0, '../../probe')

from probing_executor_protocol import ProbingExecutorProtocol  # noqa: E402
from probing_observer import ProbingObserver  # noqa: E402


def assert_algorithm_propagates_ptf_timeout(timeout, algorithm_cls, **run_kwargs):
    """Assert run() re-raises the PTF timeout instead of reporting it through the observer."""
    executor = MagicMock(spec=ProbingExecutorProtocol)
    executor.prepare.side_effect = timeout.TimeoutError()
    executor.check.side_effect = timeout.TimeoutError()

    observer = MagicMock(spec=ProbingObserver)
    observer.on_iteration_complete.return_value = (0.1, 0.5)

    with pytest.raises(timeout.TimeoutError):
        algorithm_cls(executor, observer).run(**run_kwargs)

    observer.on_error.assert_not_called()


def assert_executor_propagates_ptf_timeout(module, executor, *check_args, **check_kwargs):
    """Assert check() re-raises a PTF timeout raised while reading counters."""
    ports = {"src": {24: "mock_port_24"}, "dst": {28: "mock_port_28"}}

    with patch.object(module, 'port_list', ports), \
            patch.object(module, 'sai_thrift_read_port_counters',
                         side_effect=module.Timeout.TimeoutError()), \
            patch.object(module.time, 'sleep'):
        with pytest.raises(module.Timeout.TimeoutError):
            executor.check(*check_args, **check_kwargs)
