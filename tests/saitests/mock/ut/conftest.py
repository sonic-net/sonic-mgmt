#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Pytest fixtures and configuration for probe unit tests"""

import importlib.util
from pathlib import Path
import os
import sys

import pytest

# Probe directory path (used in standalone UT mode only)
probe_dir = os.path.join(os.path.dirname(__file__), '../../probe')


def _load_mock_root_conftest():
    mod_name = "_sonic_saitests_mock_root_conftest"
    mod = sys.modules.get(mod_name)
    if mod is None:
        conftest_path = Path(__file__).resolve().parents[1] / "conftest.py"
        spec = importlib.util.spec_from_file_location(mod_name, conftest_path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
    return mod


def _ensure_standalone_probe_path():
    if probe_dir not in sys.path:
        sys.path.insert(0, probe_dir)


def pytest_load_initial_conftests(early_config, args, parser):
    _load_mock_root_conftest().redirect_to_sonic_mgmt_if_needed(early_config)


def pytest_configure(config):
    if _load_mock_root_conftest().is_standalone_mock_config(config):
        _ensure_standalone_probe_path()


@pytest.fixture(autouse=True)
def reset_executor_registry(request):
    """
    Automatically reset ExecutorRegistry before each test in standalone UT mode.

    This ensures test isolation by:
    1. Clearing the executor registry
    2. Clearing loaded modules cache
    3. Removing executor modules from sys.modules

    This fixture runs automatically before every test (autouse=True).
    """
    if not _load_mock_root_conftest().is_standalone_mock_config(request.config):
        yield
        return

    _ensure_standalone_probe_path()
    from executor_registry import ExecutorRegistry

    # Clear ExecutorRegistry state
    ExecutorRegistry.clear_registry()

    # Remove ALL probe modules from sys.modules to force fresh imports
    # This ensures complete test isolation
    probe_modules = [
        'ingress_drop_probing_executor',
        'pfc_xoff_probing_executor',
        'sim_ingress_drop_probing_executor',
        'sim_pfc_xoff_probing_executor',
        'observer_config',
        'probing_result',
        'buffer_occupancy_controller',
        'stream_manager',
        'upper_bound_probing_algorithm',
        'lower_bound_probing_algorithm',
        'threshold_range_probing_algorithm',
        'threshold_point_probing_algorithm',
        'iteration_outcome',
        'pfc_xon_probing_executor',
        'sim_pfc_xon_probing_executor',
        'xon_drain_step_algorithm',
        'xon_drain_binary_algorithm'
    ]
    for mod in probe_modules:
        if mod in sys.modules:
            del sys.modules[mod]

    yield  # Test runs here

    # Cleanup after test
    ExecutorRegistry.clear_registry()
    for mod in probe_modules:
        if mod in sys.modules:
            del sys.modules[mod]


@pytest.fixture
def mock_observer():
    """
    Minimal observer for unit tests.

    Delegates to ProbingObserver static methods which already have fallback:
    - console(): stderr output when sai_qos_tests unavailable
    - trace(): logging output when sai_qos_tests unavailable
    - error(): stderr output when sai_qos_tests unavailable
    """
    _ensure_standalone_probe_path()
    from probing_observer import ProbingObserver

    class SimpleObserver:
        trace = staticmethod(ProbingObserver.trace)
        console = staticmethod(ProbingObserver.console)
        error = staticmethod(lambda msg: ProbingObserver.console(f"[ERROR] {msg}"))

    return SimpleObserver()


def pytest_sessionstart(session):
    """
    Pytest hook: Clean up Python bytecode cache before test session starts.

    This prevents issues with stale .pyc files that can cause tests to run
    against old code even after source files have been modified.
    """
    if not _load_mock_root_conftest().is_standalone_mock_config(session.config):
        return

    import shutil

    # Clean __pycache__ in current directory
    cache_dir = os.path.join(os.path.dirname(__file__), '__pycache__')
    if os.path.exists(cache_dir):
        try:
            shutil.rmtree(cache_dir)
            print(f"[Cleanup] Removed {cache_dir}")
        except Exception as e:
            print(f"[Warning] Failed to remove {cache_dir}: {e}")

    # Clean __pycache__ in probe directory (to refresh imported modules)
    probe_cache = os.path.join(probe_dir, '__pycache__')
    if os.path.exists(probe_cache):
        try:
            shutil.rmtree(probe_cache)
            print(f"[Cleanup] Removed {probe_cache}")
        except Exception as e:
            print(f"[Warning] Failed to remove {probe_cache}: {e}")
