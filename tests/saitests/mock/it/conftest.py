#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Pytest configuration for Probe Mock Tests
"""

import importlib.util
from pathlib import Path
import sys

import pytest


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


def pytest_load_initial_conftests(early_config, args, parser):
    _load_mock_root_conftest().redirect_to_sonic_mgmt_if_needed(early_config)


@pytest.fixture
def mock_observer():
    """Mock observer for simple tests (deprecated - use ProbingObserver)"""
    class MockObserver:
        def __init__(self):
            pass

        def on_iteration_start(self, *args, **kwargs):
            pass

        def on_iteration_complete(self, *args, **kwargs):
            pass
    return MockObserver()
