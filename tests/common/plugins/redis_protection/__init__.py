"""Explicit Redis mode options; ordinary test jobs retain their behavior."""
import json
import os
from pathlib import Path

import pytest

from .options import add_mode_option


def pytest_addoption(parser):
    group = parser.getgroup('Redis write protection')
    add_mode_option(group)
    group.addoption('--redis-allow-tcp-exceptions', action='store_true', default=False,
                    help='Validate protected processes and report configured TCP exceptions as unprotected')


def _has_prepared_enforce_state(path):
    try:
        if not path.is_file():
            return False
        state = json.loads(path.read_text())
    except (OSError, ValueError):
        return False
    if not isinstance(state, dict) or state.get('mode') != 'enforce' or state.get('prepared') is not True:
        return False
    hosts = state.get('hosts')
    return isinstance(hosts, dict) and bool(hosts) and all(
        isinstance(host, dict) and host.get('changed') is True and host.get('restored') is False
        for host in hosts.values()
    )


@pytest.hookimpl(tryfirst=True)
def pytest_configure(config):
    if config.getoption('--redis-protection-mode') != 'enforce':
        return

    state_path = os.environ.get('SONIC_REDIS_MODE_STATE')
    action = os.environ.get('SONIC_REDIS_MODE_ACTION')
    if state_path and action in ('prepare', 'restore') and len(config.args) == 1:
        # Prepare starts without a record. Restore also runs after partial preparation.
        filename, _, testcase = config.args[0].partition('::')
        lifecycle_file = Path(__file__).resolve().parents[3] / 'redis/test_redis_modes.py'
        if ((config.invocation_params.dir / filename).resolve() == lifecycle_file
                and testcase == 'test_{}_redis_mode'.format(action)):
            return
    if state_path and action in ('before', 'run', 'after') and _has_prepared_enforce_state(Path(state_path)):
        return

    raise pytest.UsageError('--redis-protection-mode=enforce requires run_tests.sh to prepare and restore the DUTs')
