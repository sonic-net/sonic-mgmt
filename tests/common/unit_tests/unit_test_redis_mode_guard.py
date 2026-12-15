"""Exercise the Redis guard through pytest without loading DUT fixtures."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest


@pytest.fixture
def mode_session(tmp_path):
    tests = tmp_path / 'tests'
    plugin = Path(__file__).resolve().parents[1] / 'plugins' / 'redis_protection'
    isolated_plugin = tests / 'common/plugins/redis_protection'
    isolated_plugin.mkdir(parents=True)
    for source in plugin.glob('*.py'):
        shutil.copyfile(source, isolated_plugin / source.name)

    lifecycle = tests / 'redis/test_redis_modes.py'
    lifecycle.parent.mkdir()
    lifecycle.write_text('def test_prepare_redis_mode(): pass\n'
                         'def test_restore_redis_mode(): pass\n')
    suite = tests / 'test_suite.py'
    suite.write_text('def test_suite(): pass\n')
    return tests, lifecycle, suite


def run_pytest(tests, *args, mode='enforce', action=None, state=None):
    env = dict(os.environ, PYTEST_DISABLE_PLUGIN_AUTOLOAD='1', PYTHONPATH=str(tests / 'common/plugins'))
    for option in ('PYTEST_ADDOPTS', 'PYTEST_PLUGINS', 'SONIC_REDIS_MODE_STATE', 'SONIC_REDIS_MODE_ACTION'):
        env.pop(option, None)
    if action is not None:
        env['SONIC_REDIS_MODE_ACTION'] = action
    if state is not None:
        env['SONIC_REDIS_MODE_STATE'] = str(state)
    mode_args = ['--redis-protection-mode', mode] if mode else []
    return subprocess.run(
        [sys.executable, '-m', 'pytest', '--noconftest', '-p', 'no:cacheprovider',
         '-p', 'redis_protection', '-q', *mode_args, *map(str, args)],
        cwd=tests, env=env, capture_output=True, text=True, timeout=15,
    )


def write_state(path, mode='enforce', prepared=True, restored=False, include_hosts=True):
    hosts = {'dut': {'changed': True, 'restored': restored}} if include_hosts else {}
    path.write_text(json.dumps({'mode': mode, 'prepared': prepared, 'hosts': hosts}))


def test_direct_enforce_cannot_pass_an_ordinary_suite(mode_session):
    tests, _, suite = mode_session
    result = run_pytest(tests, suite)
    assert result.returncode == pytest.ExitCode.USAGE_ERROR, result.stdout + result.stderr
    assert 'requires run_tests.sh' in result.stderr


@pytest.mark.parametrize('state_kind', ['missing', 'malformed', 'wrong-mode', 'partial', 'restored', 'no-hosts'])
def test_enforce_requires_current_preparation_record(mode_session, state_kind):
    tests, _, suite = mode_session
    state = tests / 'state.json'
    if state_kind == 'malformed':
        state.write_text('invalid JSON')
    elif state_kind != 'missing':
        write_state(state, mode='legacy' if state_kind == 'wrong-mode' else 'enforce',
                    prepared=state_kind != 'partial', restored=state_kind == 'restored',
                    include_hosts=state_kind != 'no-hosts')

    result = run_pytest(tests, suite, action='run', state=state)
    assert result.returncode == pytest.ExitCode.USAGE_ERROR, result.stdout + result.stderr


@pytest.mark.parametrize('action', [None, 'run', 'before', 'after'])
def test_enforce_suite_requires_runner_action_and_prepared_state(mode_session, action):
    tests, _, suite = mode_session
    state = tests / 'state.json'
    write_state(state)

    result = run_pytest(tests, suite, action=action, state=state)
    expected = pytest.ExitCode.USAGE_ERROR if action is None else pytest.ExitCode.OK
    assert result.returncode == expected, result.stdout + result.stderr


@pytest.mark.parametrize('mode', [None, 'legacy'])
def test_ordinary_and_explicit_legacy_jobs_can_use_pytest(mode_session, mode):
    tests, _, suite = mode_session
    result = run_pytest(tests, suite, mode=mode)
    assert result.returncode == pytest.ExitCode.OK, result.stdout + result.stderr


@pytest.mark.parametrize('action', ['prepare', 'restore'])
def test_only_the_lifecycle_test_can_run_without_prepared_state(mode_session, action):
    tests, lifecycle, suite = mode_session
    state = tests / 'state.json'
    if action == 'restore':
        write_state(state, prepared=False)
    target = '{}::test_{}_redis_mode'.format(lifecycle.relative_to(tests), action)

    result = run_pytest(tests, target, action=action, state=state)
    assert result.returncode == pytest.ExitCode.OK, result.stdout + result.stderr
    result = run_pytest(tests, target, suite, action=action, state=state)
    assert result.returncode == pytest.ExitCode.USAGE_ERROR, result.stdout + result.stderr
