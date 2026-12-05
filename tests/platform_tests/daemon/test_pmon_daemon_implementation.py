"""
CONFIG_DB PMON_DAEMON|<daemon> chooses the Python or Rust implementation of a pmon daemon over the
platform's pmon_daemon_control.json, and pmon applies it when it starts. pmon records in STATE_DB
PMON_DAEMON_TABLE|<daemon> what each daemon it can switch runs, where that choice came from, and the
PMON_DAEMON fields it read.

For the daemons pmon runs and can switch, these tests choose Python and Rust, then go back to the
platform's choice, with 'config pmon-daemon' and with GCU. They check that each daemon's process,
STATE_DB and 'show pmon-daemon' agree, and that going back restores what ran before.
"""
import ast
import logging
import os

import pytest

from tests.common.gu_utils import (apply_patch, delete_tmpfile, expect_op_success, format_json_patch_for_multiasic,
                                   generate_tmpfile)
from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import wait_until

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology('any'),
    pytest.mark.disable_loganalyzer,
]

TABLE = 'PMON_DAEMON'
STATE_TABLE = 'PMON_DAEMON_TABLE'
YANG_MODEL = '/usr/local/yang-models/sonic-pmon-daemon.yang'
# The command line of a daemon's process, Python or Rust; not that of a wrapper shell.
DAEMON_COMMAND = r'^([^ ]*python[0-9.]* )?/usr/(local/)?bin/{}( |$)'
# Why a daemon asked to run in Rust runs in Python. Not 'not_supported': an image that
# installs a daemon's Rust binary without the template's choice for it is broken.
PYTHON_REASONS = ('rust_not_installed', 'python2_platform_api')
PENDING = 'PMON_DAEMON has changed since pmon started'


def db_rows(duthost, db, table):
    rows = {}
    for key in duthost.shell("sonic-db-cli {} KEYS '{}|*'".format(db, table))['stdout_lines']:
        if key.strip():
            output = duthost.shell("sonic-db-cli {} HGETALL '{}'".format(db, key))['stdout']
            rows[key.split('|', 1)[1]] = ast.literal_eval(output)
    return rows


def write_rows(duthost, rows):
    """Replace CONFIG_DB PMON_DAEMON with `rows`."""
    for name in db_rows(duthost, 'CONFIG_DB', TABLE):
        duthost.shell("sonic-db-cli CONFIG_DB DEL '{}|{}'".format(TABLE, name))
    for name, entry in rows.items():
        fields = ' '.join('{} {}'.format(field, value) for field, value in entry.items())
        duthost.shell("sonic-db-cli CONFIG_DB HSET '{}|{}' {}".format(TABLE, name, fields))


def running(duthost):
    """STATE_DB rows of the daemons pmon runs and can switch."""
    return {daemon: row for daemon, row in db_rows(duthost, 'STATE_DB', STATE_TABLE).items()
            if row.get('implementation')}


def pmon_started_at(duthost):
    return duthost.shell(r'docker inspect -f \{\{.State.StartedAt\}\} pmon')['stdout']


def wait_for_pmon(duthost, daemons):
    pytest_assert(wait_until(180, 5, 10, lambda: all(duthost.get_pmon_daemon_status(daemon)[0] == 'RUNNING'
                                                     for daemon in daemons)),
                  'pmon did not start {}'.format(', '.join(daemons)))


def rust_installed(duthost, daemon):
    return duthost.shell('docker exec pmon test -x /usr/bin/{}'.format(daemon), module_ignore_errors=True)['rc'] == 0


def daemon_exe(duthost, daemon):
    """The executable running the daemon. Its supervisor program can start it through a wrapper,
    as delay_ycabled's 'bash -c "sleep 30 && ..."' does, so find the process by its command line."""
    exe = {}

    def started():
        pid = duthost.shell("docker exec pmon pgrep -o -f '{}'".format(DAEMON_COMMAND.format(daemon)),
                            module_ignore_errors=True)['stdout'].strip()
        exe['path'] = pid and duthost.shell('docker exec pmon readlink /proc/{}/exe'.format(pid),
                                            module_ignore_errors=True)['stdout'].strip()
        return bool(exe['path'])

    pytest_assert(wait_until(60, 5, 0, started), '{} does not run in pmon'.format(daemon))
    return exe['path']


def restart_pmon(duthost, daemons):
    # Several restarts in a row would hit the service's start limit.
    duthost.shell('sudo systemctl reset-failed pmon; sudo systemctl restart pmon')
    wait_for_pmon(duthost, daemons)


def check_daemon(duthost, daemon, row, implementation, sources):
    """The daemon's process runs what STATE_DB says, which is `implementation`
    unless pmon says why not, chosen by one of `sources`."""
    exe = daemon_exe(duthost, daemon)
    rust = exe == '/usr/bin/' + daemon
    pytest_assert(row['implementation'] == ('rust' if rust else 'python'),
                  '{} runs {}, but STATE_DB says {}'.format(daemon, exe, row))
    pytest_assert(row['source'] in sources, '{}: source {}, expected {}'.format(daemon, row['source'], sources))
    if implementation == 'rust' and not rust:
        pytest_assert(row['reason'] in PYTHON_REASONS, '{} runs Python, not Rust: {}'.format(daemon, row))
        installed = rust_installed(duthost, daemon)
        pytest_assert((row['reason'] == 'rust_not_installed') == (not installed),
                      '{}: Rust binary installed {}, but STATE_DB says {}'.format(daemon, installed, row))
        if row['reason'] == 'python2_platform_api':
            pytest_assert(os.path.basename(exe).startswith('python2'),
                          '{} runs {}, not Python 2: {}'.format(daemon, exe, row))
    elif implementation:
        pytest_assert((row['implementation'], row['reason']) == (implementation, ''),
                      '{} should run {}: {}'.format(daemon, implementation, row))


def check_baseline(duthost, rows, baseline, daemons):
    """Each of `daemons` runs as it did without PMON_DAEMON: its STATE_DB row is the baseline's."""
    for daemon in daemons:
        check_daemon(duthost, daemon, rows[daemon], None, ('platform', 'default'))
        pytest_assert(rows[daemon] == baseline[daemon],
                      '{}: {}, but {} without PMON_DAEMON'.format(daemon, rows[daemon], baseline[daemon]))


@pytest.fixture
def switchable(duthosts, rand_one_dut_hostname):
    """The DUT and the STATE_DB rows of the daemons pmon runs and can switch, each running the
    platform's choice: the baseline, without a PMON_DAEMON entry. Restores PMON_DAEMON after the test."""
    duthost = duthosts[rand_one_dut_hostname]
    daemons = sorted(running(duthost))
    if not daemons:
        pytest.skip('pmon reports no daemon it can switch: the image has no PMON_DAEMON support')
    if duthost.shell('show pmon-daemon --help', module_ignore_errors=True)['rc'] != 0:
        pytest.skip("no 'show pmon-daemon' in this image")
    if duthost.shell('test -e {}'.format(YANG_MODEL), module_ignore_errors=True)['rc'] != 0:
        pytest.skip('no PMON_DAEMON YANG model in this image')
    saved = db_rows(duthost, 'CONFIG_DB', TABLE)
    try:
        # Start with no PMON_DAEMON entry, applied: otherwise a write could leave the table as pmon read it.
        if saved or PENDING in duthost.shell('show pmon-daemon')['stdout']:
            write_rows(duthost, {})
            restart_pmon(duthost, daemons)
        yield duthost, running(duthost)
    finally:
        write_rows(duthost, saved)
        restart_pmon(duthost, daemons)


def test_pmon_daemon_cli(switchable):
    """'config pmon-daemon implementation all' takes effect when pmon restarts, which
    'show pmon-daemon' notes meanwhile."""
    duthost, baseline = switchable
    daemons = sorted(baseline)
    # End on the implementation the platform does not choose, so that 'default' shows.
    rust_platform = any(row['implementation'] == 'rust' for row in baseline.values())
    for implementation in ('rust', 'python') if rust_platform else ('python', 'rust'):
        duthost.shell('sudo config pmon-daemon implementation all {}'.format(implementation))
        pytest_assert(PENDING in duthost.shell('show pmon-daemon')['stdout'],
                      "'show pmon-daemon' does not note the change before pmon restarts")
        restart_pmon(duthost, daemons)
        rows = running(duthost)
        for daemon in daemons:
            check_daemon(duthost, daemon, rows[daemon], implementation, ('config_db',))
            pytest_assert(rows[daemon]['config_db_implementation'] == implementation,
                          '{}: pmon recorded {}'.format(daemon, rows[daemon]))
        pytest_assert(PENDING not in duthost.shell('show pmon-daemon')['stdout'],
                      "'show pmon-daemon' still notes a change after pmon restarted")

    duthost.shell('sudo config pmon-daemon implementation all default')
    restart_pmon(duthost, daemons)
    check_baseline(duthost, running(duthost), baseline, daemons)


def apply_gcu_patch(duthost, patch, tmpfile, daemons):
    """Apply a GCU patch to PMON_DAEMON, which must restart pmon."""
    started = pmon_started_at(duthost)
    # PMON_DAEMON is a host table: /localhost on a multi-ASIC DUT.
    patch = format_json_patch_for_multiasic(duthost=duthost, json_data=patch, is_host_specific=True)
    expect_op_success(duthost, apply_patch(duthost, json_data=patch, dest_file=tmpfile))
    pytest_assert(pmon_started_at(duthost) != started, 'GCU did not restart pmon to apply {}'.format(patch))
    wait_for_pmon(duthost, daemons)


def test_pmon_daemon_gcu(switchable):
    """A GCU patch to PMON_DAEMON restarts pmon to apply it, to one daemon alone."""
    duthost, baseline = switchable
    daemons = sorted(baseline)
    # Switch a daemon that runs Rust to Python, else one whose Rust binary is installed to Rust.
    daemon = min(daemons, key=lambda name: (baseline[name]['implementation'] != 'rust',
                                            not rust_installed(duthost, name)))
    target = 'python' if baseline[daemon]['implementation'] == 'rust' else 'rust'
    tmpfile = generate_tmpfile(duthost)
    try:
        apply_gcu_patch(duthost, [{'op': 'add', 'path': '/' + TABLE, 'value': {daemon: {'implementation': target}}}],
                        tmpfile, daemons)
        rows = running(duthost)
        check_daemon(duthost, daemon, rows[daemon], target, ('config_db',))
        check_baseline(duthost, rows, baseline, [name for name in daemons if name != daemon])
        apply_gcu_patch(duthost, [{'op': 'remove', 'path': '/' + TABLE}], tmpfile, daemons)
        check_baseline(duthost, running(duthost), baseline, daemons)
    finally:
        delete_tmpfile(duthost, tmpfile)
