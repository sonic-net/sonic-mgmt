"""
Tests for `config checkpoint`, `delete-checkpoint`, `rollback` and `replace`: delete, argument errors, rollback of
several tables, of a whole table and of a corrupt file, rollback with no difference, and replace dry runs.

Test plan: docs/testplan/generic_config_updater/GCU-Checkpoint-Replace-Rollback-test-plan.md
The test case ids (TC-x.y) in the docstrings refer to that plan.
The expected output follows sonic-utilities `config/main.py` and `generic_config_updater/generic_updater.py`.
"""
import copy
import json
import logging

import jsonpatch
import pytest

from tests.common.helpers.assertions import pytest_assert, pytest_require
from tests.common.gu_utils import apply_patch, expect_op_success
from tests.common.gu_utils import generate_tmpfile, delete_tmpfile
from tests.common.gu_utils import create_checkpoint, list_checkpoints, rollback_or_reload
from tests.common.gu_utils import get_gcu_timeout
from tests.common.plugins.memory_utilization.memory_utilization import MemoryMonitor
from tests.common.utilities import get_running_config, wait_until

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology('any'),
]

CP_DIR = "/etc/sonic/checkpoints"
CP_PREFIX = "gcu_cprr_"
ORIG_CP = CP_PREFIX + "orig"
CP_A = CP_PREFIX + "a"
CP_B = CP_PREFIX + "b"
CP_T = CP_PREFIX + "t"
CP_CORRUPT = CP_PREFIX + "corrupt"
CP_SUBDIR = CP_PREFIX + "dir"

PROBE_NS = "192.0.2.53"
PROBE_SYSLOG = "192.0.2.54"
DNS_NS_MAX = 3  # sonic-dns.yang: DNS_NAMESERVER_LIST max-elements 3
DNS_OPTIONS = {"GLOBAL": {"ndots": "2"}}
# hostcfgd restarts resolv-config and rsyslog-config, which render these files from CONFIG_DB.
RESOLV_CONF = "/etc/resolv.conf"
RSYSLOG_CONF = "/etc/rsyslog.conf"
NDOTS_LINE = "options ndots:2"  # resolv.conf.j2
SYSLOG_ACTION = 'Target="{}" Port="{}"'  # rsyslog.conf.j2, as in tests/common/helpers/syslog_helpers.py
RENDER_TIMEOUT = 30  # seconds, as syslog_helpers.py and dns/static_dns/static_dns_util.py wait for these files

DRY_RUN_HEADER = "** DRY RUN EXECUTION **"
WOULD_APPLY = "** DryRun: Would apply "
GENERATED_PATCH = "Generated patch: "
ROLLED_BACK = "Config rolled back successfully."
REPLACED = "Config replaced successfully."


@pytest.fixture(scope="module")
def cprr_dut(duthosts, selected_dut_hostname):
    """Select the DUT and check the preconditions of the plan (Setup Configuration, Probe entries)."""
    duthost = duthosts[selected_dut_hostname]
    config = get_running_config(duthost)
    dns_ns = config.get("DNS_NAMESERVER", {})
    pytest_require(PROBE_NS not in dns_ns and PROBE_SYSLOG not in config.get("SYSLOG_SERVER", {})
                   and "DNS_OPTIONS" not in config,
                   "Probe entries or the DNS_OPTIONS table already exist in CONFIG_DB")
    pytest_require(len(dns_ns) < DNS_NS_MAX,
                   "DNS_NAMESERVER already has {} entries, no room for the probe".format(len(dns_ns)))
    # Names with the module prefix are only created by this module; remove leftovers of an aborted run.
    duthost.shell("rm -f {}/{}*".format(CP_DIR, CP_PREFIX), module_ignore_errors=True)
    return duthost


@pytest.fixture
def gcu_orig(cprr_dut):
    """Save the running config and checkpoint gcu_cprr_orig; restore it and run the unchanged check after the test."""
    duthost = cprr_dut
    orig = get_running_config(duthost)
    create_checkpoint(duthost, ORIG_CP)
    try:
        yield orig
    finally:
        try:
            rollback_or_reload(duthost, ORIG_CP)
        finally:
            _remove_files(duthost, _cp_path(ORIG_CP))
    pytest_assert(get_running_config(duthost) == orig, "Running config differs from the config saved before the test")


@pytest.fixture
def refresh_monit(cprr_dut):
    """Refresh Monit after the last rsyslog restart, as test_syslog.py does.

    hostcfgd restarts rsyslog on each SYSLOG_SERVER change. If a Monit cycle runs while rsyslog is stopped,
    Monit reports it as 'Does not exist' until a later cycle, and the post-test sanity check fails on that
    stale status. A test lists this fixture before gcu_orig, so that the refresh runs after the restore.
    """
    yield
    memory_monitor = MemoryMonitor(ansible_host=cprr_dut)
    validate_output = memory_monitor.execute_command("sudo monit validate")
    memory_monitor.record_monit_baseline_from_validate_output(validate_output)
    memory_monitor.read_monit_status_with_freshness_retry("sudo monit status", enable_retry=True)


def _cp_path(name):
    return "{}/{}.cp.json".format(CP_DIR, name)


def _remove_files(duthost, *paths):
    for path in paths:
        duthost.file(path=path, state="absent")


def _read_json(duthost, path):
    return json.loads(duthost.shell("cat {}".format(path))["stdout"])


def _list(duthost):
    return json.loads(list_checkpoints(duthost)["stdout"])


def _exists(duthost, path):
    return duthost.stat(path=path)["stat"]["exists"]


def _read_files(duthost, paths):
    return {path: duthost.shell("cat {}".format(path))["stdout"] for path in paths}


def _expect_rendered(duthost, path, text):
    """Wait until hostcfgd has rendered `text` into the file."""
    pytest_assert(wait_until(RENDER_TIMEOUT, 2, 0, lambda: text in _read_files(duthost, [path])[path]),
                  "'{}' not in {} after {} s".format(text, path, RENDER_TIMEOUT))


def _expect_files(duthost, expected):
    """Wait until the rendered files are equal to `expected` again.

    hostcfgd renders the CONFIG_DB content it reads when it handles a change. So a caller first waits for the
    content of the step before, or an equal file can still be the render from before the test.
    """
    pytest_assert(wait_until(RENDER_TIMEOUT, 2, 0, lambda: _read_files(duthost, expected) == expected),
                  "{} not equal to the content before the test after {} s".format(sorted(expected), RENDER_TIMEOUT))


def _gcu(duthost, cmd):
    """Run a rollback or replace command with the GCU timeout of the platform, as apply_patch does."""
    logger.info("Commands: {}".format(cmd))
    pool, result = duthost.shell(cmd, module_ignore_errors=True, module_async=True)
    try:
        pytest_assert(wait_until(get_gcu_timeout(duthost), 2, 0, result.ready),
                      "'{}' did not complete within the GCU timeout".format(cmd))
        return result.get()
    finally:
        pool.terminate()
        pool.join()


def _apply(duthost, patch):
    tmpfile = generate_tmpfile(duthost)
    try:
        expect_op_success(duthost, apply_patch(duthost, json_data=patch, dest_file=tmpfile))
    finally:
        delete_tmpfile(duthost, tmpfile)


def _add_op(config, table, key, value):
    """Add one entry. If the table does not exist, the patch adds the table (plan, Probe entries)."""
    if table in config:
        return {"op": "add", "path": "/{}/{}".format(table, key), "value": value}
    return {"op": "add", "path": "/" + table, "value": {key: value}}


def _remove_op(config, table, key):
    """Remove one entry to get back to `config`. If `config` has no such table, the whole table goes."""
    if table in config:
        return {"op": "remove", "path": "/{}/{}".format(table, key)}
    return {"op": "remove", "path": "/" + table}


def _probe_add(config):
    return [_add_op(config, "DNS_NAMESERVER", PROBE_NS, {})]


def _with_probe(config):
    target = copy.deepcopy(config)
    target.setdefault("DNS_NAMESERVER", {})[PROBE_NS] = {}
    return target


def _by_path(patch):
    return sorted(patch, key=lambda op: op["path"])


def _generated_patch(output):
    """Parse the `Generated patch: [...].` line that ConfigReplacer prints with -v."""
    lines = [line for line in output["stdout_lines"] if GENERATED_PATCH in line]
    pytest_assert(len(lines) == 1, "Expected one '{}' line, got {}".format(GENERATED_PATCH, lines))
    return json.loads(lines[0].split(GENERATED_PATCH, 1)[1].rstrip().rstrip("."))


def _expect_success(output, message):
    pytest_assert(not output["rc"], "Command failed: {}".format(output["stderr"]))
    pytest_assert(output["stdout_lines"] and output["stdout_lines"][-1] == message,
                  "Last line is not '{}': {}".format(message, output["stdout_lines"][-1:]))


def _expect_cli_error(output, header, error):
    """A failed command prints the header, the click usage block and `Error: ...`, and exits with 2."""
    pytest_assert(output["rc"] == 2, "Expected exit code 2, got {}".format(output["rc"]))
    for text in (header, "Usage:", error):
        pytest_assert(text in output["stderr"], "'{}' not in stderr: {}".format(text, output["stderr"]))


def _expect_dry_run_header(output):
    pytest_assert(output["stdout_lines"][:1] == [DRY_RUN_HEADER],
                  "First line is not '{}': {}".format(DRY_RUN_HEADER, output["stdout_lines"][:1]))


def _write_target(duthost, config, files):
    """Write a full target config to a DUT tmpfile, and record it in `files` for cleanup."""
    files.append(generate_tmpfile(duthost))
    duthost.copy(content=json.dumps(config, indent=4), dest=files[-1])
    return files[-1]


def test_tc1_5_delete_checkpoint(cprr_dut, gcu_orig):
    """TC-1.5: delete-checkpoint removes the file and the name, and keeps the other checkpoints."""
    duthost = cprr_dut
    try:
        create_checkpoint(duthost, CP_A)
        create_checkpoint(duthost, CP_B)
        before = _list(duthost)
        pytest_assert({CP_A, CP_B} <= set(before), "List does not include {} and {}: {}".format(CP_A, CP_B, before))

        output = duthost.shell("config delete-checkpoint {}".format(CP_B), module_ignore_errors=True)

        _expect_success(output, "Checkpoint deleted successfully.")
        pytest_assert(not _exists(duthost, _cp_path(CP_B)), "{} still exists".format(_cp_path(CP_B)))
        after = _list(duthost)
        pytest_assert(set(after) == set(before) - {CP_B},
                      "List after the delete is not the list before without {}: {} -> {}".format(CP_B, before, after))
        pytest_assert(get_running_config(duthost) == gcu_orig, "Running config changed")
    finally:
        _remove_files(duthost, _cp_path(CP_A), _cp_path(CP_B))


def test_tc1_7_argument_errors(cprr_dut, gcu_orig):
    """TC-1.7: a missing name and a name with a directory part fail with exit code 2 (plan N6).

    The plan's name `a/b` gets the module prefix: `gcu_cprr_dir/b`.
    """
    duthost = cprr_dut
    for cmd in ("config checkpoint", "config rollback"):
        output = duthost.shell(cmd, module_ignore_errors=True)
        pytest_assert(output["rc"] == 2, "'{}': expected exit code 2, got {}".format(cmd, output["rc"]))
        for text in ("Usage:", "Error: Missing argument 'CHECKPOINT_NAME'."):
            pytest_assert(text in output["stderr"], "'{}': '{}' not in stderr: {}".format(cmd, text, output["stderr"]))

    before = _list(duthost)
    name = "{}/b".format(CP_SUBDIR)
    subdir = "{}/{}".format(CP_DIR, CP_SUBDIR)
    try:
        output = duthost.shell("config checkpoint {}".format(name), module_ignore_errors=True)
        subdir_created = _exists(duthost, subdir)
        after = _list(duthost)
    finally:
        _remove_files(duthost, subdir)

    _expect_cli_error(output, "Failed to create a config checkpoint",
                      "Error: [Errno 2] No such file or directory: '{}'".format(_cp_path(name)))
    pytest_assert(not subdir_created, "{} was created".format(subdir))
    pytest_assert(set(after) == set(before), "List changed: {} -> {}".format(before, after))
    pytest_assert(get_running_config(duthost) == gcu_orig, "Running config changed")


def test_tc2_2_rollback_two_tables(cprr_dut, refresh_monit, gcu_orig):
    """TC-2.2: rollback reverts a field change, then the entries added to two tables.

    /etc/rsyslog.conf and /etc/resolv.conf follow each rollback, and are equal to the original at the end.
    """
    duthost = cprr_dut
    port_path = "/SYSLOG_SERVER/{}/port".format(PROBE_SYSLOG)
    rendered = _read_files(duthost, [RESOLV_CONF, RSYSLOG_CONF])
    try:
        create_checkpoint(duthost, CP_A)
        cp_a = _read_json(duthost, _cp_path(CP_A))
        _apply(duthost, _probe_add(cp_a) + [_add_op(cp_a, "SYSLOG_SERVER", PROBE_SYSLOG, {"port": "514"})])
        create_checkpoint(duthost, CP_B)
        cp_b = _read_json(duthost, _cp_path(CP_B))
        _apply(duthost, [{"op": "replace", "path": port_path, "value": "5514"}])
        _expect_rendered(duthost, RESOLV_CONF, "nameserver " + PROBE_NS)
        _expect_rendered(duthost, RSYSLOG_CONF, SYSLOG_ACTION.format(PROBE_SYSLOG, 5514))

        output = _gcu(duthost, "config rollback {} -v".format(CP_B))

        _expect_success(output, ROLLED_BACK)
        pytest_assert(_generated_patch(output) == [{"op": "replace", "path": port_path, "value": "514"}],
                      "Unexpected generated patch: {}".format(_generated_patch(output)))
        running = get_running_config(duthost)
        pytest_assert(running.get("SYSLOG_SERVER", {}).get(PROBE_SYSLOG) == {"port": "514"},
                      "SYSLOG_SERVER {} is not back to port 514".format(PROBE_SYSLOG))
        pytest_assert(PROBE_NS in running.get("DNS_NAMESERVER", {}), "Probe DNS_NAMESERVER entry was removed")
        pytest_assert(running == cp_b, "Running config does not match {}".format(CP_B))
        _expect_rendered(duthost, RSYSLOG_CONF, SYSLOG_ACTION.format(PROBE_SYSLOG, 514))

        output = _gcu(duthost, "config rollback {} -v".format(CP_A))

        _expect_success(output, ROLLED_BACK)
        expected = [_remove_op(cp_a, "DNS_NAMESERVER", PROBE_NS), _remove_op(cp_a, "SYSLOG_SERVER", PROBE_SYSLOG)]
        pytest_assert(_by_path(_generated_patch(output)) == _by_path(expected),
                      "Unexpected generated patch: {}".format(_generated_patch(output)))
        running = get_running_config(duthost)
        pytest_assert(running == cp_a, "Running config does not match {}".format(CP_A))
        pytest_assert(running == gcu_orig, "Running config differs from the config before the change")
        _expect_files(duthost, rendered)
    finally:
        _remove_files(duthost, _cp_path(CP_A), _cp_path(CP_B))


def test_tc2_3_rollback_whole_table(cprr_dut, gcu_orig):
    """TC-2.3: rollback removes a table that the checkpoint does not have, and adds back one that it has.

    /etc/resolv.conf has `options ndots:2` while DNS_OPTIONS exists, and is equal to the original without it.
    """
    duthost = cprr_dut
    rendered = _read_files(duthost, [RESOLV_CONF])
    try:
        create_checkpoint(duthost, CP_A)
        cp_a = _read_json(duthost, _cp_path(CP_A))
        p_table = [{"op": "add", "path": "/DNS_OPTIONS", "value": DNS_OPTIONS}]
        if "DNS_NAMESERVER" not in cp_a:
            # sonic-dns.yang: DNS_OPTIONS needs at least one DNS_NAMESERVER (plan, Probe entries)
            p_table = _probe_add(cp_a) + p_table
        _apply(duthost, p_table)
        create_checkpoint(duthost, CP_T)
        cp_t = _read_json(duthost, _cp_path(CP_T))
        _expect_rendered(duthost, RESOLV_CONF, NDOTS_LINE)

        output = _gcu(duthost, "config rollback {} -v".format(CP_A))

        _expect_success(output, ROLLED_BACK)
        expected = [{"op": "remove", "path": op["path"]} for op in p_table]
        pytest_assert(_by_path(_generated_patch(output)) == _by_path(expected),
                      "Unexpected generated patch: {}".format(_generated_patch(output)))
        running = get_running_config(duthost)
        pytest_assert("DNS_OPTIONS" not in running, "DNS_OPTIONS still exists")
        pytest_assert(running == cp_a, "Running config does not match {}".format(CP_A))
        _expect_files(duthost, rendered)

        output = _gcu(duthost, "config rollback {} -v".format(CP_T))

        _expect_success(output, ROLLED_BACK)
        pytest_assert(_by_path(_generated_patch(output)) == _by_path(p_table),
                      "Unexpected generated patch: {}".format(_generated_patch(output)))
        running = get_running_config(duthost)
        pytest_assert(running.get("DNS_OPTIONS") == DNS_OPTIONS,
                      "DNS_OPTIONS is not {}: {}".format(DNS_OPTIONS, running.get("DNS_OPTIONS")))
        pytest_assert(running == cp_t, "Running config does not match {}".format(CP_T))
        _expect_rendered(duthost, RESOLV_CONF, NDOTS_LINE)

        output = _gcu(duthost, "config rollback {}".format(CP_A))

        _expect_success(output, ROLLED_BACK)
        pytest_assert(get_running_config(duthost) == gcu_orig,
                      "Running config differs from the config before the change")
        _expect_files(duthost, rendered)
    finally:
        _remove_files(duthost, _cp_path(CP_A), _cp_path(CP_T))


def test_tc2_6_rollback_corrupt_checkpoint(cprr_dut, gcu_orig):
    """TC-2.6: a checkpoint file that is not JSON is listed, and rollback to it fails before it writes."""
    duthost = cprr_dut
    try:
        duthost.copy(content="{not json", dest=_cp_path(CP_CORRUPT))
        names = _list(duthost)
        output = _gcu(duthost, "config rollback {}".format(CP_CORRUPT))
    finally:
        _remove_files(duthost, _cp_path(CP_CORRUPT))

    pytest_assert(CP_CORRUPT in names, "{} is not listed: {}".format(CP_CORRUPT, names))
    _expect_cli_error(output, "Failed to rollback config",
                      "Error: Expecting property name enclosed in double quotes: line 1 column 2 (char 1)")
    pytest_assert(get_running_config(duthost) == gcu_orig, "Running config changed")


def test_tc2_7_rollback_no_difference(cprr_dut, gcu_orig):
    """TC-2.7: rollback to a checkpoint equal to the running config applies no change, also when repeated."""
    duthost = cprr_dut
    try:
        create_checkpoint(duthost, CP_A)
        for run in (1, 2):
            output = _gcu(duthost, "config rollback {} -v".format(CP_A))

            _expect_success(output, ROLLED_BACK)
            pytest_assert(_generated_patch(output) == [],
                          "Run {}: unexpected generated patch: {}".format(run, _generated_patch(output)))
            pytest_assert("converted into 0 changes." in output["stdout"],
                          "Run {}: 'converted into 0 changes.' not in stdout".format(run))
            pytest_assert(get_running_config(duthost) == gcu_orig, "Run {}: running config changed".format(run))
    finally:
        _remove_files(duthost, _cp_path(CP_A))


def test_tc3_2_replace_dry_run(cprr_dut, gcu_orig):
    """TC-3.2: replace -d prints the changes it would apply and writes nothing."""
    duthost = cprr_dut
    base = gcu_orig
    t_add = _with_probe(base)
    files = []
    try:
        output = _gcu(duthost, "config replace {} -d".format(_write_target(duthost, t_add, files)))
    finally:
        for tmpfile in files:
            delete_tmpfile(duthost, tmpfile)

    _expect_success(output, REPLACED)
    _expect_dry_run_header(output)
    ops = []
    for line in output["stdout_lines"]:
        if WOULD_APPLY in line:
            ops.extend(json.loads(line.split(WOULD_APPLY, 1)[1]))
    pytest_assert(ops and all(op["path"].startswith("/DNS_NAMESERVER") for op in ops),
                  "Unexpected dry-run changes: {}".format(ops))
    pytest_assert(jsonpatch.apply_patch(base, ops) == t_add, "Dry-run changes do not lead to t_add: {}".format(ops))
    pytest_assert(get_running_config(duthost) == base, "Dry run changed the config")


def test_tc3_5_replace_emptying_table(cprr_dut, gcu_orig):
    """TC-3.5: replace -d with a target that empties DNS_NAMESERVER fails, because ConfigDB has no empty tables."""
    duthost = cprr_dut
    t_empty = copy.deepcopy(gcu_orig)
    t_empty["DNS_NAMESERVER"] = {}
    files = []
    try:
        output = _gcu(duthost, "config replace {} -d".format(_write_target(duthost, t_empty, files)))
    finally:
        for tmpfile in files:
            delete_tmpfile(duthost, tmpfile)

    # The error text has runs of spaces between these two parts.
    _expect_cli_error(output, "Failed to replace config",
                      "Error: localhost: given patch is not valid because it will result in empty tables")
    pytest_assert("Table: DNS_NAMESERVER" in output["stderr"],
                  "'Table: DNS_NAMESERVER' not in stderr: {}".format(output["stderr"]))
    _expect_dry_run_header(output)
    pytest_assert(get_running_config(duthost) == gcu_orig, "Running config changed")
