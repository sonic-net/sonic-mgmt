"""
Tests for `config checkpoint`, `list-checkpoints`, `delete-checkpoint`, `rollback` and `replace`.

Test plan: docs/testplan/generic_config_updater/GCU-Checkpoint-Replace-Rollback-test-plan.md
The test case ids (TC-x.y) in the docstrings refer to that plan.
The expected output follows sonic-utilities `config/main.py` and `generic_config_updater/generic_updater.py`.
"""
import copy
import json
import logging
from datetime import datetime, timedelta

import jsonpatch
import pytest

from tests.common.helpers.assertions import pytest_assert, pytest_require
from tests.common.gu_utils import apply_patch, expect_op_success
from tests.common.gu_utils import generate_tmpfile, delete_tmpfile
from tests.common.gu_utils import create_checkpoint, list_checkpoints, rollback_or_reload
from tests.common.gu_utils import get_gcu_timeout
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
CP_BAD = CP_PREFIX + "bad"
CP_MISSING = CP_PREFIX + "no_such"
NOTE_FILE = CP_PREFIX + "note.txt"

PROBE_NS = "192.0.2.53"
PROBE_SYSLOG = "192.0.2.54"
DNS_NS_MAX = 3  # sonic-dns.yang: DNS_NAMESERVER_LIST max-elements 3

DRY_RUN_HEADER = "** DRY RUN EXECUTION **"
WOULD_APPLY = "** DryRun: Would apply "
GENERATED_PATCH = "Generated patch: "
INVALID_CONFIG = "Error: Given patch will produce invalid config. Error: Data Loading Failed"

# TC-3.4: target name -> stable tokens of the sonic_yang error text
BAD_TARGETS = {
    "t_bad_max": ["DNS_NAMESERVER_LIST"],
    "t_bad_ip": ["999.1.1.1"],
    "t_bad_field": ["bogus", "All Keys are not parsed in SYSLOG_SERVER"],
}


@pytest.fixture(scope="module")
def cprr_dut(duthosts, selected_dut_hostname):
    """Select the DUT and check the preconditions of the plan (Setup Configuration, Probe entries)."""
    duthost = duthosts[selected_dut_hostname]
    pytest_require(not duthost.is_multi_asic,
                   "Multi-ASIC checkpoints and targets hold every namespace (plan group 6), "
                   "and -d writes there (plan N5)")
    config = get_running_config(duthost)
    dns_ns = config.get("DNS_NAMESERVER", {})
    pytest_require(PROBE_NS not in dns_ns and PROBE_SYSLOG not in config.get("SYSLOG_SERVER", {}),
                   "Probe entries already exist in CONFIG_DB")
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


def _cp_path(name):
    return "{}/{}.cp.json".format(CP_DIR, name)


def _remove_files(duthost, *paths):
    for path in paths:
        duthost.file(path=path, state="absent")


def _read_json(duthost, path):
    return json.loads(duthost.shell("cat {}".format(path))["stdout"])


def _list(duthost, with_time=False):
    if with_time:
        output = duthost.shell("config list-checkpoints -t", module_ignore_errors=True)
        pytest_assert(not output["rc"], "config list-checkpoints -t failed")
    else:
        output = list_checkpoints(duthost)
    return json.loads(output["stdout"])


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


def _add_probe(duthost, config):
    """Apply p_dns.json. If DNS_NAMESERVER does not exist, the patch adds the table (plan, Probe entries)."""
    tmpfile = generate_tmpfile(duthost)
    try:
        expect_op_success(duthost, apply_patch(duthost, json_data=_probe_add(config), dest_file=tmpfile))
    finally:
        delete_tmpfile(duthost, tmpfile)
    pytest_assert(PROBE_NS in get_running_config(duthost).get("DNS_NAMESERVER", {}),
                  "Probe DNS_NAMESERVER was not added")


def _probe_add(config):
    if "DNS_NAMESERVER" in config:
        return [{"op": "add", "path": "/DNS_NAMESERVER/" + PROBE_NS, "value": {}}]
    return [{"op": "add", "path": "/DNS_NAMESERVER", "value": {PROBE_NS: {}}}]


def _probe_remove(config):
    if "DNS_NAMESERVER" in config:
        return [{"op": "remove", "path": "/DNS_NAMESERVER/" + PROBE_NS}]
    return [{"op": "remove", "path": "/DNS_NAMESERVER"}]


def _with_probe(config):
    target = copy.deepcopy(config)
    target.setdefault("DNS_NAMESERVER", {})[PROBE_NS] = {}
    return target


def _fill_nameservers(config, count):
    table = config.setdefault("DNS_NAMESERVER", {})
    host = 60
    while len(table) < count:
        table.setdefault("192.0.2.{}".format(host), {})
        host += 1
    return config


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


def _write_target(duthost, config, files):
    """Write a full target config to a DUT tmpfile, and record it in `files` for cleanup."""
    files.append(generate_tmpfile(duthost))
    duthost.copy(content=json.dumps(config, indent=4), dest=files[-1])
    return files[-1]


def test_tc1_3_list_checkpoints(cprr_dut, gcu_orig):
    """TC-1.3: list-checkpoints shows new names, -t sorts newest first with UTC times, other files are ignored."""
    duthost = cprr_dut
    base = _list(duthost)
    base_t = _list(duthost, with_time=True)
    pytest_assert(ORIG_CP in base and ORIG_CP in [item["name"] for item in base_t],
                  "Baseline list does not include {}".format(ORIG_CP))
    try:
        create_checkpoint(duthost, CP_A)
        create_checkpoint(duthost, CP_B)

        names = _list(duthost)
        pytest_assert(set(names) - set(base) == {CP_A, CP_B},
                      "New names {} are not {}".format(set(names) - set(base), {CP_A, CP_B}))

        items = _list(duthost, with_time=True)
        pytest_assert(all(set(item) == {"name", "time"} for item in items), "Unexpected -t items: {}".format(items))
        pytest_assert({item["name"] for item in items} == set(names), "-t names differ from the plain list")
        times = {item["name"]: datetime.fromisoformat(item["time"]) for item in items}
        pytest_assert(all(t.utcoffset() == timedelta(0) for t in times.values()),
                      "Times are not ISO 8601 UTC: {}".format(items))
        order = [item["name"] for item in items]
        pytest_assert(order.index(CP_B) < order.index(CP_A) and times[CP_B] > times[CP_A],
                      "{} is not listed before {}: {}".format(CP_B, CP_A, items))

        duthost.copy(content="note\n", dest="{}/{}".format(CP_DIR, NOTE_FILE))
        names = _list(duthost)
        pytest_assert(set(names) - set(base) == {CP_A, CP_B}, "Non-checkpoint file is listed: {}".format(names))
    finally:
        _remove_files(duthost, _cp_path(CP_A), _cp_path(CP_B), "{}/{}".format(CP_DIR, NOTE_FILE))


def test_tc1_4_checkpoint_existing_name(cprr_dut, gcu_orig):
    """TC-1.4: checkpoint with an existing name succeeds and overwrites the file (plan N3)."""
    duthost = cprr_dut
    path = _cp_path(CP_A)
    try:
        create_checkpoint(duthost, CP_A)
        mtime = duthost.stat(path=path)["stat"]["mtime"]
        _add_probe(duthost, gcu_orig)
        names = _list(duthost)

        create_checkpoint(duthost, CP_A)

        pytest_assert(duthost.stat(path=path)["stat"]["mtime"] > mtime, "Checkpoint file was not rewritten")
        content = _read_json(duthost, path)
        pytest_assert(PROBE_NS in content.get("DNS_NAMESERVER", {}), "Checkpoint does not have the probe entry")
        after = _list(duthost)
        pytest_assert(after.count(CP_A) == 1 and set(after) == set(names),
                      "List changed: {} -> {}".format(names, after))
    finally:
        _remove_files(duthost, path)


def test_tc1_6_missing_checkpoint(cprr_dut, gcu_orig):
    """TC-1.6: delete-checkpoint and rollback of a missing name fail with exit code 2."""
    duthost = cprr_dut
    error = "Error: Checkpoint '{}' does not exist".format(CP_MISSING)

    output = duthost.shell("config delete-checkpoint {}".format(CP_MISSING), module_ignore_errors=True)
    _expect_cli_error(output, "Failed to delete config checkpoint", error)

    output = _gcu(duthost, "config rollback {}".format(CP_MISSING))
    _expect_cli_error(output, "Failed to rollback config", error)

    output = _gcu(duthost, "config rollback {} -d".format(CP_MISSING))
    _expect_cli_error(output, "Failed to rollback config", error)
    pytest_assert(output["stdout_lines"][:1] == [DRY_RUN_HEADER],
                  "First line is not '{}': {}".format(DRY_RUN_HEADER, output["stdout_lines"][:1]))
    pytest_assert(get_running_config(duthost) == gcu_orig, "Running config changed")


def test_tc2_1_rollback_single_table(cprr_dut, gcu_orig):
    """TC-2.1: rollback after a single-table change removes only the probe entry."""
    duthost = cprr_dut
    try:
        create_checkpoint(duthost, CP_A)
        checkpoint = _read_json(duthost, _cp_path(CP_A))
        _add_probe(duthost, checkpoint)

        output = _gcu(duthost, "config rollback {} -v".format(CP_A))

        _expect_success(output, "Config rolled back successfully.")
        pytest_assert(_generated_patch(output) == _probe_remove(checkpoint),
                      "Unexpected generated patch: {}".format(_generated_patch(output)))
        running = get_running_config(duthost)
        pytest_assert(running == checkpoint, "Running config does not match the checkpoint")
        pytest_assert(running == gcu_orig, "Running config differs from the config before the change")
    finally:
        _remove_files(duthost, _cp_path(CP_A))


def test_tc2_4_rollback_dry_run(cprr_dut, gcu_orig):
    """TC-2.4: rollback -d prints the changes it would apply and writes nothing."""
    duthost = cprr_dut
    try:
        create_checkpoint(duthost, CP_A)
        checkpoint = _read_json(duthost, _cp_path(CP_A))
        _add_probe(duthost, checkpoint)
        before = get_running_config(duthost)

        output = _gcu(duthost, "config rollback {} -d".format(CP_A))

        _expect_success(output, "Config rolled back successfully.")
        pytest_assert(output["stdout_lines"][0] == DRY_RUN_HEADER,
                      "First line is not '{}': {}".format(DRY_RUN_HEADER, output["stdout_lines"][0]))
        ops = []
        for line in output["stdout_lines"]:
            if WOULD_APPLY in line:
                ops.extend(json.loads(line.split(WOULD_APPLY, 1)[1]))
        pytest_assert(ops and all(op["path"].startswith("/DNS_NAMESERVER") for op in ops),
                      "Unexpected dry-run changes: {}".format(ops))
        pytest_assert(jsonpatch.apply_patch(before, ops) == checkpoint,
                      "Dry-run changes do not lead to the checkpoint: {}".format(ops))
        running = get_running_config(duthost)
        pytest_assert(running == before and PROBE_NS in running["DNS_NAMESERVER"], "Dry run changed the config")
    finally:
        _remove_files(duthost, _cp_path(CP_A))


def test_tc2_5_rollback_invalid_checkpoint(cprr_dut, gcu_orig):
    """TC-2.5: rollback to a YANG-invalid checkpoint fails before it writes (plan N2)."""
    duthost = cprr_dut
    try:
        create_checkpoint(duthost, CP_A)
        bad = _fill_nameservers(_read_json(duthost, _cp_path(CP_A)), DNS_NS_MAX + 1)
        duthost.copy(content=json.dumps(bad, indent=4), dest=_cp_path(CP_BAD))

        output = _gcu(duthost, "config rollback {}".format(CP_BAD))

        _expect_cli_error(output, "Failed to rollback config", INVALID_CONFIG)
        pytest_assert("DNS_NAMESERVER_LIST" in output["stderr"], "Missing 'DNS_NAMESERVER_LIST' in the error")
        pytest_assert(get_running_config(duthost) == gcu_orig, "Running config changed")
    finally:
        _remove_files(duthost, _cp_path(CP_A), _cp_path(CP_BAD))


def test_tc3_1_replace_single_table(cprr_dut, gcu_orig):
    """TC-3.1: replace adds the probe entry, and replace with the base config removes it again."""
    duthost = cprr_dut
    base = gcu_orig
    t_add = _with_probe(base)
    files = []
    try:
        t_add_file = _write_target(duthost, t_add, files)
        base_file = _write_target(duthost, base, files)

        output = _gcu(duthost, "config replace {} -v".format(t_add_file))
        _expect_success(output, "Config replaced successfully.")
        pytest_assert(_generated_patch(output) == _probe_add(base),
                      "Unexpected generated patch: {}".format(_generated_patch(output)))
        pytest_assert(get_running_config(duthost) == t_add, "Running config does not match t_add.json")

        output = _gcu(duthost, "config replace {} -v".format(base_file))
        _expect_success(output, "Config replaced successfully.")
        pytest_assert(_generated_patch(output) == _probe_remove(base),
                      "Unexpected generated patch: {}".format(_generated_patch(output)))
        pytest_assert(get_running_config(duthost) == base, "Running config does not match the base config")
    finally:
        for tmpfile in files:
            delete_tmpfile(duthost, tmpfile)


@pytest.mark.parametrize("target", list(BAD_TARGETS))
def test_tc3_4_replace_invalid_target(cprr_dut, gcu_orig, target):
    """TC-3.4: replace with a YANG-invalid target fails before the first write."""
    duthost = cprr_dut
    config = copy.deepcopy(gcu_orig)
    if target == "t_bad_max":
        _fill_nameservers(config, DNS_NS_MAX + 1)
    elif target == "t_bad_ip":
        config.setdefault("DNS_NAMESERVER", {})["999.1.1.1"] = {}
    else:
        config.setdefault("SYSLOG_SERVER", {})[PROBE_SYSLOG] = {"port": "514", "bogus": "x"}
    files = []
    try:
        output = _gcu(duthost, "config replace {}".format(_write_target(duthost, config, files)))
    finally:
        for tmpfile in files:
            delete_tmpfile(duthost, tmpfile)

    _expect_cli_error(output, "Failed to replace config", INVALID_CONFIG)
    for token in BAD_TARGETS[target]:
        pytest_assert(token in output["stderr"], "'{}' not in stderr: {}".format(token, output["stderr"]))
    pytest_assert(get_running_config(duthost) == gcu_orig, "Running config changed")
