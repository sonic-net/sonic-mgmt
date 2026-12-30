"""YANG validation of the SAI_PROFILE CONFIG_DB table through GCU.

Implements TC-1.1 to TC-1.5 of docs/testplan/sai-profile/SAI-Profile-CONFIG_DB-test-plan.md.
The test cases write only CONFIG_DB with `config apply-patch`; they restart nothing and run on any
platform, including KVM.

Expected results come from sonic-buildimage b153b255a6,
src/sonic-yang-models/yang-models/sonic-sai-profile.yang:
* name: length 1..255 (:31), pattern "[A-Z][A-Z0-9_]*" (:32), must not be SAI_INIT_CONFIG_FILE (:34-36)
* value: length 1..255 (:42), pattern '[^\\r\\n]*' (:43), mandatory (:45)
The error tokens are the ones that the upstream YANG model tests expect
(src/sonic-yang-models/tests/yang_model_tests/test_yang_model.py:46-56, tests/sai_profile.json).
"""

import json
import logging
import shlex

import pytest

from tests.common.gu_utils import apply_patch, expect_op_success, expect_op_failure
from tests.common.gu_utils import generate_tmpfile, delete_tmpfile
from tests.common.gu_utils import format_json_patch_for_multiasic
from tests.common.gu_utils import create_checkpoint, delete_checkpoint, rollback_or_reload
from tests.common.helpers.assertions import pytest_assert
from tests.common.platform.processes_utils import get_docker_started_at

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology('any'),
]

SAI_PROFILE_YANG = "/usr/local/yang-models/sonic-sai-profile.yang"
TABLE = "SAI_PROFILE"

M1 = "SAI_MGMT_TEST_MARKER"
M2 = "SAI_MGMT_TEST_MARKER_B"
M3 = "SAI_MGMT_TEST_MARKER_C"

VALID_ENTRIES = {
    "m1": (M1, "1"),
    "shortest_name": ("A", "1"),
    "longest_name": ("A" * 255, "1"),
    "longest_value": (M1, "1" * 255),
    "m2_space_and_equals": (M2, "b b=c"),
    "reserved_name_prefix": ("SAI_INIT_CONFIG_FILE_X", "1"),
}

# Rows that a failed run may have left behind. They are deleted before the first test case.
TEST_NAMES = {name for name, _ in VALID_ENTRIES.values()} | {M3}

PATTERN_ERROR = ["pattern", "Unsatisfied pattern"]
LENGTH_ERROR = ["Unsatisfied length"]
MANDATORY_ERROR = ["Mandatory node", "does not exist"]
RESERVED_ERROR = ["SAI_INIT_CONFIG_FILE is a reserved, structural SAI profile key and cannot be set via SAI_PROFILE."]


def _sai_profile_rows(duthost):
    """Return the SAI_PROFILE rows of the running CONFIG_DB (host namespace) as {name: fields}."""
    config_facts = duthost.config_facts(host=duthost.hostname, source="running")["ansible_facts"]
    return config_facts.get(TABLE, {})


def _delete_rows(duthost, names):
    for name in names:
        duthost.shell("sonic-db-cli CONFIG_DB DEL {}".format(shlex.quote("{}|{}".format(TABLE, name))))


def _add_rows_patch(baseline, rows):
    """Add patch for `rows`. The table path is used only when the table does not exist yet."""
    if baseline:
        return [{"op": "add", "path": "/{}/{}".format(TABLE, name), "value": fields}
                for name, fields in rows.items()]
    return [{"op": "add", "path": "/{}".format(TABLE), "value": rows}]


def _run_patch(duthost, json_patch, dry_run=False):
    """Run `config apply-patch` (with -d when dry_run) on the host namespace and return the output."""
    json_patch = format_json_patch_for_multiasic(duthost=duthost, json_data=json_patch, is_host_specific=True)
    tmpfile = generate_tmpfile(duthost)
    logger.info("tmpfile %s, dry_run %s, patch %s", tmpfile, dry_run, json_patch)
    try:
        if dry_run:
            duthost.copy(content=json.dumps(json_patch, indent=4), dest=tmpfile)
            return duthost.shell("config apply-patch -d {}".format(tmpfile), module_ignore_errors=True)
        return apply_patch(duthost, json_data=json_patch, dest_file=tmpfile)
    finally:
        delete_tmpfile(duthost, tmpfile)


def _expect_yang_error(output, tokens):
    expect_op_failure(output)
    text = "{}\n{}".format(output.get("stdout", ""), output.get("stderr", ""))
    missing = [token for token in tokens if token not in text]
    pytest_assert(not missing, "apply-patch output misses {}: {}".format(missing, text))


def _expect_rows(duthost, expected):
    rows = _sai_profile_rows(duthost)
    pytest_assert(rows == expected, "{} rows: expected {}, got {}".format(TABLE, expected, rows))


def _syncd_started_at(duthost):
    return {name: get_docker_started_at(duthost, name)
            for name in [asic.get_docker_name("syncd") for asic in duthost.asics]}


def _expect_rejected(duthost, baseline, rows, tokens, dry_run_first=False):
    """Apply an add patch for `rows`, expect a YANG error with `tokens`, and no CONFIG_DB change."""
    patch = _add_rows_patch(baseline, rows)
    if dry_run_first:
        _expect_yang_error(_run_patch(duthost, patch, dry_run=True), tokens)
    _expect_yang_error(_run_patch(duthost, patch), tokens)
    _expect_rows(duthost, baseline)


@pytest.fixture(scope="module")
def sai_profile_baseline(duthosts, rand_one_dut_front_end_hostname):
    """Skip when the image has no SAI_PROFILE YANG model (GCU YANG_DIR is /usr/local/yang-models).
    Otherwise delete rows left by a failed run and return the remaining rows (B4 of the plan)."""
    duthost = duthosts[rand_one_dut_front_end_hostname]
    if duthost.shell("test -f {}".format(SAI_PROFILE_YANG), module_ignore_errors=True)["rc"] != 0:
        pytest.skip("SAI_PROFILE YANG model not present on DUT ({}); the image does not have the "
                    "SAI_PROFILE table (202511 and 202605 do not).".format(SAI_PROFILE_YANG))
    _delete_rows(duthost, [name for name in _sai_profile_rows(duthost) if name in TEST_NAMES])
    baseline = _sai_profile_rows(duthost)
    logger.info("%s rows before the test cases: %s", TABLE, baseline)
    return baseline


@pytest.fixture(autouse=True)
def restore_sai_profile(duthosts, rand_one_dut_front_end_hostname, sai_profile_baseline):
    """Delete every row that a test case added, so that a row YANG rejects cannot block later
    patches, then check that the table equals the baseline."""
    duthost = duthosts[rand_one_dut_front_end_hostname]
    yield
    added = [name for name in _sai_profile_rows(duthost) if name not in sai_profile_baseline]
    if added:
        logger.info("Deleting %s rows left by the test case: %s", TABLE, added)
        _delete_rows(duthost, added)
    _expect_rows(duthost, sai_profile_baseline)


@pytest.fixture
def ignore_yang_errors(duthosts, rand_one_dut_front_end_hostname, loganalyzer):
    """`config apply-patch` validates the patch with SonicYangCfgDbGenerator, whose sonic_yang.loadData
    logs a rejected config at ERR (sonic-utilities 52f86e86565a generic_config_updater/main.py:195-244,
    sonic-buildimage b153b255a6 src/sonic-config-engine/sonic_yang_cfg_generator.py:45-46,
    src/sonic-yang-mgmt/sonic_yang_ext.py:997-1002)."""
    duthost = duthosts[rand_one_dut_front_end_hostname]
    if loganalyzer and loganalyzer[duthost.hostname]:
        loganalyzer[duthost.hostname].ignore_regex.append(".*ERR sonic_yang.*Data Loading Failed.*")


@pytest.fixture
def gcu_checkpoint(duthosts, rand_one_dut_front_end_hostname, restore_sai_profile):
    duthost = duthosts[rand_one_dut_front_end_hostname]
    create_checkpoint(duthost)
    yield
    try:
        logger.info("Rolling back to checkpoint")
        rollback_or_reload(duthost)
    finally:
        delete_checkpoint(duthost)


@pytest.mark.parametrize("entry", list(VALID_ENTRIES), ids=list(VALID_ENTRIES))
def test_add_valid_entry(duthosts, rand_one_dut_front_end_hostname, sai_profile_baseline, gcu_checkpoint, entry):
    """TC-1.1: a valid row is accepted and written to CONFIG_DB, and GCU does not restart syncd."""
    duthost = duthosts[rand_one_dut_front_end_hostname]
    name, value = VALID_ENTRIES[entry]
    syncd_before = _syncd_started_at(duthost)
    pytest_assert(all(syncd_before.values()), "Cannot read the syncd start time: {}".format(syncd_before))

    output = _run_patch(duthost, _add_rows_patch(sai_profile_baseline, {name: {"value": value}}))
    expect_op_success(duthost, output)

    expected = dict(sai_profile_baseline)
    expected[name] = {"value": value}
    _expect_rows(duthost, expected)
    syncd_after = _syncd_started_at(duthost)
    pytest_assert(syncd_after == syncd_before,
                  "syncd start time changed after apply-patch: {} -> {}".format(syncd_before, syncd_after))


@pytest.mark.usefixtures("ignore_yang_errors")
@pytest.mark.parametrize("name, tokens", [
    ("sai_mgmt_test", PATTERN_ERROR + ["[A-Z][A-Z0-9_]*"]),
    ("Sai_Mgmt", PATTERN_ERROR),
    ("1SAI", PATTERN_ERROR),
    ("_SAI", PATTERN_ERROR),
    ("SAI-MGMT", PATTERN_ERROR),
    ("SAI MGMT", PATTERN_ERROR),
    ("SAI=X", PATTERN_ERROR),
    ("A" * 256, LENGTH_ERROR),
], ids=["lowercase", "mixed_case", "leading_digit", "leading_underscore", "hyphen", "space", "equals_sign",
        "256_chars"])
def test_invalid_name(duthosts, rand_one_dut_front_end_hostname, sai_profile_baseline, name, tokens):
    """TC-1.2: an invalid name is rejected by `config apply-patch -d` and by `config apply-patch`."""
    duthost = duthosts[rand_one_dut_front_end_hostname]
    _expect_rejected(duthost, sai_profile_baseline, {name: {"value": "1"}}, tokens, dry_run_first=True)


@pytest.mark.usefixtures("ignore_yang_errors")
def test_reserved_name(duthosts, rand_one_dut_front_end_hostname, sai_profile_baseline):
    """TC-1.3: SAI_INIT_CONFIG_FILE is rejected with the error-message of the YANG must statement."""
    duthost = duthosts[rand_one_dut_front_end_hostname]
    rows = {"SAI_INIT_CONFIG_FILE": {"value": "/usr/share/sonic/hwsku/override.config.bcm"}}
    _expect_rejected(duthost, sai_profile_baseline, rows, RESERVED_ERROR)


@pytest.mark.usefixtures("ignore_yang_errors")
@pytest.mark.parametrize("fields, tokens", [
    ({}, MANDATORY_ERROR),
    ({"value": ""}, LENGTH_ERROR),
    ({"value": "1" * 256}, LENGTH_ERROR),
    ({"value": "1\nX=2"}, PATTERN_ERROR),
    ({"value": "1\rX=2"}, PATTERN_ERROR),
], ids=["missing_value", "empty", "256_chars", "lf", "cr"])
def test_invalid_value(duthosts, rand_one_dut_front_end_hostname, sai_profile_baseline, fields, tokens):
    """TC-1.4: a row of M1 with a missing or invalid value is rejected."""
    duthost = duthosts[rand_one_dut_front_end_hostname]
    _expect_rejected(duthost, sai_profile_baseline, {M1: fields}, tokens)


def test_modify_delete_dry_run(duthosts, rand_one_dut_front_end_hostname, sai_profile_baseline, gcu_checkpoint):
    """TC-1.5: replace and remove rows, a dry run does not change CONFIG_DB, and the table is removed."""
    duthost = duthosts[rand_one_dut_front_end_hostname]
    expected = dict(sai_profile_baseline)

    rows = {M1: {"value": "1"}, M3: {"value": "0"}}
    expect_op_success(duthost, _run_patch(duthost, _add_rows_patch(sai_profile_baseline, rows)))
    expected.update(rows)
    _expect_rows(duthost, expected)

    patch = [{"op": "replace", "path": "/{}/{}/value".format(TABLE, M1), "value": "2"}]
    expect_op_success(duthost, _run_patch(duthost, patch))
    expected[M1] = {"value": "2"}
    _expect_rows(duthost, expected)

    patch = [{"op": "remove", "path": "/{}/{}".format(TABLE, M3)}]
    expect_op_success(duthost, _run_patch(duthost, patch))
    del expected[M3]
    _expect_rows(duthost, expected)

    patch = [{"op": "add", "path": "/{}/{}".format(TABLE, M2), "value": {"value": "b b=c"}}]
    output = _run_patch(duthost, patch, dry_run=True)
    expect_op_success(duthost, output)
    pytest_assert("DRY RUN EXECUTION" in output["stdout"], "No dry run banner: {}".format(output["stdout"]))
    _expect_rows(duthost, expected)

    # The rows of the baseline are never removed, so the table is removed only when it had none.
    if sai_profile_baseline:
        patch = [{"op": "remove", "path": "/{}/{}".format(TABLE, M1)}]
    else:
        patch = [{"op": "remove", "path": "/{}".format(TABLE)}]
    expect_op_success(duthost, _run_patch(duthost, patch))
    _expect_rows(duthost, sai_profile_baseline)
