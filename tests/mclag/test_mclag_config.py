"""MCLAG configuration tests on one DUT.

Implements TC-1.1, TC-1.4, TC-1.5, TC-1.6 and TC-1.10 of
docs/testplan/mclag/MCLAG-L2-and-config-test-plan.md ("1. Configuration and Validation (1 DUT)").
N3, N4 and N16 refer to the "Current Implementation Notes" of the plan.

The peer IP does not answer, so no MCLAG session comes up. Tests that read the iccpd state
(`mclagdctl`) use the `iccpd` fixture, which skips when the docker-iccpd image is not on the DUT
(images built with INCLUDE_ICCPD=n, plan N12). The CLI and GCU checks that do not read iccpd
state (TC-1.4, TC-1.10) also run on such images.
"""
import logging
import re

import pytest
from natsort import natsorted

from tests.common.gu_utils import apply_patch, generate_tmpfile, delete_tmpfile
from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.sonic_db import APPL_DB, CONFIG_DB, STATE_DB
from tests.common.helpers.sonic_db import redis_del, redis_hdel, redis_hget, redis_hgetall, redis_hset, redis_keys
from tests.common.utilities import wait_until

pytestmark = [
    pytest.mark.topology('t0'),
]

logger = logging.getLogger(__name__)

# Read by the check_topo fixture in tests/mclag/conftest.py: this module does not need t0-mclag.
MCLAG_REQUIRES_T0_MCLAG = False

DOMAIN_ID = 100
OTHER_DOMAIN_ID = 200
SOURCE_IP = "10.100.1.1"
PEER_IP = "10.100.1.2"
NEW_PEER_IP = "10.100.1.3"
PEER_LINK = "PortChannel0100"
DOMAIN_KEY = "MCLAG_DOMAIN|{}".format(DOMAIN_ID)
DOMAIN_ROW = {"source_ip": SOURCE_IP, "peer_ip": PEER_IP, "peer_link": PEER_LINK}
MCLAG_TABLES = ("MCLAG_DOMAIN", "MCLAG_INTERFACE", "MCLAG_UNIQUE_IP")
CONFIG_DB_FILE = "/etc/sonic/config_db.json"

# iccpd defaults when the fields are absent (HEARTBEAT_TIMEOUT_SEC 15, plan N3)
DEFAULT_TIMERS = {"Keepalive time": "1", "sesssion Timeout": "15"}
STATE_TIMEOUT = 10
ICCPD_READY_TIMEOUT = 120
NOT_CONFIGURED = "hasn't been configured in iccpd"
# "Failed validating patch": YANG check of the whole target config in config apply-patch;
# "Given patch will produce invalid config": the same check in the patch sorter;
# "Data Loading Failed": sonic_yang rejects the target config while loading it (for example max-elements).
GCU_INVALID = ("Failed validating patch", "Given patch will produce invalid config", "Data Loading Failed")
GCU_ERR_IGNORE = [
    ".*ERR sonic_yang.*",
    ".*ERR.*'apply-patch' executed failed.*",
]

# TC-1.6 rows: (keepalive_interval, session_timeout); None means the field is not set.
TIMER_ROWS = {
    "a": (0, None),
    "b": (61, None),
    "c": (None, 2),
    "d": (None, 3601),
    "e": (1, 3),
    "f": (60, 3600),
    "g": (5, 14),
    "h": (4, 14),
    "i": (10, None),
    "j": (5, 15),
}
# CLI target per row: whether session-timeout and keepalive-interval are accepted.
CLI_TARGET = {
    "a": {"keepalive": False},
    "b": {"keepalive": False},
    "c": {"session": False},
    "d": {"session": False},
    "e": {"session": True, "keepalive": True},
    "f": {"session": True, "keepalive": True},
    "g": {"session": True, "keepalive": False},
    "h": {"session": True, "keepalive": True},
    "i": {"keepalive": False},
    "j": {"session": True, "keepalive": True},
}
GCU_TARGET_ACCEPT = {
    "a": False, "b": False, "c": False, "d": False, "e": True,
    "f": True, "g": False, "h": True, "i": False, "j": True,
}
# Known gaps (N3) are xfailed at run time, after the other checks and only while the current behavior is seen:
# a static xfail mark also covers the fixture teardown, and a product fix would show as XPASS.
# Row h CLI: the keepalive-interval error of mclag_ka_session_dep_check() in config/mclag.py.
CLI_KNOWN_GAP = {
    "h": ("should be a multiple of KA",
          "N3: the CLI requires session_timeout to be a multiple of keepalive_interval; YANG, iccpd and the HLD "
          "do not"),
}
# Row i GCU: the patch is accepted.
GCU_KNOWN_GAP = {
    "i": "N3: YANG session_timeout default is 30, so GCU accepts keepalive_interval 10 without session_timeout "
         "while iccpd uses 15 (sonic-net/sonic-buildimage#31827)",
}


def _output(res):
    return "{}\n{}".format(res.get("stdout", ""), res.get("stderr", ""))


def _mclag_config_keys(duthost):
    keys = []
    for table in MCLAG_TABLES:
        keys.extend(redis_keys(duthost, CONFIG_DB, "{}|*".format(table)))
    return sorted(keys)


def _mclag_config(duthost):
    return {key: redis_hgetall(duthost, CONFIG_DB, key) for key in _mclag_config_keys(duthost)}


def _validation_value(duthost):
    return redis_hgetall(duthost, CONFIG_DB, "DEVICE_METADATA|localhost").get("yang_config_validation")


def _set_validation(duthost, value):
    if value is None:
        redis_hdel(duthost, CONFIG_DB, "DEVICE_METADATA|localhost", "yang_config_validation")
    else:
        redis_hset(duthost, CONFIG_DB, "DEVICE_METADATA|localhost", yang_config_validation=value)


def _apply_validation_mode(duthost, mode):
    """Set the yang_validation parameter just before the write under test."""
    if mode == "enabled":
        res = duthost.shell("config yang_config_validation enable", module_ignore_errors=True)
        pytest_assert(res["rc"] == 0, "config yang_config_validation enable failed: {}".format(_output(res)))
    value = _validation_value(duthost)
    pytest_assert((value == "enable") == (mode == "enabled"),
                  "yang_config_validation is {}, expected {}".format(value, mode))


def _jsonpatch_version(duthost):
    res = duthost.shell("python3 -c 'import jsonpatch; print(jsonpatch.__version__)'", module_ignore_errors=True)
    return tuple(int(part) for part in re.findall(r"\d+", res["stdout"])[:2])


def _mclag_add_cmd(domain_id, source_ip, peer_ip, peer_link):
    return "config mclag add {} {} {} {}".format(domain_id, source_ip, peer_ip, peer_link)


def _mclag_state(duthost, domain_id=DOMAIN_ID):
    """Parse `mclagdctl -i <id> dump state`; empty dict when iccpd does not have the domain."""
    res = duthost.shell("mclagdctl -i {} dump state".format(domain_id), module_ignore_errors=True)
    state = {}
    if res["rc"] == 0:
        for line in res["stdout_lines"]:
            if ":" in line:
                key, value = line.split(":", 1)
                state[key.strip()] = value.strip()
    return state


def _iccpd_state_matches(duthost, expected, domain_id=DOMAIN_ID):
    state = _mclag_state(duthost, domain_id)
    return all(state.get(key) == value for key, value in expected.items())


def _iccpd_reports_absent(duthost, domain_id=DOMAIN_ID):
    res = duthost.shell("mclagdctl -i {} dump state".format(domain_id), module_ignore_errors=True)
    return res["rc"] != 0 and NOT_CONFIGURED in _output(res)


def _assert_iccpd_state(duthost, expected, domain_id=DOMAIN_ID):
    pytest_assert(wait_until(STATE_TIMEOUT, 1, 0, _iccpd_state_matches, duthost, expected, domain_id),
                  "mclagdctl state {} does not have {}".format(_mclag_state(duthost, domain_id), expected))


def _iccpd_active(duthost):
    res = duthost.shell("systemctl is-active iccpd", module_ignore_errors=True)
    return res["stdout"].strip() == "active"


def _netdev_exists(duthost, name):
    return duthost.shell("ip link show dev {}".format(name), module_ignore_errors=True)["rc"] == 0


def _apply_gcu_patch(duthost, patch):
    tmpfile = generate_tmpfile(duthost)
    try:
        return apply_patch(duthost, json_data=patch, dest_file=tmpfile)
    finally:
        delete_tmpfile(duthost, tmpfile)


def _gcu_succeeded(output):
    return output["rc"] == 0 and "Patch applied successfully" in output["stdout"]


def _gcu_rejected_invalid(output):
    return output["rc"] != 0 and any(token in _output(output) for token in GCU_INVALID)


def _noop_gcu_patch(hostname):
    return [{"op": "replace", "path": "/DEVICE_METADATA/localhost/hostname", "value": hostname}]


def _skip_if_gcu_baseline_invalid(mclag_module):
    if mclag_module["gcu_error"]:
        pytest.skip("No-op GCU patch failed before any change, DUT config is invalid: {}".format(
            mclag_module["gcu_error"]))


def _ignore_gcu_errors(loganalyzer, duthost):
    if loganalyzer:
        loganalyzer[duthost.hostname].ignore_regex.extend(GCU_ERR_IGNORE)


def _learn_mode_key(intf):
    return "{}:{}".format("LAG_TABLE" if intf.startswith("PortChannel") else "PORT_TABLE", intf)


def _learn_mode(duthost, key):
    return redis_hgetall(duthost, APPL_DB, key).get("learn_mode")


def _track_learn_mode(duthost, tracked, intf):
    """Record APPL_DB learn_mode of a peer link; iccpd sets it to hardware when the domain is deleted."""
    key = _learn_mode_key(intf)
    if key not in tracked:
        tracked[key] = _learn_mode(duthost, key)


def _log_syslog(duthost, pattern):
    """Collect iccpd/mclagsyncd notices for debugging; the state checks are the pass criteria."""
    res = duthost.shell("grep -a -E '{}' /var/log/syslog | tail -n 5".format(pattern), module_ignore_errors=True)
    logger.info("syslog lines for '%s':\n%s", pattern, res["stdout"])


def _remove_mclag_config(duthost, mclag_module):
    """Remove the rows written by a test: with GCU when the config is valid, else with sonic-db-cli."""
    keys = _mclag_config_keys(duthost)
    if not keys:
        return
    if not mclag_module["gcu_error"]:
        tables = sorted({key.split("|")[0] for key in keys})
        output = _apply_gcu_patch(duthost, [{"op": "remove", "path": "/{}".format(table)} for table in tables])
        if _gcu_succeeded(output):
            return
        logger.warning("GCU remove of %s failed, removing with sonic-db-cli: %s", tables, _output(output))
    redis_del(duthost, CONFIG_DB, *_mclag_config_keys(duthost))


def _help_commands(lines):
    """Command names of a click help text (lines under "Commands:" indented by two spaces)."""
    commands = set()
    in_commands = False
    for line in lines:
        if line.strip() == "Commands:":
            in_commands = True
            continue
        if in_commands:
            match = re.match(r"^  (\S+)", line)
            if match:
                commands.add(match.group(1))
            elif line.strip() and not line.startswith("   "):
                in_commands = False
    return commands


@pytest.fixture(scope="module")
def mclag_module(duthosts, rand_one_dut_hostname):
    """Check that the DUT has no MCLAG configuration, record the state the tests change and restore it."""
    duthost = duthosts[rand_one_dut_hostname]
    if duthost.is_multi_asic:
        pytest.skip("MCLAG configuration tests run on single-ASIC DUTs")
    existing = _mclag_config_keys(duthost)
    if existing:
        pytest.skip("DUT already has MCLAG configuration: {}".format(existing))

    validation = _validation_value(duthost)
    config_md5 = duthost.shell("md5sum {}".format(CONFIG_DB_FILE))["stdout"].split()[0]
    hostname = redis_hget(duthost, CONFIG_DB, "DEVICE_METADATA|localhost", "hostname")
    noop = _apply_gcu_patch(duthost, _noop_gcu_patch(hostname))
    gcu_error = None if _gcu_succeeded(noop) else _output(noop).strip()
    # Setup rows are written with validation disabled; a test enables it just before its own write.
    working_validation = "disable" if validation == "enable" else validation
    _set_validation(duthost, working_validation)

    yield {
        "duthost": duthost,
        "working_validation": working_validation,
        "gcu_error": gcu_error,
    }

    _set_validation(duthost, validation)
    pytest_assert(_validation_value(duthost) == validation,
                  "yang_config_validation not restored to {}".format(validation))
    pytest_assert(not _mclag_config_keys(duthost),
                  "MCLAG rows left in CONFIG_DB: {}".format(_mclag_config_keys(duthost)))
    pytest_assert(duthost.shell("md5sum {}".format(CONFIG_DB_FILE))["stdout"].split()[0] == config_md5,
                  "{} changed".format(CONFIG_DB_FILE))
    if not gcu_error:
        noop = _apply_gcu_patch(duthost, _noop_gcu_patch(hostname))
        pytest_assert(_gcu_succeeded(noop), "No-op GCU patch fails after the tests: {}".format(_output(noop)))


def _peer_link_removed(duthost):
    return (not redis_keys(duthost, CONFIG_DB, "PORTCHANNEL|{}".format(PEER_LINK))
            and not redis_keys(duthost, APPL_DB, "LAG_TABLE:{}".format(PEER_LINK))
            and not _netdev_exists(duthost, PEER_LINK))


@pytest.fixture(scope="module")
def peer_link_pc(mclag_module):
    """Create PortChannel0100 (no members) for the peer_link leafref and remove it after the module."""
    duthost = mclag_module["duthost"]
    if redis_keys(duthost, CONFIG_DB, "PORTCHANNEL|{}".format(PEER_LINK)) or _netdev_exists(duthost, PEER_LINK):
        pytest.skip("{} already exists on the DUT".format(PEER_LINK))

    res = duthost.shell("config portchannel add {}".format(PEER_LINK), module_ignore_errors=True)
    if res["rc"] != 0 or not wait_until(60, 2, 0, _netdev_exists, duthost, PEER_LINK):
        duthost.shell("config portchannel del {}".format(PEER_LINK), module_ignore_errors=True)
        pytest.fail("Failed to create {}: {}".format(PEER_LINK, _output(res)))

    yield PEER_LINK

    duthost.shell("config portchannel del {}".format(PEER_LINK), module_ignore_errors=True)
    pytest_assert(wait_until(60, 2, 0, _peer_link_removed, duthost), "{} was not removed".format(PEER_LINK))


@pytest.fixture(scope="module")
def iccpd(mclag_module):
    """Enable the iccpd feature for the module and restore its state."""
    duthost = mclag_module["duthost"]
    if not duthost.shell("docker images -q docker-iccpd", module_ignore_errors=True)["stdout"].strip():
        pytest.skip("iccpd docker not in image")
    state = redis_hget(duthost, CONFIG_DB, "FEATURE|iccpd", "state")
    if state not in ("enabled", "disabled"):
        pytest.skip("FEATURE|iccpd state is '{}', the test only changes enabled/disabled".format(state))

    if state == "disabled":
        res = duthost.shell("config feature state iccpd enabled", module_ignore_errors=True)
        ready = res["rc"] == 0 and wait_until(ICCPD_READY_TIMEOUT, 5, 0, _iccpd_reports_absent, duthost)
        if not ready:
            duthost.shell("config feature state iccpd disabled", module_ignore_errors=True)
            pytest.fail("iccpd did not become ready: {}".format(_output(res)))
    else:
        pytest_assert(wait_until(ICCPD_READY_TIMEOUT, 5, 0, _iccpd_reports_absent, duthost),
                      "iccpd is enabled but does not answer mclagdctl")

    yield

    if state == "disabled":
        duthost.shell("config feature state iccpd disabled", module_ignore_errors=True)
        pytest_assert(redis_hget(duthost, CONFIG_DB, "FEATURE|iccpd", "state") == "disabled",
                      "FEATURE|iccpd state not restored to disabled")
        pytest_assert(wait_until(60, 2, 0, lambda: not _iccpd_active(duthost)), "iccpd service is still active")


@pytest.fixture(scope="module")
def free_port(mclag_module):
    """An Ethernet port in no PortChannel, VLAN, routed interface or sub-interface (TC-1.5 peer link)."""
    duthost = mclag_module["duthost"]
    cfg = duthost.config_facts(host=duthost.hostname, source="running")["ansible_facts"]
    used = set(cfg.get("INTERFACE", {}).keys())
    for table in ("PORTCHANNEL_MEMBER", "VLAN_MEMBER"):
        for members in cfg.get(table, {}).values():
            used.update(members.keys())
    used.update(name.split(".")[0] for name in cfg.get("VLAN_SUB_INTERFACE", {}).keys())
    ports = [port for port in natsorted(cfg.get("PORT", {}).keys())
             if port.startswith("Ethernet") and port not in used]
    if not ports:
        pytest.skip("No Ethernet port outside PortChannels, VLANs and routed interfaces for the peer link")
    return ports[0]


@pytest.fixture
def mclag_cleanup(mclag_module):
    """Remove the MCLAG rows a test wrote and check that iccpd and APPL_DB return to the recorded state.

    Yields a dict that tests fill with _track_learn_mode() for each peer link they use.
    """
    duthost = mclag_module["duthost"]
    tracked = {}
    yield tracked

    peer_link = redis_hgetall(duthost, CONFIG_DB, DOMAIN_KEY).get("peer_link")
    _remove_mclag_config(duthost, mclag_module)
    iccpd_active = _iccpd_active(duthost)
    if iccpd_active:
        for domain_id in (DOMAIN_ID, OTHER_DOMAIN_ID):
            if not wait_until(STATE_TIMEOUT, 1, 0, _iccpd_reports_absent, duthost, domain_id):
                logger.warning("iccpd still has domain %s, restarting the iccpd service", domain_id)
                duthost.shell("systemctl restart iccpd")
                wait_until(ICCPD_READY_TIMEOUT, 5, 0, _iccpd_reports_absent, duthost, domain_id)
        if peer_link and _learn_mode_key(peer_link) in tracked:
            key = _learn_mode_key(peer_link)
            wait_until(STATE_TIMEOUT, 1, 0, lambda: _learn_mode(duthost, key) == "hardware")
        if not wait_until(STATE_TIMEOUT, 1, 0,
                          lambda: not redis_keys(duthost, STATE_DB, "MCLAG_TABLE|{}".format(DOMAIN_ID))):
            # sonic-net/sonic-buildimage#31998: iccpd writes oper_status down after it deletes the row, so the row
            # stays. TC-1.9 tests the domain delete; here the row is only removed so that the next test starts clean.
            logger.warning("STATE_DB MCLAG_TABLE|%s left after the domain delete (sonic-net/sonic-buildimage#31998), "
                           "removing it", DOMAIN_ID)
            redis_del(duthost, STATE_DB, "MCLAG_TABLE|{}".format(DOMAIN_ID))
    for key, original in tracked.items():
        if original is None:
            redis_hdel(duthost, APPL_DB, key, "learn_mode")
        else:
            redis_hset(duthost, APPL_DB, key, learn_mode=original)

    pytest_assert(not _mclag_config_keys(duthost),
                  "MCLAG rows left in CONFIG_DB: {}".format(_mclag_config_keys(duthost)))
    if iccpd_active:
        for domain_id in (DOMAIN_ID, OTHER_DOMAIN_ID):
            pytest_assert(_iccpd_reports_absent(duthost, domain_id), "iccpd still has domain {}".format(domain_id))
    for key, original in tracked.items():
        pytest_assert(_learn_mode(duthost, key) == original,
                      "APPL_DB {} learn_mode not restored to {}".format(key, original))


@pytest.fixture(params=["disabled", "enabled"])
def yang_validation(request, mclag_module):
    """yang_config_validation mode of the write under test; the test applies it with _apply_validation_mode()."""
    duthost = mclag_module["duthost"]
    yield request.param
    _set_validation(duthost, mclag_module["working_validation"])
    pytest_assert(_validation_value(duthost) == mclag_module["working_validation"],
                  "yang_config_validation not restored")


@pytest.fixture
def mclag_domain(mclag_module, peer_link_pc, mclag_cleanup):
    """Domain 100 of TC-1.1, written before the test enables validation."""
    duthost = mclag_module["duthost"]
    _track_learn_mode(duthost, mclag_cleanup, PEER_LINK)
    res = duthost.shell(_mclag_add_cmd(DOMAIN_ID, SOURCE_IP, PEER_IP, PEER_LINK), module_ignore_errors=True)
    pytest_assert(res["rc"] == 0, "config mclag add failed: {}".format(_output(res)))
    pytest_assert(redis_hgetall(duthost, CONFIG_DB, DOMAIN_KEY) == DOMAIN_ROW,
                  "Unexpected {}: {}".format(DOMAIN_KEY, redis_hgetall(duthost, CONFIG_DB, DOMAIN_KEY)))
    if _iccpd_active(duthost):
        _assert_iccpd_state(duthost, dict(DEFAULT_TIMERS, **{"Domain id": str(DOMAIN_ID)}))
    return duthost


def test_mclag_add_domain(mclag_module, iccpd, peer_link_pc, mclag_cleanup, yang_validation):
    """TC-1.1: add a domain with a peer link.

    With validation enabled and jsonpatch 1.34 or later, the CLI fails with JsonPointerException and writes
    nothing (N16, sonic-net/sonic-utilities#5219); the test checks that nothing was written, then xfails.
    """
    duthost = mclag_module["duthost"]
    _track_learn_mode(duthost, mclag_cleanup, PEER_LINK)
    _apply_validation_mode(duthost, yang_validation)

    res = duthost.shell(_mclag_add_cmd(DOMAIN_ID, SOURCE_IP, PEER_IP, PEER_LINK), module_ignore_errors=True)

    if (yang_validation == "enabled" and res["rc"] != 0 and "JsonPointerException" in _output(res)
            and _jsonpatch_version(duthost) >= (1, 34)):
        pytest_assert(not _mclag_config_keys(duthost),
                      "Failed write left rows: {}".format(_mclag_config_keys(duthost)))
        pytest_assert(_iccpd_reports_absent(duthost), "iccpd has domain {} after a failed write".format(DOMAIN_ID))
        pytest.xfail("N16: config mclag add with yang_config_validation enabled fails with JsonPointerException "
                     "(sonic-net/sonic-utilities#5219)")

    pytest_assert(res["rc"] == 0, "config mclag add failed: {}".format(_output(res)))
    row = redis_hgetall(duthost, CONFIG_DB, DOMAIN_KEY)
    pytest_assert(row == DOMAIN_ROW, "{} is {}, expected {}".format(DOMAIN_KEY, row, DOMAIN_ROW))
    _assert_iccpd_state(duthost, dict(DEFAULT_TIMERS, **{
        "Domain id": str(DOMAIN_ID),
        "Local Ip": SOURCE_IP,
        "Peer Ip": PEER_IP,
        "Peer Link Interface": PEER_LINK,
        "The MCLAG's keepalive is": "ERROR",
    }))
    oper_status = redis_hget(duthost, STATE_DB, "MCLAG_TABLE|{}".format(DOMAIN_ID), "oper_status")
    pytest_assert(oper_status != "up", "STATE_DB MCLAG_TABLE|{} oper_status is up without a peer".format(DOMAIN_ID))
    _log_syslog(duthost, r"Domain \[{0}\] send to iccpd|recv cfg msg ; domain_id:{0}".format(DOMAIN_ID))


def test_mclag_only_one_domain_cli(mclag_module, mclag_domain, yang_validation):
    """TC-1.4 (CLI): a second domain is refused and domain 100 is unchanged."""
    duthost = mclag_module["duthost"]
    _apply_validation_mode(duthost, yang_validation)

    res = duthost.shell(_mclag_add_cmd(OTHER_DOMAIN_ID, SOURCE_IP, PEER_IP, PEER_LINK), module_ignore_errors=True)

    pytest_assert(res["rc"] != 0, "Second domain was accepted: {}".format(_output(res)))
    pytest_assert("only one mclag Domain can be configured" in _output(res)
                  and "Already one domain {} configured".format(DOMAIN_ID) in _output(res),
                  "Unexpected error: {}".format(_output(res)))
    after = _mclag_config(duthost)
    pytest_assert(after == {DOMAIN_KEY: DOMAIN_ROW}, "MCLAG CONFIG_DB changed: {}".format(after))


def test_mclag_only_one_domain_gcu(mclag_module, mclag_domain, loganalyzer):
    """TC-1.4 (GCU): adding a valid second domain row fails YANG validation (max-elements 1)."""
    duthost = mclag_module["duthost"]
    _skip_if_gcu_baseline_invalid(mclag_module)
    _ignore_gcu_errors(loganalyzer, duthost)

    output = _apply_gcu_patch(duthost, [{
        "op": "add",
        "path": "/MCLAG_DOMAIN/{}".format(OTHER_DOMAIN_ID),
        "value": DOMAIN_ROW,
    }])

    pytest_assert(_gcu_rejected_invalid(output), "GCU did not reject a second domain: {}".format(_output(output)))
    pytest_assert(_mclag_config(duthost) == {DOMAIN_KEY: DOMAIN_ROW},
                  "MCLAG CONFIG_DB changed: {}".format(_mclag_config(duthost)))


def test_mclag_modify_domain(mclag_module, iccpd, mclag_domain, mclag_cleanup, free_port, yang_validation):
    """TC-1.5: change peer_ip and peer_link of domain 100 without restarting iccpd."""
    duthost = mclag_module["duthost"]
    _track_learn_mode(duthost, mclag_cleanup, free_port)
    pid = duthost.shell("docker exec iccpd pidof iccpd")["stdout"].strip()
    _apply_validation_mode(duthost, yang_validation)

    res = duthost.shell(_mclag_add_cmd(DOMAIN_ID, SOURCE_IP, NEW_PEER_IP, free_port), module_ignore_errors=True)

    pytest_assert(res["rc"] == 0, "config mclag add (modify) failed: {}".format(_output(res)))
    expected_row = {"source_ip": SOURCE_IP, "peer_ip": NEW_PEER_IP, "peer_link": free_port}
    row = redis_hgetall(duthost, CONFIG_DB, DOMAIN_KEY)
    pytest_assert(row == expected_row, "{} is {}, expected {}".format(DOMAIN_KEY, row, expected_row))
    _assert_iccpd_state(duthost, {"Peer Ip": NEW_PEER_IP, "Peer Link Interface": free_port})
    pytest_assert(duthost.shell("docker exec iccpd pidof iccpd")["stdout"].strip() == pid, "iccpd was restarted")
    _log_syslog(duthost, "recv cfg msg ; domain_id:{}".format(DOMAIN_ID))


def _check_cli_timer(duthost, command, value, accept, known_gap=None):
    """Run a timer command and check that it is accepted or rejected.

    Returns True when a command that should be accepted is rejected with the known_gap error token.
    """
    res = duthost.shell("config mclag {} {} {}".format(command, DOMAIN_ID, value), module_ignore_errors=True)
    if accept and known_gap and res["rc"] != 0 and known_gap in _output(res):
        return True
    pytest_assert((res["rc"] == 0) == accept, "config mclag {} {} expected {}: {}".format(
        command, value, "accept" if accept else "reject", _output(res)))
    return False


@pytest.mark.parametrize("row", list(TIMER_ROWS))
def test_mclag_timers_cli(mclag_module, iccpd, mclag_domain, row):
    """TC-1.6 (CLI): session-timeout first, then keepalive-interval, on a domain with neither field set.

    Row h (4, 14): while the CLI rejects keepalive-interval 4 because 14 is not a multiple of 4 (N3), the test
    checks that only session_timeout 14 is applied and then xfails.
    """
    duthost = mclag_module["duthost"]
    keepalive, session = TIMER_ROWS[row]
    target = CLI_TARGET[row]
    gap_token, gap_reason = CLI_KNOWN_GAP.get(row, (None, None))
    known_gap = False
    expected_row = dict(DOMAIN_ROW)
    expected_state = dict(DEFAULT_TIMERS)

    if session is not None:
        _check_cli_timer(duthost, "session-timeout", session, target["session"])
        if target["session"]:
            expected_row["session_timeout"] = str(session)
            expected_state["sesssion Timeout"] = str(session)
    if keepalive is not None:
        known_gap = _check_cli_timer(duthost, "keepalive-interval", keepalive, target["keepalive"], gap_token)
        if target["keepalive"] and not known_gap:
            expected_row["keepalive_interval"] = str(keepalive)
            expected_state["Keepalive time"] = str(keepalive)

    row_now = redis_hgetall(duthost, CONFIG_DB, DOMAIN_KEY)
    pytest_assert(row_now == expected_row, "{} is {}, expected {}".format(DOMAIN_KEY, row_now, expected_row))
    _assert_iccpd_state(duthost, expected_state)
    if known_gap:
        pytest.xfail(gap_reason)


@pytest.mark.parametrize("row", list(TIMER_ROWS))
def test_mclag_timers_gcu(mclag_module, iccpd, mclag_domain, loganalyzer, row):
    """TC-1.6 (GCU): one patch with the row's fields; accepted rows then remove the fields again.

    Row i (keepalive 10, session not set): while GCU accepts it (N3, sonic-net/sonic-buildimage#31827), the test
    checks the written row and then xfails.
    """
    duthost = mclag_module["duthost"]
    _skip_if_gcu_baseline_invalid(mclag_module)
    keepalive, session = TIMER_ROWS[row]
    fields = {}
    if keepalive is not None:
        fields["keepalive_interval"] = str(keepalive)
    if session is not None:
        fields["session_timeout"] = str(session)
    path = "/MCLAG_DOMAIN/{}/{{}}".format(DOMAIN_ID)

    if not GCU_TARGET_ACCEPT[row]:
        _ignore_gcu_errors(loganalyzer, duthost)
    output = _apply_gcu_patch(duthost, [{"op": "add", "path": path.format(field), "value": value}
                                        for field, value in fields.items()])

    if not GCU_TARGET_ACCEPT[row]:
        if row in GCU_KNOWN_GAP and _gcu_succeeded(output):
            row_now = redis_hgetall(duthost, CONFIG_DB, DOMAIN_KEY)
            pytest_assert(row_now == dict(DOMAIN_ROW, **fields), "{} is {}".format(DOMAIN_KEY, row_now))
            pytest.xfail(GCU_KNOWN_GAP[row])
        pytest_assert(_gcu_rejected_invalid(output), "GCU accepted {}: {}".format(fields, _output(output)))
        row_now = redis_hgetall(duthost, CONFIG_DB, DOMAIN_KEY)
        pytest_assert(row_now == DOMAIN_ROW, "{} changed to {}".format(DOMAIN_KEY, row_now))
        _assert_iccpd_state(duthost, DEFAULT_TIMERS)
        return

    pytest_assert(_gcu_succeeded(output), "GCU rejected {}: {}".format(fields, _output(output)))
    row_now = redis_hgetall(duthost, CONFIG_DB, DOMAIN_KEY)
    pytest_assert(row_now == dict(DOMAIN_ROW, **fields), "{} is {}".format(DOMAIN_KEY, row_now))
    state_keys = {"keepalive_interval": "Keepalive time", "session_timeout": "sesssion Timeout"}
    _assert_iccpd_state(duthost, {state_keys[field]: value for field, value in fields.items()})

    # keepalive_interval first: without session_timeout, row f (60) fails the must (3 * 60 > default 30).
    # One field per patch: iccpd resets only one removed attribute per message.
    for field in ("keepalive_interval", "session_timeout"):
        if field not in fields:
            continue
        state_key = state_keys[field]
        output = _apply_gcu_patch(duthost, [{"op": "remove", "path": path.format(field)}])
        pytest_assert(_gcu_succeeded(output), "GCU remove of {} failed: {}".format(field, _output(output)))
        _assert_iccpd_state(duthost, {state_key: DEFAULT_TIMERS[state_key]})
    row_now = redis_hgetall(duthost, CONFIG_DB, DOMAIN_KEY)
    pytest_assert(row_now == DOMAIN_ROW, "{} is {} after the remove patches".format(DOMAIN_KEY, row_now))


def test_mclag_help(duthosts, rand_one_dut_hostname):
    """TC-1.10: `config mclag --help` lists the MCLAG subcommands."""
    duthost = duthosts[rand_one_dut_hostname]
    commands = _help_commands(duthost.shell("config mclag --help")["stdout_lines"])
    missing = {"add", "del", "keepalive-interval", "session-timeout", "member", "unique-ip"} - commands
    pytest_assert(not missing, "config mclag --help does not list {} (lists {})".format(sorted(missing), commands))


def test_mclag_top_level_commands(mclag_module):
    """TC-1.10: `member` and `unique-ip` exist only under `config mclag`.

    While `config --help` lists them (N4), the test xfails at run time before it runs them.
    """
    duthost = mclag_module["duthost"]
    top_level = _help_commands(duthost.shell("config --help")["stdout_lines"])
    listed = sorted({"member", "unique-ip"} & top_level)
    if listed:
        pytest.xfail("N4: config --help lists {}; config/main.py also registers them at the top level. Fix PRs "
                     "sonic-net/sonic-utilities#2310 and sonic-net/sonic-utilities#3088 were closed without merge."
                     .format(listed))
    try:
        for command in ("config member add {} PortChannel0001".format(DOMAIN_ID), "config unique-ip add Vlan2000"):
            res = duthost.shell(command, module_ignore_errors=True)
            pytest_assert(res["rc"] != 0 and "No such command" in _output(res),
                          "'{}' is a command: {}".format(command, _output(res)))
    finally:
        # mclag_module checked that no MCLAG rows existed before the module.
        redis_del(duthost, CONFIG_DB, "MCLAG_INTERFACE|{}|PortChannel0001".format(DOMAIN_ID),
                  "MCLAG_UNIQUE_IP|Vlan2000")
