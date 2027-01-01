"""
Tests for the SSH_SERVER|POLICIES table: how hostcfgd renders the fields into
/etc/ssh/sshd_config and /etc/security/limits.conf, and how invalid values are
handled.

Test plan: docs/testplan/SSH-Server-Config-test-plan.md. Test cases: TC-2.1,
TC-2.2, TC-2.3, TC-2.6, TC-2.7, TC-4.1, TC-4.3 and TC-4.5.

The expected values come from the code that sonic-buildimage f461166020 ships:
  - sonic-host-services 02fc857, scripts/hostcfgd: ranges and sshd keywords
    (L63-77), set_policies (L1345-1431), PamLimitsCfg (L1695-1767),
    ssh_handler (L2595-2599); data/templates/limits.conf.j2 (L69-71).
  - sonic-utilities 52f86e86: 'config ssh' (config/main.py L11310-11337) and
    'show ssh' (show/main.py L3062-3076).
  - sonic-buildimage build_debian.sh (L583-592): ClientAliveCountMax 0, and
    MaxAuthTries set by augeas next to the commented Debian line. The image
    file has no Ciphers, KexAlgorithms or MACs line.

SSH_SERVER is a host-level table, so the tests do not use a namespace.

Every test uses the sshd_config_guard fixture (plan "Safety Rules" 1-3, 6 and
7): a guard session, a backup of the files and of the row, and a dead-man
timer that restores them if the test process dies.
"""
import logging
import re
import shlex
import uuid

import pytest

from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.sonic_db import CONFIG_DB, redis_hgetall, redis_hset
from tests.common.utilities import FIND_SYSLOG_MSG_SCRIPT, paramiko_ssh, wait_until
from tests.ssh.conftest import PERMITTED_ENC_CIPHERS, PERMITTED_KEXS, PERMITTED_MACS

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology('any'),
    pytest.mark.device_type('vs'),
    pytest.mark.device_type('vpp'),
]

SSH_SERVER_POLICIES_KEY = "SSH_SERVER|POLICIES"
SSHD_CONFIG = "/etc/ssh/sshd_config"
SSHD_CONFIG_TMP = "/etc/ssh/sshd_config.tmp"
LIMITS_CONF = "/etc/security/limits.conf"
BACKUP_SUFFIX = ".sshcfg_test"
RESTORE_SCRIPT = "/etc/ssh/sshcfg_test_restore.sh"
RESTORE_UNIT = "sshcfg-test-restore"
DEAD_MAN_TIMEOUT = 600
HOSTCFGD_APPLY_TIMEOUT = 30
HOSTCFGD_APPLY_INTERVAL = 2
GUARD_KEEPALIVE = 20
GUARD_CMD_TIMEOUT = 300
LOG_TAG = "SSHCFG_TEST"
# hostcfgd logs this line after it has rendered sshd_config, restarted ssh and
# rendered limits.conf (ssh_handler).
HOSTCFGD_DONE_MSG = "SSH Update: key: POLICIES"
# Plan Safety rule 10: max_sessions 20 is written only with 10 sessions or less.
MAX_LOGIN_SESSIONS = 10
MAX_SESSIONS_VALUE = 20

# Restore steps of plan Safety rule 6. The variables are set by _restore_script().
RESTORE_SCRIPT_BODY = r"""
rc=0

wait_hostcfgd() {
    n=0
    while [ "$n" -lt "$POLLS" ]; do
        awk -v m="$1" -v d="$DONE_MSG" 'p && index($0, d) {f = 1} index($0, m) {p = 1} END {exit !f}' \
            /var/log/syslog && return 0
        sleep "$INTERVAL"
        n=$((n + 1))
    done
    echo "hostcfgd did not handle the write after $1" >&2
    rc=1
}

write_row() {
    marker="sshcfg-restore-$$-$(date +%s%N)"
    logger -t "$TAG" "$marker"
    sonic-db-cli -s --authenticate CONFIG_DB -- "$@" > /dev/null || rc=1
    wait_hostcfgd "$marker"
}

# max_sessions 0 first: a DEL of the row keeps the cached max_sessions (plan B5).
write_row HSET "$KEY" max_sessions 0
n=0
while grep -q '^[^#]*maxsyslogins' "$LIMITS_CONF" && [ "$n" -lt "$POLLS" ]; do
    sleep "$INTERVAL"
    n=$((n + 1))
done
if grep -q '^[^#]*maxsyslogins' "$LIMITS_CONF"; then
    echo "limits.conf still has a maxsyslogins line" >&2
    rc=1
fi
write_row DEL "$KEY"
if [ "$#" -gt 0 ]; then
    write_row HSET "$KEY" "$@"
fi
cp -p "$SSHD_CONFIG$SUFFIX" "$SSHD_CONFIG" || rc=1
cp -p "$LIMITS_CONF$SUFFIX" "$LIMITS_CONF" || rc=1
rm -f "$SSHD_CONFIG.tmp"
systemctl restart ssh || rc=1
exit "$rc"
"""


def _restore_script(saved_row):
    saved_args = " ".join(shlex.quote(item) for pair in saved_row.items() for item in pair)
    return "\n".join([
        "#!/bin/sh",
        "# Written by tests/ssh/test_ssh_server_config.py. Run by the {} timer and by the test teardown."
        .format(RESTORE_UNIT),
        "KEY={}".format(shlex.quote(SSH_SERVER_POLICIES_KEY)),
        "SSHD_CONFIG={}".format(SSHD_CONFIG),
        "LIMITS_CONF={}".format(LIMITS_CONF),
        "SUFFIX={}".format(BACKUP_SUFFIX),
        "TAG={}".format(LOG_TAG),
        "DONE_MSG={}".format(shlex.quote(HOSTCFGD_DONE_MSG)),
        "POLLS={}".format(HOSTCFGD_APPLY_TIMEOUT // HOSTCFGD_APPLY_INTERVAL),
        "INTERVAL={}".format(HOSTCFGD_APPLY_INTERVAL),
        "# Saved row as field value pairs, empty when the row was absent",
        "set -- {}".format(saved_args),
    ]) + RESTORE_SCRIPT_BODY


def _open_admin_session(duthost, creds):
    passwords = [creds['sonicadmin_password']] + creds.get("ansible_altpasswords", [])
    return paramiko_ssh(duthost.mgmt_ip, creds['sonicadmin_user'], passwords)


def _admin_login_works(duthost, creds):
    try:
        _open_admin_session(duthost, creds).close()
    except Exception as e:
        logger.error("New admin login to %s failed: %s", duthost.mgmt_ip, e)
        return False
    return True


def _guard_exec(guard, command, timeout=GUARD_CMD_TIMEOUT):
    """Run a command through the guard session; return (exit code, output)."""
    _, stdout, _ = guard.exec_command("({}) 2>&1".format(command), timeout=timeout)
    output = stdout.read().decode("utf-8", "replace")
    return stdout.channel.recv_exit_status(), output


def _run_restore(duthost, guard):
    try:
        return _guard_exec(guard, "sudo /bin/sh {}".format(RESTORE_SCRIPT))
    except Exception as e:
        logger.warning("Restore through the guard session failed (%s), running it with duthost", e)
        result = duthost.shell("/bin/sh {}".format(RESTORE_SCRIPT), module_ignore_errors=True)
        return result["rc"], result["stdout"] + result["stderr"]


def _stop_dead_man_timer(duthost):
    units = "{0}.timer {0}.service".format(RESTORE_UNIT)
    duthost.shell("systemctl stop {0}; systemctl reset-failed {0}".format(units), module_ignore_errors=True)


def _dut_state(duthost):
    """The state that the teardown compares with the state before the test (plan Safety rule 6)."""
    return {
        "sha256sum": duthost.shell("sha256sum {} {}".format(SSHD_CONFIG, LIMITS_CONF))["stdout"],
        "sshd -T": duthost.shell("sudo sshd -T")["stdout"],
    }


def _services_active(duthost):
    result = duthost.shell("systemctl is-active hostcfgd ssh", module_ignore_errors=True)
    return result["stdout_lines"] == ["active", "active"]


@pytest.fixture
def sshd_config_guard(duthosts, rand_one_dut_hostname, creds):
    """
    Plan Safety rules 1-3, 6 and 7. Yields the guard session: a paramiko session
    as admin that stays open until the restore is done. ssh.service has
    KillMode=process, so the session survives every restart of ssh.
    """
    duthost = duthosts[rand_one_dut_hostname]
    guard = _open_admin_session(duthost, creds)
    guard.get_transport().set_keepalive(GUARD_KEEPALIVE)
    saved_row = redis_hgetall(duthost, CONFIG_DB, SSH_SERVER_POLICIES_KEY)
    saved_state = _dut_state(duthost)
    duthost.shell("cp -p {0} {0}{2} && cp -p {1} {1}{2}".format(SSHD_CONFIG, LIMITS_CONF, BACKUP_SUFFIX))
    duthost.copy(content=_restore_script(saved_row), dest=RESTORE_SCRIPT, mode="0700")
    _stop_dead_man_timer(duthost)
    duthost.shell("systemd-run --on-active={} --unit={} /bin/sh {}".format(
        DEAD_MAN_TIMEOUT, RESTORE_UNIT, RESTORE_SCRIPT))
    try:
        yield guard
    finally:
        restore_rc, restore_out = _run_restore(duthost, guard)
        _stop_dead_man_timer(duthost)

    problems = []
    if restore_rc != 0:
        problems.append("restore script exited with {}: {}".format(restore_rc, restore_out))
    row = redis_hgetall(duthost, CONFIG_DB, SSH_SERVER_POLICIES_KEY)
    if row != saved_row:
        problems.append("{} is {}, before the test it was {}".format(SSH_SERVER_POLICIES_KEY, row, saved_row))
    state = _dut_state(duthost)
    problems.extend("'{}' output differs from before the test".format(name)
                    for name in saved_state if state[name] != saved_state[name])
    if not _services_active(duthost):
        problems.append("hostcfgd or ssh is not active")
    if not (_admin_login_works(duthost, creds) and duthost.shell("true", module_ignore_errors=True)["rc"] == 0):
        try:
            logger.error("Guard session output:\n%s",
                         _guard_exec(guard, "sudo systemctl status ssh --no-pager; sudo sshd -T")[1])
        except Exception as e:
            logger.error("Guard session failed: %s", e)
        problems.append("a new admin login or duthost.shell failed after the restore")
    guard.close()
    if problems:
        logger.error("Keeping %s and the %s backups for a manual restore", RESTORE_SCRIPT, BACKUP_SUFFIX)
    else:
        duthost.shell("rm -f {0}{2} {1}{2} {3}".format(SSHD_CONFIG, LIMITS_CONF, BACKUP_SUFFIX, RESTORE_SCRIPT))
    pytest_assert(not problems, "SSH server configuration not restored: {}".format("; ".join(problems)))


def _ignore_log_errors(loganalyzer, duthost, *regexes):
    if loganalyzer and duthost.hostname in loganalyzer:
        loganalyzer[duthost.hostname].ignore_regex.extend(regexes)


def _syslog_has_after(duthost, marker, message):
    result = duthost.script('{} {} "{}"'.format(FIND_SYSLOG_MSG_SCRIPT, marker, message),
                            module_ignore_errors=True)
    return result["rc"] == 0 and bool(result["stdout"].strip())


def _hset_policies(duthost, **fields):
    return redis_hset(duthost, CONFIG_DB, SSH_SERVER_POLICIES_KEY, **fields)


def _config_ssh(duthost, command, value):
    return duthost.shell("sudo config ssh {} {}".format(command, value), module_ignore_errors=True)


def _write_and_wait(duthost, write, *args, **kwargs):
    """
    Log a marker, run one write of the table, and wait for the hostcfgd line
    after the marker (plan "Standard checks"). Returns the marker.
    """
    marker = "sshcfg-test-{}".format(uuid.uuid4().hex)
    duthost.shell("logger -t {} {}".format(LOG_TAG, marker))
    result = write(duthost, *args, **kwargs)
    pytest_assert(result["rc"] == 0, "Write failed: {}".format(result["stdout"] + result["stderr"]))
    pytest_assert(wait_until(HOSTCFGD_APPLY_TIMEOUT, HOSTCFGD_APPLY_INTERVAL, 0,
                             _syslog_has_after, duthost, marker, HOSTCFGD_DONE_MSG),
                  "hostcfgd did not log '{}' within {}s".format(HOSTCFGD_DONE_MSG, HOSTCFGD_APPLY_TIMEOUT))
    return marker


def _check_no_leftover(duthost, guard):
    """Plan standard check "No leftover", and the guard session still runs a command."""
    pytest_assert(not duthost.stat(path=SSHD_CONFIG_TMP)["stat"]["exists"], "{} exists".format(SSHD_CONFIG_TMP))
    pytest_assert(_services_active(duthost), "hostcfgd or ssh is not active")
    rc, output = _guard_exec(guard, "true", timeout=30)
    pytest_assert(rc == 0, "Guard session command failed: {}".format(output))


def _sshd_effective(duthost):
    """Return the 'sshd -T' output as {keyword: [values]}."""
    effective = {}
    for line in duthost.shell("sudo sshd -T")["stdout_lines"]:
        keyword, _, value = line.partition(" ")
        effective.setdefault(keyword, []).append(value)
    return effective


def _sshd_config_lines(duthost, keyword):
    """The lines that the sed of hostcfgd replaces: '^#?<keyword>'."""
    return duthost.shell("grep -E '^#?{}' {}".format(keyword, SSHD_CONFIG), module_ignore_errors=True)["stdout_lines"]


def _maxsyslogins_lines(duthost):
    return duthost.shell("grep '^[^#]*maxsyslogins' {}".format(LIMITS_CONF),
                         module_ignore_errors=True)["stdout_lines"]


def _sha256(duthost, path):
    return duthost.shell("sha256sum {}".format(path))["stdout"].split()[0]


def _ssh_active_enter(duthost):
    return int(duthost.shell("systemctl show ssh -p ActiveEnterTimestampMonotonic --value")["stdout"])


def _show_ssh(duthost):
    """Parse 'show ssh' (tabulate 'simple': header, dashes, one row) into {header: value}."""
    lines = duthost.shell("show ssh")["stdout_lines"]
    spans = [m.span() for m in re.finditer(r"-+", lines[1])]
    return {lines[0][start:end].strip(): lines[2][start:end].strip() for start, end in spans}


@pytest.mark.parametrize("value", [3, 6, 100])
def test_authentication_retries_render(duthosts, rand_one_dut_hostname, sshd_config_guard, value):
    """TC-2.1: authentication_retries is rendered as MaxAuthTries, and ssh is restarted."""
    duthost = duthosts[rand_one_dut_hostname]
    started = _ssh_active_enter(duthost)

    _write_and_wait(duthost, _hset_policies, authentication_retries=value)

    effective = _sshd_effective(duthost)
    pytest_assert(effective.get("maxauthtries") == [str(value)],
                  "sshd -T maxauthtries is {}, expected {}".format(effective.get("maxauthtries"), value))
    # The commented Debian line and the line set by build_debian.sh (plan N9)
    lines = _sshd_config_lines(duthost, "MaxAuthTries")
    pytest_assert(lines == ["MaxAuthTries {}".format(value)] * 2,
                  "MaxAuthTries lines in {}: {}".format(SSHD_CONFIG, lines))
    pytest_assert(_ssh_active_enter(duthost) > started, "ssh.service was not restarted")
    _check_no_leftover(duthost, sshd_config_guard)


@pytest.mark.parametrize("value", [1, 60, 600])
def test_login_timeout_render(duthosts, rand_one_dut_hostname, sshd_config_guard, value):
    """TC-2.2: login_timeout is rendered as LoginGraceTime in place of '#LoginGraceTime 2m'."""
    duthost = duthosts[rand_one_dut_hostname]

    _write_and_wait(duthost, _hset_policies, login_timeout=value)

    effective = _sshd_effective(duthost)
    pytest_assert(effective.get("logingracetime") == [str(value)],
                  "sshd -T logingracetime is {}, expected {}".format(effective.get("logingracetime"), value))
    lines = _sshd_config_lines(duthost, "LoginGraceTime")
    pytest_assert(lines == ["LoginGraceTime {}".format(value)],
                  "LoginGraceTime lines in {}: {}".format(SSHD_CONFIG, lines))
    _check_no_leftover(duthost, sshd_config_guard)


@pytest.mark.parametrize("minutes", [0, 1, 15, 35000])
def test_inactivity_timeout_cli(duthosts, rand_one_dut_hostname, sshd_config_guard, minutes):
    """TC-2.3: 'config ssh inactivity-timeout' sets ClientAliveInterval in seconds."""
    duthost = duthosts[rand_one_dut_hostname]

    _write_and_wait(duthost, _config_ssh, "inactivity-timeout", minutes)

    row = redis_hgetall(duthost, CONFIG_DB, SSH_SERVER_POLICIES_KEY)
    pytest_assert(row.get("inactivity_timeout") == str(minutes),
                  "inactivity_timeout in the row is {}, expected {}".format(row.get("inactivity_timeout"), minutes))
    effective = _sshd_effective(duthost)
    pytest_assert(effective.get("clientaliveinterval") == [str(minutes * 60)],
                  "sshd -T clientaliveinterval is {}, expected {}".format(
                      effective.get("clientaliveinterval"), minutes * 60))
    pytest_assert(effective.get("clientalivecountmax") == ["0"],
                  "sshd -T clientalivecountmax is {}, expected 0".format(effective.get("clientalivecountmax")))
    shown = _show_ssh(duthost).get("inactivity-timeout")
    pytest_assert(shown == str(minutes), "show ssh inactivity-timeout is {}, expected {}".format(shown, minutes))
    _check_no_leftover(duthost, sshd_config_guard)


def test_algorithm_lists_render(duthosts, rand_one_dut_hostname, sshd_config_guard):
    """TC-2.6: ciphers, kex_algorithms and macs are rendered in order and appended to sshd_config."""
    duthost = duthosts[rand_one_dut_hostname]
    # At run time tests/ssh/conftest.py appends pytest.param entries to these lists
    algorithms = {
        "ciphers": [c for c in PERMITTED_ENC_CIPHERS if isinstance(c, str)],
        "kexalgorithms": [k for k in PERMITTED_KEXS if isinstance(k, str)],
        "macs": [m for m in PERMITTED_MACS if isinstance(m, str)],
    }

    _write_and_wait(duthost, _hset_policies, **{
        "ciphers@": ",".join(algorithms["ciphers"]),
        "kex_algorithms@": ",".join(algorithms["kexalgorithms"]),
        "macs@": ",".join(algorithms["macs"]),
    })

    effective = _sshd_effective(duthost)
    for keyword, values in algorithms.items():
        pytest_assert(effective.get(keyword) == [",".join(values)],
                      "sshd -T {} is {}, expected {}".format(keyword, effective.get(keyword), values))
    # The image file has no such lines, so hostcfgd appends them (plan N10)
    expected_tail = sorted("{} {}".format(name, ",".join(algorithms[keyword])) for name, keyword in
                           [("Ciphers", "ciphers"), ("KexAlgorithms", "kexalgorithms"), ("MACs", "macs")])
    tail = duthost.shell("tail -n 3 {}".format(SSHD_CONFIG))["stdout_lines"]
    pytest_assert(sorted(tail) == expected_tail, "Last lines of {}: {}".format(SSHD_CONFIG, tail))
    _check_no_leftover(duthost, sshd_config_guard)


def test_max_sessions_render(duthosts, rand_one_dut_hostname, sshd_config_guard):
    """TC-2.7: 'config ssh max-sessions' renders maxsyslogins in limits.conf and does not change sshd_config."""
    duthost = duthosts[rand_one_dut_hostname]
    sessions = int(duthost.shell("loginctl list-sessions --no-legend | wc -l")["stdout"])
    if sessions > MAX_LOGIN_SESSIONS:
        pytest.skip("{} login sessions on the DUT, max_sessions {} needs {} or less (plan Safety rule 10)".format(
            sessions, MAX_SESSIONS_VALUE, MAX_LOGIN_SESSIONS))
    checksum = _sha256(duthost, SSHD_CONFIG)

    _write_and_wait(duthost, _config_ssh, "max-sessions", MAX_SESSIONS_VALUE)
    lines = _maxsyslogins_lines(duthost)
    pytest_assert(lines == ["* - maxsyslogins {}".format(MAX_SESSIONS_VALUE)],
                  "maxsyslogins lines in {}: {}".format(LIMITS_CONF, lines))
    pytest_assert(_sha256(duthost, SSHD_CONFIG) == checksum, "{} changed".format(SSHD_CONFIG))

    _write_and_wait(duthost, _config_ssh, "max-sessions", 0)
    lines = _maxsyslogins_lines(duthost)
    pytest_assert(lines == [], "maxsyslogins lines in {} after max-sessions 0: {}".format(LIMITS_CONF, lines))
    _check_no_leftover(duthost, sshd_config_guard)


@pytest.mark.parametrize("command,value,message", [
    ("max-sessions", "101", "Invalid value for '<max-sessions>': 101 is not in the range 0<=x<=100."),
    ("inactivity-timeout", "35001", "Invalid value for '<timeout>': 35001 is not in the range 0<=x<=35000."),
    ("max-sessions", "abc", "Invalid value for '<max-sessions>': 'abc' is not a valid integer range."),
], ids=["max-sessions-101", "inactivity-timeout-35001", "max-sessions-abc"])
def test_config_ssh_rejects_out_of_range(duthosts, rand_one_dut_hostname, sshd_config_guard,
                                         command, value, message):
    """TC-4.1: 'config ssh' rejects values out of the click.IntRange and does not change the row."""
    duthost = duthosts[rand_one_dut_hostname]
    row = redis_hgetall(duthost, CONFIG_DB, SSH_SERVER_POLICIES_KEY)

    result = _config_ssh(duthost, command, value)

    output = result["stdout"] + result["stderr"]
    pytest_assert(result["rc"] == 2, "config ssh {} {} exited with {}: {}".format(command, value, result["rc"], output))
    pytest_assert(message in output, "Expected '{}' in: {}".format(message, output))
    pytest_assert(redis_hgetall(duthost, CONFIG_DB, SSH_SERVER_POLICIES_KEY) == row,
                  "{} changed".format(SSH_SERVER_POLICIES_KEY))


@pytest.mark.parametrize("field,value", [("login_timeout", "601"), ("inactivity_timeout", "35001")])
def test_direct_out_of_range(duthosts, rand_one_dut_hostname, sshd_config_guard, loganalyzer, field, value):
    """TC-4.3: hostcfgd skips only the field out of range and applies the in-range field of the same write."""
    duthost = duthosts[rand_one_dut_hostname]
    # The restore writes the bad row again before it deletes it, so the line is logged twice
    _ignore_log_errors(loganalyzer, duthost, r".*hostcfgd.*Ssh .* out of range.*")
    bad_keyword = {"login_timeout": "logingracetime", "inactivity_timeout": "clientaliveinterval"}[field]
    if field == "login_timeout":
        good_field, good_value, good_keyword = "authentication_retries", "5", "maxauthtries"
    else:
        good_field, good_value, good_keyword = "login_timeout", "60", "logingracetime"
    before = _sshd_effective(duthost)

    marker = _write_and_wait(duthost, _hset_policies, **{field: value, good_field: good_value})

    pytest_assert(_syslog_has_after(duthost, marker, "Ssh {} {} out of range".format(field, value)),
                  "hostcfgd did not log 'Ssh {} {} out of range'".format(field, value))
    after = _sshd_effective(duthost)
    pytest_assert(after.get(bad_keyword) == before.get(bad_keyword),
                  "sshd -T {} changed from {} to {}".format(bad_keyword, before.get(bad_keyword),
                                                            after.get(bad_keyword)))
    pytest_assert(after.get(good_keyword) == [good_value],
                  "sshd -T {} is {}, expected {}".format(good_keyword, after.get(good_keyword), good_value))
    _check_no_leftover(duthost, sshd_config_guard)


def test_sshd_verify_failure(duthosts, rand_one_dut_hostname, creds, sshd_config_guard, loganalyzer):
    """TC-4.5: a value that fails 'sshd -T' leaves sshd_config and ssh.service unchanged."""
    duthost = duthosts[rand_one_dut_hostname]
    _ignore_log_errors(loganalyzer, duthost, r".*hostcfgd.*Failed to update sshd config.*")
    checksum = _sha256(duthost, SSHD_CONFIG)
    started = _ssh_active_enter(duthost)

    marker = _write_and_wait(duthost, _hset_policies, **{"ciphers@": "aes256-ctr,bogus-cipher"})

    # The first line of the sshd error names the bad cipher
    message = "Failed to update sshd config file - sshd -T returned 255 with error .*bogus-cipher"
    pytest_assert(_syslog_has_after(duthost, marker, message), "hostcfgd did not log '{}'".format(message))
    pytest_assert(_sha256(duthost, SSHD_CONFIG) == checksum, "{} changed".format(SSHD_CONFIG))
    pytest_assert(_ssh_active_enter(duthost) == started, "ssh.service was restarted")
    _check_no_leftover(duthost, sshd_config_guard)
    pytest_assert(_admin_login_works(duthost, creds), "A new admin login failed")
