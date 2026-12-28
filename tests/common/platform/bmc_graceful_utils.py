import ast
import logging
import os
import re
import shlex
import subprocess
import uuid

from contextlib import contextmanager
import pytest
from pytest_ansible.errors import AnsibleConnectionFailure
from tests.common.cert_utils import create_gnmi_cert_generator
from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.sonic_db import (
    CONFIG_DB,
    STATE_DB,
    redis_del,
    redis_hget,
    redis_hgetall,
    redis_hset,
)
from tests.common.platform.bmc_utils import (
    BMC_EVENT_LOG,
    get_host_uptime,
    get_switch_host_or_skip_test,
    get_system_leak_status,
    pause_pmon_daemon,
    recover_switch_host_after_power_off,
    set_system_leak_status,
    wait_host_off,
    wait_host_on,
)
from tests.common.utilities import wait_until

logger = logging.getLogger(__name__)


# bmcctld operation results
OP_RESULT_SUCCESS_GRACEFUL = 'SUCCESS_GRACEFUL'
OP_RESULT_SUCCESS_FORCED = 'SUCCESS_FORCED'
OP_RESULT_SUCCESS = 'SUCCESS'
OP_RESULT_PREEMPTED = 'PREEMPTED'
# What bmcctld writes into op_result when it admits an operation, and rewrites when the
# operation ends. Reading it back means the operation is still in flight, not that it finished
# without a result.
OP_RESULT_IN_FLIGHT = '-'

# op_reason
OP_REASON_NONE = '-'
OP_REASON_NOT_QUALIFIED = 'not_qualified'
OP_REASON_TIMEOUT_ZERO = 'timeout_zero'
OP_REASON_ALREADY_OFF = 'already_off'
OP_REASON_PREEMPTED = 'preempted'
OP_REASON_RPC_FAILURE = 'rpc_failure'
OP_REASON_CHECK_FAILED = 'check_failed'
OP_REASON_DEADLINE = 'deadline'
OP_REASON_UNCLASSIFIED = 'unclassified'

# device_power_state
POWER_STATE_GRACEFUL_SHUTTING_DOWN = 'GRACEFUL_SHUTTING_DOWN'
POWER_STATE_POWERED_OFF = 'POWERED_OFF'
POWER_STATE_POWERED_ON = 'POWERED_ON'

# RACK_MANAGER_COMMAND
RACK_MANAGER_COMMAND_TABLE = 'RACK_MANAGER_COMMAND'
CMD_GRACEFUL_SHUT = 'GRACEFUL_SHUT'
CMD_POWER_ON = 'POWER_ON'
CMD_POWER_OFF = 'POWER_OFF'
CMD_POWER_CYCLE = 'POWER_CYCLE'
CMD_STATUS_DONE = 'DONE'
CMD_STATUS_FAILED = 'FAILED'
CMD_TERMINAL_STATES = (CMD_STATUS_DONE, CMD_STATUS_FAILED)
CMD_RESULT_SUCCESS = 'SUCCESS'
# The result a command row is closed with when its operation did not complete, whatever
# stopped it. A preempted operation records PREEMPTED in HOST_STATE and the event log, not here.
CMD_RESULT_ERROR = 'ERROR'
# Why a power raise was refused, in the command row and in the event log alike: an active
# alert, such as a critical leak, blocks power-on.
CMD_RESULT_POWER_ON_BLOCKED = 'POWER_DOWN_POLICY_CONFIGURED_EVENT_ACTIVE'

HOST_STATE_KEY = 'HOST_STATE|switch-host'
SYSTEM_LEAK_STATUS_KEY = 'SYSTEM_LEAK_STATUS|system'
CHASSIS_MODULE_KEY = 'CHASSIS_MODULE|SWITCH-HOST'

# op_trigger values written by bmcctld
TRIGGER_CLI_SHUTDOWN = 'CHASSIS_MODULE:ADMIN_DOWN'
TRIGGER_CLI_STARTUP = 'CHASSIS_MODULE:ADMIN_UP'


def rack_manager_trigger(command):
    """Return the op_trigger bmcctld writes for one Rack-Manager command."""
    return f'RACK_MGR_CMD:{command}'


# --- BMC-link provisioning ---
# bmcctld reads its gNOI client credentials from the paths in this CONFIG_DB entry on the BMC.
# Each field is resolved on its own: a field that is set is taken as written, one that is not
# falls back to its default below. Nothing else is consulted, so a file missing at the resolved
# path leaves the BMC not qualified for the graceful leg.
GNMI_CLIENT_CERTS_KEY = 'GNMI_CLIENT|certs'
# CONFIG_DB field -> the file this suite generates, bmcctld's default path for the field, and
# the mode to install it with.
BMC_CERT_FIELDS = (
    ('client_crt', 'client.crt', '/etc/sonic/credentials/gnmi_client.cer', '0644'),
    ('client_key', 'client.key', '/etc/sonic/credentials/gnmi_client.key', '0600'),
    ('ca_crt', 'ca.crt', '/etc/sonic/credentials/gnmi_root.cer', '0644'),
)
# The host side is not configurable: the GNMI rows this suite writes name these paths itself.
HOST_CERT_DIR = '/etc/sonic/bmc-link'
HOST_CERT_LAYOUT = (
    ('server.cer', 'server.cer', '0644'),
    ('server.key', 'server.key', '0600'),
    ('ca.crt', 'ca.cer', '0644'),
)
# Must match bmcctld's GNOI_SERVER_NAME, otherwise the TLS host name check fails.
GNOI_SERVER_CN = 'switch-host.bmc-link.sonic'
BMC_CLIENT_CN = 'bmc.bmc-link.sonic'
TEST_CA_CN = 'test.ca.bmc-link.sonic'
GNOI_CLIENT_ROLE = 'gnoi_readwrite'
DEFAULT_GNMI_PORT = 8080
BMC_GNMI_PORT_PROBE = f"""\
import json

for path in ('/usr/share/sonic/platform/bmc.json', '/etc/sonic/bmc.json'):
    try:
        with open(path) as stream:
            config = json.load(stream)
    except (OSError, json.JSONDecodeError):
        continue
    if isinstance(config, dict) and config.get('switch_host_gnmi_port') is not None:
        print(config['switch_host_gnmi_port'])
        break
else:
    print({DEFAULT_GNMI_PORT})
"""

# The host CONFIG_DB rows the BMC-link provisioning writes. The host gNMI server serves other
# clients too, so each row is saved before it is changed and put back exactly on teardown.
HOST_GNMI_CERTS_KEY = 'GNMI|certs'
HOST_GNMI_KEY = 'GNMI|gnmi'
HOST_GNMI_CLIENT_CERT_KEY = f'GNMI_CLIENT_CERT|{BMC_CLIENT_CN}'
HOST_GNMI_KEYS = (HOST_GNMI_CERTS_KEY, HOST_GNMI_KEY, HOST_GNMI_CLIENT_CERT_KEY)

# --- pre-check stand-in ---
# 'reboot -p' on the switch-host skips pre_reboot_hook, but still runs the platform's
# platform_reboot_pre_check before it stops any service, and fails when that exits non-zero.
# The pre-check is therefore where a case holds or fails the host's pre-shutdown.
PRE_CHECK_NAME = 'platform_reboot_pre_check'
PRE_CHECK_MARKER = f'Lab-only stand-in for {PRE_CHECK_NAME}'
PRE_CHECK_DIR = '/host/bmc-graceful-test'
PRE_CHECK_COUNT_FILE = f'{PRE_CHECK_DIR}/pre_check.count'
PRE_CHECK_ORIGINAL = f'{PRE_CHECK_DIR}/{PRE_CHECK_NAME}.original'
# Flags live on tmpfs so a power cycle always clears them.
PRE_CHECK_HOLD_FLAG = '/run/bmc-graceful.hold'
PRE_CHECK_FAIL_FLAG = '/run/bmc-graceful.fail'
# scripts/reboot puts no time limit on the pre-check, so the stand-in ends a hold by itself.
# The limit has to outlast every graceful timeout a case holds against, so that the BMC
# deadline passes while the host is still held; the longest of those is CLI_DEFAULT_GRACEFUL_TIMEOUT.
PRE_CHECK_HOLD_MAX_SECS = 300

# Bound on closing one ControlMaster socket, so a wedged master cannot hang the run.
SSH_CONTROL_EXIT_TIMEOUT_SECS = 10

# The timeout most cases run with: short, so that a case that holds the pre-check waits it out
# quickly.
DEFAULT_GRACEFUL_TIMEOUT = 30

# The default of both the CLI and bmcctld, so the value a deployment runs with. The case about
# an unanswered wait runs it out in full.
CLI_DEFAULT_GRACEFUL_TIMEOUT = 120

# --- critical system leak ---
# thermalctld's SystemLeakStatus values, as they reach STATE_DB. bmcctld acts on CRITICAL only.
SYSTEM_LEAK_CRITICAL = 'CRITICAL'
SYSTEM_LEAK_CLEARED = 'None'
# bmcctld reads its leak actions from this single row, which the liquid-cool CLI writes.
LEAK_CONTROL_POLICY_KEY = 'LEAK_CONTROL_POLICY|policy'
LEAK_ACTION_FIELD_SYSTEM_CRITICAL = 'system_critical_leak_action'
LEAK_ACTION_POWER_OFF = 'power_off'

PRE_CHECK_SCRIPT = f"""#!/bin/bash
# {PRE_CHECK_MARKER}, installed by the BMC graceful shutdown test suite.
# The platform's own pre-check, if any, is kept at {PRE_CHECK_ORIGINAL} and restored on teardown.
# scripts/reboot runs the pre-check on every reboot without saying why, so every invocation is
# counted; while the suite runs, only the BMC's pre-shutdown request runs it.
date -Is >> {PRE_CHECK_COUNT_FILE}
sync
[ -e {PRE_CHECK_FAIL_FLAG} ] && exit 1
timeout {PRE_CHECK_HOLD_MAX_SECS} sh -c 'while test -e "$1"; do sleep 0.5; done' sh {PRE_CHECK_HOLD_FLAG}
[ -x {PRE_CHECK_ORIGINAL} ] && exec {PRE_CHECK_ORIGINAL} "$@"
exit 0
"""

OP_DONE_RE = re.compile(
    r'OP_DONE action=(?P<action>\S+) result=(?P<result>\S+) reason=(?P<reason>\S+) '
    r'request_id=(?P<request_id>\S+) trigger=(?P<trigger>\S+) detail=(?P<detail>.*)$'
)


def reset_ansible_ssh_control_masters(control_path_dir):
    """Drop this suite's persistent SSH masters so the next command reconnects."""
    try:
        sockets = os.listdir(control_path_dir)
    except OSError:
        return

    for name in sockets:
        path = os.path.join(control_path_dir, name)
        try:
            # A wedged master would otherwise block the run here for as long as it stays wedged.
            subprocess.run(['ssh', '-O', 'exit', '-o', f'ControlPath={path}', 'none'],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=SSH_CONTROL_EXIT_TIMEOUT_SECS, check=False)
        except (OSError, subprocess.TimeoutExpired):
            # Closing the master politely is an optimisation, not a requirement: unlinking the
            # socket below is what actually stops the next command from reusing it.
            pass
        try:
            os.unlink(path)
        except OSError:
            # Already gone -- a successful 'ssh -O exit' removes the socket itself. Nothing is
            # left to clean up, which is the outcome this loop wanted.
            pass
    logger.info(f"Reset {len(sockets)} Ansible SSH ControlMaster socket(s)")


def parse_op_done(line):
    """Parse one bmcctld OP_DONE event-log line into a dict; return None if it is not one."""
    match = OP_DONE_RE.search(line)
    return match.groupdict() if match else None


class BmcGracefulEnv(object):
    """Own the reversible BMC-link fixture and the per-case switch-host recovery."""

    def __init__(self, bmc, host, local_pki_dir, ssh_control_dir):
        self.bmc = bmc
        self.host = host
        self.local_pki_dir = str(local_pki_dir)
        self.ssh_control_dir = ssh_control_dir
        self.host_addr = None
        self.bmc_addr = None
        self.gnmi_port = DEFAULT_GNMI_PORT
        # CONFIG_DB field -> absolute path bmcctld reads it from, filled in by _discover().
        self.bmc_cert_paths = {}
        self.pre_check_path = None
        self.graceful_timeout = DEFAULT_GRACEFUL_TIMEOUT
        self._original_timeout = None
        self._original_pre_check_present = False
        self._command_keys = set()
        # Certificate rollback is tracked per file rather than per directory: the material sits
        # among the device's own credentials, so this suite puts back exactly what it displaced
        # and removes exactly what it created.
        self._modified_certs = []          # (target, absolute path, backup path or None)
        self._created_cert_dirs = []        # (target, directory) this run had to create
        # The host GNMI rows as they were before this suite changed them; None until saved.
        self._saved_host_gnmi_rows = None
        # Each flag gates exactly one rollback step, so a setup that fails half way removes what
        # it created and nothing else. A platform file this suite replaces is only put back
        # when it was really backed up, and only removed when this suite really installed one.
        self._installed = False
        self._pre_check_restore_needed = False
        self._timeout_recorded = False

    @classmethod
    def create(cls, bmc, local_pki_dir, ssh_control_dir):
        pytest_assert(bmc.is_bmc(), "selected DUT must be the BMC of a paired setup")
        host = get_switch_host_or_skip_test(bmc)
        return cls(bmc, host, local_pki_dir, ssh_control_dir)

    # ----------------------------------------------------------------- shell helpers

    @staticmethod
    def _shell(target, command, description):
        result = target.shell(command, module_ignore_errors=True)
        pytest_assert(
            result.get('rc') == 0,
            f"{description} failed on {target.hostname}: rc={result.get('rc')} "
            f"stderr={result.get('stderr', '')!r}")
        return result

    @staticmethod
    def _stdout(target, command):
        return (target.shell(command, module_ignore_errors=True).get('stdout', '') or '').strip()

    def _install_file(self, target, local_path, remote_path, mode):
        staged = f'/tmp/bmc-graceful-{os.path.basename(remote_path)}'
        target.copy(src=local_path, dest=staged, mode='0644')
        self._shell(target, f"sudo install -o root -g root -m {mode} {shlex.quote(staged)} "
                            f"{shlex.quote(remote_path)}",
                    f"install {remote_path}")
        target.file(path=staged, state='absent')

    def _read_row(self, target, db, key):
        """Return one Redis hash as a dict, {} when the key does not exist.

        Unlike redis_hgetall() a failed read is an error here rather than an empty row: what
        this returns is what teardown puts back, and a read that failed quietly would be
        restored as 'no row' and delete the device's own configuration.
        """
        out = self._shell(target, f"sonic-db-cli {db} HGETALL {shlex.quote(key)}",
                          f"read {db} {key}").get('stdout', '').strip()
        if not out:
            return {}
        pytest_assert(out.startswith('{') and out.endswith('}'),
                      f"unexpected sonic-db-cli HGETALL output for {db} {key} on {target.hostname}: {out!r}")
        return {str(name): str(value) for name, value in ast.literal_eval(out).items()}

    def _restore_row(self, target, db, key, fields):
        """Put one Redis hash back exactly as _read_row() returned it; {} means no row at all."""
        self._shell(target, f"sonic-db-cli {db} DEL {shlex.quote(key)}", f"clear {db} {key}")
        if fields:
            pairs = ' '.join(f'{shlex.quote(name)} {shlex.quote(value)}' for name, value in fields.items())
            self._shell(target, f"sonic-db-cli {db} -- HSET {shlex.quote(key)} {pairs}",
                        f"restore {db} {key}")

    def _remote_file_exists(self, target, path):
        """Check for a path, including an existing symlink with a missing target."""
        quoted = shlex.quote(path)
        command = f"if test -e {quoted} || test -L {quoted}; then echo present; else echo absent; fi"
        out = self._shell(target, f"sudo sh -c {shlex.quote(command)}",
                          f"check for {path}").get('stdout', '').strip()
        pytest_assert(out in ('present', 'absent'), f"could not tell whether {path} exists: {out!r}")
        return out == 'present'

    # ----------------------------------------------------------------- discovery

    def _discover(self):
        """Read the BMC-link addresses, the gNMI port and the host platform directory."""
        self.host_addr = self._stdout(
            self.host,
            "python3 -c 'from sonic_py_common import device_info; "
            "print(device_info.get_switch_host_address())'")
        self.bmc_addr = self._stdout(
            self.host,
            "python3 -c 'from sonic_py_common import device_info; "
            "print(device_info.get_bmc_address())'")
        pytest_assert(self.host_addr and self.bmc_addr,
                      "could not read the BMC-link addresses from the switch-host")

        result = self._shell(self.bmc, f"python3 -c {shlex.quote(BMC_GNMI_PORT_PROBE)}",
                             "discover the switch-host gNMI port")
        self.gnmi_port = int(result['stdout'].strip())

        self.bmc_cert_paths = self._discover_bmc_cert_paths()

        platform = self._stdout(self.host, "sonic-cfggen -H -v DEVICE_METADATA.localhost.platform")
        pytest_assert(platform, "could not read the switch-host platform identifier")
        # scripts/reboot resolves the pre-check as <device dir>/<platform>/platform_reboot_pre_check.
        self.pre_check_path = f'/usr/share/sonic/device/{platform}/{PRE_CHECK_NAME}'

        logger.info(f"BMC-link: bmc={self.bmc_addr} host={self.host_addr} gnmi_port={self.gnmi_port} "
                    f"pre_check={self.pre_check_path} certs={self.bmc_cert_paths}")

    def _discover_bmc_cert_paths(self):
        """Return {CONFIG_DB field: absolute path} for the credentials bmcctld reads.

        The suite has to write the material where bmcctld will look for it. Installing it at
        the default paths while the BMC is configured to read elsewhere would leave bmcctld
        unqualified, and every case would degrade to a forced shutdown without naming the
        mismatch as the cause.
        """
        configured = self._read_row(self.bmc, CONFIG_DB, GNMI_CLIENT_CERTS_KEY)
        # Resolved the way bmcctld resolves it: each field falls back on its own, and a field
        # that is set is taken as written.
        paths = {field: configured.get(field, default) for field, _name, default, _mode in BMC_CERT_FIELDS}
        # A value bmcctld would refuse is reported here rather than quietly replaced by the
        # default, which would put the material somewhere bmcctld is not going to read and turn
        # a misconfigured BMC into a suite-wide degradation with no stated cause.
        invalid = {field: path for field, path in paths.items() if not os.path.isabs(path)}
        pytest_assert(not invalid,
                      f"{GNMI_CLIENT_CERTS_KEY} carries a path bmcctld will refuse: {invalid}. It requires an "
                      f"absolute path in every field and leaves itself unqualified otherwise.")
        if configured:
            logger.info(f"{GNMI_CLIENT_CERTS_KEY} points bmcctld at its own material: {configured}")
        return paths

    def _check_host_graceful_shutdown_support(self):
        """Check switch-host graceful shutdown support based on the output of 'reboot -h'.

        Unsupported:
            -p : Pre-shutdown steps on DPU, invalid on NPU

        Supported:
            -p : Pre-shutdown steps on a DPU or switch host; invalid on other devices
        """
        help_text = self._shell(self.host, "/usr/local/bin/reboot -h", "read reboot help")['stdout']
        p_lines = [line.strip() for line in help_text.splitlines() if re.match(r'\s*-p\s*:', line)]
        pytest_assert(len(p_lines) == 1, f"Expected one -p entry in reboot help, got {p_lines!r}")

        p_help = ' '.join(p_lines[0].lower().split())
        if 'on dpu, invalid on npu' in p_help:
            pytest.skip(f"{self.host.hostname} supports 'reboot -p' only on DPUs")
        pytest_assert('on a dpu or switch host' in p_help, f"Unrecognized 'reboot -p' help: {p_lines[0]!r}")

    def _preflight(self):
        status, _ = self.bmc.get_pmon_daemon_status('bmcctld')
        pytest_assert(status == 'RUNNING', f"bmcctld must be running, got {status!r}")
        pytest_assert(
            self.bmc.shell(
                "docker exec pmon python3 -c 'import grpc; from sonic_grpc.gnoi.client import GnoiClient'",
                module_ignore_errors=True).get('rc') == 0,
            "the BMC pmon container has no gNOI client library; the graceful leg can never run")
        pytest_assert(
            self._stdout(self.bmc,
                         "docker exec pmon python3 -c 'from sonic_py_common import device_info; "
                         "print(device_info.is_switch_bmc())'") == 'True',
            "bmcctld does not recognise this device as a switch BMC")
        pytest_assert(
            self._stdout(self.host,
                         "python3 -c 'from sonic_py_common import device_info; "
                         "print(device_info.is_switch_host())'") == 'True',
            "the paired host does not recognise itself as a switch-host; 'reboot -p' would be rejected")
        self._check_host_graceful_shutdown_support()

    # ----------------------------------------------------------------- setup / teardown

    def setup(self):
        self._preflight()
        self._discover()
        self._check_for_stale_files()
        # Keep the directory across reboots and incomplete teardown to identify an interrupted run.
        self._shell(self.host, f"sudo mkdir -m 0755 -- {PRE_CHECK_DIR}", "create the fixture state directory")
        # From here on anything may fail part way, so teardown has to run.
        self._installed = True
        self._saved_host_gnmi_rows = {key: self._read_row(self.host, CONFIG_DB, key) for key in HOST_GNMI_KEYS}
        logger.info(f"Host gNMI rows before the BMC-link provisioning: {self._saved_host_gnmi_rows}")
        self._install_certificates()
        self._install_pre_check()
        self._original_timeout = redis_hget(
            self.bmc, CONFIG_DB, CHASSIS_MODULE_KEY, 'graceful_shutdown_timeout')
        self._timeout_recorded = True
        self.set_timeout(self.graceful_timeout)
        self.ensure_host_provisioned()
        self._verify_provisioning_effective()

    def _verify_provisioning_effective(self):
        """Fail here, rather than in every case, when the BMC-link provisioning did not take.

        Every graceful case rests on two things this fixture installs: bmcctld finding itself
        qualified, and the BMC reaching the switch-host's gNOI server. When either is untrue
        bmcctld does not report an error -- it silently skips the graceful leg and forces the
        power off. The cases would then all fail on the recorded result and read as a product
        regression rather than as a lab that was never provisioned.

        Only what the install steps cannot already prove is checked here: set_timeout(),
        _install_pre_check() and ensure_host_provisioned() each assert their own effect.
        """
        missing = self.missing_certificates(self.bmc, sorted(self.bmc_cert_paths.values()))
        pytest_assert(not missing,
                      f"BMC-link material is missing or empty on {self.bmc.hostname}: {missing}. bmcctld "
                      f"reads exactly these paths to decide it is qualified for the graceful leg.")

        pytest_assert(self.bmc_can_reach_host_gnmi(),
                      f"BMC cannot open {self.host_addr}:{self.gnmi_port}, the switch-host gNOI endpoint. "
                      f"ensure_host_provisioned() only proves the host is listening; this is the other end "
                      f"of that link.")

        pytest_assert(self.pre_check_count() == 0,
                      "the pre-check stand-in has a non-zero count before any case ran; a count left "
                      "behind by an earlier run would break the cases that prove no shutdown request "
                      "reached the host")

        pytest_assert(self.host_is_online(),
                      f"BMC reports the switch-host as {self.host_state().get('device_status')!r}, "
                      f"expected ONLINE")
        pytest_assert(self.host.critical_services_fully_started(),
                      "switch-host critical services are not fully started")

    def teardown(self):
        if not self._installed:
            return
        errors = []
        for step, action in (
                ('rack-manager commands', self._clear_commands),
                ('pre-check stand-in', self._remove_pre_check),
                ('certificates', self._remove_certificates),
                ('host gNMI rows', self._restore_host_gnmi_rows),
                ('graceful timeout', self._restore_timeout)):
            try:
                action()
            except (Exception, pytest.fail.Exception) as exc:
                errors.append(f'{step}: {exc}')
                logger.warning(f"Cleanup of {step} failed: {exc}")
        pytest_assert(not errors, f"BMC graceful fixture cleanup failed: {'; '.join(errors)}")
        self._shell(self.host, f"sudo rm -rf -- {PRE_CHECK_DIR}", "remove the fixture state directory")
        self._installed = False

    def _check_for_stale_files(self):
        """Refuse to overwrite files or backups left by an incomplete fixture run."""
        pytest_assert(not self._remote_file_exists(self.host, PRE_CHECK_DIR),
                      f"previous BMC graceful fixture left {PRE_CHECK_DIR} on {self.host.hostname}")
        if self._remote_file_exists(self.host, self.pre_check_path):
            result = self.host.shell(
                f"sudo grep -Fq -- {shlex.quote(PRE_CHECK_MARKER)} {shlex.quote(self.pre_check_path)}",
                module_ignore_errors=True)
            pytest_assert(result.get('rc') in (0, 1),
                          f"could not inspect {self.pre_check_path} on {self.host.hostname}: {result.get('stderr')}")
            pytest_assert(result['rc'] == 1,
                          f"previous BMC graceful fixture left its stand-in at {self.pre_check_path} "
                          f"on {self.host.hostname}")
        for target, local_name, remote_path, _ in self._cert_layout():
            prefix = shlex.quote(f'{remote_path}.pretest.')
            command = (f'for backup in {prefix}*; do '
                       'if test -e "$backup" || test -L "$backup"; then printf "%s\\n" "$backup"; fi; done')
            backups = self._shell(target, f"sudo sh -c {shlex.quote(command)}",
                                  f"check for backups of {remote_path}").get('stdout', '').strip()
            pytest_assert(not backups, f"previous BMC graceful fixture left backups on {target.hostname}: {backups}")
            if local_name.endswith(('.cer', '.crt')) and self._remote_file_exists(target, remote_path):
                # Check public certificates only. The test CA identifies credentials from older runs.
                command = f"sudo openssl x509 -noout -issuer -nameopt RFC2253 -in {shlex.quote(remote_path)}"
                issuer = self._stdout(target, command).partition('=')[2]
                pytest_assert(not re.search(rf'(?:^|,)CN={re.escape(TEST_CA_CN)}(?:,|$)', issuer),
                              f"previous BMC graceful fixture left a test certificate at {remote_path} "
                              f"on {target.hostname}")

    # ----------------------------------------------------------------- certificates

    def _generate_pki(self):
        generator = create_gnmi_cert_generator(
            server_ip=self.host_addr,
            backdate_days=7,
            dns_names=[GNOI_SERVER_CN],
            ca_cn=TEST_CA_CN,
            server_cn=GNOI_SERVER_CN,
            client_cn=BMC_CLIENT_CN,
            ca_cert_name='ca.crt', ca_key_name='ca.key',
            server_cert_name='server.cer', server_key_name='server.key',
            client_cert_name='client.crt', client_key_name='client.key',
        )
        generator.write_all(self.local_pki_dir)

    def _cert_layout(self):
        """Return (target, generated file, absolute remote path, mode) for every file to install."""
        layout = [(self.host, local_name, f'{HOST_CERT_DIR}/{remote_name}', mode)
                  for local_name, remote_name, mode in HOST_CERT_LAYOUT]
        layout += [(self.bmc, name, self.bmc_cert_paths[field], mode)
                   for field, name, _default, mode in BMC_CERT_FIELDS]
        return layout

    def _set_aside_existing(self, target, remote_path):
        """Move a file this suite is about to write out of the way, to be put back on teardown.

        A deployed device carries its own credentials at these paths and this suite must not be
        the reason they are lost.
        """
        saved = None
        if self._remote_file_exists(target, remote_path):
            saved = f'{remote_path}.pretest.{uuid.uuid4().hex[:8]}'
        self._modified_certs.append((target, remote_path, saved))
        if saved:
            self._shell(target, f"sudo mv -T -- {shlex.quote(remote_path)} {shlex.quote(saved)}",
                        f"set aside the existing {remote_path}")

    def _ensure_parent_dir(self, target, remote_path):
        """Create the directory a file is to be installed in, remembering only what was created."""
        parent = os.path.dirname(remote_path)
        if target.shell(f"sudo test -d {shlex.quote(parent)}", module_ignore_errors=True).get('rc') == 0:
            return
        self._shell(target, f"sudo install -d -m 0755 {shlex.quote(parent)}", f"create {parent}")
        self._created_cert_dirs.append((target, parent))

    def _install_certificates(self):
        self._generate_pki()
        for target, local_name, remote_path, mode in self._cert_layout():
            self._ensure_parent_dir(target, remote_path)
            self._set_aside_existing(target, remote_path)
            self._install_file(target, os.path.join(self.local_pki_dir, local_name),
                               remote_path, mode)

    def _remove_certificates(self):
        errors = []
        for target, remote_path, saved in reversed(self._modified_certs):
            try:
                if not saved:
                    self._shell(target, f"sudo rm -f -- {shlex.quote(remote_path)}", f"remove {remote_path}")
                elif self._remote_file_exists(target, saved):
                    self._shell(target, f"sudo mv -fT -- {shlex.quote(saved)} {shlex.quote(remote_path)}",
                                f"restore {remote_path} from {saved}")
                else:
                    pytest_assert(self._remote_file_exists(target, remote_path),
                                  f"both {remote_path} and its backup {saved} are missing on {target.hostname}")
            except (Exception, pytest.fail.Exception) as exc:
                errors.append(str(exc))
        self._modified_certs = []
        # rmdir, not rm -rf: a directory that this run created but that now holds restored or
        # unrelated material is left where it is.
        for target, parent in reversed(self._created_cert_dirs):
            target.shell(f"sudo rmdir {shlex.quote(parent)}", module_ignore_errors=True)
        self._created_cert_dirs = []
        pytest_assert(not errors, f"certificate rollback failed: {'; '.join(errors)}")

    def missing_certificates(self, target, paths):
        """Return the paths that are absent or empty on the given device."""
        return [path for path in paths
                if target.shell(f"sudo test -s {shlex.quote(path)}",
                                module_ignore_errors=True).get('rc') != 0]

    @contextmanager
    def missing_client_cert(self):
        """Point client_crt in the BMC's GNMI_CLIENT|certs at a file that does not exist.

        bmcctld resolves its credential paths again for every operation, so this takes the BMC
        out of qualification without touching a file or restarting the daemon. The row is put
        back exactly as it was, or removed again if there was none.
        """
        original = self._read_row(self.bmc, CONFIG_DB, GNMI_CLIENT_CERTS_KEY)
        missing = f"{self.bmc_cert_paths['client_crt']}.missing-{uuid.uuid4().hex[:8]}"
        self._shell(self.bmc, f"sonic-db-cli CONFIG_DB HSET {shlex.quote(GNMI_CLIENT_CERTS_KEY)} "
                              f"client_crt {shlex.quote(missing)}",
                    "point the BMC client certificate at a missing file")
        try:
            yield
        finally:
            self._restore_row(self.bmc, CONFIG_DB, GNMI_CLIENT_CERTS_KEY, original)

    # ----------------------------------------------------------------- host gNMI rows

    def _host_gnmi_ready(self):
        certs = redis_hgetall(self.host, CONFIG_DB, HOST_GNMI_CERTS_KEY)
        if certs.get('server_crt') != f'{HOST_CERT_DIR}/server.cer':
            return False
        listening = self._stdout(
            self.host, f"ss -lnt | awk '$4 ~ /:{self.gnmi_port}$/ {{print $4}}'")
        # An unprovisioned gNMI binds 127.0.0.1 only, which the BMC cannot reach.
        return any(not addr.startswith('127.0.0.1') for addr in listening.split())

    def ensure_host_provisioned(self):
        """(Re)apply the host gNMI rows and restart gnmi when needed. Idempotent.

        The rows are written to the runtime CONFIG_DB only -- never persisted -- so every
        switch-host power cycle drops them and the BMC falls back to 'not_qualified'. Any case
        that powers the host off has to call this again before the next graceful attempt.
        """
        if self._host_gnmi_ready():
            return
        logger.info(f"Re-applying the BMC-link gNMI configuration on {self.host.hostname}")
        redis_hset(self.host, CONFIG_DB, HOST_GNMI_CERTS_KEY,
                   server_crt=f'{HOST_CERT_DIR}/server.cer',
                   server_key=f'{HOST_CERT_DIR}/server.key',
                   ca_crt=f'{HOST_CERT_DIR}/ca.cer')
        redis_hset(self.host, CONFIG_DB, HOST_GNMI_KEY,
                   port=self.gnmi_port, client_auth='true', user_auth='cert')
        # 'role@' is not a valid keyword argument, so this one row goes through the shell.
        self._shell(self.host, f"sonic-db-cli CONFIG_DB -- HSET {shlex.quote(HOST_GNMI_CLIENT_CERT_KEY)} "
                               f"'role@' {GNOI_CLIENT_ROLE}",
                    "set the BMC client certificate role")
        self._restart_gnmi()
        pytest_assert(wait_until(120, 5, 5, self._host_gnmi_ready),
                      f"host gNMI did not come back listening off loopback on port {self.gnmi_port}")

    def _restart_gnmi(self):
        """Restart the host gNMI container, clearing a previous failure first.

        The suite restarts gnmi twice per case. Enough of those in one window trips systemd's
        start rate limit, which leaves the unit in 'failed (start-limit-hit)' -- and from then on
        every restart is a no-op, so the host is left degraded long after the run.
        """
        self.host.shell("sudo systemctl reset-failed gnmi.service", module_ignore_errors=True)
        self._shell(self.host, "sudo systemctl restart gnmi.service", "restart host gNMI")

    def _gnmi_service_active(self):
        return self.host.shell("systemctl is-active --quiet gnmi.service",
                               module_ignore_errors=True).get('rc') == 0

    def _restore_host_gnmi_rows(self):
        """Put the host GNMI rows back as they were saved, and leave gnmi serving them.

        Restored rather than deleted: the host gNMI server is shared with other clients, and a
        configuration the host had before the run must still be there after it.
        """
        if self._saved_host_gnmi_rows is None:
            return
        for key, fields in self._saved_host_gnmi_rows.items():
            self._restore_row(self.host, CONFIG_DB, key, fields)
        self._saved_host_gnmi_rows = None
        self._restart_gnmi()
        # Leaving gnmi down is how this fixture would silently degrade the host for whoever
        # runs next, so the rollback verifies it rather than assuming the restart took.
        pytest_assert(wait_until(120, 5, 5, self._gnmi_service_active),
                      "host gNMI did not come back up after its rows were restored")

    def stop_host_gnmi(self):
        """Stop the host gNMI service, without waiting for the job to settle.

        Called while the host is held inside its pre-check, where a blocking systemctl can
        queue behind the teardown; --no-block returns as soon as the job is accepted.

        The unit is not awaited on purpose. Stopping the container can take seconds to report
        inactive, while the gNOI channel dies with its endpoint well before that, and every
        second spent waiting is a second off the graceful deadline the case has to beat. A stop
        that never lands shows up as a 'deadline' result instead of 'rpc_failure'.
        """
        self._shell(self.host, "sudo systemctl --no-block stop gnmi.service",
                    "stop host gNMI mid-operation")

    def bmc_can_reach_host_gnmi(self):
        return self.bmc.shell(
            f"timeout 5 bash -c '</dev/tcp/{self.host_addr}/{self.gnmi_port}'",
            module_ignore_errors=True).get('rc') == 0

    # ----------------------------------------------------------------- pre-check stand-in

    def _install_pre_check(self):
        # Record whether the platform ships its own pre-check before anything else can fail, so
        # the rollback never has to guess whether to put a file back or remove one.
        self._original_pre_check_present = self._remote_file_exists(self.host, self.pre_check_path)
        if self._original_pre_check_present:
            self._shell(self.host, f"sudo cp -a {self.pre_check_path} {PRE_CHECK_ORIGINAL}",
                        "back up the platform pre-check")
        self._pre_check_restore_needed = True

        staged = '/tmp/bmc-graceful-pre-check'
        self.host.copy(content=PRE_CHECK_SCRIPT, dest=staged, mode='0644')
        self._shell(self.host, f"sudo install -o root -g root -m 0755 {staged} {self.pre_check_path}",
                    "install the pre-check stand-in")
        self.host.file(path=staged, state='absent')
        self.clear_pre_check_flags()
        self.reset_pre_check_count()

    def _remove_pre_check(self):
        if not self._pre_check_restore_needed:
            return
        if self._original_pre_check_present:
            self._shell(self.host, f"sudo cp -a {PRE_CHECK_ORIGINAL} {self.pre_check_path}",
                        "restore the platform pre-check")
        else:
            self._shell(self.host, f"sudo rm -f {self.pre_check_path}", "remove the pre-check stand-in")
        self.clear_pre_check_flags()

    def pre_check_count(self):
        """Return how many times the stand-in has run since the last reset.

        A read that fails is an error, not a zero: several cases prove that no request reached
        the host by this count being zero.
        """
        out = self._shell(
            self.host,
            f"sudo sh -c 'test -e {PRE_CHECK_COUNT_FILE} && wc -l < {PRE_CHECK_COUNT_FILE} || echo 0'",
            "read the pre-check invocation count").get('stdout', '').strip()
        pytest_assert(out.isdigit(), f"the pre-check invocation count is unreadable: {out!r}")
        return int(out)

    def reset_pre_check_count(self):
        self._shell(self.host, f"sudo sh -c ': > {PRE_CHECK_COUNT_FILE}'",
                    "reset the pre-check invocation count")

    def _clear_flags(self, *flags):
        """Remove pre-check flags, tolerating a switch-host that has already lost power.

        Every case that holds or fails the pre-check ends with the host powered off, so the
        removal in those context managers runs against an unreachable host. The flags live on
        tmpfs and are gone with the power anyway, and recover() clears them again once the host
        is back.
        """
        names = ' '.join(flags)
        try:
            self.host.shell(f"sudo rm -f {names}", module_ignore_errors=True)
        except AnsibleConnectionFailure:
            logger.info(f"switch-host unreachable while clearing {names}; the tmpfs flags went with "
                        f"the power")

    def clear_pre_check_flags(self):
        self._clear_flags(PRE_CHECK_HOLD_FLAG, PRE_CHECK_FAIL_FLAG)

    def pre_check_entered(self):
        """Return whether the switch-host has entered its pre-check.

        Addressed to a host that is already on its way down, so an unreachable host is reported
        as 'not yet' rather than raised: the caller is polling for a transition.
        """
        try:
            return self.pre_check_count() >= 1
        except AnsibleConnectionFailure:
            return False

    def wait_pre_check_entered(self, timeout=60):
        """Wait until the switch-host has entered its pre-check."""
        return wait_until(timeout, 2, 0, self.pre_check_entered)

    @contextmanager
    def hold_pre_check(self):
        """Hold the switch-host inside its pre-check for the duration of the block."""
        self._shell(self.host, f"sudo touch {PRE_CHECK_HOLD_FLAG}", "hold the pre-check")
        try:
            yield
        finally:
            self._clear_flags(PRE_CHECK_HOLD_FLAG)

    @contextmanager
    def fail_pre_check(self):
        """Make the pre-check exit non-zero, which fails the whole pre-shutdown."""
        self._shell(self.host, f"sudo touch {PRE_CHECK_FAIL_FLAG}", "fail the pre-check")
        try:
            yield
        finally:
            self._clear_flags(PRE_CHECK_FAIL_FLAG)

    # ----------------------------------------------------------------- graceful timeout

    def configured_timeout(self):
        """Return graceful_shutdown_timeout as CONFIG_DB holds it, unparsed."""
        return redis_hget(self.bmc, CONFIG_DB, CHASSIS_MODULE_KEY, 'graceful_shutdown_timeout')

    def set_timeout_cli(self, value):
        """Run the shutdown-timeout CLI with a raw value and return the ansible result.

        set_timeout() is for the cases that need the timeout to take; this one is for the case
        that tests the CLI's own validation, so it asserts nothing and passes the value through
        as written rather than as an int.

        '--' ends option parsing, so a negative value is offered to the argument's own range
        check instead of being read as a short option and refused by the parser before the
        check this suite is testing ever runs.
        """
        return self.bmc.shell(
            f"sudo config chassis modules shutdown-timeout SWITCH-HOST -- {value}",
            module_ignore_errors=True)

    def set_timeout(self, seconds):
        expected = str(int(seconds))
        result = self.set_timeout_cli(expected)
        pytest_assert(result.get('rc') == 0,
                      f"setting the graceful shutdown timeout to {expected} failed on {self.bmc.hostname}: "
                      f"rc={result.get('rc')} stderr={result.get('stderr', '')!r}")
        actual = self.configured_timeout()
        pytest_assert(actual == expected, f"graceful timeout readback is {actual!r}, expected {expected!r}")

    @contextmanager
    def timeout(self, seconds):
        previous = redis_hget(self.bmc, CONFIG_DB, CHASSIS_MODULE_KEY, 'graceful_shutdown_timeout')
        self.set_timeout(seconds)
        try:
            yield
        finally:
            self.set_timeout(previous if previous.isdigit() else self.graceful_timeout)

    def _restore_timeout(self):
        if not self._timeout_recorded:
            return
        if self._original_timeout:
            self.set_timeout(self._original_timeout)
        else:
            # The field was absent before the test; bmcctld then uses its own default.
            self._shell(self.bmc, f"sonic-db-cli CONFIG_DB HDEL '{CHASSIS_MODULE_KEY}' graceful_shutdown_timeout",
                        "remove the test graceful timeout")

    # ----------------------------------------------------------------- triggers

    def shutdown_cli(self):
        return self.bmc.shell("sudo config chassis modules shutdown SWITCH-HOST",
                              module_ignore_errors=True)

    def startup_cli(self):
        return self.bmc.shell("sudo config chassis modules startup SWITCH-HOST",
                              module_ignore_errors=True)

    def submit(self, command):
        """Submit one Rack-Manager command and return its RACK_MANAGER_COMMAND key."""
        key = f'CMD_GRACEFUL_TEST_{uuid.uuid4().hex[:12]}'
        redis_hset(self.bmc, STATE_DB, f'{RACK_MANAGER_COMMAND_TABLE}|{key}',
                   command=command, status='PENDING')
        self._command_keys.add(key)
        logger.info(f"Submitted Rack-Manager command {key}={command}")
        return key

    def command_row(self, key):
        return redis_hgetall(self.bmc, STATE_DB, f'{RACK_MANAGER_COMMAND_TABLE}|{key}')

    def wait_command(self, key, timeout=300):
        pytest_assert(
            wait_until(timeout, 5, 0,
                       lambda: self.command_row(key).get('status') in CMD_TERMINAL_STATES),
            f"Rack-Manager command {key} did not reach a terminal state")
        row = self.command_row(key)
        logger.info(f"Terminal Rack-Manager command {key}: {row}")
        return row

    def _clear_commands(self):
        if self._command_keys:
            redis_del(self.bmc, STATE_DB,
                      *[f'{RACK_MANAGER_COMMAND_TABLE}|{key}' for key in self._command_keys])
            self._command_keys.clear()

    def power_off_host(self):
        """Remove switch-host power outright, outside any graceful flow.

        bmcctld decides 'already off' from the live oper status, so the host has to really be
        down before the graceful shutdown under test is triggered.
        """
        key = self.submit(CMD_POWER_OFF)
        row = self.wait_command(key)
        pytest_assert(row.get('status') == CMD_STATUS_DONE and row.get('result') == CMD_RESULT_SUCCESS,
                      f"Rack-Manager POWER_OFF did not complete: {row}")
        pytest_assert(self.wait_host_powered_off(),
                      "switch-host is still reachable after a plain POWER_OFF")

    # ----------------------------------------------------------------- critical system leak

    @contextmanager
    def leak_window(self):
        """Set up a controlled critical-leak state for the block and undo all of it afterwards.

        A genuine leak is never cleared or overridden, so a case does not start while one is
        active. The critical leak action is configured as a power off for the block and the
        policy row put back as it was. thermalctld owns SYSTEM_LEAK_STATUS and would overwrite
        an injected value within a poll, so it is stopped for the block. A leak left standing
        would refuse every later power raise, including the one that recovers the switch-host,
        so clearing it is the one step that must happen whatever the case did.
        """
        before = get_system_leak_status(self.bmc)
        pytest_assert(before != SYSTEM_LEAK_CRITICAL,
                      f"a genuine critical leak is active on {self.bmc.hostname}; this case does not inject "
                      f"over it, and the switch-host cannot be recovered while it stands")
        original_policy = self._read_row(self.bmc, CONFIG_DB, LEAK_CONTROL_POLICY_KEY)
        try:
            self._shell(self.bmc, "sudo config liquid-cool leak-control system enabled",
                        "enable the system leak policy")
            self._shell(self.bmc, f"sudo config liquid-cool leak-action system critical {LEAK_ACTION_POWER_OFF}",
                        "configure the critical leak action as a power off")
            policy = self._read_row(self.bmc, CONFIG_DB, LEAK_CONTROL_POLICY_KEY)
            pytest_assert(policy.get('system_leak_policy') == 'enabled' and
                          policy.get(LEAK_ACTION_FIELD_SYSTEM_CRITICAL) == LEAK_ACTION_POWER_OFF,
                          f"expected the system leak policy enabled with critical action power_off, got {policy}")
            with pause_pmon_daemon(self.bmc, 'thermalctld'):
                try:
                    yield
                finally:
                    self.clear_critical_leak(before or SYSTEM_LEAK_CLEARED)
        finally:
            self._restore_row(self.bmc, CONFIG_DB, LEAK_CONTROL_POLICY_KEY, original_policy)

    def publish_critical_leak(self):
        """Publish a CRITICAL system leak. Only valid inside leak_window()."""
        logger.info(f"Publishing a CRITICAL system leak on {self.bmc.hostname}")
        set_system_leak_status(self.bmc, SYSTEM_LEAK_CRITICAL)

    def clear_critical_leak(self, status=SYSTEM_LEAK_CLEARED):
        set_system_leak_status(self.bmc, status)
        pytest_assert(wait_until(60, 2, 0,
                                 lambda: get_system_leak_status(self.bmc) != SYSTEM_LEAK_CRITICAL),
                      "the injected critical leak is still standing; every later power raise "
                      "would be refused")

    # ----------------------------------------------------------------- BMC event log

    def event_log_mark(self):
        """Return the current event-log length, so a later search can be scoped to what follows.

        The log is on /host and outlives the run, so an unscoped search would happily match a
        line from a previous case or a previous session.
        """
        out = self._stdout(self.bmc, f"sudo wc -l < {BMC_EVENT_LOG}")
        return int(out) if out.isdigit() else 0

    def event_log_since(self, mark, pattern):
        """Return the last event-log line after `mark` containing `pattern`, or ''."""
        return self._stdout(self.bmc, f"sudo tail -n +{mark + 1} {BMC_EVENT_LOG} | "
                                      f"grep -F {shlex.quote(pattern)} | tail -1")

    def wait_event_log_since(self, mark, pattern, timeout=60):
        """Wait for an event-log line after `mark` containing `pattern` and return it, or ''."""
        found = []

        def _logged():
            line = self.event_log_since(mark, pattern)
            if line:
                found[:] = [line]
                return True
            return False

        wait_until(timeout, 2, 0, _logged)
        return found[0] if found else ''

    # ----------------------------------------------------------------- operation records

    def host_state(self):
        return redis_hgetall(self.bmc, STATE_DB, HOST_STATE_KEY)

    def wait_new_request_id(self, previous_id, timeout=120):
        """Wait until bmcctld admits a new operation and return its request id."""
        admitted = []

        def _admitted():
            request_id = self.host_state().get('op_request_id', '')
            if request_id and request_id != previous_id:
                admitted[:] = [request_id]
                return True
            return False

        pytest_assert(wait_until(timeout, 2, 0, _admitted),
                      "bmcctld did not admit a new operation request id")
        return admitted[0]

    def wait_op_done(self, request_id, timeout=300):
        """Wait until the given operation reaches a terminal op_result and return HOST_STATE."""
        def _done():
            state = self.host_state()
            return (state.get('op_request_id') == request_id
                    and state.get('op_result') not in ('', OP_RESULT_IN_FLIGHT))

        pytest_assert(wait_until(timeout, 5, 0, _done),
                      f"operation {request_id} did not reach a terminal result")
        state = self.host_state()
        logger.info(f"Terminal HOST_STATE for {request_id}: {state}")
        return state

    def wait_power_state(self, request_id, power_state, timeout=300):
        """Wait until the given operation reports the given power state."""
        def _reached():
            # One read: two reads could take op_request_id from before a transition and
            # device_power_state from after it, and report a state that never existed.
            state = self.host_state()
            return (state.get('op_request_id') == request_id
                    and state.get('device_power_state') == power_state)

        return wait_until(timeout, 2, 0, _reached)

    def wait_op_done_log(self, request_id, timeout=300):
        """Wait for the BMC event log's OP_DONE record for one request id and return it.

        HOST_STATE only ever holds the latest operation. A preempted operation is followed by
        the action that preempted it within about a second, so its terminal fields are gone
        before any poll of HOST_STATE can see them. The event log keeps one line per
        operation, which makes it the only race-free record for those cases.
        """
        found = []

        def _logged():
            record = self.op_done_log(request_id)
            if record:
                found[:] = [record]
                return True
            return False

        pytest_assert(wait_until(timeout, 5, 0, _logged),
                      f"no OP_DONE record appeared in the BMC event log for request {request_id}")
        logger.info(f"OP_DONE record for {request_id}: {found[0]}")
        return found[0]

    def op_done_log(self, request_id):
        """Return the parsed OP_DONE event-log record for one request id, or None."""
        out = self._stdout(self.bmc, f"sudo grep -F 'request_id={request_id}' {BMC_EVENT_LOG} | "
                                     f"grep -F OP_DONE | tail -1")
        return parse_op_done(out) if out else None

    # ----------------------------------------------------------------- recovery

    def host_is_online(self):
        return self.host_state().get('device_status') == 'ONLINE'

    def wait_host_powered_off(self, timeout=300):
        """Wait until the BMC reports the switch-host OFFLINE and can no longer ping it."""
        return wait_host_off(self.bmc, self.host, timeout=timeout, interval=10, delay=0)

    def host_boot_time(self):
        """Return the switch-host boot timestamp; it advances across a real power cycle."""
        return get_host_uptime(self.host)

    def host_reboot_cause(self):
        return self.host.shell(
            "show reboot-cause", module_ignore_errors=True).get('stdout', '').strip().lower()

    def host_reboot_cause_history_latest(self):
        """Return the newest 'show reboot-cause history' row, lowercased ('' if there is none).

        The graceful cause lands in the Cause column while the BMC's power-down -- the hardware
        cause behind it -- is recorded in the comment, so the whole row is returned rather than
        one field.
        """
        out = self.host.shell(
            "show reboot-cause history", module_ignore_errors=True).get('stdout', '')
        # Drop blank lines and tabulate's rule of dashes; the header is then the first line and
        # the newest entry the second.
        rows = [line for line in out.splitlines()
                if line.strip() and set(line.strip()) - set('- ')]
        return rows[1].strip().lower() if len(rows) > 1 else ''

    def recover(self):
        """Bring the switch-host back to a serving, provisioned state."""
        reset_ansible_ssh_control_masters(self.ssh_control_dir)
        if self.host_is_online():
            # recover_switch_host_after_power_off() first waits out its full wait_host_off()
            # timeout, which costs three minutes on every case that left the host running.
            pytest_assert(wait_host_on(self.host, delay=0),
                          "switch-host critical services did not come up")
        else:
            recover_switch_host_after_power_off(self.bmc, self.host, context="after graceful test case")
        self.clear_pre_check_flags()
        # The counter is deliberately left alone: the degraded-path cases can only read it once
        # the host is back, and graceful_case resets it before the next case starts.
        self.ensure_host_provisioned()
