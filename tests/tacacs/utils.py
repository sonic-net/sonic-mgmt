import binascii
import io
import logging
import pytest
import paramiko
import threading
import time
from tests.common.errors import RunAnsibleModuleFail
from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.tacacs.tacacs_helper import start_tacacs_server
from tests.common.utilities import wait_until, paramiko_ssh
from ansible.errors import AnsibleConnectionFailure

logger = logging.getLogger(__name__)

TIMEOUT_LIMIT = 120

DEVICE_UNREACHABLE_MAX_RETRIES = 3


@pytest.fixture
def ensure_tacacs_server_running_after_ut(duthosts, enum_rand_one_per_hwsku_hostname):
    """make sure tacacs server running after UT finish"""
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]

    yield

    start_tacacs_server(duthost)


def check_server_received(ptfhost, data, timeout=30):
    """
        Check if tacacs server received the data.
    """
    hex = binascii.hexlify(data.encode('ascii'))
    hex_string = hex.decode()

    """
      Extract received data from tac_plus.log, then use grep to check if the received data contains hex_string:
            1. tac_plus server start with '-d 2058' parameter to log received data in following format in tac_plus.log:
                    Thu Mar  9 06:26:16 2023 [75483]: data[140] = 0xf8, xor'ed with hash[12] = 0xab -> 0x53
                    Thu Mar  9 06:26:16 2023 [75483]: data[141] = 0x8d, xor'ed with hash[13] = 0xc2 -> 0x4f
                In above log, the 'data[140] = 0xf8' is received data.

            2. Following sed command will extract the received data from tac_plus.log:
                    sed -n 's/.*-> 0x\(..\).*/\\1/p'  /var/log/tac_plus.log     # noqa: W605

            3. Following set command will join all received data to hex string:
                    sed ':a; N; $!ba; s/\\n//g'

            4. Then the grep command will check if the received hex data containes expected hex string.
                    grep '{0}'".format(hex_string)

      Also suppress following Flake8 error/warning:
            W605 : Invalid escape sequence. Flake8 can't handle sed command escape sequence, so will report false alert.
            E501 : Line too long. Following sed command difficult to split to multiple line.
    """
    sed_command = "sed -n 's/.*-> 0x\(..\).*/\\1/p'  /var/log/tac_plus.log | sed ':a; N; $!ba; s/\\n//g' | grep '{0}'".format(hex_string)   # noqa: W605 E501

    # After tacplus service receive data, it need take some time to update to log file.
    def log_exist(ptfhost, sed_command):
        res = ptfhost.shell(sed_command)
        logger.info(sed_command)
        logger.info(res["stdout_lines"])
        return len(res["stdout_lines"]) > 0

    exist = wait_until(timeout, 1, 0, log_exist, ptfhost, sed_command)
    pytest_assert(exist, "Not found data: {} in tacplus server log".format(data))


def get_auditd_config_reload_timestamp(duthost):
    res = duthost.shell("sudo journalctl -u auditd --boot --no-pager | grep 'audisp-tacplus re-initializing configuration'", module_ignore_errors=True)  # noqa: E501
    logger.info("aaa config file timestamp {}".format(res))

    if len(res["stdout_lines"]) == 0:
        return ""

    return res["stdout_lines"][-1]


def change_and_wait_aaa_config_update(duthost, command, last_timestamp=None, timeout=10):
    if not last_timestamp:
        last_timestamp = get_auditd_config_reload_timestamp(duthost)

    duthost.shell(command)

    # After AAA config update, hostcfgd will modify config file and notify auditd reload config
    # Wait auditd reload config finish
    def log_exist(duthost):
        latest_timestamp = get_auditd_config_reload_timestamp(duthost)
        reload = latest_timestamp != last_timestamp
        if not reload:
            # Send the HUP signal to auditd-tacplus to trigger a config reload
            duthost.shell("sudo kill -1 $(pidof audisp-tacplus)")
        return reload

    exist = wait_until(timeout, 1, 0, log_exist, duthost)
    if exist:
        # audisp-tacplus logs "re-initializing configuration" when re-init STARTS, not FINISHES.
        # Wait for it to complete reconnection to auditd before proceeding.
        time.sleep(3)
    pytest_assert(exist, "Not found aaa config update log: {}".format(command))


def ssh_run_command(ssh_client, command, expect_exit_code=0, verify=False, timeout=TIMEOUT_LIMIT):
    deadline = time.monotonic() + timeout

    def check_deadline():
        if time.monotonic() >= deadline:
            pytest.fail("Command timed out after {}s: {}".format(timeout, command))

    transport = ssh_client.get_transport()
    check_deadline()
    if transport is None:
        raise paramiko.SSHException("SSH transport is not active")
    if not transport.is_active():
        check_deadline()
        raise paramiko.SSHException("SSH transport is not active")

    remaining = deadline - time.monotonic()
    if remaining <= 0:
        check_deadline()

    try:
        channel = transport.open_session(timeout=remaining)
    except Exception:
        check_deadline()
        raise

    out_chunks = []
    err_chunks = []
    command_completed = False
    try:
        check_deadline()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            check_deadline()
        channel.settimeout(remaining)

        # Paramiko's exec request waits for a server acknowledgement without
        # applying the channel I/O timeout to that wait. Run it separately so
        # the deadline loop can close the channel and release the waiter.
        exec_request_done = threading.Event()
        exec_request_errors = []

        def request_exec():
            try:
                channel.exec_command(command)
            except Exception as error:
                exec_request_errors.append(error)
            finally:
                exec_request_done.set()

        exec_thread = threading.Thread(target=request_exec, daemon=True)
        exec_thread.start()
        while not exec_request_done.is_set():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                check_deadline()
            exec_request_done.wait(min(0.1, remaining))
        check_deadline()
        if exec_request_errors:
            raise exec_request_errors[0]

        def drain_streams():
            for ready, receive, chunks in (
                    (channel.recv_ready, channel.recv, out_chunks),
                    (channel.recv_stderr_ready, channel.recv_stderr, err_chunks)):
                while True:
                    check_deadline()
                    if not ready():
                        break
                    chunk = receive(65535)
                    check_deadline()
                    chunks.append(chunk)

        # sshd may send the exit status before the trailing output, so the
        # command is complete only after receive-side EOF (or close) and both
        # buffers are drained.
        while True:
            drain_streams()
            if (channel.exit_status_ready() and (channel.eof_received or channel.closed)
                    and not channel.recv_ready() and not channel.recv_stderr_ready()):
                check_deadline()
                exit_code = channel.recv_exit_status()
                check_deadline()
                break
            check_deadline()
            remaining = max(0.0, deadline - time.monotonic())
            time.sleep(min(0.1, remaining))

        out_text = b"".join(out_chunks).decode('utf-8', errors='replace')
        err_text = b"".join(err_chunks).decode('utf-8', errors='replace')
        check_deadline()
        command_completed = True
    finally:
        try:
            channel.close()
        except Exception as error:
            if command_completed:
                raise
            logger.warning("Failed to close SSH channel after command failure: %s", error)

    if verify is True:
        pytest_assert(
            exit_code == expect_exit_code,
            "Command: '{}' failed with exit code: {}, stdout: {}, stderr: {}".format(
                command, exit_code, out_text, err_text))
    return exit_code, io.StringIO(out_text), io.StringIO(err_text)


def ssh_connect_remote_retry(remote_ip, remote_username, remote_password, duthost):
    retry_count = 3
    while retry_count > 0:
        try:
            return paramiko_ssh(remote_ip, remote_username, remote_password)
        except paramiko.ssh_exception.AuthenticationException as e:
            logger.info("Paramiko SSH connect failed with authentication: " + repr(e))

            # get syslog for debug
            recent_syslog = duthost.shell('sudo tail -100 /var/log/syslog')['stdout']
            logger.debug("Target device syslog: {}".format(recent_syslog))

        time.sleep(1)
        retry_count -= 1

    raise paramiko.ssh_exception.AuthenticationException(
        "Failed to connect to {} as {} after retries".format(remote_ip, remote_username))


def duthost_shell_with_unreachable_retry(duthost, command):
    retries = 0
    while True:
        try:
            return duthost.shell(command)
        except AnsibleConnectionFailure as e:
            retries += 1
            logger.warning("retry_when_dut_unreachable exception: {}, retry {}/{}"
                           .format(e, retries, DEVICE_UNREACHABLE_MAX_RETRIES))
            if retries > DEVICE_UNREACHABLE_MAX_RETRIES:
                raise e


def cleanup_tacacs_log(ptfhost, rw_user_client):
    try:
        ptfhost.command('rm /var/log/tac_plus.acct')
    except RunAnsibleModuleFail:
        logger.info("/var/log/tac_plus.acct does not exist.")

    res = ptfhost.command('touch /var/log/tac_plus.acct')
    logger.info(res["stdout_lines"])

    ssh_run_command(rw_user_client, 'sudo truncate -s 0 /var/log/syslog')
    ptfhost.command('truncate -s 0 /var/log/tac_plus.log')


def count_authorization_request(ptfhost):
    hex_string = binascii.hexlify("cmd=/".encode('ascii')).decode()
    sed_command = "sed -n 's/.*-> 0x\(..\).*/\\1/p'  /var/log/tac_plus.log | sed ':a; N; $!ba; s/\\n//g'"  # noqa: W605 E501
    res = ptfhost.shell(sed_command)["stdout"]
    logger.warning("TACACS authorization request hex: {}".format(res))
    return res.count(hex_string)
