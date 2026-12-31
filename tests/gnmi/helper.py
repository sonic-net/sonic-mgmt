import ipaddress
import json
import logging
import os
import time

import pytest

from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.dut_utils import (
    get_container_processes,
    kill_container_processes,
    start_container_process,
)
from tests.common.helpers.gnmi_utils import (
    GNMIEnvironment,
    add_gnmi_client_common_name,
    del_gnmi_client_common_name,
    dump_gnmi_log,
    dump_system_status,
)
from tests.common.helpers.ntp_helper import (  # noqa: F401
    NtpDaemon,
    check_ntp_sync_status,
    get_ntp_daemon_in_use,
)
from tests.common.platform.device_utils import get_dpu_ip, get_dpu_port
from tests.common.pygnmi_client import PygnmiClient
from tests.common.utilities import wait_until

logger = logging.getLogger(__name__)
GNMI_CONTAINER_NAME = ""
GNMI_PROGRAM_NAME = ""
GNMI_PORT = 0
# Base wait unit (seconds) for GNMI server startup; the listening-port poll allows up to 2x this
GNMI_SERVER_START_WAIT_TIME = 15


def is_mgmt_vrf_enabled(duthost):
    res = duthost.shell('sudo sonic-db-cli CONFIG_DB HGET "MGMT_VRF_CONFIG|vrf_global" "mgmtVrfEnabled"')["stdout"]
    return res == "true"


def apply_cert_config(duthost, vrf_name=None):
    env = GNMIEnvironment(duthost, GNMIEnvironment.GNMI_MODE)
    # Get subtype
    cfg_facts = duthost.config_facts(host=duthost.hostname, source="running")["ansible_facts"]
    metadata = cfg_facts["DEVICE_METADATA"]["localhost"]
    subtype = metadata.get("subtype", None)
    stopped_programs = []
    dut_command = "docker exec %s supervisorctl status %s" % (env.gnmi_container, env.gnmi_program)
    if "RUNNING" in duthost.shell(dut_command, module_ignore_errors=True)["stdout"]:
        duthost.shell("docker exec %s supervisorctl stop %s" % (env.gnmi_container, env.gnmi_program))
        logger.info("Stopped supervisord program: %s", env.gnmi_program)
        stopped_programs.append(env.gnmi_program)

    processes = get_container_processes(
        duthost,
        env.gnmi_container,
        env.gnmi_process,
    )
    kill_container_processes(duthost, processes)
    gnmi_command = "/usr/sbin/%s -logtostderr --port %s " % (env.gnmi_process, env.gnmi_port)
    gnmi_command += "--server_crt /etc/sonic/telemetry/gnmiserver.crt "
    gnmi_command += "--server_key /etc/sonic/telemetry/gnmiserver.key "
    gnmi_command += "--config_table_name GNMI_CLIENT_CERT "
    gnmi_command += "--client_auth cert --enable_crl=true "
    if subtype == "SmartSwitch":
        gnmi_command += "--zmq_address=tcp://127.0.0.1:8100 "
    if vrf_name:
        gnmi_command += "--gnmi_vrf %s " % vrf_name
    gnmi_command += "--ca_crt /etc/sonic/telemetry/gnmiCA.pem "
    # Increase message sizes from the default; this is the same as in
    # sonic-buildimage/dockers/docker-sonic-gnmi/gnmi-native.sh
    gnmi_command += "-max_send_msg_size=$((8*1024*1024)) -max_recv_msg_size=$((8*1024*1024)) "
    gnmi_command += "-gnmi_native_write=true -v=10 >/root/gnmi.log 2>&1"
    start_container_process(duthost, env.gnmi_container, gnmi_command)

    # Setup gnmi client cert common name
    role = "gnmi_readwrite,gnmi_config_db_readwrite,gnmi_appl_db_readwrite,gnmi_dpu_appl_db_readwrite,gnoi_readwrite"
    add_gnmi_client_common_name(duthost, "test.client.gnmi.sonic", role)
    add_gnmi_client_common_name(duthost, "test.client.revoked.gnmi.sonic", role)

    # Poll for the listening port instead of a single fixed-delay check: the gnmi server can
    # briefly drop and rebind its listener while it hot-reloads the freshly copied cert/key pair.
    def _gnmi_server_listening():
        cmd = 'sudo ss -ltnp | grep ":{} " | grep {}'.format(env.gnmi_port, env.gnmi_process)
        return duthost.shell(cmd, module_ignore_errors=True)["stdout"].strip() != ""

    server_started = wait_until(GNMI_SERVER_START_WAIT_TIME * 2, 3, 5, _gnmi_server_listening)
    if not server_started:
        # Dump listening port status and gnmi log
        output = duthost.shell('sudo ss -ltnp | grep ":{} "'.format(env.gnmi_port), module_ignore_errors=True)
        logger.info("TCP port status: " + output["stdout"])
        dump_gnmi_log(duthost)
        dump_system_status(duthost)
        pytest.fail("Failed to start gnmi server")
    if duthost.facts["platform"] != "x86_64-kvm_x86_64-r0":
        is_time_synced = wait_until(80, 3, 0, check_system_time_sync, duthost)
        assert is_time_synced, "Failed to synchronize DUT system time with NTP Server"
    return stopped_programs


def check_gnmi_status(duthost):
    env = GNMIEnvironment(duthost, GNMIEnvironment.GNMI_MODE)
    dut_command = "docker exec %s supervisorctl status %s" % (env.gnmi_container, env.gnmi_program)
    output = duthost.shell(dut_command, module_ignore_errors=True)
    return "RUNNING" in output["stdout"]


def recover_cert_config(duthost, stopped_programs=None):
    env = GNMIEnvironment(duthost, GNMIEnvironment.GNMI_MODE)
    processes = get_container_processes(
        duthost,
        env.gnmi_container,
        env.gnmi_process,
    )
    kill_container_processes(duthost, processes)
    # Restore only the programs that apply_cert_config explicitly stopped
    if stopped_programs:
        for program in stopped_programs:
            logger.info("Restarting supervisord program: %s", program)
            dut_command = "docker exec %s supervisorctl start %s" % (env.gnmi_container, program)
            duthost.shell(dut_command, module_ignore_errors=True)

    # Remove gnmi client cert common name
    del_gnmi_client_common_name(duthost, "test.client.gnmi.sonic")
    del_gnmi_client_common_name(duthost, "test.client.revoked.gnmi.sonic")
    ret = wait_until(300, 3, 0, check_gnmi_status, duthost)
    if not ret:
        dut_command = "tail /var/log/gnmi.log"
        output = duthost.shell(dut_command, module_ignore_errors=True)
        logger.error("GNMI service failed to start. GNMI log: {}".format(output["stdout"]))
        pytest.fail("Failed to recover GNMI client cert configuration.")

    duthost.shell("sudo /usr/bin/container_checker")


def check_system_time_sync(duthost):
    """
    Checks if the DUT's time is synchronized with the NTP server.
    If not synchronized, it attempts to restart the NTP service.
    """

    if check_ntp_sync_status(duthost) is True:
        return True

    ntp_daemon = get_ntp_daemon_in_use(duthost)

    if ntp_daemon == NtpDaemon.CHRONY:
        restart_ntp_cmd = "sudo systemctl restart chrony"
    else:
        restart_ntp_cmd = "sudo systemctl restart ntp"

    logger.info("DUT %s is NOT synchronized. Restarting NTP service...", duthost)
    duthost.command(restart_ntp_cmd)
    time.sleep(5)
    # Rechecking status after restarting NTP
    ntp_status = check_ntp_sync_status(duthost)
    if ntp_status is True:
        logger.info("DUT %s is now synchronized with NTP server.", duthost)
        return True
    else:
        logger.error("DUT %s: NTP synchronization failed. Please check manually.", duthost)
        return False


def build_pygnmi_client(duthost, cert_name: str = "gnmiclient", timeout: int = 30) -> PygnmiClient:
    """
    PygnmiClient for the gNMI server configured by setup_gnmi_server, authenticating with
    <cert_name>.crt/.key.

    The client runs in the sonic-mgmt orchestrator (not on PTF) and uses the certs that
    rotate_gnmi_certs leaves in the working directory. It connects to duthost.mgmt_ip, which is
    the IP the server cert's SAN is signed for.
    """
    env = GNMIEnvironment(duthost, GNMIEnvironment.GNMI_MODE)
    return PygnmiClient(
        duthost.mgmt_ip,
        env.gnmi_port,
        ca_cert=os.path.abspath("gnmiCA.pem"),
        client_cert=os.path.abspath(f"{cert_name}.crt"),
        client_key=os.path.abspath(f"{cert_name}.key"),
        timeout=timeout,
        connect=False,
    )


def wait_for_gnmi_server(duthost) -> None:
    """
    Wait until the gNMI server completes a TLS handshake and an RPC with the client certs.

    The server restarts its listener as it notices each new cert file, so after certs are copied
    or the server is restarted, retry until a request succeeds. A port check (wait_tcp_connection)
    isn't enough: the old server listens too, so it can pass before the reload.
    """
    # A short timeout, so a failed attempt returns in time for wait_until to retry: pygnmi waits
    # up to twice the timeout for a channel before failing.
    client = build_pygnmi_client(duthost, timeout=3)

    def server_accepts_certs() -> bool:
        client.capabilities()
        return True

    pytest_assert(
        wait_until(GNMI_SERVER_START_WAIT_TIME * 2, 3, 0, server_accepts_certs),
        "gNMI server did not accept the client certs",
    )


def gnmi_set(duthost, ptfhost, delete_list, update_list, replace_list, cert=None, ip=None):
    """
    Send GNMI set request with GNMI client

    Args:
        duthost: fixture for duthost
        ptfhost: fixture for ptfhost
        delete_list: list for delete operations
        update_list: list for update operations
        replace_list: list for replace operations

    Returns:
    """
    env = GNMIEnvironment(duthost, GNMIEnvironment.GNMI_MODE)
    ip = ip or duthost.mgmt_ip
    port = env.gnmi_port
    cmd = "/root/env-python3/bin/python /root/gnxi/gnmi_cli_py/py_gnmicli.py "
    cmd += "--timeout 30 "
    cmd += "-t %s -p %u " % (ip, port)
    cmd += "-xo sonic-db "
    cmd += "-rcert /root/gnmiCA.pem "
    if cert:
        cmd += "-pkey /root/{}.key ".format(cert)
        cmd += "-cchain /root/{}.crt ".format(cert)
    else:
        cmd += "-pkey /root/gnmiclient.key "
        cmd += "-cchain /root/gnmiclient.crt "
    if len(replace_list) >= 1:
        cmd += "-m set-replace "
    elif len(update_list) >= 1:
        cmd += "-m set-update "
    elif len(delete_list) >= 1:
        cmd += "-m set-delete "
    else:
        raise Exception("SET operation must have at least one entry to modify")
    xpath = ""
    xvalue = ""
    for path in delete_list:
        path = path.replace("sonic-db:", "")
        xpath += " " + path
        xvalue += ' ""'
    for update in update_list:
        update = update.replace("sonic-db:", "")
        result = update.rsplit(":", 1)
        xpath += " " + result[0]
        xvalue += " " + result[1]
    for replace in replace_list:
        replace = replace.replace("sonic-db:", "")
        result = replace.rsplit(":", 1)
        xpath += " " + result[0]
        if "#" in result[1]:
            xvalue += ' ""'
        else:
            xvalue += " " + result[1]
    cmd += "--xpath " + xpath
    cmd += " "
    cmd += "--value " + xvalue
    # There is a chance that the network connection lost between PTF and switch due to table entry timeout
    # It would lead to execution failure of py_gnmicli.py. The ping action would trigger arp and mac table refresh.
    if ":" in ip:
        ptfhost.shell(f"ping6 {ip} -c 3", module_ignore_errors=True)
    else:
        ptfhost.shell(f"ping {ip} -c 3", module_ignore_errors=True)

    # Health check to make sure the gnmi server is listening on port
    health_check_cmd = f"sudo ss -ltnp | grep {env.gnmi_port} | grep {env.gnmi_process}"

    wait_until(120, 1, 5, lambda: len(duthost.shell(health_check_cmd, module_ignore_errors=True)["stdout_lines"]) > 0)

    output = ptfhost.shell(cmd, module_ignore_errors=True)

    stdout = output.get("stdout") or ""
    stderr = output.get("stderr") or ""
    rc = output.get("rc", 1)
    combined = f"{stdout}\n{stderr}"

    if rc != 0 or "GRPC error" in combined or "rpc error" in combined:
        dump_gnmi_log(duthost)
        dump_system_status(duthost)
        raise Exception(f"py_gnmicli failed rc={rc}\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}")  # noqa: E231


def _raise_on_gnmi_cli_failure(duthost, output, extra_error_markers=None, expected_error_markers=None):
    """Surface a py_gnmicli.py hard failure instead of letting an empty stdout
    silently fold into a downstream count/parse assertion.

    The gnmi helpers run py_gnmicli.py on the PTF with module_ignore_errors=True
    and historically inspected only output['stdout']. When the client exits
    non-zero with empty stdout (e.g. an import crash or handshake failure that
    reports on stderr), the real traceback in stderr/rc was discarded and the
    failure showed up as an empty 'error:' / 'Actual count: 0' message with no
    root cause. This mirrors the rc/stderr-aware check gnmi_set already uses.

    Hard failures raise with diagnostics. A caller may identify an expected
    protocol denial by requiring all its markers in stdout with rc == 1; that
    response remains available for the caller's assertions. Tracebacks always
    raise, even when a denial was printed before the client crashed. Healthy
    empty responses still flow back to subscribe callers unchanged.

    Args:
        duthost: fixture for duthost (used to dump diagnostic logs on failure)
        output: dict returned by ptfhost.shell(..., module_ignore_errors=True)
        extra_error_markers: optional extra substrings that indicate failure
        expected_error_markers: all required stdout markers for an expected rc=1 response
    """
    stdout = output.get("stdout") or ""
    stderr = output.get("stderr") or ""
    rc = output.get("rc", 1)
    combined = "{}\n{}".format(stdout, stderr)
    error_markers = ["Traceback (most recent call last)", "GRPC error", "rpc error"]
    if extra_error_markers:
        error_markers.extend(extra_error_markers)
    client_crash = "Traceback (most recent call last)" in combined
    expected_response = (
        rc == 1 and expected_error_markers and all(marker in stdout for marker in expected_error_markers)
    )
    if client_crash or (not expected_response and (rc != 0 or any(marker in combined for marker in error_markers))):
        dump_gnmi_log(duthost)
        dump_system_status(duthost)
        raise Exception("gNMI CLI failed rc={}\nSTDOUT:\n{}\nSTDERR:\n{}".format(rc, stdout, stderr))


def gnmi_get(duthost, ptfhost, path_list, ip=None, target=None, origin="sonic-db", raw=False):
    """
    Send GNMI get request with GNMI client

    Args:
        duthost: fixture for duthost
        ptfhost: fixture for ptfhost
        path_list: list for get path
        target: gNMI target (-xt), e.g. "OTHERS" for non-DB paths; omitted when None
        origin: gNMI origin (-xo); defaults to "sonic-db", pass None to omit
        raw: when True, return the raw client stdout instead of the parsed result
            list (used by callers that parse the GetResponse themselves)

    Returns:
        msg_list: list for get result (or the raw stdout string when raw=True)
    """
    env = GNMIEnvironment(duthost, GNMIEnvironment.GNMI_MODE)
    ip = ip or duthost.mgmt_ip
    port = env.gnmi_port
    cmd = "/root/env-python3/bin/python /root/gnxi/gnmi_cli_py/py_gnmicli.py "
    cmd += "--timeout 30 "
    cmd += "-t %s -p %u " % (ip, port)
    if origin:
        cmd += "-xo %s " % origin
    if target:
        cmd += "-xt %s " % target
    cmd += "-rcert /root/gnmiCA.pem "
    cmd += "-pkey /root/gnmiclient.key "
    cmd += "-cchain /root/gnmiclient.crt "
    cmd += "--encoding 4 "
    cmd += "-m get "
    cmd += "--xpath "
    for path in path_list:
        path = path.replace("sonic-db:", "")
        cmd += " " + path
    output = ptfhost.shell(cmd, module_ignore_errors=True)
    _raise_on_gnmi_cli_failure(duthost, output)
    msg = output["stdout"].replace("\\", "")
    if raw:
        return msg
    mark = "The GetResponse is below\n" + "-" * 25 + "\n"
    if mark in msg:
        result = msg.split(mark, 1)
        msg_list = result[1].split("-" * 25)[0:-1]
        return [msg.strip("\n") for msg in msg_list]
    else:
        dump_gnmi_log(duthost)
        dump_system_status(duthost)
        stderr = output.get("stderr") or ""
        raise Exception("error:{}\nrc={}\nSTDERR:\n{}".format(msg, output.get("rc", 1), stderr))


def _bracket_ipv6(ip):
    """Wrap an IPv6 literal in brackets for use in a host:port target.

    gnmi_cli/gnoi_client take the server address as ``-a <host>:<port>``.
    A bare IPv6 address contains colons that collide with the ``:<port>``
    separator, so IPv6 literals must be written as ``[<ipv6>]:<port>``.
    IPv4 addresses, hostnames and already-bracketed IPv6 values are returned
    unchanged.

    Args:
        ip: server address (IPv4/IPv6 literal, hostname, or ``[ipv6]``).

    Returns:
        The address with IPv6 literals wrapped in brackets.
    """
    if not ip or ip.startswith("["):
        return ip
    try:
        if ipaddress.ip_address(ip).version == 6:
            return f"[{ip}]"
    except ValueError:
        # Not an IP literal (e.g. a hostname); leave it untouched.
        pass
    return ip


# py_gnmicli does not fully support POLLING mode
# Use gnmi_cli instead
def gnmi_subscribe_polling(duthost, ptfhost, path_list, interval_ms, count, ip=None, vrf_name=None):
    """
    Send GNMI subscribe request with GNMI client

    Args:
        duthost: fixture for duthost
        ptfhost: fixture for ptfhost
        path_list: list for get path
        interval_ms: interval, unit is ms
        count: update count
        ip: server IP to connect to (defaults to duthost.mgmt_ip)
        vrf_name: when set, run gnmi_cli on the DUT inside the given VRF
            (using `ip vrf exec`) instead of inside the gnmi container.

    Returns:
        msg: gnmi client output
    """
    if path_list is None:
        logger.error("path_list is None")
        return "", ""
    env = GNMIEnvironment(duthost, GNMIEnvironment.GNMI_MODE)
    if ip is None:
        ip = duthost.mgmt_ip
    # gnmi_cli expects the target as -a <host>:<port>. IPv6 literals must be
    # wrapped in brackets ([<ipv6>]:<port>) so the address colons are not
    # confused with the host:port separator. Normalize here so bracketing is
    # applied whether `ip` was defaulted from duthost.mgmt_ip or passed in
    # explicitly (e.g. a bare IPv6 dut_ip from a VRF config).
    ip = _bracket_ipv6(ip)
    port = env.gnmi_port
    interval = interval_ms / 1000.0
    # For a non-default VRF the gnmi container does not have `ip vrf exec`
    # privileges, so run gnmi_cli on the DUT host in the target VRF instead.
    if vrf_name and vrf_name != "default":
        cmd = "sudo ip vrf exec %s /tmp/gnmi_cli -client_types=gnmi -a %s:%s " % (vrf_name, ip, port)
    else:
        # Run gnmi_cli in gnmi container as workaround
        cmd = "docker exec %s gnmi_cli -client_types=gnmi -a %s:%s " % (env.gnmi_container, ip, port)
    cmd += "-client_crt /etc/sonic/telemetry/gnmiclient.crt "
    cmd += "-client_key /etc/sonic/telemetry/gnmiclient.key "
    cmd += "-ca_crt /etc/sonic/telemetry/gnmiCA.pem "
    cmd += "-logtostderr "
    # Use sonic-db as default origin
    cmd += "-origin=sonic-db "
    cmd += "-query_type=polling "
    cmd += "-polling_interval %us -count %u " % (int(interval), count)
    for path in path_list:
        path = path.replace("sonic-db:", "")
        cmd += "-q %s " % (path)
    output = duthost.shell(cmd, module_ignore_errors=True)
    _raise_on_gnmi_cli_failure(duthost, output)
    return output["stdout"], output["stderr"]


def gnmi_subscribe_polling_py(
    duthost,
    ptfhost,
    path_list,
    target,
    polling_interval,
    update_count,
    max_sync_count,
    timeout,
    namespace=None,
    ip=None,
):
    """
    Send a POLL-mode GNMI subscribe request via py_gnmicli.

    Unlike gnmi_subscribe_polling (gnmi_cli), this uses py_gnmicli so callers can
    bound the run with max_sync_count / timeout and inspect the raw response
    stream (sync_response, json_ietf_val, delete markers).

    The DB is given via the target (-xt <target>[/<namespace>]) with table-relative
    xpaths, not via a sonic-db origin with the DB in the path.

    Returns the ptfhost.shell result dict (rc / stdout / stderr).
    """
    env = GNMIEnvironment(duthost, GNMIEnvironment.GNMI_MODE)
    ip = ip or duthost.mgmt_ip
    port = env.gnmi_port
    ns = "/{}".format(namespace) if namespace else ""
    cmd = "/root/env-python3/bin/python /root/gnxi/gnmi_cli_py/py_gnmicli.py "
    cmd += "-t %s -p %u " % (ip, port)
    cmd += "-rcert /root/gnmiCA.pem "
    cmd += "-pkey /root/gnmiclient.key "
    cmd += "-cchain /root/gnmiclient.crt "
    cmd += "-m subscribe "
    # Quote each xpath so an escaped slash in a route prefix (e.g. 0.0.0.0\/0)
    # survives the shell and reaches py_gnmicli as a single path element.
    cmd += "-x %s " % " ".join('"{}"'.format(p) for p in path_list)
    cmd += "-xt %s%s " % (target, ns)
    cmd += "--subscribe_mode 2 "  # POLL
    cmd += "--polling_interval %u " % polling_interval
    cmd += "--update_count %d " % update_count
    cmd += "--max_sync_count %d " % max_sync_count
    cmd += "--timeout %u" % timeout
    return ptfhost.shell(cmd, module_ignore_errors=True)


def gnmi_subscribe_streaming_sample(duthost, ptfhost, path_list, interval_ms, count, origin=None, target=None, ip=None):
    """
    Send GNMI subscribe request with GNMI client

    Args:
        duthost: fixture for duthost
        ptfhost: fixture for ptfhost
        path_list: list for get path
        interval_ms: interval, unit is ms
        count: update count

    Returns:
        msg: gnmi client output
    """
    if path_list is None:
        logger.error("path_list is None")
        return "", ""
    env = GNMIEnvironment(duthost, GNMIEnvironment.GNMI_MODE)
    ip = ip or duthost.mgmt_ip
    port = env.gnmi_port
    cmd = "/root/env-python3/bin/python /root/gnxi/gnmi_cli_py/py_gnmicli.py "
    cmd += "--timeout 30 "
    cmd += "-t %s -p %u " % (ip, port)
    if origin:
        cmd += f"-xo {origin} "
    if target:
        cmd += f"-xt {target} "
    cmd += "-rcert /root/gnmiCA.pem "
    cmd += "-pkey /root/gnmiclient.key "
    cmd += "-cchain /root/gnmiclient.crt "
    cmd += "--encoding 4 "
    cmd += "-m subscribe "
    cmd += "--subscribe_mode 0 --submode 2 --create_connections 1 "
    cmd += "--interval %u --update_count %u " % (interval_ms, count)
    cmd += "--xpath "
    for path in path_list:
        path = path.replace("sonic-db:", "")
        cmd += " " + path
    output = ptfhost.shell(cmd, module_ignore_errors=True)
    # CONFIG_DB authorization callers assert both the protocol error and role.
    configdb_request = target == "CONFIG_DB" or (
        origin == "sonic-db"
        and any(path.replace("sonic-db:", "").lstrip("/").startswith("CONFIG_DB/") for path in path_list)
    )
    expected_errors = ("GRPC error", "gnmi_config_db_noaccess") if configdb_request else None
    _raise_on_gnmi_cli_failure(duthost, output, expected_error_markers=expected_errors)
    msg = output["stdout"].replace("\\", "")
    return msg, output["stderr"]


def gnmi_subscribe_streaming_onchange(duthost, ptfhost, path_list, count, ip=None):
    """
    Send GNMI subscribe request with GNMI client

    Args:
        duthost: fixture for duthost
        ptfhost: fixture for ptfhost
        path_list: list for get path
        count: update count

    Returns:
        msg: gnmi client output
    """
    if path_list is None:
        logger.error("path_list is None")
        return "", ""
    env = GNMIEnvironment(duthost, GNMIEnvironment.GNMI_MODE)
    ip = ip or duthost.mgmt_ip
    port = env.gnmi_port
    cmd = "/root/env-python3/bin/python /root/gnxi/gnmi_cli_py/py_gnmicli.py "
    cmd += "--timeout 120 "
    cmd += "-t %s -p %u " % (ip, port)
    cmd += "-xo sonic-db "
    cmd += "-rcert /root/gnmiCA.pem "
    cmd += "-pkey /root/gnmiclient.key "
    cmd += "-cchain /root/gnmiclient.crt "
    cmd += "--encoding 4 "
    cmd += "-m subscribe "
    cmd += "--subscribe_mode 0 --submode 1 --create_connections 1 "
    cmd += "--update_count %u " % count
    cmd += "--xpath "
    for path in path_list:
        path = path.replace("sonic-db:", "")
        cmd += " " + path
    output = ptfhost.shell(cmd, module_ignore_errors=True)
    _raise_on_gnmi_cli_failure(duthost, output)
    msg = output["stdout"].replace("\\", "")
    return msg, output["stderr"]


def gnmi_subscribe_stream_connections(
    duthost, ptfhost, path_list, target, create_connections, update_count, namespace=None, ip=None, port=None
):
    """
    STREAM subscribe via py_gnmicli opening create_connections channels, used to
    exercise the gnmi server's channel handling.

    Returns the ptfhost.shell result dict (rc / stdout / stderr).
    """
    ip = ip or duthost.mgmt_ip
    if port is None:
        port = GNMIEnvironment(duthost, GNMIEnvironment.GNMI_MODE).gnmi_port
    ns = "/{}".format(namespace) if namespace else ""
    cmd = "/root/env-python3/bin/python /root/gnxi/gnmi_cli_py/py_gnmicli.py "
    cmd += "-t %s -p %u " % (ip, port)
    cmd += "-rcert /root/gnmiCA.pem "
    cmd += "-pkey /root/gnmiclient.key "
    cmd += "-cchain /root/gnmiclient.crt "
    cmd += "-m subscribe "
    cmd += "-x %s " % " ".join('"{}"'.format(p) for p in path_list)
    cmd += "-xt %s%s " % (target, ns)
    cmd += "--timeout 30 "
    cmd += "--encoding 4 "
    cmd += "--subscribe_mode 0 --submode 2 "  # STREAM / SAMPLE
    cmd += "--create_connections %d --update_count %d" % (create_connections, update_count)
    return ptfhost.shell(cmd, module_ignore_errors=True)


def archive_gnmi_certs(duthost):
    """Move the gnmi server/CA certs aside so the server has no certs."""
    path = "/etc/sonic/telemetry/"
    archive_dir = path + "old_certs"
    duthost.shell("mkdir -p {}".format(archive_dir))
    for filename in duthost.shell("ls {}".format(path))["stdout_lines"]:
        if filename.startswith("gnmi") and filename.endswith((".crt", ".key", ".pem")):
            duthost.shell("mv {} {}".format(path + filename, archive_dir))


def unarchive_gnmi_certs(duthost):
    """Restore the gnmi certs previously moved aside by archive_gnmi_certs."""
    path = "/etc/sonic/telemetry/"
    archive_dir = path + "old_certs"
    for filename in duthost.shell("ls {}".format(archive_dir))["stdout_lines"]:
        duthost.shell("mv {}/{} {}".format(archive_dir, filename, path))
    duthost.shell("rm -rf {}".format(archive_dir))


def gnoi_reboot(duthost, method, delay, message):
    env = GNMIEnvironment(duthost, GNMIEnvironment.GNMI_MODE)
    dut_facts = duthost.dut_basic_facts()["ansible_facts"]["dut_basic_facts"]
    ip = f"[{duthost.mgmt_ip}]" if dut_facts.get("is_mgmt_ipv6_only", False) else duthost.mgmt_ip
    port = env.gnmi_port
    # Run gnoi_client in gnmi container as workaround
    cmd = "docker exec %s gnoi_client -target %s:%s " % (env.gnmi_container, ip, port)
    cmd += "-cert /etc/sonic/telemetry/gnmiclient.crt "
    cmd += "-key /etc/sonic/telemetry/gnmiclient.key "
    cmd += "-ca /etc/sonic/telemetry/gnmiCA.pem "
    cmd += "-logtostderr -rpc Reboot "
    cmd += '-jsonin "{\\"method\\":%d, \\"delay\\":%d, \\"message\\":\\"%s\\"}"' % (method, delay, message)
    output = duthost.shell(cmd, module_ignore_errors=True)
    if output["stderr"]:
        logger.error(output["stderr"])
        return -1, output["stderr"]
    else:
        return 0, output["stdout"]


def gnoi_request(duthost, localhost, module, rpc, request_json_data):
    env = GNMIEnvironment(duthost, GNMIEnvironment.GNMI_MODE)
    dut_facts = duthost.dut_basic_facts()["ansible_facts"]["dut_basic_facts"]
    ip = f"[{duthost.mgmt_ip}]" if dut_facts.get("is_mgmt_ipv6_only", False) else duthost.mgmt_ip
    port = env.gnmi_port
    cmd = "docker exec %s gnoi_client -target %s:%s " % (env.gnmi_container, ip, port)
    cmd += "-cert /etc/sonic/telemetry/gnmiclient.crt "
    cmd += "-key /etc/sonic/telemetry/gnmiclient.key "
    cmd += "-ca /etc/sonic/telemetry/gnmiCA.pem "
    cmd += "-logtostderr -module {} -rpc {} ".format(module, rpc)
    cmd += f"-jsonin '{request_json_data}'"
    output = duthost.shell(cmd, module_ignore_errors=True)
    if output["stderr"]:
        logger.error(output["stderr"])
        return -1, output["stderr"]
    else:
        return 0, output["stdout"]


def extract_gnoi_response(output):
    """
    Extract the JSON response from the gNOI client output

    Args:
        output: gNOI client output, the output is in the form of
                "Module RPC: <JSON response>", e.g. "System Time\n {"time":1735921221909617549}"

    Returns:
        json response: JSON response extracted from the output
    """
    try:
        if "\n" not in output:
            logging.error("Invalid output format: {}, expecting 'Module RPC: <JSON response>'.".format(output))
            return None
        response_line = output.split("\n")[1]
        return json.loads(response_line)
    except json.JSONDecodeError:
        logging.error("Failed to parse JSON: {}".format(response_line))
        return None


def is_reboot_inactive(duthost, localhost):
    ret, msg = gnoi_request(duthost, localhost, "System", "RebootStatus", "")
    if ret != 0:
        return False
    status = extract_gnoi_response(msg)
    return status and not status.get("active", True)


def gnoi_request_dpu(duthost, localhost, dpu_index, module, rpc, request_json_data):
    env = GNMIEnvironment(duthost, GNMIEnvironment.GNMI_MODE)

    ip = get_dpu_ip(duthost, dpu_index)
    if ip is None:
        return -1, "Failed to get DPU IP address"

    port = get_dpu_port(duthost, dpu_index)
    if port is None:
        return -1, "Failed to get DPU gNMI port"

    cmd = "docker exec %s gnoi_client -target %s:%s " % (env.gnmi_container, ip, port)
    cmd += "-cert /etc/sonic/telemetry/gnmiclient.crt "
    cmd += "-key /etc/sonic/telemetry/gnmiclient.key "
    cmd += "-ca /etc/sonic/telemetry/gnmiCA.pem "
    cmd += "-insecure "
    cmd += "-logtostderr -module {} -rpc {} ".format(module, rpc)
    cmd += f"-jsonin '{request_json_data}'"
    output = duthost.shell(cmd, module_ignore_errors=True)
    if output["stderr"]:
        logging.error(output["stderr"])
        return -1, output["stderr"]
    else:
        return 0, output["stdout"]


def get_namespace(duthost, iface="Ethernet0"):
    """
    Return per-ASIC namespace name if multi asic and localhost otherwise
    """
    if duthost.is_multi_asic:
        return duthost.get_port_asic_instance(iface).namespace
    return "localhost"
