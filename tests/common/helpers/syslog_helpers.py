from contextlib import contextmanager

import ipaddress
import logging
import os
import shlex
from time import monotonic
import uuid

import pytest
from scapy.all import Raw, UDP, rdpcap

from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import wait_until

DUT_PCAP_FILEPATH = "/tmp/test_syslog_tcpdump.pcap"
DOCKER_TMP_PATH = "/tmp/"
TCPDUMP_START_TIMEOUT = 20
TCPDUMP_CAPTURE_TIMEOUT = 40
SYSLOG_CAPTURE_SECONDS = 60

logger = logging.getLogger(__name__)


def add_syslog_server(dut, syslog_server_ip, source=None, vrf=None, port=None):
    command = "sudo config syslog add {}".format(syslog_server_ip)
    if source:
        command += " --source {}".format(source)
    if vrf:
        command += " --vrf {}".format(vrf)
    if port:
        command += " --port {}".format(port)
    logger.debug("Add syslog server command: %s", command)
    return dut.command(command, module_ignore_errors=True)


def del_syslog_server(dut, syslog_server_ip, module_ignore_errors=False):
    return dut.command(
        "sudo config syslog del {}".format(syslog_server_ip),
        module_ignore_errors=module_ignore_errors,
    )


def _interface_for_ip(host, address):
    target = ipaddress.ip_address(address)
    result = host.shell("ip -o -{} addr show".format(target.version))
    for line in result["stdout_lines"]:
        fields = line.split()
        if len(fields) >= 4 and fields[2] in ("inet", "inet6"):
            if ipaddress.ip_interface(fields[3]).ip == target:
                return fields[1].split("@", 1)[0]
    pytest.fail("PTF has no interface assigned syslog destination {}".format(address))


@contextmanager
def capture_remote_syslog(dut, ptfhost, destination, vrf=None):
    capture_file = "/tmp/syslog-{}.pcap".format(uuid.uuid4().hex)
    capture_pool = None
    capture_result = None
    server_added = False

    try:
        result = add_syslog_server(dut, destination, vrf=vrf)
        pytest_assert(result["rc"] == 0, "Failed to add syslog server")
        server_added = True

        remote_action = 'Target="{}" Port="514"'.format(destination)

        def remote_action_configured():
            command = "grep -F {} /etc/rsyslog.conf".format(
                shlex.quote(remote_action)
            )
            if vrf:
                command += " | grep -Fq {}".format(
                    shlex.quote('Device="{}"'.format(vrf))
                )
            else:
                command += " >/dev/null"
            return dut.shell(
                command, module_ignore_errors=True
            )["rc"] == 0

        pytest_assert(
            wait_until(30, 1, 0, remote_action_configured),
            "Host rsyslog did not configure UDP/514 forwarding",
        )

        capture_interface = _interface_for_ip(ptfhost, destination)
        capture_command = (
            "timeout {} tcpdump -i {} -nn -s0 -U -w {} {}"
        ).format(
            SYSLOG_CAPTURE_SECONDS,
            shlex.quote(capture_interface),
            shlex.quote(capture_file),
            shlex.quote(
                "udp and dst host {} and dst port 514".format(destination)
            ),
        )
        capture_pool, capture_result = ptfhost.shell(
            capture_command,
            module_async=True,
            module_ignore_errors=True,
        )

        def capture_started():
            return ptfhost.shell(
                "test $(stat -c %s {}) -ge 24".format(
                    shlex.quote(capture_file)
                ),
                module_ignore_errors=True,
            )["rc"] == 0

        pytest_assert(
            wait_until(10, 1, 0, capture_started),
            "PTF UDP/514 packet capture did not start",
        )
        yield capture_result, capture_file
    finally:
        if capture_pool is not None:
            if capture_result.ready():
                capture_pool.close()
            else:
                capture_pool.terminate()
            capture_pool.join()
        ptfhost.shell(
            "rm -f {}".format(shlex.quote(capture_file)),
            module_ignore_errors=True,
        )
        if os.path.exists(capture_file):
            os.remove(capture_file)
        if server_added:
            del_syslog_server(dut, destination, module_ignore_errors=True)


def read_syslog_payloads(ptfhost, capture_result, capture_file):
    pytest_assert(
        wait_until(SYSLOG_CAPTURE_SECONDS + 5, 1, 0, capture_result.ready),
        "PTF UDP/514 packet capture did not finish",
    )
    capture_status = capture_result.get()
    pcap_status = ptfhost.shell(
        "test $(stat -c %s {}) -gt 24".format(shlex.quote(capture_file)),
        module_ignore_errors=True,
    )
    pytest_assert(
        pcap_status["rc"] == 0,
        "No UDP/514 packet reached PTF: {}".format(
            capture_status
        ),
    )
    ptfhost.fetch(src=capture_file, dest="/tmp/", flat=True)
    return [
        bytes(packet[Raw].load).decode("utf-8", errors="replace")
        for packet in rdpcap(capture_file)
        if UDP in packet and Raw in packet
    ]


# Before real test, check default route on DUT:
#     If DUT has no IPv4 and IPv6 default route, skip syslog test. If DUT has at least one type default route,
#     tell test_syslog function to do further check
@pytest.fixture(scope="module")
def check_default_route(rand_selected_dut):
    duthost = rand_selected_dut
    ret = {'IPv4': False, 'IPv6': False}

    logger.info("Checking DUT default route")
    result = duthost.shell("ip route show default table default | grep via", module_ignore_errors=True)['rc']
    if result == 0:
        neigh_ip = duthost.shell(
            "ip route show default table default | cut -d ' ' -f 3", module_ignore_errors=True)['stdout']

        # We ping here to make sure that the neigh_ip is not stale before checking for reachability
        duthost.shell("ping -c 1 {}".format(neigh_ip), module_ignore_errors=True)

        result = duthost.shell(
            "ip -4 neigh show {} | grep REACHABLE".format(neigh_ip), module_ignore_errors=True)['rc']
        if result == 0:
            ret['IPv4'] = True
    result = duthost.shell("ip -6 route show default table default | grep via", module_ignore_errors=True)['rc']
    if result == 0:
        neigh_ip = duthost.shell(
            "ip -6 route show default table default | cut -d ' ' -f 3", module_ignore_errors=True)['stdout']

        # We ping here to make sure that the neigh_ip is not stale before checking for reachability
        duthost.shell("ping -c 1 {}".format(neigh_ip), module_ignore_errors=True)

        result = duthost.shell(
            "ip -6 neigh show {} | grep REACHABLE".format(neigh_ip), module_ignore_errors=True)['rc']
        if result == 0:
            ret['IPv6'] = True

    if not ret['IPv4'] and not ret['IPv6']:
        pytest.skip("DUT has no default route, skiped")

    yield ret


# If any dummy IP type doesn't have a matching default route, skip test for this parametrize
def check_dummy_addr_and_default_route(dummy_ip_a, dummy_ip_b, has_v4_default_route, has_v6_default_route):
    skip_v4 = False
    skip_v6 = False

    if dummy_ip_a is not None and ":" not in dummy_ip_a and not has_v4_default_route:
        skip_v4 = True
    if dummy_ip_a is not None and ":" in dummy_ip_a and not has_v6_default_route:
        skip_v6 = True

    if dummy_ip_b is not None and ":" not in dummy_ip_b and not has_v4_default_route:
        skip_v4 = True
    if dummy_ip_b is not None and ":" in dummy_ip_b and not has_v6_default_route:
        skip_v6 = True

    if skip_v4 | skip_v6:
        proto = "IPv4" if skip_v4 else "IPv6"
        pytest.skip("DUT has no matching default route for dummy syslog ips: ({}, {}), has no {} default route"
                    .format(dummy_ip_a, dummy_ip_b, proto))


# Check pcap file for the destination IPs
def _check_pcap(dummy_ip_a, dummy_ip_b, filepath):
    is_ok_a = False
    is_ok_b = False

    if dummy_ip_a is None:
        is_ok_a = True
    if dummy_ip_b is None:
        is_ok_b = True

    packets = rdpcap(filepath)
    for data in packets:
        proto = "IPv6" if "IPv6" in data else "IP"
        if is_ok_a is False and data[proto].dst == dummy_ip_a:
            is_ok_a = True
        if is_ok_b is False and data[proto].dst == dummy_ip_b:
            is_ok_b = True
        if is_ok_a and is_ok_b:
            return True

    missed_ip = []
    if not is_ok_a:
        missed_ip.append(dummy_ip_a)
    if not is_ok_b:
        missed_ip.append(dummy_ip_b)
    logger.error("Pcap file doesn't contain dummy syslog ips: ({})".format(", ".join(missed_ip)))
    return False


def run_syslog(rand_selected_dut, dummy_syslog_server_ip_a, dummy_syslog_server_ip_b, check_default_route):
    duthost = rand_selected_dut
    logger.info("Starting syslog tests")
    test_message = "Basic Test Message"

    check_dummy_addr_and_default_route(dummy_syslog_server_ip_a, dummy_syslog_server_ip_b,
                                       check_default_route['IPv4'], check_default_route['IPv6'])

    if dummy_syslog_server_ip_a:
        if ":" not in dummy_syslog_server_ip_a:
            duthost.command(
                "sudo ip -4 rule add from all to {} pref 1 lookup default".format(dummy_syslog_server_ip_a))
        else:
            duthost.command(
                "sudo ip -6 rule add from all to {} pref 1 lookup default".format(dummy_syslog_server_ip_a))

    if dummy_syslog_server_ip_b:
        if ":" not in dummy_syslog_server_ip_b:
            duthost.command(
                "sudo ip -4 rule add from all to {} pref 2 lookup default".format(dummy_syslog_server_ip_b))
        else:
            duthost.command(
                "sudo ip -6 rule add from all to {} pref 2 lookup default".format(dummy_syslog_server_ip_b))

    logger.info("Configuring the DUT")
    # Add dummy rsyslog destination for testing
    if dummy_syslog_server_ip_a is not None:
        if "201911" in duthost.os_version and ":" in dummy_syslog_server_ip_a:
            pytest.skip("IPv6 syslog server IP not supported on 201911")
        duthost.shell("sudo config syslog add {}".format(dummy_syslog_server_ip_a))
        logger.debug("Added new rsyslog server IP {}".format(dummy_syslog_server_ip_a))
    if dummy_syslog_server_ip_b is not None:
        if "201911" in duthost.os_version and ":" in dummy_syslog_server_ip_b:
            pytest.skip("IPv6 syslog server IP not supported on 201911")
        duthost.shell("sudo config syslog add {}".format(dummy_syslog_server_ip_b))
        logger.debug("Added new rsyslog server IP {}".format(dummy_syslog_server_ip_b))

    logger.info("Start tcpdump")
    # Make sure that the DUT_PCAP_FILEPATH dose not exist
    duthost.shell("sudo rm -f {}".format(DUT_PCAP_FILEPATH))
    # Scapy doesn't support LINUX_SLL2 (Linux cooked v2), and tcpdump on Bullseye
    # defaults to writing in that format when listening on any interface. Therefore,
    # have it use LINUX_SLL (Linux cooked) instead.
    # Start the deadline before submitting the async task, including launch/SSH latency.
    startup_deadline = monotonic() + TCPDUMP_START_TIMEOUT
    tcpdump_task, tcpdump_result = duthost.shell(
        "sudo timeout {} tcpdump -U -y LINUX_SLL -i any -s0 -A -w {} \"udp and port 514\""
        .format(TCPDUMP_CAPTURE_TIMEOUT, DUT_PCAP_FILEPATH), module_async=True)

    try:
        def capture_started_or_exited():
            # This is the owned AsyncResult, not a process-name search that can
            # match a shell wrapper or mistake an async launch delay for exit.
            if tcpdump_result.ready() or monotonic() >= startup_deadline:
                return True
            return duthost.shell(
                "test -s {}".format(DUT_PCAP_FILEPATH), module_ignore_errors=True
            )["rc"] == 0

        # tcpdump installs its filter before opening the savefile; -U flushes
        # the initial pcap header. No additional settling sleep is needed.
        # Reserve 20s of the capture timeout for logger and packet delivery.
        capture_ready = wait_until(TCPDUMP_START_TIMEOUT, 0.5, 0, capture_started_or_exited)
        if tcpdump_result.ready():
            pytest.fail("tcpdump exited before syslog generation: {}".format(tcpdump_result.get()))
        pytest_assert(
            capture_ready and monotonic() < startup_deadline,
            "tcpdump did not become ready within {}s".format(TCPDUMP_START_TIMEOUT),
        )

        logger.debug("Generating log message from DUT")
        # Generate a syslog from the DUT
        duthost.shell("logger --priority INFO {}".format(test_message))
    finally:
        # Wait for the bounded capture to finish even when readiness/logger fails.
        # Terminating a ThreadPool does not stop the remote tcpdump command.
        try:
            tcpdump_task.close()
            tcpdump_task.join()
        finally:
            # Remove the syslog configuration
            if dummy_syslog_server_ip_a is not None:
                duthost.shell("sudo config syslog del {}".format(dummy_syslog_server_ip_a))
                if ":" not in dummy_syslog_server_ip_a:
                    duthost.command(
                        "sudo ip -4 rule del from all to {} pref 1 lookup default".format(dummy_syslog_server_ip_a))
                else:
                    duthost.command(
                        "sudo ip -6 rule del from all to {} pref 1 lookup default".format(dummy_syslog_server_ip_a))

            if dummy_syslog_server_ip_b is not None:
                duthost.shell("sudo config syslog del {}".format(dummy_syslog_server_ip_b))
                if ":" not in dummy_syslog_server_ip_b:
                    duthost.command(
                        "sudo ip -4 rule del from all to {} pref 2 lookup default".format(dummy_syslog_server_ip_b))
                else:
                    duthost.command(
                        "sudo ip -6 rule del from all to {} pref 2 lookup default".format(dummy_syslog_server_ip_b))

    duthost.fetch(src=DUT_PCAP_FILEPATH, dest=DOCKER_TMP_PATH)
    filepath = os.path.join(DOCKER_TMP_PATH, duthost.hostname, DUT_PCAP_FILEPATH.lstrip(os.path.sep))

    if not _check_pcap(dummy_syslog_server_ip_a, dummy_syslog_server_ip_b, filepath):
        default_route_v4 = duthost.shell("ip route show default table default")['stdout']
        logger.debug("DUT's IPv4 default route:\n%s" % default_route_v4)
        default_route_v6 = duthost.shell("ip -6 route show default table default")['stdout']
        logger.debug("DUT's IPv6 default route:\n%s" % default_route_v6)
        syslog_config = duthost.shell("grep 'remote syslog server' -A 7 /etc/rsyslog.conf")['stdout']
        logger.debug("DUT's syslog server IPs:\n%s" % syslog_config)

        pytest.fail("Dummy syslog server IP not seen in the pcap file")


def is_mgmt_vrf_enabled(dut):
    """
    Check mgmt vrf is enabled or not

    Args:
        dut (SonicHost): The target device
    Return: True or False
    """
    show_mgmt_vrf = dut.command("show mgmt-vrf")["stdout"]
    return "ManagementVRF : Disabled" not in show_mgmt_vrf


def disable_swss_rsyslog_rate_limit(duthost):
    """Disable rsyslog rate-limiting for swss container(s).

    Implementation: edit /etc/rsyslog.conf inside swss container(s) and restart rsyslogd.
    Uses SysSock.RateLimit.Interval and SysSock.RateLimit.Burst.
    Returns list of containers that were modified (for later restoration).
    """
    # Determine swss container names (single- or multi-asic)
    try:
        if getattr(duthost, 'is_multi_asic', False):
            asic_ids = duthost.get_asic_ids()
            containers = [f'swss{aid}' for aid in asic_ids]
        else:
            containers = ['swss']
    except Exception:
        containers = ['swss']

    edited_containers = []
    for c in containers:
        try:
            # Backup original config once
            backup_cmd = (
                f"docker exec -i {c} bash -lc "
                "'if [ ! -f /etc/rsyslog.conf.orig.bak ]; then "
                "cp -f /etc/rsyslog.conf /etc/rsyslog.conf.orig.bak; fi'"
            )
            duthost.shell(backup_cmd, module_ignore_errors=True)
            # Disable rate limiting
            duthost.modify_syslog_rate_limit('swss', rl_option='disable')
            # Restart rsyslogd to apply
            duthost.shell(
                f"docker exec -i {c} bash -lc 'supervisorctl restart rsyslogd'",
                module_ignore_errors=True
            )
            edited_containers.append(c)
        except Exception as e:
            logger.warning('Failed to disable rsyslog rate limit in container %s: %s', c, repr(e))
            continue

    return edited_containers


def restore_swss_rsyslog_rate_limit(duthost, edited_containers):
    """Restore original rsyslog config for swss container(s) that were modified."""
    for c in edited_containers:
        try:
            restore_body = (
                "if [ -f /etc/rsyslog.conf.orig.bak ]; then "
                "cp -f /etc/rsyslog.conf.orig.bak /etc/rsyslog.conf; "
                "supervisorctl restart rsyslogd; "
                "rm -f /etc/rsyslog.conf.orig.bak; "
                "fi"
            )
            restore_cmd = f"docker exec -i {c} bash -lc '{restore_body}'"
            duthost.shell(restore_cmd, module_ignore_errors=True)
        except Exception as e:
            logger.warning('Failed to restore rsyslog.conf in container %s: %s', c, repr(e))
