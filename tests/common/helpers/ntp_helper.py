from enum import Enum
import ipaddress
import logging
import pytest
import time
from contextlib import contextmanager
from tests.common.utilities import wait_until
from tests.common.helpers.assertions import pytest_assert


class NtpDaemon(Enum):
    NTP = 1
    NTPSEC = 2
    CHRONY = 3


@contextmanager
def setup_ntp_context(ptfhost, duthost, ptf_use_ipv6):
    """setup ntp client and server"""
    ntp_daemon_type = get_ntp_daemon_in_use(ptfhost)
    ntp_conf_path = None
    ntp_service_name = None
    if ntp_daemon_type == NtpDaemon.NTPSEC:
        ntp_conf_path = '/etc/ntpsec/ntp.conf'
        ntp_service_name = 'ntpsec'
    elif ntp_daemon_type == NtpDaemon.CHRONY:
        ntp_conf_path = '/etc/chrony/chrony.conf'
        ntp_service_name = 'chrony'
    elif ntp_daemon_type == NtpDaemon.NTP:
        ntp_conf_path = '/etc/ntp.conf'
        ntp_service_name = 'ntp'

    # Back up the original ntp config so we can restore it verbatim in
    # teardown. This avoids fragile lineinfile-based removals that can
    # inadvertently drop directives that shipped with the package (for
    # example ntpsec's default `restrict 127.0.0.1` / `restrict ::1`).
    ntp_conf_backup_path = ntp_conf_path + ".sonicmgmt.bak"
    ptfhost.command(
        "cp -a --no-clobber {} {}".format(ntp_conf_path, ntp_conf_backup_path))

    if ntp_daemon_type in (NtpDaemon.NTPSEC, NtpDaemon.NTP):
        # Limit listening to the mgmt interface, to prevent socket allocation
        # exhaustion.  Standalone Docker PTF containers may not have a "mgmt"
        # interface (only eth0/veth) and ntpsec cannot bind to those aliases,
        # so only apply interface restrictions when mgmt actually exists.
        res = ptfhost.command("ip link show mgmt", module_ignore_errors=True)
        if res.get("rc", 1) == 0:
            ptfhost.lineinfile(path=ntp_conf_path, line="interface ignore wildcard")
            ptfhost.lineinfile(path=ntp_conf_path, line="interface listen mgmt")
            # ntpsec resolves the "mgmt" interface name to its IPv4 address only,
            # so add an explicit listen directive for IPv6.
            if ptf_use_ipv6 and ptfhost.mgmt_ipv6:
                ptfhost.lineinfile(path=ntp_conf_path, line="interface listen %s" % ptfhost.mgmt_ipv6)

    if ntp_daemon_type == NtpDaemon.NTPSEC:
        # ntpsec dropped the classic "server 127.127.1.0" local clock address
        # syntax; use the refclock directive and add restrict lines for ntpq.
        ptfhost.lineinfile(path=ntp_conf_path, line="refclock local stratum 3 prefer",
                           regexp="^(server 127\\.127\\.1\\.0|refclock local)")
        ptfhost.lineinfile(path=ntp_conf_path, line="restrict 127.0.0.1")
        ptfhost.lineinfile(path=ntp_conf_path, line="restrict ::1")
    else:
        ptfhost.lineinfile(path=ntp_conf_path, line="server 127.127.1.0 prefer")

    # Comment out the default pool configuration
    ptfhost.lineinfile(
        path=ntp_conf_path, line="#pool 0.debian.pool.ntp.org iburst", regexp="^pool.*0.debian.*pool.*ntp.*org.*")
    ptfhost.lineinfile(
        path=ntp_conf_path, line="#pool 1.debian.pool.ntp.org iburst", regexp="^pool.*1.debian.*pool.*ntp.*org.*")
    ptfhost.lineinfile(
        path=ntp_conf_path, line="#pool 2.debian.pool.ntp.org iburst", regexp="^pool.*2.debian.*pool.*ntp.*org.*")
    ptfhost.lineinfile(
        path=ntp_conf_path, line="#pool 3.debian.pool.ntp.org iburst", regexp="^pool.*3.debian.*pool.*ntp.*org.*")

    # Comment out the tos minclock minsane option line
    # Having this option enabled can cause the NTP server to not synchronize
    # with the PTF host, which can lead to test failures.
    ptfhost.lineinfile(
        path=ntp_conf_path, line="#tos minclock 4 minsane 3", regexp="^tos.*minclock.*minsane.*")

    if ntp_daemon_type == NtpDaemon.NTPSEC:
        ptfhost.lineinfile(path=ntp_conf_path, line="refclock local stratum 3 prefer",
                           regexp="^(server 127\\.127\\.1\\.0|refclock local)")
    else:
        ptfhost.lineinfile(path=ntp_conf_path, line="server 127.127.1.0 prefer")

    # restart ntp server
    ntp_en_res = ptfhost.service(name=ntp_service_name, state="restarted")

    pytest_assert(wait_until(120, 5, 0, check_ntp_status, ptfhost, ntp_daemon_type),
                  "NTP server was not started in PTF container {}; NTP service start result {}"
                  .format(ptfhost.hostname, ntp_en_res))

    # When using Chrony as the NTP daemon on the DUT, Chrony will not use NTP sources that have a
    # root dispersion of more than 3 seconds (configurable via /etc/chrony/chrony.conf, but we currently
    # don't touch that setting). Therefore, block here until the root dispersion is less than 3 seconds
    # so that we don't incorrectly fail the test.
    pytest_assert(wait_until(180, 10, 0, check_max_root_dispersion, ptfhost, 3, ntp_daemon_type),
                  "NTP timing hasn't converged enough in PTF container {}".format(ptfhost.hostname))

    # check to see if iburst option is present
    ntp_add_help = duthost.command("config ntp add --help")
    ntp_add_iburst_present = False
    if "iburst" in ntp_add_help["stdout"]:
        ntp_add_iburst_present = True

    # setup ntp on dut to sync with ntp server
    config_facts = duthost.config_facts(host=duthost.hostname, source="running")['ansible_facts']
    ntp_servers = config_facts.get('NTP_SERVER', {})
    ptf_ntp_server = ptfhost.mgmt_ipv6 if ptf_use_ipv6 else ptfhost.mgmt_ip

    # The testbed deployment may already have the PTF configured as an NTP server. Keep that entry
    # instead of deleting and re-adding it. hostcfgd skips restarting chrony when NTP_SERVER matches
    # the table it last applied, while chrony renders chrony.conf from CONFIG_DB when it starts. A
    # restart for an earlier deletion can render the transient table without the PTF; the re-add then
    # restores the table hostcfgd last applied, so chrony is left without any source. Keeping the
    # entry also avoids two chrony restarts, which can hit the chrony.service start rate limit.
    kept_ntp_server = _find_ntp_server(ntp_servers, ptf_ntp_server)
    if kept_ntp_server is not None and \
            ntp_servers[kept_ntp_server] != ({"iburst": "on"} if ntp_add_iburst_present else {}):
        kept_ntp_server = None

    for ntp_server in ntp_servers:
        if ntp_server != kept_ntp_server:
            duthost.command("config ntp del %s" % ntp_server)

    if kept_ntp_server is None:
        duthost.command("config ntp add %s %s" % ("--iburst" if ntp_add_iburst_present else "", ptf_ntp_server))
    else:
        logger.info("Keep the PTF NTP server %s already configured on %s", kept_ntp_server, duthost.hostname)

    try:
        yield
    finally:
        restore_ntp_context(
            ptfhost, duthost, ptf_use_ipv6, ntp_conf_path, ntp_service_name,
            ntp_servers, ntp_add_iburst_present, ntp_conf_backup_path, kept_ntp_server)


def _find_ntp_server(ntp_servers, address):
    """Return the NTP_SERVER key that refers to address, comparing IP addresses in canonical form."""
    try:
        address_ip = ipaddress.ip_address(address)
    except ValueError:
        address_ip = None
    for ntp_server in ntp_servers:
        if ntp_server == address:
            return ntp_server
        if address_ip is None:
            continue
        try:
            if ipaddress.ip_address(ntp_server) == address_ip:
                return ntp_server
        except ValueError:
            continue
    return None


def restore_ntp_context(
        ptfhost, duthost, ptf_use_ipv6, ntp_conf_path, ntp_service_name,
        ntp_servers, ntp_add_iburst_present, ntp_conf_backup_path, kept_ntp_server=None):
    """Restore PTF and DUT NTP configuration after setup_ntp_context.

    kept_ntp_server is the original NTP_SERVER entry that setup_ntp_context kept as the PTF NTP server;
    it is left in place and only the other original servers are added back.
    """
    # stop ntp server
    ptfhost.service(name=ntp_service_name, state="stopped")

    # Restore the ntp config from the backup taken during setup, then remove
    # the backup. Using an atomic move here means any pre-existing package
    # defaults (e.g. ntpsec's `restrict 127.0.0.1` / `restrict ::1`) are
    # preserved regardless of what setup added or modified.
    ptfhost.command("mv -f {} {}".format(ntp_conf_backup_path, ntp_conf_path))

    # reset ntp client configuration
    if kept_ntp_server is None:
        duthost.command("config ntp del %s" % (ptfhost.mgmt_ipv6 if ptf_use_ipv6 else ptfhost.mgmt_ip))
    for ntp_server in ntp_servers:
        if ntp_server != kept_ntp_server:
            duthost.command("config ntp add %s %s" % ("--iburst" if ntp_add_iburst_present else "", ntp_server))
    # The time jump leads to exception in lldp_syncd. The exception has been handled by lldp_syncd,
    # but it will leave error messages in syslog, which will cause subsequent test cases to fail.
    # So we need to wait for a while to make sure the error messages are flushed.
    # The default update interval of lldp_syncd is 10 seconds, so we wait for 20 seconds here.
    time.sleep(20)


@pytest.fixture(scope="function")
def setup_ntp_func(ptfhost, duthosts, rand_one_dut_hostname, ptf_use_ipv6):
    with setup_ntp_context(ptfhost, duthosts[rand_one_dut_hostname], ptf_use_ipv6) as result:
        yield result


def get_ntp_daemon_in_use(host):
    ntpsec_conf_stat = host.stat(path="/etc/ntpsec/ntp.conf")
    if ntpsec_conf_stat["stat"]["exists"]:
        return NtpDaemon.NTPSEC
    chrony_conf_stat = host.stat(path="/etc/chrony/chrony.conf")
    if chrony_conf_stat["stat"]["exists"]:
        return NtpDaemon.CHRONY
    ntp_conf_stat = host.stat(path="/etc/ntp.conf")
    if ntp_conf_stat["stat"]["exists"]:
        return NtpDaemon.NTP
    pytest.fail("Unable to determine NTP daemon in use")


logger = logging.getLogger(__name__)


def check_ntp_sync_status(duthost):
    """Return True if the DUT is synchronized with its configured NTP server."""
    ntp_daemon = get_ntp_daemon_in_use(duthost)

    if ntp_daemon == NtpDaemon.CHRONY:
        ntp_status_cmd = "chronyc -c tracking"
    else:
        ntp_status_cmd = "ntpstat"

    ntp_status = duthost.command(ntp_status_cmd, module_ignore_errors=True)
    stdout = (ntp_status.get("stdout") or "").strip()
    stderr = (ntp_status.get("stderr") or "").strip()
    rc = ntp_status.get("rc", 0)

    if rc != 0 or not stdout:
        logger.info(
            "DUT %s NTP status check failed (cmd=%s, rc=%s, stdout=%r, stderr=%r).",
            duthost, ntp_status_cmd, rc, stdout, stderr)
        return False

    if ntp_daemon == NtpDaemon.CHRONY:
        if "Not synchronised" in stdout:
            logger.info("DUT %s is NOT synchronized.", duthost)
            return False
    elif "unsynchronised" in stdout:
        logger.info("DUT %s is NOT synchronized.", duthost)
        return False

    logger.info("DUT %s is synchronized with NTP server.", duthost)
    return True


@pytest.fixture(scope="module")
def ntp_daemon_in_use(duthost):
    return get_ntp_daemon_in_use(duthost)


def check_ntp_status(host, ntp_daemon_in_use):
    if ntp_daemon_in_use == NtpDaemon.CHRONY:
        res = host.command("timedatectl show -p NTPSynchronized --value")
        return res['stdout'] == "yes"
    elif ntp_daemon_in_use == NtpDaemon.NTP or ntp_daemon_in_use == NtpDaemon.NTPSEC:
        res = host.command("ntpstat", module_ignore_errors=True)
        return res['rc'] == 0
    else:
        return False


def check_max_root_dispersion(host, max_dispersion, ntp_daemon_in_use):
    if ntp_daemon_in_use == NtpDaemon.CHRONY:
        res = host.command("sudo chronyc -n -c ntpdata")
        root_dispersion = float(res["stdout"].split(",")[14]) / 100
        return root_dispersion < max_dispersion
    elif ntp_daemon_in_use == NtpDaemon.NTP or ntp_daemon_in_use == NtpDaemon.NTPSEC:
        res = host.shell("ntpq -c sysinfo | grep 'root dispersion' | awk '{ print $3; }'")
        root_dispersion = float(res["stdout"]) / 1000
        return root_dispersion < max_dispersion
    else:
        return False


def run_ntp(duthost, ntp_daemon_in_use):
    """ Verify that DUT is synchronized with configured NTP server """

    if ntp_daemon_in_use == NtpDaemon.NTPSEC:
        duthost.service(name='ntp', state='stopped')
        duthost.command("timeout 20 ntpd -gq -u ntpsec:ntpsec")
        duthost.service(name='ntp', state='restarted')
    elif ntp_daemon_in_use == NtpDaemon.NTP:
        duthost.service(name='ntp', state='stopped')
        ntp_uid = ":".join(duthost.command("getent passwd ntp")['stdout'].split(':')[2:4])
        duthost.command("timeout 20 ntpd -gq -u {}".format(ntp_uid))
        duthost.service(name='ntp', state='restarted')
    elif ntp_daemon_in_use == NtpDaemon.CHRONY:
        # In theory, we shouldn't need this once all NTP infra changes are in, and the
        # PTF container is always running a NTP server that the DUT can use, since the
        # time will always be synchronized. Until then, have an opportunistic makestep
        # (after a fixed 10-second sleep to let Chrony start and get the current time).
        time.sleep(10)
        # Any clock step, even one of zero seconds, makes the kernel mark the clock as
        # unsynchronized, so timedatectl reports NTPSynchronized=no until Chrony processes
        # its next NTP response, one polling interval later. Step only if Chrony still has
        # more than one second to correct.
        tracking = duthost.command("chronyc -c tracking", module_ignore_errors=True)["stdout"].split(",")
        try:
            step_needed = abs(float(tracking[4])) > 1
        except (IndexError, ValueError):
            step_needed = True
        if step_needed:
            duthost.command("sudo chronyc makestep", module_ignore_errors=True)
    pytest_assert(wait_until(720, 10, 0, check_ntp_status, duthost, ntp_daemon_in_use),
                  "NTP not in sync")
