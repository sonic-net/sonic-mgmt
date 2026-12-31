"""
Integration test for the configurable OpenSSH ListenAddress support
(SSH_SERVER|POLICIES > listen_addresses).

The test:
  1. Picks assigned management and/or loopback addresses (addresses that will
     keep working) and an assigned VLAN interface (gateway) address that will
     intentionally be left out of the configured list.
  2. Applies `listen_addresses` restricted to the management/loopback
     addresses only.
  3. Confirms SSH still succeeds through the management address (the only
     configured address the sonic-mgmt test runner actually has a network
     route to in kvmtest topologies - see point 4). Loopback addresses in
     the configured set are validated via `ss` only, the same as the
     omitted VLAN address below.
  4. Confirms sshd is no longer bound to the omitted VLAN address (checked
     via `ss` on the DUT itself, not by opening a connection to it - the
     sonic-mgmt test runner only has network reachability to the DUT's
     management network in kvmtest topologies, not to VLAN/data-plane or
     Loopback addresses, so an actual SSH/connection attempt to those
     addresses would fail for an unrelated reason regardless of sshd's
     bind state).
  5. Removes `listen_addresses` and confirms both IPv4/IPv6 wildcard
     listening is restored (via `ss`), which implicitly covers the
     previously-omitted VLAN address too.
  6. Always restores the original SSH_SERVER configuration in a `finally`
     block, even if an assertion fails, so the DUT is never left
     inaccessible. The management address is always part of the configured
     `listen_addresses` set, so ansible/mgmt connectivity (this test's own
     transport) is never at risk of being locked out.
"""
import ipaddress
import logging

import pytest

from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import wait_until, paramiko_ssh

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.disable_loganalyzer,
    pytest.mark.topology('t0', 't0-*'),
    pytest.mark.device_type('vs'),
]

SSH_SERVER_POLICIES_KEY = "SSH_SERVER|POLICIES"
HOSTCFGD_APPLY_TIMEOUT = 30
HOSTCFGD_APPLY_INTERVAL = 2
SSH_CONNECT_TIMEOUT = 10


def _get_listen_addresses_field(duthost):
    """ Return the current listen_addresses@ value (comma separated string,
        possibly empty) or None if the field isn't present. """
    result = duthost.shell(
        'sonic-db-cli CONFIG_DB HGET "{}" listen_addresses@'.format(SSH_SERVER_POLICIES_KEY),
        module_ignore_errors=True
    )
    value = result['stdout'].strip()
    return value if value else None


def _set_listen_addresses(duthost, addresses):
    duthost.shell(
        'sonic-db-cli CONFIG_DB HSET "{}" listen_addresses@ "{}"'.format(
            SSH_SERVER_POLICIES_KEY, ",".join(addresses))
    )


def _delete_listen_addresses(duthost):
    duthost.shell(
        'sonic-db-cli CONFIG_DB HDEL "{}" listen_addresses@'.format(SSH_SERVER_POLICIES_KEY),
        module_ignore_errors=True
    )


def _get_sshd_listen_bindings(duthost):
    """ Return the set of (addr, port) tuples sshd is currently bound to,
        parsed from `ss -lntp`. """
    result = duthost.shell("sudo ss -lntp | grep sshd", module_ignore_errors=True)
    bindings = set()
    for line in result['stdout_lines']:
        fields = line.split()
        if len(fields) < 4:
            continue
        local_addr_port = fields[3]
        # IPv6 addresses are wrapped in brackets: [::]:22 or [fe80::1]:22
        if local_addr_port.startswith('['):
            addr, _, port = local_addr_port.rpartition(']:')
            addr = addr.lstrip('[')
        else:
            addr, _, port = local_addr_port.rpartition(':')
        bindings.add((addr, port))
    return bindings


def _sshd_bound_addrs(duthost, port="22"):
    """ Return the set of addresses sshd is currently bound to on port. """
    return {addr for addr, p in _get_sshd_listen_bindings(duthost) if p == port}


def _sshd_bindings_match(duthost, expected_addrs, port="22"):
    """ Return True if sshd is currently bound to exactly expected_addrs on
        port. Callers are responsible for polling this via wait_until — this
        function itself does not wait. """
    return _sshd_bound_addrs(duthost, port) == set(expected_addrs)


def _get_host_namespace_addresses(duthost):
    """ Return the set of IP addresses assigned in the host namespace. """
    addresses = set()
    for line in duthost.shell("ip -o addr show")['stdout_lines']:
        fields = line.split()
        if len(fields) > 3 and fields[2] in ('inet', 'inet6'):
            addresses.add(str(ipaddress.ip_address(fields[3].split('/')[0])))
    return addresses


def _pick_assigned_addresses(duthost):
    """ Identify assigned management/loopback addresses to keep working, and
        an assigned VLAN interface (gateway) address to intentionally omit. """
    config_facts = duthost.config_facts(host=duthost.hostname, source="running")['ansible_facts']

    keep_addresses = []
    mgmt_ip = duthost.mgmt_ip
    if mgmt_ip:
        keep_addresses.append(str(ipaddress.ip_address(mgmt_ip)))

    for lo_name, lo_ips in config_facts.get('LOOPBACK_INTERFACE', {}).items():
        for ip_prefix in lo_ips:
            if '/' not in ip_prefix:
                continue
            addr = ipaddress.ip_address(ip_prefix.split('/')[0])
            # Skip the all-zeros loopback key entries (interface-only rows)
            if str(addr) not in keep_addresses:
                keep_addresses.append(str(addr))

    if duthost.is_multi_asic:
        # sshd/hostcfgd run in the host namespace, while Loopback addresses live in the ASIC namespaces;
        # hostcfgd rejects listen_addresses that are not assigned in the host namespace.
        host_addresses = _get_host_namespace_addresses(duthost)
        keep_addresses = [addr for addr in keep_addresses if addr in host_addresses]

    omit_address = None
    for vlan_name, vlan_ips in config_facts.get('VLAN_INTERFACE', {}).items():
        for ip_prefix in vlan_ips:
            if '/' not in ip_prefix:
                continue
            addr = ipaddress.ip_address(ip_prefix.split('/')[0])
            if isinstance(addr, ipaddress.IPv4Address):
                omit_address = str(addr)
                break
        if omit_address:
            break

    return keep_addresses, omit_address


@pytest.fixture
def restore_ssh_server_policies(duthosts, rand_one_dut_hostname):
    """ Always restore the original SSH_SERVER|POLICIES listen_addresses
        state, even if the test body raises. """
    duthost = duthosts[rand_one_dut_hostname]
    original_listen_addresses = _get_listen_addresses_field(duthost)
    try:
        yield
    finally:
        if original_listen_addresses is not None:
            _set_listen_addresses(duthost, original_listen_addresses.split(','))
            expected_addrs = original_listen_addresses.split(',')
        else:
            _delete_listen_addresses(duthost)
            expected_addrs = ["0.0.0.0", "::"]
        # Give hostcfgd time to re-apply the restored/removed configuration.
        # This is best-effort: we log rather than raise/assert here so a slow
        # convergence during teardown never masks an assertion failure raised
        # by the test body itself.
        restored = wait_until(HOSTCFGD_APPLY_TIMEOUT, HOSTCFGD_APPLY_INTERVAL, 0,
                              _sshd_bindings_match, duthost, expected_addrs)
        if not restored:
            logger.warning(
                "sshd did not converge to the restored listen_addresses %s within %ss",
                expected_addrs, HOSTCFGD_APPLY_TIMEOUT
            )


def test_ssh_listen_addresses(duthosts, rand_one_dut_hostname, creds, restore_ssh_server_policies):
    """
    Validate SSH_SERVER|POLICIES listen_addresses:
      - sshd only listens on the configured (assigned) addresses
      - SSH succeeds via the configured addresses
      - sshd is not bound to an assigned-but-omitted VLAN gateway address
        (checked via `ss`, not a live connection - see module docstring)
      - removing listen_addresses restores both IPv4/IPv6 wildcards
    """
    duthost = duthosts[rand_one_dut_hostname]
    dutuser = creds['sonicadmin_user']
    dutpass = creds['sonicadmin_password']
    mgmt_ip = str(ipaddress.ip_address(duthost.mgmt_ip)) if duthost.mgmt_ip else None

    keep_addresses, omit_address = _pick_assigned_addresses(duthost)
    pytest_assert(len(keep_addresses) > 0,
                  "Could not identify an assigned management/loopback address to keep listening on")
    if omit_address is None:
        pytest.skip("No VLAN gateway address available to use as omit target")

    # Sanity: sshd should currently be listening on the wildcards (default,
    # untouched state) before we narrow it down.
    logger.info("Configuring listen_addresses={} (omitting VLAN address {})".format(
        keep_addresses, omit_address))
    _set_listen_addresses(duthost, keep_addresses)

    pytest_assert(
        wait_until(HOSTCFGD_APPLY_TIMEOUT, HOSTCFGD_APPLY_INTERVAL, 0,
                   _sshd_bindings_match, duthost, keep_addresses),
        "sshd did not converge to listening only on the configured addresses {}".format(keep_addresses)
    )

    # SSH must succeed through the management address. Other configured
    # (kept) addresses - e.g. Loopback - are not routable from the
    # sonic-mgmt test runner in kvmtest topologies, so they're validated via
    # `ss` bind-state only (see module docstring), the same as the omitted
    # VLAN address below.
    pytest_assert(mgmt_ip in keep_addresses,
                  "Management address {} unexpectedly missing from configured listen_addresses {}".format(
                      mgmt_ip, keep_addresses))
    ssh = None
    try:
        ssh = paramiko_ssh(mgmt_ip, dutuser, [dutpass] + creds.get("ansible_altpasswords", []))
    except Exception as e:
        pytest.fail("SSH via configured listen address {} failed unexpectedly: {}".format(mgmt_ip, e))
    finally:
        if ssh:
            ssh.close()

    # sshd must no longer be bound to the intentionally omitted VLAN gateway
    # address. Checked purely via `ss` on the DUT (over the already-open
    # mgmt SSH/ansible connection) rather than by opening a new connection
    # to that address: the sonic-mgmt test runner has no network route to
    # VLAN/data-plane addresses in kvmtest topologies, so attempting to
    # connect there would fail for an unrelated reason regardless of sshd's
    # actual bind state.
    bound_addrs = _sshd_bound_addrs(duthost)
    pytest_assert(omit_address not in bound_addrs,
                  "sshd is unexpectedly still bound to the omitted VLAN address {}".format(omit_address))

    # Remove listen_addresses entirely and confirm both wildcards are
    # restored. A wildcard bind is reported by `ss` as "0.0.0.0"/"::", not
    # as every assigned address, so this implicitly covers the previously
    # omitted VLAN address too.
    logger.info("Removing listen_addresses to confirm wildcard listeners are restored")
    _delete_listen_addresses(duthost)
    pytest_assert(
        wait_until(HOSTCFGD_APPLY_TIMEOUT, HOSTCFGD_APPLY_INTERVAL, 0,
                   _sshd_bindings_match, duthost, ["0.0.0.0", "::"]),
        "sshd did not restore the IPv4/IPv6 wildcard listeners after removing listen_addresses"
    )
