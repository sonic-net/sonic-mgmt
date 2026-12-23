"""
Shared Redfish test utilities for SONiC BMC Redfish API tests.
"""
import ast
import email.utils
import ipaddress
import logging
import os
import shlex
import socket
import ssl

import requests
from cryptography import x509

from tests.common.cert_utils import TlsCertificateGenerator
from tests.common.helpers.assertions import pytest_assert, pytest_require
from tests.common.helpers.sonic_db import STATE_DB, redis_del, redis_hgetall, redis_keys
from tests.common.utilities import wait_until

logger = logging.getLogger(__name__)


BMC_TEST_CA_NAME = "SONiC BMC Test CA"

# The standard HTTPS port, left out of URLs that use it.
DEFAULT_PORT = 443


# HOST_STATE|switch-host device_power_state values bmcctld leaves once an action
# has completed, with the device_status each goes with (pmon-bmc-design.md DB
# schema). The value names the last action, so whether the host is on follows
# from device_status, which is how sonic-dbus-bridge resolves it as well.
HOST_FINAL_POWER_STATES = {
    "POWERED_ON": "ONLINE",
    "POWER_CYCLE": "ONLINE",
    "POWERED_OFF": "OFFLINE",
    "GRACEFUL_SHUTDOWN": "OFFLINE",
}


def host_is_settled_on(host_state):
    """True when HOST_STATE|switch-host shows the switch host on with no action in flight."""
    power_state = host_state.get("device_power_state")
    return HOST_FINAL_POWER_STATES.get(power_state) == "ONLINE" and host_state.get("device_status") == "ONLINE"


REDFISH_ROOT = "/redfish/v1"
BMCWEB_CONTAINER = "redfish"

BMCWEB_READY_TIMEOUT = 60
BMCWEB_READY_POLL = 2


def redfish_netloc(host, port=DEFAULT_PORT):
    """Host and port for a Redfish URL, bracketing IPv6 and omitting 443."""
    try:
        if ipaddress.ip_address(host).version == 6:
            host = "[{}]".format(host)
    except ValueError:
        pass  # a hostname rather than an address literal: used as is
    return host if int(port) == DEFAULT_PORT else "{}:{}".format(host, port)


def redfish_url(bmc_ip, path, port=DEFAULT_PORT):
    """Build a full https URL for a Redfish path on the BMC."""
    return "https://{}{}".format(redfish_netloc(bmc_ip, port), path)


class RedfishClient:
    """HTTP client for Redfish API calls using mTLS client-certificate auth."""

    def __init__(self, bmc_ip, cert, key, ca, timeout=30, port=DEFAULT_PORT):
        self.base_url = "https://{}".format(redfish_netloc(bmc_ip, port))
        self.cert = (cert, key)
        self.verify = ca
        self.timeout = timeout

    def _request(self, method, path, **kwargs):
        kwargs.setdefault("timeout", self.timeout)
        return requests.request(
            method, self.base_url + path,
            cert=self.cert, verify=self.verify,
            **kwargs,
        )

    def get(self, path, **kwargs):
        return self._request("GET", path, **kwargs)

    def post(self, path, json=None, **kwargs):
        return self._request("POST", path, json=json, **kwargs)

    def patch(self, path, json=None, **kwargs):
        return self._request("PATCH", path, json=json, **kwargs)

    def delete(self, path, **kwargs):
        return self._request("DELETE", path, **kwargs)


def assert_field_equals(body, field, expected):
    """Assert a top-level field equals an expected value."""
    actual = body.get(field, "")
    pytest_assert(
        actual == expected,
        "Field '{}' must be {!r}, got: {!r}".format(field, expected, actual)
    )


def assert_field_contains(body, field, substring):
    """Assert a top-level field contains a substring."""
    actual = body.get(field, "")
    pytest_assert(
        substring in actual,
        "Field '{}' must contain {!r}, got: {!r}".format(field, substring, actual)
    )


def assert_field_nonempty(body, field):
    """Assert a top-level field is a non-empty string."""
    actual = body.get(field, "")
    pytest_assert(
        isinstance(actual, str) and len(actual) > 0,
        "Field '{}' must be a non-empty string, got: {!r}".format(field, actual)
    )


def assert_field_in(body, field, valid_values):
    """Assert a top-level field is one of the valid values."""
    actual = body.get(field, "")
    pytest_assert(
        actual in valid_values,
        "Field '{}' must be one of {}, got: {!r}".format(field, valid_values, actual)
    )


def assert_status_ok(response, path):
    """Assert HTTP 200 from a given path."""
    pytest_assert(
        response.status_code == 200,
        "Expected HTTP 200 from {}, got: {}".format(path, response.status_code)
    )


def assert_member_count(body, minimum=1):
    """Assert Members@odata.count >= minimum and Members array has entries."""
    count = body.get("Members@odata.count", 0)
    pytest_assert(
        count >= minimum,
        "Members@odata.count must be >= {}, got: {}".format(minimum, count)
    )


def assert_no_content(response, path):
    """Assert HTTP 204 with an empty body from a given path."""
    pytest_assert(
        response.status_code == 204,
        "Expected HTTP 204 from {}, got: {} body={!r}".format(
            path, response.status_code, response.text[:500])
    )
    pytest_assert(
        not response.content,
        "Expected empty body with HTTP 204 from {}, got: {!r}".format(path, response.text[:500])
    )


def assert_redfish_error(response, status, message, message_args=None, prop=None):
    """Assert a Redfish error response carrying the given registry message.

    bmcweb reports some errors under body["error"] ("code" plus
    "@Message.ExtendedInfo") and property-scoped ones under
    "<prop>@Message.ExtendedInfo". With prop given only that annotation is
    searched; without it every ExtendedInfo list in the body is. MessageId is
    matched on its ".<message>" suffix so a Base registry version bump does
    not break callers.
    """
    pytest_assert(
        response.status_code == status,
        "Expected HTTP {}, got: {} body={!r}".format(status, response.status_code, response.text[:500])
    )
    try:
        body = response.json()
    except ValueError:
        body = None
    pytest_assert(
        isinstance(body, dict),
        "Expected a Redfish error object, got: {!r}".format(response.text[:300])
    )
    suffix = ".{}".format(message)
    if prop:
        infos = body.get("{}@Message.ExtendedInfo".format(prop), [])
    else:
        infos = list(body.get("error", {}).get("@Message.ExtendedInfo", []))
        for key, value in body.items():
            if key.endswith("@Message.ExtendedInfo") and isinstance(value, list):
                infos.extend(value)
    matched = [i for i in infos if i.get("MessageId", "").endswith(suffix)]
    pytest_assert(
        matched,
        "No ExtendedInfo entry with MessageId ending {!r} in: {!r}".format(suffix, body)
    )
    if message_args is not None:
        pytest_assert(
            any(i.get("MessageArgs") == message_args for i in matched),
            "MessageArgs must be {!r}, got: {!r}".format(
                message_args, [i.get("MessageArgs") for i in matched])
        )


def assert_retry_after(response, path):
    """Assert a 503 carries a Retry-After header in either RFC 9110 form.

    The value is delay-seconds (a non-negative integer) or an HTTP-date. The
    sonic-redfish only promises the header, so any valid value is accepted.
    Returns the header value as sent.
    """
    value = response.headers.get("Retry-After")
    pytest_assert(
        value is not None,
        "HTTP 503 from {} must carry Retry-After, got headers: {}".format(path, dict(response.headers))
    )
    value = value.strip()
    # isdigit() alone also accepts digits int() rejects, such as superscripts.
    if value.isascii() and value.isdigit():
        return value
    try:
        parsed = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError):
        parsed = None
    pytest_assert(
        parsed is not None,
        "Retry-After from {} must be delay-seconds or an HTTP-date, got: {!r}".format(path, value)
    )
    return value


def assert_bridge_down_response(response, path):
    """Assert the answer to a request made while sonic-dbus-bridge is off the bus.

    Only the 503 the forward itself produces carries Retry-After. A 401 or 500
    from the mTLS user lookup leaves the header unchecked, which is logged as
    a warning so a run where it was never verified can be found.
    """
    pytest_assert(
        response.status_code in BRIDGE_DOWN_STATUSES,
        "Expected one of {} from {} with {} stopped, got: {} body={!r}".format(
            BRIDGE_DOWN_STATUSES, path, BRIDGE_SERVICE, response.status_code, response.text[:300])
    )
    if response.status_code == 503:
        logger.info("503 from %s carries Retry-After: %s", path, assert_retry_after(response, path))
    else:
        logger.warning("Retry-After not verified: %s answered %s with %s stopped, not 503",
                       path, response.status_code, BRIDGE_SERVICE)


# CONFIG_DB LEAK_CONTROL_POLICY is a single-row table. The CLI and the YANG
# model use the row "policy"; bmcctld reads that row first and then two legacy
# rows, so the same order is used here.
LEAK_CONTROL_POLICY_TABLE = "LEAK_CONTROL_POLICY"
LEAK_CONTROL_POLICY_KEYS = (
    LEAK_CONTROL_POLICY_TABLE + "|policy",
    LEAK_CONTROL_POLICY_TABLE + "|" + LEAK_CONTROL_POLICY_TABLE,
    LEAK_CONTROL_POLICY_TABLE + "|",
)
# bmcctld defaults for the rack manager fields (pmon-bmc-design.md 2.3.1).
RACK_MGR_POLICY_DEFAULTS = {
    "rack_mgr_leak_policy": "enabled",
    "rack_mgr_critical_alert_action": "syslog_only",
    "rack_mgr_major_alert_action": "syslog_only",
    "rack_mgr_minor_alert_action": "syslog_only",
}
# The only alert action that leaves the switch host running.
HOST_SAFE_ALERT_ACTION = "syslog_only"


def _config_db_hash(duthost, key):
    """One CONFIG_DB hash as a dict: {} when the key is absent, None when it cannot be read.

    sonic-db-cli prints a hash as a Python dict and an absent key as {}. A
    failed command, empty output or anything else is reported as unreadable,
    so a caller never takes a failed read for an unset policy.
    """
    res = duthost.shell("sonic-db-cli CONFIG_DB HGETALL {}".format(shlex.quote(key)), module_ignore_errors=True)
    out = (res.get("stdout") or "").strip()
    if res.get("rc") != 0 or not out:
        logger.warning("Could not read CONFIG_DB %s: rc=%s stdout=%r stderr=%r",
                       key, res.get("rc"), out, res.get("stderr"))
        return None
    try:
        parsed = ast.literal_eval(out)
    except (ValueError, SyntaxError):
        parsed = None
    if not isinstance(parsed, dict):
        logger.warning("Could not parse CONFIG_DB %s: %r", key, out)
        return None
    return {str(field): str(value) for field, value in parsed.items()}


def rack_mgr_alert_policy(duthost):
    """Effective rack manager alert policy as bmcctld resolves it, or None when it cannot be read.

    The first existing row of LEAK_CONTROL_POLICY_KEYS is laid over the
    bmcctld defaults. Read-only.
    """
    policy = dict(RACK_MGR_POLICY_DEFAULTS)
    for key in LEAK_CONTROL_POLICY_KEYS:
        row = _config_db_hash(duthost, key)
        if row is None:
            return None
        if row:
            policy.update({field: value for field, value in row.items() if field in policy})
            break
    return policy


def alert_severities(payload):
    """Lower-cased Severity values a SubmitAlert payload carries, at any depth."""
    found = set()
    pending = [payload]
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            for name, value in node.items():
                if name == "Severity" and isinstance(value, str):
                    found.add(value.lower())
                else:
                    pending.append(value)
        elif isinstance(node, list):
            pending.extend(node)
    return found


def host_unsafe_alert_actions(policy, severities):
    """The {field: action} pairs under which bmcctld would act on the switch host.

    bmcctld ignores rack manager alerts when rack_mgr_leak_policy is disabled.
    Otherwise it dispatches rack_mgr_<severity>_alert_action for a CRITICAL,
    MAJOR or MINOR alert, and only syslog_only leaves the host alone.
    """
    if policy.get("rack_mgr_leak_policy") == "disabled":
        return {}
    unsafe = {}
    for severity in sorted(severities):
        field = "rack_mgr_{}_alert_action".format(severity)
        if field in RACK_MGR_POLICY_DEFAULTS and policy.get(field) != HOST_SAFE_ALERT_ACTION:
            unsafe[field] = policy.get(field)
    return unsafe


def require_host_safe_rack_mgr_alerts(duthost, payload):
    """Skip unless sending `payload` to SONiC.SubmitAlert cannot make bmcctld act on the switch host.

    Every severity in the payload is checked against its own action. The test
    is also skipped when the policy cannot be read: an unknown policy is never
    taken as permission to inject an alert. Returns the effective policy.
    """
    policy = rack_mgr_alert_policy(duthost)
    pytest_require(policy is not None,
                   "CONFIG_DB {} could not be read; refusing to inject a rack manager alert".format(
                       LEAK_CONTROL_POLICY_TABLE))
    severities = alert_severities(payload)
    logger.info("Effective rack manager alert policy: %s; payload severities: %s", policy, sorted(severities))
    unsafe = host_unsafe_alert_actions(policy, severities)
    pytest_require(not unsafe,
                   "{} {} would act on the switch host; refusing to inject a rack manager alert".format(
                       LEAK_CONTROL_POLICY_TABLE, unsafe))
    return policy


def best_effort(fn, *args, **kwargs):
    """Run a teardown step, log and swallow any exception so later steps still run."""
    try:
        return fn(*args, **kwargs)
    except Exception as e:
        logger.warning("Teardown step %s(%s) failed: %s",
                       getattr(fn, "__name__", fn), args, e)
        return None


def _bmcweb_running(bmc_duthost):
    """True iff `supervisorctl status bmcweb` reports RUNNING in the redfish container.

    Used as the wait_until condition.
    """
    res = bmc_duthost.shell(
        "docker exec {} supervisorctl status bmcweb".format(BMCWEB_CONTAINER),
        module_ignore_errors=True,
    )
    return res["rc"] == 0 and "RUNNING" in res["stdout"]


# --- Certificate provisioning (staging pipeline) -----------------------------
# Helpers used by bmc_tls_certs to drive the pipeline the way a provisioning
# agent does, and by the tests to inspect what the pipeline produced.

REDFISH_CERTS_TABLE = "REDFISH|certs"
REDFISH_CONFIG_TABLE = "REDFISH|config"
CERT_STATUS_KEY = "REDFISH_CERT_STATUS|global"

# Common name the tests issue client certificates with, and configure the
# device to trust.
CLIENT_CN = "bmcweb"

# CONFIG_DB fields the tests overwrite. They are recorded before the run and
# put back afterwards: the suite borrows these tables from the device rather
# than owning them, so a device that arrived with its own Redfish
# configuration must leave with it intact.
OWNED_FIELDS = {
    REDFISH_CERTS_TABLE: ("server_crt", "server_key", "ca_crt", "client_crt_cname"),
    REDFISH_CONFIG_TABLE: ("port",),
}

# Delivery paths the tests configure in REDFISH|certs. They are where the REST
# API server's certificates live, which an unconfigured device must ignore.
DELIVERY_DIR = "/etc/sonic/credentials"
DELIVERED_SERVER_CRT = "{}/restapiserver.crt".format(DELIVERY_DIR)
DELIVERED_SERVER_KEY = "{}/restapiserver.key".format(DELIVERY_DIR)
DELIVERED_CA_CRT = "{}/restapica.crt".format(DELIVERY_DIR)

# Local file names the generator writes, and that deliver_certs() copies to the
# configured paths above.
CA_CERT_NAME = "CA-cert.pem"
CA_KEY_NAME = "CA-key.pem"
SERVER_CERT_NAME = "server-cert.pem"
SERVER_KEY_NAME = "server-key.pem"
CLIENT_CERT_NAME = "client-cert.pem"
CLIENT_KEY_NAME = "client-key.pem"

STAGED_SERVER_PEM = "/etc/ssl/certs/https/server.pem"
STAGED_CA_CRT = "/etc/ssl/certs/authority/CA-cert.pem"
PROVISIONED_MARKER = "/var/lib/bmcweb/provisioned"
STAGING_STAMP = "/var/lib/bmcweb/.staged-credentials.stamp"

# What the guard logs when it re-stages before starting bmcweb.
GUARD_RESTAGE_LOG = "guard: staged certificates missing or invalid; re-staging from source"

# The watcher reconciles at least once a minute, so allow two intervals plus
# the bmcweb bounce before calling a staging failure.
STAGING_TIMEOUT = 150
STAGING_POLL = 5


def listening_port(duthost):
    """Port bmcweb listens on, as an integer, or 0 when it is not listening.

    The redfish container runs on host networking, so bmcweb's listener is
    visible in the host's socket table.
    """
    out = duthost.shell("sudo ss -Hltnp", module_ignore_errors=True)["stdout"]
    for line in out.splitlines():
        fields = line.split()
        if len(fields) >= 4 and '"bmcweb"' in line:
            return int(fields[3].rsplit(":", 1)[-1])
    return 0


def configured_port(duthost):
    """The port CONFIG_DB asks for, validated the way the container does it.

    An unset, non-numeric or out-of-range value means the standard port.
    """
    value = db_get(duthost, "CONFIG_DB", REDFISH_CONFIG_TABLE, "port")
    return int(value) if value.isdigit() and 1 <= int(value) <= 65535 else DEFAULT_PORT


def db_get(duthost, db, key, field):
    """Read one hash field from a database on the BMC."""
    res = duthost.shell('sonic-db-cli -s {db} hget "{key}" {field}'.format(
        db=db, key=key, field=field), module_ignore_errors=True)
    return res["stdout"].strip()


def db_set(duthost, db, key, **fields):
    """Write hash fields to a database on the BMC."""
    pairs = " ".join('{} "{}"'.format(f, v) for f, v in fields.items())
    duthost.shell('sonic-db-cli -s --authenticate {db} hset "{key}" {pairs}'.format(
        db=db, key=key, pairs=pairs))


def db_hdel(duthost, db, key, field):
    """Remove one hash field. Redis drops the key when its last field goes."""
    best_effort(duthost.shell, 'sonic-db-cli -s --authenticate {db} hdel "{key}" {field}'.format(
        db=db, key=key, field=field), module_ignore_errors=True)


def snapshot_redfish_config(duthost):
    """Record the REDFISH CONFIG_DB fields the tests are about to overwrite."""
    snapshot = {}
    for table, fields in OWNED_FIELDS.items():
        for field in fields:
            command = 'sonic-db-cli -s CONFIG_DB {{}} "{}" {}'.format(table, field)
            reply = duthost.shell(command.format("hexists"))["stdout"].strip().lower()
            if reply not in ("0", "1", "false", "true"):
                raise RuntimeError("Unexpected HEXISTS reply for {}.{}: {!r}".format(table, field, reply))
            exists = reply in ("1", "true")
            snapshot[table, field] = duthost.shell(command.format("hget"))["stdout"].rstrip("\n") if exists else None
    return snapshot


def restore_redfish_config(duthost, snapshot):
    """Put the recorded fields back, clearing the ones that were unset.

    Deleting the tables outright would be wrong: a field that held an
    operator's value before the run has to come back, and one that was never
    set has to go. Writing back what was read does both, whether or not the
    original value was ever saved to disk.
    """
    for (table, field), value in sorted(snapshot.items()):
        if value is not None:
            duthost.shell("sonic-db-cli -s --authenticate CONFIG_DB hset {} {} {}".format(
                shlex.quote(table), shlex.quote(field), shlex.quote(value)))
        else:
            duthost.shell('sonic-db-cli -s --authenticate CONFIG_DB hdel "{}" {}'.format(table, field))


def cert_status(duthost, field):
    """Read one field of the Redfish certificate status in STATE_DB."""
    return db_get(duthost, "STATE_DB", CERT_STATUS_KEY, field)


def _in_sync(duthost):
    return cert_status(duthost, "in_sync") == "true"


def place_file(duthost, local_path, remote):
    """Copy a file to the BMC and move it into place in one step.

    The copy lands next to its target, so the final move is a rename on the
    same filesystem and the watcher never sees a partially written file.
    """
    tmp = os.path.join(os.path.dirname(remote), ".{}.tmp".format(os.path.basename(remote)))
    duthost.copy(src=str(local_path), dest=tmp)
    duthost.shell("mv -f {} {}".format(tmp, remote))


def deliver_certs(duthost, cert_dir, server_crt=SERVER_CERT_NAME,
                  server_key=SERVER_KEY_NAME, ca_crt=CA_CERT_NAME):
    """Place certificates at the configured delivery paths, as an agent would."""
    for local, remote in (
        (server_crt, DELIVERED_SERVER_CRT),
        (server_key, DELIVERED_SERVER_KEY),
        (ca_crt, DELIVERED_CA_CRT),
    ):
        place_file(duthost, cert_dir / local, remote)


def applied_fingerprint(duthost):
    """Fingerprint of the certificate set the pipeline last applied."""
    return cert_status(duthost, "applied_fingerprint")


def wait_for_staging(duthost, timeout=STAGING_TIMEOUT, changed_from=None):
    """Wait until the pipeline reports the delivered certificates as applied.

    in_sync can still be true from the previous delivery until the watcher
    handles the new one. A caller that has just delivered different content
    passes the fingerprint read before the delivery, and the wait then also
    requires the applied set to have moved off it.
    """
    def applied():
        return _in_sync(duthost) and (changed_from is None or
                                      applied_fingerprint(duthost) != changed_from)
    return wait_until(timeout, STAGING_POLL, 0, applied)


# Files the suite overwrites or removes. A device that arrives provisioned keeps
# its own certificates and marker: they are set aside before the run and put
# back afterwards. The backups sit next to the originals, so a reboot during
# the run does not lose them.
DEVICE_STATE_FILES = (DELIVERED_SERVER_CRT, DELIVERED_SERVER_KEY, DELIVERED_CA_CRT,
                      PROVISIONED_MARKER, STAGING_STAMP)
BACKUP_SUFFIX = ".sonic-mgmt.bak"


def back_up_device_state(duthost):
    """Back up device state, rolling back only this attempt's partial backups."""
    # Preflight every destination before creating any backup. A stale backup on
    # a later path must not leave new backups behind on earlier paths.
    for path in DEVICE_STATE_FILES:
        backup = path + BACKUP_SUFFIX
        pytest_assert(not duthost.stat(path=backup)["stat"]["exists"],
                      "Device state backup already exists: {}".format(backup))

    saved = []
    created = []
    try:
        for path in DEVICE_STATE_FILES:
            if duthost.stat(path=path)["stat"]["exists"]:
                backup = path + BACKUP_SUFFIX
                # A failed copy can leave a partial destination, so track it
                # before copying, not only after a successful return.
                created.append(backup)
                duthost.shell("cp -a {} {}".format(path, backup))
                saved.append(path)
    except Exception:
        for backup in created:
            try:
                duthost.shell("rm -f {}".format(backup))
            except Exception:
                logger.exception("Failed to remove partial backup: %s", backup)
        raise
    if saved:
        logger.info("Set aside existing device state: {}".format(", ".join(saved)))
    return saved


def restore_device_state(duthost, saved):
    """Put back what back_up_device_state() set aside."""
    for path in saved:
        duthost.shell("mv -f {0}{1} {0}".format(path, BACKUP_SUFFIX))


def reset_to_bootstrap(duthost, snapshot, saved=()):
    """Return the BMC to the state it was in before the suite ran.

    The provisioned marker is one-way by design, so the suite's own marker must
    be removed or every later module inherits a fail-closed device. Whatever the
    device had before the run is then put back, so a provisioned device comes
    back provisioned with its own certificates. Recreating the container clears
    the staged files and bmcweb's persistent configuration with them.
    """
    # Stop the watcher before restoring files/markers: it must not reconcile a
    # partially restored set. Failure to stop is fatal; do not race it on disk.
    duthost.shell("systemctl stop redfish")
    errors = []

    def restore_step(fn, *args):
        try:
            fn(*args)
        except Exception as error:
            logger.error("Redfish restoration failed: %s", error)
            errors.append(str(error))

    for path in DEVICE_STATE_FILES:
        if path in saved:
            restore_step(restore_device_state, duthost, [path])
        else:
            restore_step(duthost.shell, "rm -f {}".format(path))
    for key, value in snapshot.items():
        restore_step(restore_redfish_config, duthost, {key: value})
    restore_step(duthost.shell, "docker rm -f {}".format(BMCWEB_CONTAINER))
    # Earlier restarts may have exhausted systemd's start limit. Clear it for
    # this deliberate restoration start, but still report reset/start failures.
    restore_step(duthost.shell, "systemctl reset-failed redfish.service")
    restore_step(duthost.shell, "systemctl start redfish")
    if not wait_until(BMCWEB_READY_TIMEOUT, BMCWEB_READY_POLL, 0, _bmcweb_running, duthost):
        errors.append("bmcweb did not restart after restoring device state")
    pytest_assert(not errors, "Failed to restore Redfish device state: {}".format("; ".join(errors)))


# --- Lifecycle helpers -------------------------------------------------------
# Used by the tests that drive the device through restarts, container
# recreation and the fail-closed state.

# A privileged Redfish path. The service root is deliberately not used for
# authorization checks: Redfish defines ServiceRoot as requiring no
# privileges, so it answers 200 even for an identity with no privileges.
PRIVILEGED_PATH = "{}/Managers".format(REDFISH_ROOT)

BRIDGE_SERVICE = "sonic-dbus-bridge"
BRIDGE_STATE_TIMEOUT = 30
BRIDGE_RECOVERY_TIMEOUT = 60
# With the bridge off the bus the mTLS user lookup can fail before a request is
# forwarded, so 500 or 401 are as valid as the 503 the forward itself produces.
BRIDGE_DOWN_STATUSES = (401, 500, 503)

BMCCTLD = "bmcctld"
BMCCTLD_TIMEOUT = 120

# Host power commands sonic-dbus-bridge publishes in STATE_DB for bmcctld.
COMMAND_KEY_GLOB = "RACK_MANAGER_COMMAND|*"
# status values bmcctld leaves on a command it has finished with.
COMMAND_TERMINAL_STATUSES = ("DONE", "FAILED")
COMMAND_ROW_TIMEOUT = 30
COMMAND_DONE_TIMEOUT = 60


def is_bmcctld_running(duthost):
    """True when bmcctld is RUNNING in the pmon container."""
    status, _ = duthost.get_pmon_daemon_status(BMCCTLD)
    return status == "RUNNING"


def command_keys(duthost):
    """The RACK_MANAGER_COMMAND keys in STATE_DB."""
    return set(redis_keys(duthost, STATE_DB, COMMAND_KEY_GLOB))


def command_done(duthost, key):
    """True once bmcctld has completed or failed the command row `key`."""
    return redis_hgetall(duthost, STATE_DB, key).get("status") in COMMAND_TERMINAL_STATUSES


def wait_for_new_commands_done(duthost, keys_before):
    """Wait for an accepted reset's command row to be published and finished by a running bmcctld.

    The bridge publishes the row after bmcweb has answered, and bmcctld writes
    its status when it finishes, so a row deleted earlier than that would be
    missed or written back.
    """
    def _new_keys():
        return command_keys(duthost) - keys_before

    return (wait_until(COMMAND_ROW_TIMEOUT, 1, 0, _new_keys)
            and wait_until(COMMAND_DONE_TIMEOUT, 2, 0, lambda: all(command_done(duthost, key) for key in _new_keys())))


def remove_new_commands(duthost, keys_before):
    """Delete every RACK_MANAGER_COMMAND row created since `keys_before` was read."""
    for key in command_keys(duthost) - keys_before:
        logger.info("Removing %s: %s", key, redis_hgetall(duthost, STATE_DB, key))
        redis_del(duthost, STATE_DB, key)


def supervisor(duthost, action, program):
    """Run a supervisorctl action on a program inside the redfish container."""
    return duthost.shell(
        "docker exec {} supervisorctl {} {}".format(BMCWEB_CONTAINER, action, program),
        module_ignore_errors=True)["stdout"]


def program_state(duthost, program):
    """RUNNING / FATAL / EXITED / ... for a program in the redfish container."""
    out = supervisor(duthost, "status", program)
    parts = out.split()
    return parts[1] if len(parts) > 1 else ""


def wait_for_program(duthost, program, state, timeout=BMCWEB_READY_TIMEOUT):
    return wait_until(timeout, BMCWEB_READY_POLL, 0,
                      lambda: program_state(duthost, program) == state)


def recreate_container(duthost):
    """Recreate the redfish container, as an image change or port change does.

    reset-failed first: repeatedly driving bmcweb into FATAL during these tests
    trips systemd's start limit, which would otherwise fail the restart for a
    reason unrelated to what is being tested.
    """
    duthost.shell("systemctl reset-failed redfish.service", module_ignore_errors=True)
    duthost.shell("systemctl stop redfish", module_ignore_errors=True)
    duthost.shell("docker rm -f {}".format(BMCWEB_CONTAINER), module_ignore_errors=True)
    duthost.shell("systemctl start redfish", module_ignore_errors=True)


def remove_delivered_certs(duthost):
    """Remove the delivered certificates, leaving the staged copies alone."""
    duthost.shell("rm -f {} {} {}".format(
        DELIVERED_SERVER_CRT, DELIVERED_SERVER_KEY, DELIVERED_CA_CRT),
        module_ignore_errors=True)


def remove_staged_certs(duthost):
    """Remove the staged server PEM inside the container."""
    duthost.shell("docker exec {} rm -f {}".format(BMCWEB_CONTAINER, STAGED_SERVER_PEM),
                  module_ignore_errors=True)


def corrupt_staged_cert(duthost):
    """Replace the staged server PEM inside the container with bytes that are not valid PEM."""
    duthost.shell("docker exec {} sh -c \"printf 'not a certificate' > {}\"".format(
        BMCWEB_CONTAINER, STAGED_SERVER_PEM))


def syslog_line_count(duthost):
    """Number of lines in the BMC syslog, to look only at what is logged after it."""
    return int(duthost.shell("sudo wc -l /var/log/syslog")["stdout"].split()[0])


def logged_since(duthost, start, text):
    """True when syslog has a line containing text after line number start."""
    res = duthost.shell("sudo tail -n +{} /var/log/syslog | grep -F -- '{}'".format(start + 1, text),
                        module_ignore_errors=True)
    return res["rc"] == 0


def restore_delivered_certs(duthost, cert_dir):
    """Put the generated certificates back at the delivery paths."""
    duthost.shell("mkdir -p {}".format(DELIVERY_DIR))
    deliver_certs(duthost, cert_dir)


# --- Trusted common name helpers --------------------------------------------


def set_trusted_cnames(duthost, value):
    """Configure the trusted client common names and apply them.

    The list is read once when sonic-dbus-bridge starts, the way the REST API
    server takes its own trusted names, so a change only takes effect after
    that service restarts. Pass None to remove the setting entirely.
    """
    if value is None:
        duthost.shell('sonic-db-cli -s --authenticate CONFIG_DB hdel "{}" client_crt_cname'.format(
            REDFISH_CERTS_TABLE), module_ignore_errors=True)
    else:
        db_set(duthost, "CONFIG_DB", REDFISH_CERTS_TABLE, client_crt_cname=value)

    supervisor(duthost, "restart", BRIDGE_SERVICE)
    return wait_for_program(duthost, BRIDGE_SERVICE, "RUNNING")


# --- Negative input and observability helpers --------------------------------

def bmcweb_pid(duthost):
    """PID of the running bmcweb, or empty when it is not running.

    Used to prove bmcweb was not bounced: a changed PID means a restart.
    """
    tokens = supervisor(duthost, "status", "bmcweb").split()
    # RUNNING reads "bmcweb RUNNING pid 123, uptime ...". Any other state has
    # no pid token, and a date in its description must not be taken for one.
    if "pid" in tokens[:-1]:
        value = tokens[tokens.index("pid") + 1].rstrip(",")
        if value.isdigit():
            return value
    return ""


def served_serial(duthost):
    """Serial of the staged server certificate, read inside the container.

    This is what bmcweb loads when it starts, not necessarily what it is
    serving now; live_serial() reads the certificate from the listener.
    """
    out = duthost.shell(
        "docker exec {} openssl x509 -noout -serial -in {}".format(
            BMCWEB_CONTAINER, STAGED_SERVER_PEM), module_ignore_errors=True)["stdout"]
    return out.strip().split("=")[-1]


def live_serial(bmc_ip, port):
    """Serial of the certificate bmcweb presents in a TLS handshake, or None.

    Nothing is verified: the point is to see which certificate is on the
    wire, whoever issued it. None means nothing completed a handshake.
    """
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((bmc_ip, int(port)), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=bmc_ip) as tls:
                der = tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError):
        return None
    return x509.load_der_x509_certificate(der).serial_number


def file_serial(path):
    """Serial of a certificate file on the test runner."""
    with open(str(path), "rb") as handle:
        return x509.load_pem_x509_certificate(handle.read()).serial_number


def corrupt_delivered_file(duthost, path):
    """Replace a delivered certificate with bytes that are not valid PEM."""
    duthost.shell("printf 'not a certificate' > {}".format(path))


def deliver_single_file(duthost, local_path, remote_path):
    """Deliver one file, leaving the rest of the trio as it is.

    Used for the partial upload and mid-rotation cases, where the point is
    that the delivered set is incomplete or inconsistent.
    """
    place_file(duthost, local_path, remote_path)


def unprovision(duthost):
    """Return the device to the unprovisioned state and restart it there.

    Removes the delivered files, the marker and the stamp, then recreates the
    container so the staged copies and bmcweb's persistent configuration go
    with them.
    """
    remove_delivered_certs(duthost)
    duthost.shell("rm -f {} {}".format(PROVISIONED_MARKER, STAGING_STAMP),
                  module_ignore_errors=True)
    recreate_container(duthost)
    return wait_for_program(duthost, "bmcweb", "RUNNING")


# --- Certificate generation --------------------------------------------------
# Certificates come from the shared TlsCertificateGenerator, which backdates
# validity to absorb clock skew between the test host and the BMC.


def build_cert_chain(cert_dir, bmc_ip, client_cn=CLIENT_CN, **kwargs):
    """Generate a CA, a server certificate for this BMC, and a client certificate.

    Returns the generator, so later calls can issue more certificates from the
    same CA: a rotation must not replace the CA, and the common name cases need
    several client certificates that the staged truststore still trusts.
    """
    params = dict(
        server_cn=bmc_ip,
        client_cn=client_cn,
        ca_cn=BMC_TEST_CA_NAME,
        ca_cert_name=CA_CERT_NAME,
        ca_key_name=CA_KEY_NAME,
        server_cert_name=SERVER_CERT_NAME,
        server_key_name=SERVER_KEY_NAME,
        client_cert_name=CLIENT_CERT_NAME,
        client_key_name=CLIENT_KEY_NAME,
    )
    # Callers override any default, e.g. a second CA under its own names.
    params.update(kwargs)
    generator = TlsCertificateGenerator(server_ip=bmc_ip, **params)
    generator.write_all(str(cert_dir))
    return generator


def _write_pair(generator, cert_dir, key, cert, name):
    """Write one certificate and key under <name>-cert.pem / <name>-key.pem."""
    cert_path = os.path.join(str(cert_dir), "{}-cert.pem".format(name))
    key_path = os.path.join(str(cert_dir), "{}-key.pem".format(name))
    with open(cert_path, "wb") as handle:
        handle.write(generator._serialize_cert(cert))
    with open(key_path, "wb") as handle:
        handle.write(generator._serialize_key(key))
    return cert_path, key_path


def issue_server_cert(generator, cert_dir, name):
    """Issue another server certificate from the same CA.

    Used for rotation, and for the mismatch cases where a certificate and a
    key from two different issues are delivered together.
    """
    key, cert = generator._generate_server(generator._ca_key, generator._ca_cert)
    return _write_pair(generator, cert_dir, key, cert, name)


def issue_client_cert(generator, cert_dir, common_name, name):
    """Issue another client certificate from the same CA with a given CN."""
    original = generator.client_cn
    generator.client_cn = common_name
    try:
        key, cert = generator._generate_client(generator._ca_key, generator._ca_cert)
    finally:
        generator.client_cn = original
    return _write_pair(generator, cert_dir, key, cert, name)


def rotate_server_cert(generator, cert_dir):
    """Replace the delivered server pair with a fresh one from the same CA."""
    key, cert = generator._generate_server(generator._ca_key, generator._ca_cert)
    with open(os.path.join(str(cert_dir), SERVER_CERT_NAME), "wb") as handle:
        handle.write(generator._serialize_cert(cert))
    with open(os.path.join(str(cert_dir), SERVER_KEY_NAME), "wb") as handle:
        handle.write(generator._serialize_key(key))
