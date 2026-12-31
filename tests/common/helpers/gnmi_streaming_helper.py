from contextlib import contextmanager
from tests.common.helpers.gnmi_utils import GNMIEnvironment
from tests.common.helpers.assertions import pytest_assert as py_assert
from tests.common.helpers.sonic_db import CONFIG_DB, redis_hdel, redis_hgetall, redis_hset
from tests.common.utilities import wait_until, get_mgmt_ipv6, wait_tcp_connection


def _restore_gnmi_profile(duthost, service, original, settings):
    """Stop the test listener and restore every field touched by the fixture."""
    errors = []
    try:
        duthost.service(name=service, state="stopped")
    except Exception as error:
        errors.append(f"could not stop {service} before restore: {error}")

    for key, fields in settings.items():
        saved = {field: original[key][field] for field in fields if field in original[key]}
        absent = fields.keys() - saved.keys()
        if saved:
            try:
                if redis_hset(duthost, CONFIG_DB, key, **saved)["rc"] != 0:
                    raise RuntimeError("HSET failed")
            except Exception as error:
                errors.append(f"{key}: could not restore saved fields: {error}")
        if absent:
            try:
                if redis_hdel(duthost, CONFIG_DB, key, *sorted(absent))["rc"] != 0:
                    raise RuntimeError("HDEL failed")
            except Exception as error:
                errors.append(f"{key}: could not remove temporary fields: {error}")
        try:
            current = redis_hgetall(duthost, CONFIG_DB, key, strict=True)
            if {field: current[field] for field in fields if field in current} != saved:
                raise RuntimeError("restored fields do not match the snapshot")
        except Exception as error:
            errors.append(f"{key}: could not verify restoration: {error}")

    if not errors:
        try:
            duthost.shell(f"systemctl reset-failed {service}")
            duthost.service(name=service, state="started")
            if not wait_until(100, 10, 0, duthost.is_service_fully_started, service):
                raise RuntimeError("service did not become ready")
            return
        except Exception as error:
            errors.append(f"could not start {service} with the restored profile: {error}")

    try:
        duthost.service(name=service, state="stopped")
    except Exception as error:
        errors.append(f"could not stop {service} after failed recovery: {error}")
    raise RuntimeError("Failed to recover the original gNMI profile: " + "; ".join(errors))


@contextmanager
def temporary_gnmi_profile(duthost, service, original, settings):
    try:
        for key, fields in settings.items():
            if redis_hset(duthost, CONFIG_DB, key, **fields)["rc"] != 0:
                raise RuntimeError(f"Failed to configure {key}")
        duthost.shell(f"systemctl reset-failed {service}")
        duthost.service(name=service, state="restarted")
        yield
    finally:
        _restore_gnmi_profile(duthost, service, original, settings)


@contextmanager
def setup_gnmi_streaming_context(is_ipv6, duthost, localhost, ptfhost, gnxi_path):
    """
    Run credential-free gNMI clients over TLS using the testbed's telemetry certs.

    A port alone is not a complete TLS/authentication profile. Apply the whole
    temporary profile before restarting, then restore each field's original
    value or absence before the cleanup restart, including when setup fails.
    """
    env = GNMIEnvironment(duthost, GNMIEnvironment.GNMI_MODE)
    gnmi_key = f"{env.gnmi_config_table}|gnmi"
    certs_key = f"{env.gnmi_config_table}|certs"
    original = {key: redis_hgetall(duthost, CONFIG_DB, key, strict=True) for key in (gnmi_key, certs_key)}
    settings = {
        gnmi_key: {
            "port": original[gnmi_key].get("port") or "50052",
            "client_auth": "false",
            "user_auth": "none",
        },
        certs_key: {
            "ca_crt": "/etc/sonic/telemetry/dsmsroot.cer",
            "server_crt": "/etc/sonic/telemetry/streamingtelemetryserver.cer",
            "server_key": "/etc/sonic/telemetry/streamingtelemetryserver.key",
        },
    }
    dut_ip = get_mgmt_ipv6(duthost) if is_ipv6 else duthost.mgmt_ip
    port = int(settings[gnmi_key]["port"])
    with temporary_gnmi_profile(duthost, env.gnmi_container, original, settings):
        py_assert(wait_until(100, 10, 0, duthost.is_service_fully_started, env.gnmi_container),
                  "%s not started." % (env.gnmi_container))

        py_assert(wait_tcp_connection(localhost, dut_ip, port, timeout_s=60),
                  "Failed to establish TCP connection to {}:{}".format(dut_ip, port))

        # pyclient should be available on ptfhost. If it was not available, then fail pytest.
        if is_ipv6:
            cmd = "docker cp %s:/usr/sbin/gnmi_get ~/" % (env.gnmi_container)
            ret = duthost.shell(cmd)['rc']
            py_assert(ret == 0)
        else:
            file_exists = ptfhost.stat(path=gnxi_path + "gnmi_cli_py/py_gnmicli.py")
            py_assert(file_exists["stat"]["exists"] is True)

        yield
