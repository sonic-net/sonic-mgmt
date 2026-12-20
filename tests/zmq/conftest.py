import pytest

from tests.common.helpers.gnmi_utils import gnmi_container
from tests.common.helpers.gnmi_streaming_helper import temporary_gnmi_profile
from tests.common.helpers.sonic_db import CONFIG_DB, redis_hgetall


@pytest.fixture(scope="module")
def setup_gnmi_tls(duthosts, rand_one_dut_hostname, backup_and_restore_config_db_module):
    """
    Provision explicit TLS credentials without relying on --insecure fallback.

    Keep credentials under the container-mounted telemetry directory across
    enable_zmq's config reloads. The backup fixture restores the startup config.
    The test client supplies neither a client certificate nor user credentials;
    restore both authentication settings along with the TLS profile on exit.
    """
    duthost = duthosts[rand_one_dut_hostname]
    service = gnmi_container(duthost)
    original = {
        table: redis_hgetall(duthost, CONFIG_DB, table, strict=True)
        for table in ("GNMI|gnmi", "GNMI|certs")
    }
    tls_dir = duthost.tempfile(
        state="directory", path="/etc/sonic/telemetry", prefix="zmq-gnmi-",
    )["path"]
    settings = {
        "GNMI|gnmi": {"port": "8080", "client_auth": "false", "user_auth": "none"},
        "GNMI|certs": {
            "server_crt": tls_dir + "/server.crt",
            "server_key": tls_dir + "/server.key",
            "ca_crt": "",
        },
    }
    try:
        duthost.command(argv=[
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-days", "1", "-subj", "/CN=example.com",
            "-keyout", settings["GNMI|certs"]["server_key"],
            "-out", settings["GNMI|certs"]["server_crt"],
        ])
        with temporary_gnmi_profile(duthost, service, original, settings):
            duthost.wait_for(port=8080, state="started", timeout=60)
            yield
    finally:
        duthost.file(path=tls_dir, state="absent")
