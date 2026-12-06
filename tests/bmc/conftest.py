import pytest

from tests.common.helpers.bmc_serial_console import (
    get_console_mux,
    open_bmc_shared_uart,
)
from tests.common.platform.device_utils import (  # noqa: F401
    platform_api_conn,
    start_platform_api_service,
)
from tests.common.utilities import wait_until

CONSOLE_SWITCH_KEY = "CONSOLE_SWITCH|console_mgmt"
# Only line 0 rides the muxed UART (nvidia-bmc-console-mux.sh MUXED_LINE).
CONSOLE_PROXY_SERVICE = "console-monitor-proxy@0"


def pytest_addoption(parser):
    parser.addoption(
        "--switch_host_restart",
        action="store",
        default="all",
        help="Host-restart scenario: all, random, or reboot,panic,reboot-bmc,fast-reboot "
             "(comma-separated). warm-reboot and watchdog have dedicated cases: each needs "
             "its own support check, so neither can be selected here.",
    )


@pytest.fixture(scope="module")
def switch_host(duthost):
    """Paired SWITCH-HOST from testbed bmc_host. Asserts if missing."""
    return duthost.get_bmc_host()


@pytest.fixture(scope="module")
def console_mux(duthost):
    return get_console_mux(duthost)


@pytest.fixture(scope="module")
def bmc_shared_uart(duthost, conn_graph_facts, creds):
    """Physical lab-con → BMC UART. Skip if conn-graph has no console link."""
    uart = open_bmc_shared_uart(duthost, conn_graph_facts, creds)
    yield uart
    uart.close()


def _console_proxy_state(duthost):
    res = duthost.shell(
        "systemctl is-active {}".format(CONSOLE_PROXY_SERVICE),
        module_ignore_errors=True)
    return res['stdout'].strip()


@pytest.fixture(scope="module")
def console_switch_disabled(duthost):
    """Release the BMC console mux for tests that drive uart_sel directly.

    Images with the console-switch feature (enabled by default) run a
    console-monitor proxy that attaches uart_sel=3, and a reconcile path
    unit re-asserts it on every write, fighting direct mux control. Disable
    the feature and save the config so it stays disabled across BMC reboots,
    then restore and save the original state.
    """
    res = duthost.shell(
        "sonic-db-cli CONFIG_DB HGET '{}' enabled".format(CONSOLE_SWITCH_KEY))
    was_enabled = res['stdout'].strip() == 'yes'

    duthost.shell("sudo config console disable")
    try:
        duthost.shell("sudo config save -y")
        # Stop is async: active -> deactivating -> inactive/failed. The
        # ExecStopPost detach that writes uart_sel=0 runs inside deactivating,
        # so only a terminal state proves the mux has been released.
        if not wait_until(30, 2, 0, lambda: _console_proxy_state(duthost) in ('inactive', 'failed')):
            pytest.fail("console proxy did not stop after 'config console disable'")
        yield
    finally:
        # Runs on the normal teardown path and when setup failed above.
        if was_enabled:
            duthost.shell("sudo config console enable")
            duthost.shell("sudo config save -y")
            if not wait_until(30, 2, 0, lambda: _console_proxy_state(duthost) == 'active'):
                pytest.fail("console proxy did not come back after 'config console enable'")
