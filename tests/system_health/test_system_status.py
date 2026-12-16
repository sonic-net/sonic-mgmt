import pytest

from tests.common.utilities import wait_until

BMC_SYSTEM_READY_TIMEOUT = 600
SYSTEM_READY_TIMEOUT = 180

pytestmark = [
    pytest.mark.topology('any')
]


def test_system_is_running(duthost):
    def is_system_ready(duthost):
        status = duthost.shell('sudo systemctl is-system-running', module_ignore_errors=True)['stdout']
        return status == "running"

    timeout = BMC_SYSTEM_READY_TIMEOUT if duthost.is_bmc() else SYSTEM_READY_TIMEOUT
    if not wait_until(timeout, 10, 0, is_system_ready, duthost):
        status = duthost.shell('sudo systemctl is-system-running', module_ignore_errors=True)['stdout']
        pytest.fail(f'System is not in "running" state in {timeout} s, current state: {status}')
