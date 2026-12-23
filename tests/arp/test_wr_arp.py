import logging
import pytest

from tests.common.fixtures.ptfhost_utils import copy_ptftests_directory                             # noqa: F401
from tests.common.fixtures.ptfhost_utils import change_mac_addresses                                # noqa: F401
from tests.common.fixtures.ptfhost_utils import remove_ip_addresses                                 # noqa: F401
from tests.common.storage_backend.backend_utils import skip_test_module_over_backend_topologies     # noqa: F401
from tests.common.utilities import wait_until
from tests.common.arp_utils import setupFerret, teardownRouteToPtfhost, setupRouteToPtfhost, \
    run_wr_arp_test

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology('t0'),
    pytest.mark.disable_loganalyzer,
    pytest.mark.usefixtures("skip_if_warm_reboot_unsupported"),
]


@pytest.fixture(scope='class', autouse=True)
def setupFerretFixture(duthosts, rand_one_dut_hostname, ptfhost, tbinfo):
    duthost = duthosts[rand_one_dut_hostname]
    return setupFerret(duthost, ptfhost, tbinfo)


@pytest.fixture(scope='class', autouse=True)
def clean_dut(duthosts, rand_one_dut_hostname):
    duthost = duthosts[rand_one_dut_hostname]
    yield
    logger.info("Clear ARP cache on DUT")
    duthost.command('sonic-clear arp')


@pytest.fixture(scope='class', autouse=True)
def setupRouteToPtfhostFixture(duthosts, rand_one_dut_hostname, ptfhost):
    duthost = duthosts[rand_one_dut_hostname]
    route, ptfIp, gwIp = setupRouteToPtfhost(duthost, ptfhost)
    yield
    teardownRouteToPtfhost(duthost, route, ptfIp, gwIp)


def checkWarmbootFlag(duthost):
    """
        Checks if warm-reboot system flag is set to false.
    """
    warmbootFlag = duthost.shell(
        cmd='sonic-db-cli STATE_DB hget "WARM_RESTART_ENABLE_TABLE|system" enable')['stdout']
    logger.info("warmbootFlag: " + warmbootFlag)
    return warmbootFlag != 'true'


@pytest.fixture(scope='class', autouse=True)
def warmRebootSystemFlag(duthost):
    """
        Sets warm-reboot system flag to false after test. This class-scope fixture runs once before test start

        Args:
            duthost (AnsibleHost): Device Under Test (DUT)

        Returns:
            None
    """
    yield
    if not wait_until(300, 10, 0, checkWarmbootFlag, duthost):
        logger.info('Setting warm-reboot system flag to false')
        duthost.shell(cmd='sonic-db-cli STATE_DB hset "WARM_RESTART_ENABLE_TABLE|system" enable false')


def test_wr_arp(request, duthost, ptfhost, creds):
    '''
        Control Plane Assistant test for Warm-Reboot.

        The test first start Ferret server, implemented in Python. Then initiate Warm-Reboot procedure.
        While the host in Warm-Reboot test continuously sending ARP request to the Vlan member ports and
        expect to  receive ARP replies. The test will fail as soon as there is no replies for
        more than 25 seconds for one of the Vlan member ports.

        Args:
            request: pytest request object
            duthost (AnsibleHost): Device Under Test (DUT)
            ptfhost (AnsibleHost): Packet Test Framework (PTF)

        Returns:
            None
    '''
    run_wr_arp_test(request, duthost, ptfhost, creds, advance=False)


def test_wr_arp_advance(request, duthost, ptfhost, creds, setupFerretFixture):
    """Verify Control Plane Assistant ARP replies during warm reboot in advanced mode."""
    run_wr_arp_test(request, duthost, ptfhost, creds, advance=True, ferret_endpoint_ip=setupFerretFixture)
