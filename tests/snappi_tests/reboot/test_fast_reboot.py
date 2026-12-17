from tests.common.snappi_tests.snappi_fixtures import (                           # noqa: F401
    snappi_api, snappi_api_serv_ip, snappi_api_serv_port, tgen_ports,
    get_snappi_ports_single_dut, get_snappi_ports, setup_bgp_testbed)
from tests.common.mellanox_data import is_fast_reboot_supported
from tests.snappi_tests.reboot.files.reboot_helper import run_reboot_test
from tests.common.fixtures.conn_graph_facts import (        # noqa: F401
    conn_graph_facts, fanout_graph_facts)
import pytest


pytestmark = [pytest.mark.topology('tgen')]


@pytest.fixture(scope="module", autouse=True)
def skip_if_fast_reboot_unsupported(duthost):
    if not is_fast_reboot_supported(duthost):
        pytest.skip("Fast reboot is not supported on this platform")


@pytest.mark.disable_loganalyzer
@pytest.mark.parametrize('reboot_type', ['fast'])
def test_reboot(snappi_api,                # noqa: F811
                duthost,
                setup_bgp_testbed,  # noqa: F811
                get_snappi_ports,  # noqa: F811
                localhost,
                tgen_ports,             # noqa: F811
                conn_graph_facts,       # noqa: F811
                fanout_graph_facts,     # noqa: F811
                reboot_type,):

    """
    Topo:
    TGEN1 --- DUT --- TGEN(2..N)
    Steps:
    1) Create 2 servers and a T1 device with dual stack BGP
    2) Configure LAG for the T1 Device
    3) Send Traffic from Server1 to Server2, server2 to Server1,
       T1 to Server1, T1 to server2, Server1 to T1 and Server2 to T1
    4) Make sure there is no loss observed while sending trafic
    5) Reboot the dut with fast-reboot command
    6) Make sure after reboot the traffic has converged
    Verification:
    1) Make sure the control plane is up after the reboot is complete
       and the dut is back up
    2) Traffic must have converged after the dut is back up
    Args:
        snappi_api (pytest fixture): Snappi Convergence API
        duthost (pytest fixture): duthost fixture
        localhost (pytest fixture): localhost fixture
        tgen_ports (pytest fixture): Ports mapping info of testbed
        conn_graph_facts (pytest fixture): connection graph
        fanout_graph_facts (pytest fixture): fanout graph
        reboot_type (parameter): Reboot command
    """
    run_reboot_test(snappi_api,
                    duthost,
                    localhost,
                    tgen_ports,
                    reboot_type,)
