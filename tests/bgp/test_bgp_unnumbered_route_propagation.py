"""Plain eBGP verification: unnumbered peer A -- SONiC -- numbered peer B.

The topology is preconfigured. Tests do not change device configuration.
"""
import pytest

from tests.bgp.bgp_unnumbered_helpers import (
    check_loopback_reachability,
    check_route_exchange,
    check_unnumbered_session,
)
from tests.bgp.bgp_unnumbered_helpers import unnumbered_transit  # noqa: F401


pytestmark = [pytest.mark.topology("m1")]


@pytest.fixture(scope="module")
def bgp_scenario():
    return "plain"


@pytest.mark.parametrize("ip_version", [4, 6])
def test_unnumbered_session(duthost, unnumbered_transit, ip_version):  # noqa: F811
    check_unnumbered_session(duthost, unnumbered_transit, ip_version)


@pytest.mark.parametrize("ip_version", [4, 6])
def test_unnumbered_route_exchange(duthost, unnumbered_transit, ip_version):  # noqa: F811
    check_route_exchange(duthost, unnumbered_transit, ip_version)


@pytest.mark.parametrize("ip_version", [4, 6])
def test_unnumbered_loopback_reachability(duthost, unnumbered_transit, ip_version):  # noqa: F811
    check_loopback_reachability(duthost, unnumbered_transit, ip_version)
