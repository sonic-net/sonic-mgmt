"""Internal confederation: unnumbered peer A -- SONiC -- numbered peer B.

All three devices must belong to one confederation with distinct member-ASes.
Both endpoint Loopbacks must propagate through the SONiC DUT.
"""
import pytest

from tests.bgp.bgp_unnumbered_helpers import (
    check_confed_as_presentation,
    check_confed_path_propagation,
    check_loopback_reachability,
    check_route_exchange,
    check_unnumbered_session,
)
from tests.bgp.bgp_unnumbered_helpers import unnumbered_transit  # noqa: F401


pytestmark = [pytest.mark.topology("lt2")]


@pytest.fixture(scope="module")
def bgp_scenario():
    return "confed_internal"


@pytest.mark.parametrize("ip_version", [4, 6])
def test_unnumbered_confed_session(duthost, unnumbered_transit, ip_version):  # noqa: F811
    check_unnumbered_session(duthost, unnumbered_transit, ip_version)


@pytest.mark.parametrize("ip_version", [4, 6])
def test_unnumbered_confed_route_exchange(duthost, unnumbered_transit, ip_version):  # noqa: F811
    check_route_exchange(duthost, unnumbered_transit, ip_version)


@pytest.mark.parametrize("ip_version", [4, 6])
def test_unnumbered_confed_loopback_reachability(duthost, unnumbered_transit, ip_version):  # noqa: F811
    check_loopback_reachability(duthost, unnumbered_transit, ip_version)


@pytest.mark.parametrize("ip_version", [4, 6])
def test_unnumbered_confed_as_presentation(duthost, unnumbered_transit, ip_version):  # noqa: F811
    check_confed_as_presentation(duthost, unnumbered_transit, ip_version)


@pytest.mark.parametrize("ip_version", [4, 6])
def test_unnumbered_confed_path_propagation(duthost, unnumbered_transit, ip_version):  # noqa: F811
    check_confed_path_propagation(duthost, unnumbered_transit, ip_version)
