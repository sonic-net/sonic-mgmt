"""Confed peer A -- unnumbered -- SONiC member -- unnumbered -- confed peer B.

All three devices use one confederation with distinct member-ASes. Verify
next-hop-self and interface-scoped IPv6 next hops on both links.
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
    return "confed_internal_dual"


@pytest.mark.parametrize("ip_version", [4, 6])
def test_dual_unnumbered_sessions(duthost, unnumbered_transit, ip_version):  # noqa: F811
    check_unnumbered_session(duthost, unnumbered_transit, ip_version)


@pytest.mark.parametrize("ip_version", [4, 6])
def test_dual_unnumbered_route_exchange(duthost, unnumbered_transit, ip_version):  # noqa: F811
    check_route_exchange(duthost, unnumbered_transit, ip_version)


@pytest.mark.parametrize("ip_version", [4, 6])
def test_dual_unnumbered_loopback_reachability(duthost, unnumbered_transit, ip_version):  # noqa: F811
    check_loopback_reachability(duthost, unnumbered_transit, ip_version)


@pytest.mark.parametrize("ip_version", [4, 6])
def test_dual_unnumbered_as_presentation(duthost, unnumbered_transit, ip_version):  # noqa: F811
    check_confed_as_presentation(duthost, unnumbered_transit, ip_version)


@pytest.mark.parametrize("ip_version", [4, 6])
def test_dual_unnumbered_as_path(duthost, unnumbered_transit, ip_version):  # noqa: F811
    check_confed_path_propagation(duthost, unnumbered_transit, ip_version)
