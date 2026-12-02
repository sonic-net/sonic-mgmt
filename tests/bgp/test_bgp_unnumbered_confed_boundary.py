"""Confed peer A -- unnumbered -- SONiC confed member -- numbered -- external B.

Verify bidirectional route/Loopback forwarding across the boundary, including
next-hop rewriting, AS presentation and removal of confederation segments.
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


pytestmark = [pytest.mark.topology("lma")]


@pytest.fixture(scope="module")
def bgp_scenario():
    return "confed_boundary"


@pytest.mark.parametrize("ip_version", [4, 6])
def test_unnumbered_boundary_session(duthost, unnumbered_transit, ip_version):  # noqa: F811
    check_unnumbered_session(duthost, unnumbered_transit, ip_version)


@pytest.mark.parametrize("ip_version", [4, 6])
def test_unnumbered_boundary_route_exchange(duthost, unnumbered_transit, ip_version):  # noqa: F811
    check_route_exchange(duthost, unnumbered_transit, ip_version)


@pytest.mark.parametrize("ip_version", [4, 6])
def test_unnumbered_boundary_loopback_reachability(duthost, unnumbered_transit, ip_version):  # noqa: F811
    check_loopback_reachability(duthost, unnumbered_transit, ip_version)


@pytest.mark.parametrize("ip_version", [4, 6])
def test_unnumbered_boundary_as_presentation(duthost, unnumbered_transit, ip_version):  # noqa: F811
    check_confed_as_presentation(duthost, unnumbered_transit, ip_version)


@pytest.mark.parametrize("ip_version", [4, 6])
def test_unnumbered_boundary_as_path(duthost, unnumbered_transit, ip_version):  # noqa: F811
    check_confed_path_propagation(duthost, unnumbered_transit, ip_version)
