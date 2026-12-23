# Copyright 2026 Nexthop Systems Inc. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""
Unit tests for tests/common/devices/fanout.py (FanoutHost).

Covers check_intf_link_state: on a SONiC fanout the port name from the
connection graph may be an alias, which must be translated to the SONiC
interface name the same way shutdown/no_shutdown do. Other fanout OSes pass
the name through unchanged.

Follows the repo unit-test convention (unit_test_*.py, unittest.mock).
"""

import os
import sys
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "..")))

from tests.common.devices.fanout import FanoutHost  # noqa: E402


def _fanout(os_name, aliases=None):
    # Bypass __init__, which builds a real ansible host.
    fanout = object.__new__(FanoutHost)
    fanout.os = os_name
    fanout.host = MagicMock()
    if os_name == 'sonic':
        fanout.fanout_port_alias_to_name = aliases or {}
    return fanout


@pytest.mark.parametrize("port, expected", [
    ("etp1", "Ethernet0"),         # alias -> name
    ("Ethernet8", "Ethernet8"),    # already a name
])
def test_sonic_fanout_translates_alias(port, expected):
    fanout = _fanout('sonic', {"etp1": "Ethernet0"})
    fanout.host.check_intf_link_state.return_value = False

    assert fanout.check_intf_link_state(port) is False
    fanout.host.check_intf_link_state.assert_called_once_with(expected)


def test_eos_fanout_passes_name_through():
    fanout = _fanout('eos')
    fanout.host.check_intf_link_state.return_value = True

    assert fanout.check_intf_link_state("Ethernet1/1") is True
    fanout.host.check_intf_link_state.assert_called_once_with("Ethernet1/1")
