"""Unit tests for BGP HTTP API management addresses."""

import ast
import ipaddress
import logging
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

import pytest
import requests


MODULE_PATH = Path(__file__).resolve().parents[2] / "helpers/bgp.py"
TREE = ast.parse(MODULE_PATH.read_text())
NEIGHBOR = next(node for node in TREE.body if isinstance(node, ast.ClassDef) and node.name == "BGPNeighbor")
WAIT_TCP = Mock(return_value=True)
NAMESPACE = {"ipaddress": ipaddress, "logging": logging, "requests": requests, "wait_tcp_connection": WAIT_TCP}
exec(compile(ast.Module(body=[NEIGHBOR], type_ignores=[]), str(MODULE_PATH), "exec"), NAMESPACE)
BGPNeighbor = NAMESPACE["BGPNeighbor"]


@pytest.mark.parametrize("host, address", [
    ("192.0.2.10", "192.0.2.10"),
    ("2001:db8::10", "2001:db8::10"),
    ("2001:db8::10/64", "2001:db8::10"),
])
@pytest.mark.parametrize("method", [
    "announce_route", "withdraw_route", "announce_routes_batch", "withdraw_routes_batch", "teardown_session",
])
def test_http_api_accepts_management_address(host, address, method):
    """Keep TCP checks unbracketed while building valid HTTP URLs."""
    ptfhost = Mock(mgmt_ip=host)
    neighbor = BGPNeighbor(Mock(), ptfhost, "peer", "192.0.2.1", 65001, "192.0.2.2", 65002, 11000,
                           is_passive=True)
    neighbor.start_session()
    WAIT_TCP.assert_called_with(ptfhost, address, 11000, timeout_s=60)

    route = {"prefix": "198.51.100.0/24", "nexthop": "192.0.2.1"}
    with patch.object(requests, "post", return_value=SimpleNamespace(status_code=200)) as post:
        if method == "teardown_session":
            neighbor.teardown_session()
        else:
            getattr(neighbor, method)([route] if method.endswith("_batch") else route)

    prepared = requests.Request("POST", post.call_args.args[0]).prepare()
    endpoint = urlsplit(prepared.url)
    assert endpoint.hostname == address
    assert endpoint.port == 11000
