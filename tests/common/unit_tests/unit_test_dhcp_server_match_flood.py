"""Check that the S02 flood generator only counts OFFERs delivered on the requesting client's interface.

Run inside the sonic-mgmt container with::

    python3 -m pytest --noconftest --confcutdir=tests/common/unit_tests \
        tests/common/unit_tests/unit_test_dhcp_server_match_flood.py -v
"""

import importlib.util
from pathlib import Path

import pytest

pytest.importorskip("scapy.all")

MODULE_PATH = Path(__file__).resolve().parents[2] / "dhcp_server" / "dhcp_server_match_flood.py"
POOL = ["192.0.2.10", "192.0.2.11"]
DEADLINE = 1.0
OFFER, NAK = 2, 6


@pytest.fixture(scope="module")
def flood():
    spec = importlib.util.spec_from_file_location("dhcp_server_match_flood", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _clients(expect=POOL):
    return [{"iface": "eth1", "mac": "02:dc:00:00:00:01", "opt60": "VendorA", "expect": expect},
            {"iface": "eth2", "mac": "02:dc:00:00:00:02", "opt60": "VendorA", "expect": expect}]


def _run(flood, clients, reply_iface, yiaddr=POOL[0], message_type=OFFER, requests=6000):
    """Send requests round-robin and answer each with one reply on the interface chosen by reply_iface."""
    sent, replies = [], {}
    for xid in range(requests):
        client = clients[xid % len(clients)]
        sent.append((xid, client, 0.0))
        key = (xid, bytes(flood.mac2str(client["mac"])))
        replies[key] = [(0.1, yiaddr, message_type, reply_iface(client))]
    return flood.summarize(sent, replies, DEADLINE)


def _other_iface(client):
    return "eth2" if client["iface"] == "eth1" else "eth1"


def test_offers_on_requesting_interface_are_delivered(flood):
    result = _run(flood, _clients(), lambda client: client["iface"])

    assert (result["offers"], result["missing"], result["late"], result["wrong_pool"], result["unexpected"]) == \
        (6000, 0, 0, 0, 0)
    assert result["latencies"] == [0.1] * 6000


def test_offers_only_on_other_interface_are_missing(flood):
    result = _run(flood, _clients(), _other_iface)

    assert (result["offers"], result["missing"], result["late"]) == (0, 6000, 0)
    assert result["latencies"] == []


def test_other_interface_copy_does_not_set_latency(flood):
    clients = _clients()
    key = (0, bytes(flood.mac2str(clients[0]["mac"])))
    replies = {key: [(0.2, POOL[0], OFFER, "eth2"), (1.5, POOL[0], OFFER, "eth1")]}

    result = flood.summarize([(0, clients[0], 0.0)], replies, DEADLINE)

    assert (result["offers"], result["missing"], result["late"], result["latencies"]) == (1, 0, 1, [1.5])


@pytest.mark.parametrize("yiaddr, message_type", [("192.0.2.99", OFFER), (POOL[0], NAK)])
def test_invalid_reply_on_other_interface_is_detected(flood, yiaddr, message_type):
    result = _run(flood, _clients(), _other_iface, yiaddr=yiaddr, message_type=message_type, requests=2)

    assert (result["wrong_pool"], result["missing"], result["offers"]) == (2, 2, 0)


def test_reply_to_unmatched_client_on_other_interface_is_unexpected(flood):
    result = _run(flood, _clients(expect=None), _other_iface, requests=2)

    assert (result["unexpected"], result["offers"], result["missing"]) == (2, 0, 0)
