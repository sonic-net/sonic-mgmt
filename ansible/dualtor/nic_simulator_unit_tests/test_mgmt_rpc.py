"""Unit tests for MgmtServer internal gRPC timeout and error-path handling."""
from pathlib import Path
import sys
import threading
import time
from types import SimpleNamespace
from unittest.mock import Mock

import grpc
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "nic_simulator"))
import nic_simulator as simulator  # noqa: E402


V4 = ("10.1.0.36", "10.1.0.38", "10.1.0.39")
PB = simulator.nic_simulator_grpc_service_pb2
MGMT_PB = simulator.nic_simulator_grpc_mgmt_service_pb2


@pytest.fixture
def slow_ovs(monkeypatch):
    """Mock OVS commands with a >0.5s delay on mod-group writes."""
    monkeypatch.setattr(
        simulator,
        "run_command",
        Mock(side_effect=AssertionError("Unexpected OVS command")),
    )
    for name in vars(simulator.OVSCommand):
        if name.startswith("ovs_"):
            monkeypatch.setattr(simulator.OVSCommand, name, Mock())
    simulator.OVSCommand.ovs_vsctl_list_ports.return_value = SimpleNamespace(
        stdout="iaa-test-1 nic-test-1 tor-a tor-b"
    )
    mod_started = threading.Event()

    def delayed_mod_groups(*_args, **_kwargs):
        mod_started.set()
        time.sleep(0.7)

    simulator.OVSCommand.ovs_ofctl_mod_groups.side_effect = delayed_mod_groups
    return mod_started


def test_mgmt_set_and_query_tolerate_slow_ovs_mod_group(monkeypatch, slow_ovs):
    """Internal MgmtServer RPCs should not abort when ovs-ofctl takes >0.5s."""
    created_channels = []
    orig_insecure_channel = simulator.grpc.insecure_channel

    def track_channel(*args, **kwargs):
        channel = orig_insecure_channel(*args, **kwargs)
        created_channels.append(channel)
        return channel

    monkeypatch.setattr(simulator.grpc, "insecure_channel", track_channel)

    bridge = simulator.OVSBridge("baa-test-1", V4, False)
    nic_server = simulator.NiCServer("127.0.0.1", bridge, 0)
    nic_server.start()
    mgmt = simulator.MgmtServer("127.0.0.1", nic_server.binding_port, {"127.0.0.1": nic_server})
    set_context = Mock()
    query_context = Mock()
    query_result = {}

    def run_concurrent_query():
        assert slow_ovs.wait(timeout=3), "ovs_ofctl_mod_groups did not start"
        query_req = MGMT_PB.ListOfAdminRequest(
            nic_addresses=["127.0.0.1"],
            admin_requests=[PB.AdminRequest(portid=[0, 1])],
        )
        query_result["reply"] = mgmt.QueryAdminForwardingPortState(query_req, query_context)

    try:
        query_thread = threading.Thread(target=run_concurrent_query)
        query_thread.start()
        set_req = MGMT_PB.ListOfAdminRequest(
            nic_addresses=["127.0.0.1"],
            admin_requests=[PB.AdminRequest(portid=[0], state=[False])],
        )
        set_reply = mgmt.SetAdminForwardingPortState(set_req, set_context)
        query_thread.join(timeout=5)
    finally:
        for channel in created_channels:
            channel.close()
        nic_server.stop()
        nic_server.join(timeout=5)

    assert not query_thread.is_alive()
    set_context.set_code.assert_not_called()
    query_context.set_code.assert_not_called()
    assert list(set_reply.admin_replies[0].state) == [False]
    assert list(query_result["reply"].admin_replies[0].state) == [False, True]


def test_mgmt_set_admin_state_error_returns_reply_message():
    """Error path of SetAdminForwardingPortState returns ListOfAdminReply, not ListOfAdminRequest."""
    mgmt = simulator.MgmtServer("127.0.0.1", 50075, {})
    failing_stub = Mock()
    failing_stub.SetAdminForwardingPortState.side_effect = RuntimeError("rpc timeout")
    mgmt.client_stubs["127.0.0.1"] = failing_stub

    context = Mock()
    req = MGMT_PB.ListOfAdminRequest(
        nic_addresses=["127.0.0.1"],
        admin_requests=[PB.AdminRequest(portid=[0], state=[False])],
    )
    reply = mgmt.SetAdminForwardingPortState(req, context)

    assert isinstance(reply, MGMT_PB.ListOfAdminReply)
    context.set_code.assert_called_once_with(grpc.StatusCode.ABORTED)
