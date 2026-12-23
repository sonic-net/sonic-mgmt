"""Offline regressions for pygnmi IPv6 channel targets."""
from concurrent.futures import ThreadPoolExecutor
import importlib.util
from pathlib import Path
from unittest.mock import patch

import grpc
from pygnmi.spec.v080 import gnmi_pb2
import pytest


spec = importlib.util.spec_from_file_location(
    "pygnmi_client", Path(__file__).resolve().parents[1] / "pygnmi_client.py")
client_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(client_module)


@pytest.mark.parametrize("host,target", [
    ("2001:db8::1", "[2001:db8::1]:50052"),
    ("[2001:db8::1]", "[2001:db8::1]:50052"),
    ("fe80::1%eth0", "[fe80::1%eth0]:50052"),
    ("192.0.2.1", "192.0.2.1:50052"),
    ("dut.example", "dut.example:50052"),
])
def test_channel_target(host, target):
    """Pass an unambiguous host and port to the actual pygnmi library."""
    client = client_module.PygnmiClient(host, 50052, plaintext=True, connect=False)
    with patch.object(grpc, "insecure_channel") as channel:
        native = client._build_client()
        native.connect(timeout=0)
        assert channel.call_args.args[0] == target
        native.close()


def test_ipv6_loopback_connection():
    """Connect and execute Capabilities over a real IPv6 gRPC socket."""
    with ThreadPoolExecutor(max_workers=1) as pool:
        server = grpc.server(pool)
        handler = grpc.unary_unary_rpc_method_handler(
            lambda request, context: gnmi_pb2.CapabilityResponse(supported_encodings=[gnmi_pb2.JSON]),
            request_deserializer=gnmi_pb2.CapabilityRequest.FromString,
            response_serializer=gnmi_pb2.CapabilityResponse.SerializeToString)
        server.add_generic_rpc_handlers((grpc.method_handlers_generic_handler("gnmi.gNMI", {
            "Capabilities": handler,
        }),))
        port = server.add_insecure_port("[::1]:0")
        server.start()
        try:
            client = client_module.PygnmiClient("::1", port, plaintext=True, timeout=1)
            assert client.capabilities()["supported_encodings"] == ["json"]
        finally:
            server.stop(0).wait()
