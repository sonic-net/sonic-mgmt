"""Offline regressions for failed gNMI connection cleanup."""
import importlib.util
from pathlib import Path
from unittest.mock import Mock, patch

import grpc
import pytest


spec = importlib.util.spec_from_file_location(
    "pygnmi_client", Path(__file__).resolve().parents[1] / "pygnmi_client.py")
client_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(client_module)


@pytest.mark.parametrize("error", [grpc.FutureTimeoutError(), KeyboardInterrupt()])
def test_failed_connection_closes_channel(error):
    """Close failed probe channels and propagate the original exception."""
    native = Mock()
    native.connect.side_effect = error
    with patch.object(client_module, "gNMIclient", return_value=native):
        with pytest.raises(type(error)) as raised:
            client_module.PygnmiClient("192.0.2.1", 50052, plaintext=True)
    assert raised.value is error
    native.close.assert_called_once_with()


def test_failed_connection_can_retry():
    """Keep a failed channel out of the cache and build a fresh one on retry."""
    client = client_module.PygnmiClient("192.0.2.1", 50052, plaintext=True, connect=False)
    failed, connected = Mock(), Mock()
    failed.connect.side_effect = grpc.FutureTimeoutError()
    with patch.object(client_module, "gNMIclient", side_effect=[failed, connected]):
        with pytest.raises(grpc.FutureTimeoutError):
            client._ensure_client()
        assert client._client is None
        failed.close.assert_called_once_with()
        assert client._ensure_client() is connected
        connected.close.assert_not_called()
        client.close()
        connected.close.assert_called_once_with()


def test_cleanup_error_preserves_connection_error(caplog):
    """Report cleanup errors without replacing the original connection error."""
    error = grpc.FutureTimeoutError()
    native = Mock()
    native.connect.side_effect = error
    native.close.side_effect = AttributeError("Channel was not created")
    with patch.object(client_module, "gNMIclient", return_value=native):
        with pytest.raises(grpc.FutureTimeoutError) as raised:
            client_module.PygnmiClient("192.0.2.1", 50052, plaintext=True)
    assert raised.value is error
    assert "Failed to close gNMI client after connection failure" in caplog.text
