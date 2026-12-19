"""
PTF-based gNOI client wrapper providing high-level gNOI operations.

This module provides a user-friendly wrapper around PtfGrpc for gNOI
(gRPC Network Operations Interface) operations, hiding the low-level
gRPC complexity behind clean, Pythonic method interfaces.
"""
import logging
import time
from typing import Dict, List, Optional
from urllib.parse import urlparse

from tests.common.ptf_grpc import GrpcTimeoutError

logger = logging.getLogger(__name__)

TRANSFER_MAX_ATTEMPTS = 3   # retry image download on transient server-side deadline errors
TRANSFER_RETRY_DELAY = 30   # seconds between attempts


# Signal types as defined in gNOI system.proto
# https://github.com/openconfig/gnoi/blob/main/system/system.proto#L352
SIGNAL_TERM = "SIGNAL_TERM"  # Terminate the process gracefully
SIGNAL_KILL = "SIGNAL_KILL"  # Terminate the process immediately
SIGNAL_HUP = "SIGNAL_HUP"    # Reload the process configuration
SIGNAL_ABRT = "SIGNAL_ABRT"  # Terminate immediately and dump core


class PtfGnoi:
    """
    High-level gNOI client wrapper.

    This class provides clean, Pythonic interfaces for gNOI operations,
    wrapping the low-level PtfGrpc client and handling gNOI-specific
    data transformations and validations.
    """

    def __init__(self, grpc_client):
        """
        Initialize PtfGnoi wrapper.

        Args:
            grpc_client: PtfGrpc instance for low-level gRPC operations
        """
        self.grpc_client = grpc_client
        logger.info(f"Initialized PtfGnoi wrapper with {grpc_client}")

    def system_time(self, metadata=None) -> Dict:
        """
        Get the current system time from the device.

        Returns:
            Dictionary containing:
            - time: Nanoseconds since Unix epoch (int)

        Raises:
            GrpcConnectionError: If connection fails
            GrpcCallError: If the gRPC call fails
            GrpcTimeoutError: If the call times out
        """
        logger.debug("Getting system time via gNOI System.Time")

        # Make the low-level gRPC call
        response = self.grpc_client.call_unary("gnoi.system.System", "Time", metadata=metadata)

        # Convert time string to int for consistency
        if "time" in response:
            try:
                response["time"] = int(response["time"])
                logger.debug(f"System time: {response['time']} ns")
            except (ValueError, TypeError) as e:
                logger.warning(f"Failed to convert time to int: {e}")

        return response

    def system_traceroute(
        self,
        destination: str,
        initial_ttl: Optional[int] = None,
        max_ttl: Optional[int] = None,
        wait: Optional[int] = None,
        source: Optional[str] = None,
        do_not_fragment: bool = False,
        do_not_resolve: bool = False,
        l3protocol: Optional[str] = None,
        l4protocol: Optional[str] = None,
        network_instance: Optional[str] = None,
        metadata=None,
    ) -> List[Dict]:
        """
        Trace the route to a destination from the device using gNOI System.Traceroute
        (server-streaming RPC).

        The request is sent as given, without client-side validation, so that
        the server's handling of invalid requests can be tested.

        Args:
            destination: Address or host name to trace the route to
            initial_ttl: TTL of the first probes
            max_ttl: Maximum number of hops
            wait: Time to wait for a reply to a probe, in nanoseconds
            source: Source address to send the probes from
            do_not_fragment: Set the do-not-fragment bit (IPv4 only)
            do_not_resolve: Do not resolve the hop addresses to names
            l3protocol: L3Protocol enum name ("IPV4" or "IPV6")
            l4protocol: L4Protocol enum name ("ICMP", "TCP" or "UDP")
            network_instance: Network instance (VRF) to trace the route in

        Returns:
            List of response dicts: first a summary with the destination
            address and hop limit, then one per probe with its hop, address
            and round-trip time. Fields that are zero are omitted; the int64
            rtt field is converted to int.

        Raises:
            GrpcConnectionError: If connection fails
            GrpcCallError: If the gRPC call fails
            GrpcTimeoutError: If the call times out
        """
        request: Dict = {}
        if destination:
            request["destination"] = destination
        if initial_ttl is not None:
            request["initial_ttl"] = initial_ttl
        if max_ttl is not None:
            request["max_ttl"] = max_ttl
        if wait is not None:
            request["wait"] = wait
        if source:
            request["source"] = source
        if do_not_fragment:
            request["do_not_fragment"] = True
        if do_not_resolve:
            request["do_not_resolve"] = True
        if l3protocol:
            request["l3protocol"] = l3protocol
        if l4protocol:
            request["l4protocol"] = l4protocol
        if network_instance:
            request["network_instance"] = network_instance

        logger.debug("Traceroute via gNOI System.Traceroute: %s", request)

        responses = self.grpc_client.call_server_streaming(
            "gnoi.system.System", "Traceroute", request, metadata=metadata
        )

        # int64 fields are encoded as JSON strings
        for response in responses:
            if "rtt" in response:
                response["rtt"] = int(response["rtt"])

        logger.info("Traceroute %s: received %d responses", destination, len(responses))
        return responses

    # File service operations
    # TODO: Add file_get(), file_put(), file_remove() methods
    # These are left for future implementation when gNOI File service is stable

    def file_stat(self, remote_file: str, metadata=None) -> Dict:
        """
        Get file statistics from the device.

        Args:
            remote_file: Path to the file on the device

        Returns:
            File statistics including size, permissions, timestamps

        Raises:
            GrpcConnectionError: If connection fails
            GrpcCallError: If the gRPC call fails
            GrpcTimeoutError: If the call times out
            FileNotFoundError: If the file doesn't exist
        """
        logger.debug(f"Getting file stats from device: {remote_file}")

        request = {"path": remote_file}

        try:
            response = self.grpc_client.call_unary("gnoi.file.File", "Stat", request, metadata=metadata)

            # Convert numeric strings to proper types for consistency
            if "stats" in response and isinstance(response["stats"], list):
                for stat in response["stats"]:
                    # Convert numeric fields from strings to integers
                    for field in ["last_modified", "permissions", "size", "umask"]:
                        if field in stat:
                            try:
                                stat[field] = int(stat[field])
                            except (ValueError, TypeError) as e:
                                logger.warning(f"Failed to convert {field} to int: {e}")

            logger.info(f"Successfully got file stats: {remote_file}")
            return response

        except Exception as e:
            if "not found" in str(e).lower() or "no such file" in str(e).lower():
                raise FileNotFoundError(f"File not found: {remote_file}") from e
            raise

    def kill_process(self, name: str, restart: bool = False, signal=SIGNAL_TERM) -> Dict:
        """
        Kill (and optionally restart) a process/service via gNOI System.KillProcess.

        Signal types (as defined in gNOI system.proto):
            - SIGNAL_TERM: Terminate the process gracefully (default)
            - SIGNAL_KILL: Terminate the process immediately
            - SIGNAL_HUP: Reload the process configuration
            - SIGNAL_ABRT: Terminate immediately and dump a core file

        NOTE:
            Current SONiC implementation only supports SIGNAL_TERM. Other signal
            types will be rejected with an error. Use the module-level constants
            (SIGNAL_TERM, SIGNAL_KILL, SIGNAL_HUP, SIGNAL_ABRT) for signal values.

        Technical note:
            grpcurl JSON->proto mapping is most reliable when enums are passed as
            their string names (e.g., "SIGNAL_TERM"), not numeric values.

        Args:
            name: Process/service name to kill
            restart: Whether to restart the process after killing
            signal: Signal type (use SIGNAL_* constants from this module)

        Returns:
            Dictionary response from gNOI server (typically empty on success)

        Raises:
            GrpcConnectionError: If connection fails
            GrpcCallError: If the gRPC call fails (e.g., unsupported signal)
            GrpcTimeoutError: If the call times out

        Example:
            >>> from tests.common.ptf_gnoi import PtfGnoi, SIGNAL_TERM
            >>> ptf_gnoi = PtfGnoi(grpc_client)
            >>> ptf_gnoi.kill_process("snmp", restart=True, signal=SIGNAL_TERM)
        """
        # Normalize TERM representations to the enum name expected by grpcurl mapping.
        if isinstance(signal, int):
            # Keep non-1 ints as-is for negative tests, but map 1 => SIGNAL_TERM
            signal = "SIGNAL_TERM" if signal == 1 else signal
        elif isinstance(signal, str):
            low = signal.strip().lower()
            if low in ("sigterm", "term", "signal_term", "1"):
                signal = "SIGNAL_TERM"

        logger.debug(
            "Calling gNOI System.KillProcess: name=%s restart=%s signal=%s",
            name,
            restart,
            signal,
        )
        request = {"name": name, "restart": restart, "signal": signal}
        return self.grpc_client.call_unary("gnoi.system.System", "KillProcess", request)

    def __str__(self):
        return f"PtfGnoi(grpc_client={self.grpc_client})"

    def __repr__(self):
        return self.__str__()

    def file_transfer_to_remote(
        self,
        url: str,
        local_path: str,
        protocol: Optional[str] = None,
        credentials: Optional[Dict[str, str]] = None,
        metadata=None
    ) -> Dict:
        """
        Download a remote artifact to the DUT using gNOI File.TransferToRemote.

        Notes on protocol:
            - For http(s):// URLs, protocol can be inferred from the URL scheme.
            - Some server implementations require an explicit protocol, and some paths may not
            be standard URLs (implementation-specific). Therefore protocol remains an
            optional override:
                * If protocol is None, infer from URL scheme (http/https).
                * If scheme is unknown/empty, protocol must be provided explicitly.

        Args:
            url: Remote URL/path to download from (e.g., http(s)://...)
            local_path: Destination path on DUT (mapped to gNOI request field 'local_path')
            protocol: Optional RemoteDownloadProtocol enum name (e.g., "HTTP", "HTTPS").
                    If None, infer from url scheme.
            credentials: Optional credentials dict {"username": "...", "password": "..."}.
            remote_extra: Optional dict merged into 'remote_download' (implementation-specific).

        Returns:
            Dictionary response from gNOI server.

        Raises:
            GrpcConnectionError / GrpcCallError / GrpcTimeoutError:
                As raised by underlying grpc_client.call_unary.
            ValueError: If inputs are invalid or protocol cannot be inferred.
        """
        if not url:
            raise ValueError("url must be provided")
        if not local_path:
            raise ValueError("local_path must be provided")

        scheme = urlparse(url).scheme.lower()

        # Infer protocol if not explicitly provided
        if protocol is None:
            if scheme == "https":
                protocol = "HTTPS"
            elif scheme == "http":
                protocol = "HTTP"
            else:
                raise ValueError(
                    f"protocol must be provided when url scheme is '{scheme or 'empty'}'"
                )

        protocol = str(protocol).upper()

        # Optional: warn if the override conflicts with URL scheme
        if scheme == "https" and protocol == "HTTP":
            logger.warning("url is https:// but protocol=HTTP; did you mean HTTPS?")
        elif scheme == "http" and protocol == "HTTPS":
            logger.warning("url is http:// but protocol=HTTPS; did you mean HTTP?")

        logger.debug(
            "TransferToRemote via gNOI File.TransferToRemote: url=%s local_path=%s protocol=%s",
            url, local_path, protocol,
        )

        remote_download = {"path": url, "protocol": protocol}

        if credentials:
            remote_download["credentials"] = credentials

        request = {
            "local_path": local_path,
            "remote_download": remote_download,
        }

        self.grpc_client.configure_max_time(3600)   # image download can take a long time
        for attempt in range(1, TRANSFER_MAX_ATTEMPTS + 1):
            start = time.time()
            try:
                response = self.grpc_client.call_unary(
                    "gnoi.file.File", "TransferToRemote", request, metadata=metadata)
                break
            except GrpcTimeoutError as e:
                logger.warning("TransferToRemote attempt %d/%d failed after %.1fs: %s",
                               attempt, TRANSFER_MAX_ATTEMPTS, time.time() - start, e)
                if attempt == TRANSFER_MAX_ATTEMPTS:
                    raise GrpcTimeoutError(
                        f"Image download failed after {attempt} attempts (url={url}): {e}") from e
                time.sleep(TRANSFER_RETRY_DELAY)
        logger.info("TransferToRemote completed: %s -> %s", url, local_path)
        return response

    def system_set_package(
        self,
        local_path: str,
        version: Optional[str] = None,
        activate: bool = True,
        metadata=None,
    ) -> Dict:
        """
        Set the upgrade package on the DUT using gNOI System.SetPackage (client-streaming RPC).

        Sends a single stream message containing package metadata:
        {"package": {<package_field>: <local_path>, "version": ..., "activate": ...}}

        Note: Some server implementations may also require a separate hash message (MD5/SHA).
        This version intentionally omits hash support.

        Args:
            local_path: Path to the package/image on DUT (typically produced by TransferToRemote)
            package_field: Field name used by server inside 'package' ("filename" or "path")
            version: Optional version string
            activate: Whether to activate/switch to the package (commonly required to update "Next")

        Returns:
            Dictionary response from gNOI server.
        """
        if not local_path:
            raise ValueError("local_path must be provided")

        logger.debug(
            "SetPackage via gNOI System.SetPackage (streaming): filename=%s version=%s activate=%s",
            local_path, version, activate,
        )
        self.grpc_client.configure_max_time(3600)        # allow long SetPackage
        self.grpc_client.configure_keepalive_time(300)   # 5 min keepalive (less aggressive

        pkg: Dict[str, object] = {
            "filename": local_path,
            "activate": bool(activate),
        }
        if version:
            pkg["version"] = version

        response = self.grpc_client.call_client_streaming(
            "gnoi.system.System",
            "SetPackage",
            [{"package": pkg}],
            metadata=metadata,
        )

        logger.info("SetPackage completed: %s", local_path)
        return response

    def system_reboot(
        self,
        method: str,
        delay: Optional[int] = None,
        message: Optional[str] = None,
        force: bool = False,
        metadata=None,
    ) -> Dict:
        """
        Reboot the DUT using gNOI System.Reboot.

        Note:
            Blocking behavior is server/implementation dependent and is NOT
            controlled by this client wrapper.
            In most SONiC/embedded implementations, System.Reboot behaves like a
            "trigger" RPC:
            - The server may start rebooting immediately after receiving the request.
            - The gRPC/TLS channel can be torn down mid-RPC as the control plane goes down.
            - As a result, the client may observe UNAVAILABLE/EOF/connection reset even
                if the reboot was successfully initiated.

            Even when the RPC returns successfully, it typically only confirms the reboot
            request was accepted, not that the device has completed reboot and is ready.

        Args:
            method: RebootMethod enum name (e.g., "WARM", "COLD")
            delay: Optional delay (seconds) before reboot, if supported by server
            message: Optional reboot message/reason string
            force: Optional force flag (if supported by server)

        Returns:
            Dictionary response from gNOI server.

        Raises:
            GrpcConnectionError / GrpcCallError / GrpcTimeoutError:
                As raised by underlying grpc_client.call_unary.
            ValueError: If inputs are invalid.
        """
        if not method:
            raise ValueError("method must be provided")

        request: Dict = {"method": method}

        # Only include optional fields if specified
        if delay is not None:
            request["delay"] = delay
        if message:
            request["message"] = message
        if force:
            request["force"] = True

        logger.debug("Reboot via gNOI System.Reboot: %s", request)

        response = self.grpc_client.call_unary("gnoi.system.System", "Reboot", request, metadata=metadata)
        logger.info("Reboot request sent: method=%s delay=%s force=%s", method, delay, force)
        return response

    def os_verify(self) -> Dict:
        """
        Verify the current OS version on the device.

        Returns:
            Dictionary containing:
            - version: Current OS version string

        Raises:
            GrpcConnectionError: If connection fails
            GrpcCallError: If the gRPC call fails
            GrpcTimeoutError: If the call times out
        """
        try:
            response = self.grpc_client.call_unary("gnoi.os.OS", "Verify")
            return response

        except Exception as e:
            logger.error(f"Failed to verify OS version: {e}")
            raise

    def os_activate(self, version: str) -> Dict:
        """
        Activate an OS version on the device.

        Args:
            version: OS version string to activate

        Returns:
            Dictionary containing activation response:
            - activateOk: {} on success
            - activateError: {"detail": "..."} on failure

        Raises:
            GrpcConnectionError: If connection fails
            GrpcCallError: If the gRPC call fails
            GrpcTimeoutError: If the call times out
        """
        request = {"version": version}

        try:
            response = self.grpc_client.call_unary("gnoi.os.OS", "Activate", request)
            return response

        except Exception as e:
            logger.error(f"Failed to activate OS version {version}: {e}")
            raise

    def reboot_status(self, metadata=None) -> Dict:
        """
        Get the reboot status from the DUT using gNOI System.RebootStatus.

        Returns:
            Dictionary containing:
            - active: Boolean indicating if a reboot is in progress
            - when: Unix timestamp of when the reboot will occur
            - reason: Reason string for the pending reboot
            - count: Number of reboots since last power cycle
            - method: RebootMethod enum value of the pending reboot

        Raises:
            GrpcConnectionError: If connection fails
            GrpcCallError: If the gRPC call fails
            GrpcTimeoutError: If the call times out
        """
        logger.debug("Getting reboot status via gNOI System.RebootStatus")

        response = self.grpc_client.call_unary("gnoi.system.System", "RebootStatus", metadata=metadata)
        logger.debug(f"Reboot status: {response}")
        return response
