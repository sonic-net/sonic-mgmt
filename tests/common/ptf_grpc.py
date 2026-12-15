"""
PTF-based gRPC client using grpcurl for gNOI/gNMI operations.

This module provides a grpcurl-based gRPC client that runs in the PTF container,
enabling gNOI/gNMI operations against DUT gRPC services with proper process separation.
"""
import json
import logging
from typing import Dict, List, Union
from tests.common.grpc_config import grpc_config

logger = logging.getLogger(__name__)


class PtfGrpcError(Exception):
    """Base exception for PtfGrpc operations"""
    pass


class GrpcConnectionError(PtfGrpcError):
    """Connection-related gRPC errors"""
    pass


class GrpcCallError(PtfGrpcError):
    """gRPC method call errors"""
    pass


class GrpcTimeoutError(PtfGrpcError):
    """gRPC timeout errors"""
    pass


class PtfGrpc:
    """
    PTF-based gRPC client using grpcurl.

    This class executes grpcurl commands in the PTF container to interact with
    gRPC services on the DUT, providing process separation and avoiding the need
    to install gRPC libraries in the test environment.
    """

    def __init__(self, ptfhost, target_or_env, plaintext=None, duthost=None, insecure=False,
                 ss_target_type=None, ss_target_index=None):
        """
        Initialize PtfGrpc client.

        Args:
            ptfhost: PTF host instance for command execution
            target_or_env: Either target string (host:port) or GNMIEnvironment instance
            plaintext: Force plaintext mode (True/False), auto-detected if None
            duthost: DUT host instance (required for GNMIEnvironment auto-config)
            insecure: Skip server cert verification (lab environments)
            ss_target_type: SmartSwitch target type (e.g. "dpu") for DPU routing headers
            ss_target_index: SmartSwitch target index (e.g. 0) for DPU routing headers
        """
        self.ptfhost = ptfhost
        self.insecure = insecure
        self.ss_target_type = ss_target_type
        self.ss_target_index = ss_target_index
        # TLS certificate configuration
        self.ca_cert = None
        self.client_cert = None
        self.client_key = None

        # Configure target and connection parameters
        if hasattr(target_or_env, 'gnmi_port'):
            # Auto-configuration from GNMIEnvironment
            if duthost is None:
                raise ValueError("duthost is required when using GNMIEnvironment auto-configuration")
            self.target = f"[{duthost.mgmt_ip}]:{target_or_env.gnmi_port}"
            self.plaintext = not target_or_env.use_tls if plaintext is None else plaintext
            self.env = target_or_env

            # Auto-configure TLS certificates if TLS is enabled
            if not self.plaintext:
                self._auto_configure_tls_certificates()

            logger.info(f"Auto-configured PtfGrpc: target={self.target}, plaintext={self.plaintext}")
        else:
            # Manual configuration
            self.target = str(target_or_env)
            self.plaintext = True if plaintext is None else plaintext
            self.env = None
            logger.info(f"Manual PtfGrpc configuration: target={self.target}, plaintext={self.plaintext}")

        # Connection configuration
        self.timeout = 10.0  # seconds as float, configurable
        self.max_msg_size = 100 * 1024 * 1024  # 100MB in bytes
        self.headers = {}  # Custom headers
        self.verbose = False  # Enable verbose grpcurl output
        self.max_time = None        # seconds: grpcurl -max-time (overall RPC deadline)
        self.keepalive_time = None  # seconds: grpcurl -keepalive-time (idle keepalive ping interval)

    def _build_grpcurl_cmd(self, extra_args=None, service_method=None, metadata=None):
        """
        Build grpcurl command with standard options.

        Args:
            extra_args: Additional arguments for grpcurl
            service_method: Service.Method for the call (optional)

        Returns:
            List of command arguments
        """
        cmd = ["grpcurl"]

        # Connection options
        if self.plaintext:
            cmd.append("-plaintext")
        else:
            # TLS mode - add certificate arguments if configured
            if self.insecure:
                cmd.append("-insecure")
            if self.ca_cert:
                cmd.extend(["-cacert", self.ca_cert])
            if self.client_cert:
                cmd.extend(["-cert", self.client_cert])
            if self.client_key:
                cmd.extend(["-key", self.client_key])

        timeout_arg = str(int(self.timeout))
        # Standard options (avoid unsupported flags like -max-msg-sz)
        # grpcurl -connect-timeout: some versions expect float seconds (e.g. "10"), others Go duration ("10s").
        # Use plain integer seconds for compatibility with float-format grpcurl.
        cmd.extend([
            "-connect-timeout", timeout_arg,
            "-format", "json"
        ])

        # Overall RPC deadline (prevents very long operations from being cut off by client-side limits)
        if self.max_time is not None:
            cmd.extend(["-max-time", str(int(self.max_time))])

        # Keepalive interval for idle connections (tune to avoid server GOAWAY too_many_pings)
        if self.keepalive_time is not None:
            cmd.extend(["-keepalive-time", str(int(self.keepalive_time))])

        # Inject SmartSwitch DPU routing headers if this client targets a specific DPU
        if metadata:
            if isinstance(metadata, dict):
                items = metadata.items()
            else:
                items = metadata  # list of (k, v)

            for name, value in items:
                cmd.extend(["-H", f"{name}: {value}"])

        # Auto-inject ss_target headers set via with_ss_target() so callers don't need to pass metadata
        if self.ss_target_type:
            cmd.extend(["-H", f"x-sonic-ss-target-type: {self.ss_target_type}"])
        if self.ss_target_index is not None:
            cmd.extend(["-H", f"x-sonic-ss-target-index: {self.ss_target_index}"])

        # Add custom headers
        for name, value in self.headers.items():
            cmd.extend(["-H", f"{name}: {value}"])

        # Add verbose output if enabled
        if self.verbose:
            cmd.append("-v")

        # Add extra arguments
        if extra_args:
            cmd.extend(extra_args)

        # Add target
        cmd.append(self.target)

        # Add service method if specified
        if service_method:
            cmd.append(service_method)

        return cmd

    def configure_max_time(self, seconds: float) -> None:
        self.max_time = float(seconds)

    def configure_keepalive_time(self, seconds: float) -> None:
        self.keepalive_time = float(seconds)

    def _execute_grpcurl(self, cmd: List[str], input_data: str = None) -> Dict:
        """
        Execute grpcurl command with enhanced error handling.

        Args:
            cmd: grpcurl command as list
            input_data: Optional input data to pipe to command

        Returns:
            Dictionary with result information

        Raises:
            GrpcConnectionError: Connection-related failures
            GrpcTimeoutError: Timeout-related failures
            GrpcCallError: Other gRPC call failures
        """
        if input_data:
            logger.debug("Executing grpcurl argv=%r (with stdin data)", cmd)
            result = self.ptfhost.command(argv=cmd, stdin=input_data, module_ignore_errors=True)
        else:
            logger.debug("Executing grpcurl argv=%r", cmd)
            result = self.ptfhost.command(argv=cmd, module_ignore_errors=True)

        if result['rc'] != 0:
            stderr = (result.get('stderr') or "").strip()
            stdout = (result.get('stdout') or "").strip()
            msg = (result.get('msg') or "").strip()
            err_text = stderr or stdout or msg

            # Connection-related errors
            if any(term in err_text.lower() for term in [
                'connection refused', 'no such host', 'network is unreachable',
                'connect: connection refused', 'dial tcp', 'connection failed'
            ]):
                raise GrpcConnectionError(
                    f"Connection failed to {self.target}: {err_text}"
                )

            # Timeout-related errors
            if any(term in err_text.lower() for term in [
                'timeout', 'deadline exceeded', 'context deadline exceeded'
            ]):
                raise GrpcTimeoutError(
                    f"gRPC timeout/deadline exceeded (connect_timeout={self.timeout}s, "
                    f"max_time={self.max_time}s): {err_text}"
                )

            # Service/method not found
            if any(term in err_text.lower() for term in [
                'unknown service', 'unknown method', 'not found',
                'unimplemented', 'service not found'
            ]):
                raise GrpcCallError(f"Service or method not found: {err_text}")

            # Generic error
            raise PtfGrpcError(
                "grpcurl failed: rc={} stdout='{}' stderr='{}' msg='{}'".format(
                    result.get('rc'),
                    stdout,
                    stderr,
                    msg,
                )
            )

        return result

    def configure_timeout(self, timeout_seconds: float) -> None:
        """
        Configure connection timeout.

        Args:
            timeout_seconds: Timeout in seconds
        """
        self.timeout = float(timeout_seconds)
        logger.debug(f"Configured timeout: {self.timeout}s")

    def add_header(self, name: str, value: str) -> None:
        """
        Add a custom header for gRPC calls.

        Args:
            name: Header name
            value: Header value
        """
        self.headers[name] = value
        logger.debug(f"Added header: {name}={value}")

    def set_verbose(self, enable: bool = True) -> None:
        """
        Enable/disable verbose grpcurl output.

        Args:
            enable: Whether to enable verbose output
        """
        self.verbose = enable
        logger.debug(f"Verbose output: {enable}")

    def configure_tls_certificates(self, ca_cert: str, client_cert: str, client_key: str) -> None:
        """
        Configure TLS certificates for secure connections.

        Args:
            ca_cert: Path to CA certificate file in PTF container
            client_cert: Path to client certificate file in PTF container
            client_key: Path to client key file in PTF container
        """
        self.ca_cert = ca_cert
        self.client_cert = client_cert
        self.client_key = client_key
        self.plaintext = False
        logger.info(f"Configured TLS certificates: ca={ca_cert}, cert={client_cert}, key={client_key}")

    def with_ss_target(self, ss_target_type: str, ss_target_index: int) -> 'PtfGrpc':
        """
        Return a copy of this client configured to route RPCs to a specific SmartSwitch DPU.

        All connection settings (target, certs, timeout, headers) are inherited.
        The returned client automatically injects x-sonic-ss-target-type/index headers.

        Args:
            ss_target_type: Target type, e.g. "dpu"
            ss_target_index: Target index, e.g. 0

        Returns:
            New PtfGrpc instance with DPU routing headers set
        """
        clone = PtfGrpc(self.ptfhost, self.target, plaintext=self.plaintext, insecure=self.insecure,
                        ss_target_type=ss_target_type, ss_target_index=ss_target_index)
        clone.ca_cert = self.ca_cert
        clone.client_cert = self.client_cert
        clone.client_key = self.client_key
        clone.timeout = self.timeout
        clone.headers = dict(self.headers)
        clone.verbose = self.verbose
        clone.env = self.env
        return clone

    def _auto_configure_tls_certificates(self) -> None:
        """
        Auto-configure standard TLS certificate paths for gNOI/gNMI.

        This method sets up the standard certificate paths used by the gNOI TLS
        infrastructure fixture. Certificates should be available in the PTF container
        at these standard locations.
        """
        ptf_cert_paths = grpc_config.get_ptf_cert_paths()
        self.configure_tls_certificates(
            ca_cert=ptf_cert_paths['ca_cert'],
            client_cert=ptf_cert_paths['client_cert'],
            client_key=ptf_cert_paths['client_key']
        )
        logger.debug("Auto-configured TLS certificates with standard paths")

    def test_connection(self) -> bool:
        """
        Test if the gRPC connection is working.

        Returns:
            True if connection is successful

        Raises:
            GrpcConnectionError: If connection fails
            GrpcTimeoutError: If connection times out
        """
        try:
            # Try to list services as a connection test
            services = self.list_services()
            logger.info(f"Connection test passed: found {len(services)} services")
            return True
        except (GrpcConnectionError, GrpcTimeoutError):
            # Re-raise connection/timeout errors as-is
            raise
        except Exception as e:
            # Convert other errors to connection errors
            raise GrpcConnectionError(f"Connection test failed: {e}")

    def list_services(self) -> List[str]:
        """
        List all available gRPC services.

        Returns:
            List of service names

        Raises:
            GrpcConnectionError: If connection fails
            GrpcTimeoutError: If operation times out
        """
        cmd = self._build_grpcurl_cmd(service_method="list")
        result = self._execute_grpcurl(cmd)

        # Parse service list from stdout
        services = []
        for line in result['stdout'].strip().split('\n'):
            line = line.strip()
            if line and not line.startswith('grpc.'):
                services.append(line)

        logger.info(f"Found {len(services)} services: {services}")
        return services

    def describe(self, symbol: str) -> Dict:
        """
        Get description of a service or method.

        Args:
            symbol: Service name or Service.Method to describe

        Returns:
            Parsed description as dictionary

        Raises:
            GrpcConnectionError: If connection fails
            GrpcCallError: If symbol not found
        """
        # Build grpcurl command for describe - it's a grpcurl verb, not a service method
        cmd = ["grpcurl"]

        # Add connection options
        if self.plaintext:
            cmd.append("-plaintext")
        else:
            # TLS mode - add certificate arguments if configured
            if self.ca_cert:
                cmd.extend(["-cacert", self.ca_cert])
            if self.client_cert:
                cmd.extend(["-cert", self.client_cert])
            if self.client_key:
                cmd.extend(["-key", self.client_key])

        # Basic options (avoid unsupported flags like -max-msg-size)
        # grpcurl -connect-timeout: use plain integer seconds for float-format grpcurl.
        cmd.extend([
            "-connect-timeout", str(int(self.timeout))
        ])

        # Add custom headers
        for name, value in self.headers.items():
            cmd.extend(["-H", f"{name}: {value}"])

        # Add verbose output if enabled
        if self.verbose:
            cmd.append("-v")

        # Add target and describe command
        cmd.append(self.target)
        cmd.append("describe")
        cmd.append(symbol)

        result = self._execute_grpcurl(cmd)

        # Return raw description for now
        # TODO: Parse protobuf description into structured format
        description = {
            "symbol": symbol,
            "description": result['stdout'].strip()
        }

        logger.debug(f"Description for {symbol}: {description}")
        return description

    def call_unary(self, service: str, method: str, request: Union[Dict, str] = None, metadata=None) -> Dict:
        """
        Make a unary gRPC call (single request/response).

        Args:
            service: Service name (e.g., "gnoi.system.System")
            method: Method name (e.g., "Time")
            request: Request payload as dict or JSON string (optional for empty request)

        Returns:
            Response as dictionary

        Raises:
            GrpcConnectionError: If connection fails
            GrpcCallError: If method call fails
            GrpcTimeoutError: If call times out
        """
        service_method = f"{service}/{method}"

        # Prepare request data
        request_data = "{}"  # Default empty JSON
        if request:
            if isinstance(request, dict):
                request_data = json.dumps(request)
            else:
                request_data = str(request)

        # Pass JSON inline instead of stdin
        extra_args = ["-d", request_data]

        cmd = self._build_grpcurl_cmd(extra_args=extra_args, service_method=service_method, metadata=metadata)
        result = self._execute_grpcurl(cmd, None)

        try:
            response = json.loads(result['stdout'].strip())
            logger.debug(f"Response from {service_method}: {response}")
            return response
        except json.JSONDecodeError as e:
            raise GrpcCallError(f"Failed to parse response from {service_method}: {e}")

    def call_server_streaming(
        self,
        service: str,
        method: str,
        request: Union[Dict, str] = None,
        metadata=None,
    ) -> List[Dict]:
        """
        Make a server streaming gRPC call (single request, multiple responses).

        Args:
            service: Service name
            method: Method name
            request: Request payload as dict or JSON string

        Returns:
            List of response dictionaries

        Raises:
            GrpcConnectionError: If connection fails
            GrpcCallError: If method call fails
            GrpcTimeoutError: If call times out
        """
        service_method = f"{service}/{method}"
        # "-d @" tells grpcurl to take the request body from stdin; without
        # it the piped-in request is ignored and an empty message is sent
        cmd = self._build_grpcurl_cmd(extra_args=["-d", "@"], service_method=service_method, metadata=metadata)

        # Prepare request data
        request_data = "{}"  # Default empty JSON
        if request:
            if isinstance(request, dict):
                request_data = json.dumps(request)
            else:
                request_data = str(request)

        result = self._execute_grpcurl(cmd, request_data)

        # Parse streaming responses. grpcurl -format json pretty-prints each
        # stream message as its own multi-line JSON object, back to back, so
        # neither json.loads on the whole output nor line-by-line parsing
        # works. Decode objects incrementally instead.
        responses = []
        stdout_content = result['stdout'].strip()
        decoder = json.JSONDecoder()
        idx = 0  # cursor: position in stdout_content we have parsed up to
        while idx < len(stdout_content):
            try:
                # Read ONE complete {...} object starting at idx; 'end' is
                # the position right after it (raw_decode tolerates trailing
                # text, unlike json.loads)
                response, end = decoder.raw_decode(stdout_content, idx)
            except json.JSONDecodeError as e:
                # Remaining text is not JSON (e.g. a trailing error line) --
                # keep what we parsed so far
                logger.debug(
                    f"Stopped parsing stream output from {service_method} at offset {idx}: {e}")
                break
            responses.append(response)
            logger.debug(f"Streaming response from {service_method}: {response}")
            # Move the cursor past this object and any whitespace/newlines
            # separating it from the next one
            idx = end
            while idx < len(stdout_content) and stdout_content[idx] in ' \t\r\n':
                idx += 1

        if not responses:
            raise GrpcCallError(f"No valid responses received from streaming call {service_method}")

        logger.info(f"Received {len(responses)} responses from streaming call {service_method}")
        return responses

    def call_client_streaming(self, service: str, method: str, requests: List[Union[Dict, str]], metadata=None) -> Dict:
        """
        Make a client streaming gRPC call (multiple requests, single response).

        Args:
            service: Service name
            method: Method name
            requests: List of request payloads
            metadata: Metadata for the gRPC call

        Returns:
            Response dictionary

        Raises:
            GrpcConnectionError: If connection fails
            GrpcCallError: If method call fails
            GrpcTimeoutError: If call times out
        """
        service_method = f"{service}/{method}"
        cmd = self._build_grpcurl_cmd(extra_args=["-d", "@"], service_method=service_method, metadata=metadata)

        # Prepare multiple requests as newline-delimited JSON
        if not requests:
            request_data = "{}"
        else:
            request_lines = []
            for req in requests:
                if isinstance(req, dict):
                    request_lines.append(json.dumps(req))
                else:
                    request_lines.append(str(req))
            request_data = '\n'.join(request_lines)

        result = self._execute_grpcurl(cmd, request_data)

        try:
            response = json.loads(result['stdout'].strip())
            logger.debug(f"Client streaming response from {service_method}: {response}")
            return response
        except json.JSONDecodeError as e:
            raise GrpcCallError(f"Failed to parse response from client streaming call {service_method}: {e}")

    def call_bidirectional_streaming(self, service: str, method: str, requests: List[Union[Dict, str]]) -> List[Dict]:
        """
        Make a bidirectional streaming gRPC call (multiple requests, multiple responses).

        Args:
            service: Service name
            method: Method name
            requests: List of request payloads

        Returns:
            List of response dictionaries

        Raises:
            GrpcConnectionError: If connection fails
            GrpcCallError: If method call fails
            GrpcTimeoutError: If call times out
        """
        service_method = f"{service}/{method}"
        # grpcurl does not read stdin unless -d @ is used
        cmd = self._build_grpcurl_cmd(extra_args=["-d", "@"], service_method=service_method)

        # Prepare multiple requests as newline-delimited JSON
        if not requests:
            request_data = "{}"
        else:
            request_lines = []
            for req in requests:
                if isinstance(req, dict):
                    request_lines.append(json.dumps(req))
                else:
                    request_lines.append(str(req))
            request_data = '\n'.join(request_lines)

        result = self._execute_grpcurl(cmd, request_data)

        # Parse streaming responses (handle both single-line and multi-line JSON)
        responses = []
        stdout_content = result['stdout'].strip()

        # First try to parse entire output as a single JSON object (for unary calls)
        try:
            single_response = json.loads(stdout_content)
            responses.append(single_response)
            logger.debug(f"Parsed single JSON response from bidirectional {service_method}: {single_response}")
        except json.JSONDecodeError:
            # If that fails, try parsing line by line for streaming responses
            stdout_lines = stdout_content.split('\n')

            for line in stdout_lines:
                line = line.strip()
                if not line:
                    continue

                try:
                    response = json.loads(line)
                    responses.append(response)
                    logger.debug(f"Bidirectional streaming response from {service_method}: {response}")
                except json.JSONDecodeError as e:
                    logger.debug(f"Failed to parse bidirectional streaming response line '{line}': {e}")
                    continue

        if not responses:
            raise GrpcCallError(f"No valid responses received from bidirectional streaming call {service_method}")

        logger.info(f"Received {len(responses)} responses from bidirectional streaming call {service_method}")
        return responses

    def __str__(self):
        return f"PtfGrpc(target={self.target}, plaintext={self.plaintext})"

    def __repr__(self):
        return self.__str__()
