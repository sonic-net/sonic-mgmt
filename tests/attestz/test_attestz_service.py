"""
OpenConfig EnrollZ + AttestZ KVM service-container test for SONiC switches.

Validates the full TPM 2.0 remote attestation workflow through the
``docker-sonic-attestz`` test-infrastructure service container (analogous to
``docker-ptf`` / ``docker-sonic-mgmt``), managed by ``ansible/roles/vm_set``
(``enable_attestz_service: true``) or spun up on demand by the module fixture:
  1. Connects to the running ``docker-sonic-attestz`` service container
     (supervisord managing ``enrollz-sut`` and ``attestz-sut`` gRPC servers).
  2. Stages ``sonic-attestz-agent`` on the SONiC DUT bound to ``/dev/tpmrm0``
     using the service container's Vendor/Owner CA certificates.
  3. Invokes ``EnrollDevice`` on ``enrollz-sut`` to verify Vendor IAK/IDevID
     and rotate the DUT TLS certificate to Switch Owner ``oIDevID``.
  4. Hot-reloads the DUT's live PCR[0..7] manifest into the running service
     container and invokes ``AttestDevice`` on ``attestz-sut`` to verify the
     TPM 2.0 ``TPMS_ATTEST`` quote.
  5. Negative check: tampers ``PCR[0]`` in the hot-reloaded manifest and
     verifies ``AttestDevice`` fails closed with ``FAILED_PRECONDITION`` and
     a PCR mismatch error.

Usage:
  ./run_tests.sh -n <testbed> -d <dut> -c attestz/test_attestz_service.py \\
      -t any -e "--disable_loganalyzer"
"""

import json
import logging
import os
import shlex
import shutil
import socket
import struct
import subprocess
import tempfile

import grpc
import pytest

from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import wait_until

pytestmark = [
    pytest.mark.topology("any"),
    pytest.mark.disable_loganalyzer,
]

logger = logging.getLogger(__name__)

DEFAULT_IMAGE = os.environ.get(
    "SONIC_ATTESTZ_IMAGE", "ghcr.io/yxieca/sonic-attestz:latest"
)
DEFAULT_DUT_PORT = int(os.environ.get("SONIC_ATTESTZ_PORT", "4321"))
DEFAULT_ENROLLZ_PORT = int(
    os.environ.get("SONIC_ATTESTZ_ENROLLZ_PORT", "19998")
)
DEFAULT_ATTESTZ_PORT = int(
    os.environ.get("SONIC_ATTESTZ_ATTESTZ_PORT", "19999")
)
DEFAULT_HASH_ALGO = os.environ.get("SONIC_ATTESTZ_HASH_ALGO", "SHA256").upper()
DEFAULT_SSL_PROFILE = "sonic-attestz-profile"
SUPPORTED_HASH_ALGOS = {
    "SHA256": ("sha256", 64, 2),  # (tpm_bank, hex_len, Tpm20HashAlgo enum)
    "SHA384": ("sha384", 96, 3),
}
CONTROL_CARD_ROLE_ACTIVE = 1
GRPC_STATUS_OK = 0
GRPC_STATUS_FAILED_PRECONDITION = 9
PCR_INDICES = list(range(8))
REMOTE_AGENT_DIR = "/tmp/sonic-attestz-svc-test"
EVENTLOG_PATH = "/sys/kernel/security/tpm0/binary_bios_measurements"
CONTAINER_DATA_DIR = "/var/lib/sonic-attestz"


# ---------------------------------------------------------------------------
# Minimal proto3 wire helpers for EnrollDevice & AttestDevice gRPC SUT RPCs
# ---------------------------------------------------------------------------

def _encode_varint(value):
    out = bytearray()
    while value > 0x7F:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value & 0x7F)
    return bytes(out)


def _decode_varint(buf, pos):
    result = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7


def _encode_tag(field_number, wire_type):
    return _encode_varint((field_number << 3) | wire_type)


def _encode_string(field_number, text):
    if not text:
        return b""
    raw = text.encode("utf-8")
    return _encode_tag(field_number, 2) + _encode_varint(len(raw)) + raw


def _encode_varint_field(field_number, value):
    if value == 0:
        return b""
    return _encode_tag(field_number, 0) + _encode_varint(value)


def _parse_fields(buf):
    """Yield (field_number, wire_type, value) tuples from a proto3 message."""
    pos = 0
    end = len(buf)
    while pos < end:
        tag, pos = _decode_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 0x7
        if wire_type == 0:
            val, pos = _decode_varint(buf, pos)
        elif wire_type == 2:
            length, pos = _decode_varint(buf, pos)
            val = buf[pos:pos + length]
            pos += length
        elif wire_type == 5:
            val = buf[pos:pos + 4]
            pos += 4
        elif wire_type == 1:
            val = buf[pos:pos + 8]
            pos += 8
        else:
            raise ValueError(f"Unsupported protobuf wire type {wire_type}")
        yield field_num, wire_type, val


def _encode_enroll_request(ip_address, hostname, port, roles, ssl_profile_id):
    parts = [
        _encode_string(1, ip_address),
        _encode_string(2, hostname),
        _encode_string(3, str(port)),
    ]
    for role in roles:
        parts.append(_encode_varint_field(4, role))
    parts.append(_encode_string(5, ssl_profile_id))
    return b"".join(parts)


def _encode_attest_request(host, port, roles, hash_algo_enum):
    parts = [
        _encode_string(1, host),
        _encode_string(2, str(port)),
    ]
    for role in roles:
        parts.append(_encode_varint_field(3, role))
    parts.append(_encode_varint_field(4, hash_algo_enum))
    return b"".join(parts)


def _decode_card_results(buf):
    """Decode EnrollDeviceResponse or AttestDeviceResponse to dicts."""
    results = []
    for field_num, wire_type, val in _parse_fields(buf):
        if field_num == 1 and wire_type == 2:
            role = 0
            status_code = 0
            status_msg = ""
            for cf, cwt, cval in _parse_fields(val):
                if cf == 1 and cwt == 0:
                    role = cval
                elif cf == 2 and cwt == 2:
                    for sf, swt, sval in _parse_fields(cval):
                        if sf == 1 and swt == 0:
                            status_code = sval
                        elif sf == 2 and swt == 2:
                            status_msg = sval.decode("utf-8", errors="replace")
            results.append({
                "control_card_role": role,
                "status_code": status_code,
                "status_message": status_msg,
            })
    return results


def _call_enroll_device(sut_addr, ip_address, hostname, dut_port):
    payload = _encode_enroll_request(
        ip_address,
        hostname,
        dut_port,
        [CONTROL_CARD_ROLE_ACTIVE],
        DEFAULT_SSL_PROFILE,
    )
    with grpc.insecure_channel(sut_addr) as channel:
        rpc = channel.unary_unary(
            "/openconfig.attestz.test.enrollz.Controller/EnrollDevice",
            request_serializer=lambda x: x,
            response_deserializer=_decode_card_results,
        )
        return rpc(payload, timeout=30)


def _call_attest_device(sut_addr, host, dut_port, hash_algo_enum):
    payload = _encode_attest_request(
        host, dut_port, [CONTROL_CARD_ROLE_ACTIVE], hash_algo_enum
    )
    with grpc.insecure_channel(sut_addr) as channel:
        rpc = channel.unary_unary(
            "/openconfig.attestz.test.attestz.Controller/AttestDevice",
            request_serializer=lambda x: x,
            response_deserializer=_decode_card_results,
        )
        return rpc(payload, timeout=30)


# ---------------------------------------------------------------------------
# Infrastructure helpers
# ---------------------------------------------------------------------------

def _run(cmd, check=True, timeout=120):
    logger.debug("Running local command: %s", " ".join(cmd))
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=check,
    )


def _tcp_open(host, port, timeout=1.0):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _default_gateway_ip():
    """Return container default gateway IPv4 (reaches host-network ports)."""
    try:
        with open("/proc/net/route", "r", encoding="utf-8") as fh:
            for line in fh.readlines()[1:]:
                cols = line.strip().split()
                if len(cols) >= 3 and cols[1] == "00000000":
                    return socket.inet_ntoa(
                        struct.pack("<L", int(cols[2], 16))
                    )
    except OSError:
        pass
    return "127.0.0.1"


def _resolve_sut_host(enrollz_port, attestz_port):
    explicit = os.environ.get("SONIC_ATTESTZ_SUT_HOST")
    if explicit:
        return explicit
    candidates = ["127.0.0.1", _default_gateway_ip()]
    for host in candidates:
        if _tcp_open(host, enrollz_port) and _tcp_open(host, attestz_port):
            return host
    return candidates[-1]


def _docker_available():
    if shutil.which("docker") is None:
        return False
    return _run(["docker", "info"], check=False, timeout=15).returncode == 0


def _ensure_image(image):
    inspect = _run(
        ["docker", "image", "inspect", image], check=False, timeout=15
    )
    if inspect.returncode == 0:
        return True
    pull = _run(["docker", "pull", image], check=False, timeout=120)
    return pull.returncode == 0


def _read_dut_pcrs(duthost, hash_algo):
    tpm_bank, digest_hex_len, _ = SUPPORTED_HASH_ALGOS[hash_algo]
    idx_list = ",".join(str(i) for i in PCR_INDICES)
    res = duthost.shell(
        f"sudo tpm2_pcrread {shlex.quote(tpm_bank)}:{idx_list}",
        module_ignore_errors=True,
    )
    if res["rc"] != 0:
        return {}
    pcrs = {}
    for line in res["stdout"].splitlines():
        line = line.strip()
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.strip()
        if not key.isdigit():
            continue
        val = val.strip().lower()
        if val.startswith("0x"):
            val = val[2:]
        if len(val) == digest_hex_len:
            pcrs[key] = [val]
    return pcrs


def _update_container_pcr_manifest(container_name, workdir, dut_ip, pcrs):
    manifest_path = os.path.join(workdir, "pcr_manifest.json")
    manifest = {"devices": {dut_ip: pcrs, "default": pcrs}}
    with open(manifest_path, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)
    _run([
        "docker",
        "cp",
        manifest_path,
        f"{container_name}:{CONTAINER_DATA_DIR}/pcr_manifest.json",
    ])


# ---------------------------------------------------------------------------
# Module fixture: service container + DUT agent + initial enrollment
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def attestz_service_env(duthosts, rand_one_dut_hostname, tbinfo):
    """Attach to or launch docker-sonic-attestz service and enroll DUT."""
    duthost = duthosts[rand_one_dut_hostname]

    if DEFAULT_HASH_ALGO not in SUPPORTED_HASH_ALGOS:
        pytest.fail(
            f"Unsupported SONIC_ATTESTZ_HASH_ALGO={DEFAULT_HASH_ALGO!r}; "
            f"supported values: {sorted(SUPPORTED_HASH_ALGOS)}"
        )

    if not _docker_available():
        pytest.skip("Docker CLI/daemon unavailable on test runner")

    tpm_check = duthost.shell(
        "test -c /dev/tpmrm0 && echo ok", module_ignore_errors=True
    )
    if tpm_check["rc"] != 0 or "ok" not in tpm_check["stdout"]:
        pytest.skip(
            "DUT does not expose /dev/tpmrm0 "
            "(enable UEFI + swtpm tpm-crb or hardware TPM 2.0)"
        )

    dut_ip = duthost.mgmt_ip
    dut_hostname = duthost.hostname

    if _tcp_open(dut_ip, DEFAULT_DUT_PORT):
        pytest.skip(
            f"Port {DEFAULT_DUT_PORT} is already listening on DUT {dut_ip}; "
            "skipping to avoid interfering with an existing service"
        )

    # Reuse vm_set-managed attestz_<vm_set_name> if running.
    vm_set_name = tbinfo.get("conf-name", "default")
    existing_container = os.environ.get(
        "SONIC_ATTESTZ_CONTAINER", f"attestz_{vm_set_name}"
    )
    inspect_existing = _run(
        ["docker", "inspect", "-f", "{{.State.Running}}", existing_container],
        check=False,
        timeout=15,
    )
    reuse_existing = (
        inspect_existing.returncode == 0
        and inspect_existing.stdout.strip() == "true"
    )

    if reuse_existing:
        container_name = existing_container
        enrollz_port = int(
            os.environ.get("SONIC_ATTESTZ_ENROLLZ_PORT", "9998")
        )
        attestz_port = int(
            os.environ.get("SONIC_ATTESTZ_ATTESTZ_PORT", "9999")
        )
        owned_container = False
        logger.info("Reusing vm_set service container %s", container_name)
    else:
        if not _ensure_image(DEFAULT_IMAGE):
            pytest.skip(
                f"Container image {DEFAULT_IMAGE} unavailable locally/remote"
            )
        container_name = f"sonic-attestz-svc-{os.getpid()}"
        enrollz_port = DEFAULT_ENROLLZ_PORT
        attestz_port = DEFAULT_ATTESTZ_PORT
        owned_container = True
        _run(["docker", "rm", "-f", container_name], check=False)
        _run([
            "docker",
            "run",
            "-d",
            "--name",
            container_name,
            "--network=host",
            "-e",
            f"ENROLLZ_PORT={enrollz_port}",
            "-e",
            f"ATTESTZ_PORT={attestz_port}",
            DEFAULT_IMAGE,
            "service",
        ])

    workdir = tempfile.mkdtemp(prefix="sonic-attestz-svc-")
    agent_pid = None

    try:
        # Wait for supervisord to bring up enrollz-sut and attestz-sut ports.
        sut_host = None

        def _sut_ready():
            nonlocal sut_host
            host = _resolve_sut_host(enrollz_port, attestz_port)
            if _tcp_open(host, enrollz_port) and _tcp_open(host, attestz_port):
                sut_host = host
                return True
            return False

        pytest_assert(
            wait_until(30, 1, 0, _sut_ready),
            f"docker-sonic-attestz ports ({enrollz_port}, {attestz_port}) "
            "did not open in time",
        )

        # Wait until service.sh initializes Vendor/Owner CA certs.
        cert_path = f"{CONTAINER_DATA_DIR}/certs/ownerca.crt"

        def _certs_ready():
            res = _run(
                ["docker", "exec", container_name, "test", "-s", cert_path],
                check=False,
                timeout=10,
            )
            return res.returncode == 0

        pytest_assert(
            wait_until(20, 1, 0, _certs_ready),
            f"CA certs were not initialized in {container_name}:{cert_path}",
        )

        # Copy agent binary and CA certs from the running service container.
        agent_local = os.path.join(workdir, "sonic-attestz-agent")
        _run([
            "docker",
            "cp",
            f"{container_name}:/usr/local/bin/sonic-attestz-agent",
            agent_local,
        ])
        os.chmod(agent_local, 0o700)
        for fname in ("ownerca.crt", "vendorca.crt", "vendorca.key"):
            local_path = os.path.join(workdir, fname)
            src = f"{container_name}:{CONTAINER_DATA_DIR}/certs/{fname}"
            _run(["docker", "cp", src, local_path])
            if fname.endswith(".key"):
                os.chmod(local_path, 0o600)

        # Stage sonic-attestz-agent on the DUT.
        duthost.shell(
            f"sudo rm -rf {REMOTE_AGENT_DIR} && mkdir -p {REMOTE_AGENT_DIR}"
        )
        for fname in (
            "sonic-attestz-agent",
            "ownerca.crt",
            "vendorca.crt",
            "vendorca.key",
        ):
            duthost.copy(
                src=os.path.join(workdir, fname),
                dest=f"{REMOTE_AGENT_DIR}/{fname}",
            )
        duthost.shell(f"chmod 0700 {REMOTE_AGENT_DIR}/sonic-attestz-agent")

        ev_check = duthost.shell(
            f"sudo test -r {EVENTLOG_PATH} && echo ok",
            module_ignore_errors=True,
        )
        has_eventlog = ev_check["rc"] == 0 and "ok" in ev_check["stdout"]

        agent_cmd = (
            f"{REMOTE_AGENT_DIR}/sonic-attestz-agent "
            f"--listen=0.0.0.0:{DEFAULT_DUT_PORT} "
            f"--tpm_path=/dev/tpmrm0 "
            f"--owner_ca_cert={REMOTE_AGENT_DIR}/ownerca.crt "
            f"--vendor_ca_cert={REMOTE_AGENT_DIR}/vendorca.crt "
            f"--vendor_ca_key={REMOTE_AGENT_DIR}/vendorca.key "
            f"--card_serial={shlex.quote(dut_hostname)} "
            f"--san_ips=127.0.0.1,{shlex.quote(dut_ip)} "
            f"--san_dns=localhost,{shlex.quote(dut_hostname)} "
            f"--iak_hash_algo={shlex.quote(DEFAULT_HASH_ALGO)} "
            f"--alsologtostderr"
        )
        if has_eventlog:
            agent_cmd += f" --eventlog_path={EVENTLOG_PATH}"

        start_res = duthost.shell(
            f"sudo sh -c 'nohup {agent_cmd} >{REMOTE_AGENT_DIR}/agent.log "
            "2>&1 < /dev/null & echo $!'"
        )
        agent_pid = start_res["stdout"].strip()
        pytest_assert(
            agent_pid.isdigit(),
            f"Failed to capture sonic-attestz-agent PID; got: {agent_pid!r}",
        )

        pytest_assert(
            wait_until(15, 1, 0, lambda: _tcp_open(dut_ip, DEFAULT_DUT_PORT)),
            f"sonic-attestz-agent not listening on "
            f"{dut_ip}:{DEFAULT_DUT_PORT}",
        )

        enrollz_addr = f"{sut_host}:{enrollz_port}"
        attestz_addr = f"{sut_host}:{attestz_port}"

        # Perform EnrollZ via the running enrollz-sut service container.
        enroll_results = _call_enroll_device(
            enrollz_addr, dut_ip, dut_hostname, DEFAULT_DUT_PORT
        )
        pytest_assert(
            len(enroll_results) == 1
            and enroll_results[0]["status_code"] == GRPC_STATUS_OK,
            f"EnrollDevice via {enrollz_addr} failed: {enroll_results}",
        )

        yield {
            "duthost": duthost,
            "dut_ip": dut_ip,
            "dut_port": DEFAULT_DUT_PORT,
            "container_name": container_name,
            "enrollz_addr": enrollz_addr,
            "attestz_addr": attestz_addr,
            "workdir": workdir,
            "hash_algo": DEFAULT_HASH_ALGO,
            "enroll_results": enroll_results,
        }
    finally:
        if agent_pid and agent_pid.isdigit():
            duthost.shell(
                f"sudo kill {agent_pid} 2>/dev/null || true",
                module_ignore_errors=True,
            )
        duthost.shell(
            f"sudo rm -rf {REMOTE_AGENT_DIR}", module_ignore_errors=True
        )
        if owned_container:
            _run(["docker", "rm", "-f", container_name], check=False)
        shutil.rmtree(workdir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Test cases
# ---------------------------------------------------------------------------

def test_sonic_attestz_service_enroll_and_attest(attestz_service_env):
    """Verify EnrollZ + AttestZ through docker-sonic-attestz service."""
    env = attestz_service_env
    duthost = env["duthost"]
    hash_algo = env["hash_algo"]
    _, _, hash_algo_enum = SUPPORTED_HASH_ALGOS[hash_algo]

    pytest_assert(
        env["enroll_results"][0]["status_code"] == GRPC_STATUS_OK,
        f"Expected EnrollDevice OK, got: {env['enroll_results']}",
    )

    pcrs = _read_dut_pcrs(duthost, hash_algo)
    if not pcrs:
        pytest.skip(
            f"tpm2_pcrread unavailable on DUT to seed golden {hash_algo} PCRs"
        )

    _update_container_pcr_manifest(
        env["container_name"], env["workdir"], env["dut_ip"], pcrs
    )

    attest_results = _call_attest_device(
        env["attestz_addr"], env["dut_ip"], env["dut_port"], hash_algo_enum
    )
    pytest_assert(
        len(attest_results) == 1
        and attest_results[0]["status_code"] == GRPC_STATUS_OK,
        f"AttestDevice via {env['attestz_addr']} failed: {attest_results}",
    )


def test_sonic_attestz_service_tampered_pcr_rejected(attestz_service_env):
    """Negative test: tampering PCR[0] in hot-reloaded manifest fails."""
    env = attestz_service_env
    duthost = env["duthost"]
    hash_algo = env["hash_algo"]
    _, digest_hex_len, hash_algo_enum = SUPPORTED_HASH_ALGOS[hash_algo]

    pcrs = _read_dut_pcrs(duthost, hash_algo)
    if not pcrs:
        pytest.skip(
            f"tpm2_pcrread unavailable on DUT for negative {hash_algo} test"
        )

    tampered = dict(pcrs)
    tampered["0"] = ["0" * digest_hex_len]
    _update_container_pcr_manifest(
        env["container_name"], env["workdir"], env["dut_ip"], tampered
    )

    attest_results = _call_attest_device(
        env["attestz_addr"], env["dut_ip"], env["dut_port"], hash_algo_enum
    )
    pytest_assert(
        len(attest_results) == 1,
        f"Expected 1 card result from AttestDevice, got: {attest_results}",
    )
    res = attest_results[0]
    pytest_assert(
        res["status_code"] == GRPC_STATUS_FAILED_PRECONDITION,
        f"Expected FAILED_PRECONDITION (9) for tampered PCR[0], got: {res}",
    )
    pytest_assert(
        "PCR mismatches in indices [0]" in res["status_message"],
        f"Expected PCR[0] mismatch error, got: {res['status_message']!r}",
    )
