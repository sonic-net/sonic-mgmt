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

import errno
import json
import logging
import os
import shlex
import shutil
import socket
from collections.abc import Mapping
from contextlib import contextmanager, ExitStack
from copy import deepcopy
import tempfile
import time
import uuid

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
    os.environ.get("SONIC_ATTESTZ_ENROLLZ_PORT", "0")
)
DEFAULT_ATTESTZ_PORT = int(
    os.environ.get("SONIC_ATTESTZ_ATTESTZ_PORT", "0")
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
DUT_AGENT_DIR_PREFIX = "/tmp/sonic-attestz-svc."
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
    # Protobuf varints carry at most 64 bits in ten bytes. Keep valid
    # non-minimal encodings, but reject missing terminators and overflow.
    for shift in range(0, 70, 7):
        if pos >= len(buf):
            raise ValueError("Truncated protobuf varint")
        b = buf[pos]
        pos += 1
        if shift == 63 and b > 1:
            raise ValueError("Protobuf varint exceeds 64 bits")
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
    # Byte ten either returns (0/1) or raises above; keep the terminal path explicit.
    raise ValueError("Protobuf varint exceeds 64 bits")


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
            if length > end - pos:
                raise ValueError("Truncated protobuf length-delimited field")
            val = buf[pos:pos + length]
            pos += length
        elif wire_type == 5:
            if end - pos < 4:
                raise ValueError("Truncated protobuf fixed32 field")
            val = buf[pos:pos + 4]
            pos += 4
        elif wire_type == 1:
            if end - pos < 8:
                raise ValueError("Truncated protobuf fixed64 field")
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

class RemoteOutcomeUnavailable(TimeoutError):
    """Unknown remote completion; shares timeout recovery, not an elapsed-time claim."""


def _run(vmhost, cmd, check=True, timeout=120):
    """Bound remote CLI execution, including exec's independent container process.

    GNU timeout on vmhost kills the CLI process group after a TERM grace period.
    Docker exec processes are daemon-owned, not children of that CLI, so bound
    those inside the container too. Neither deadline cancels a daemon transaction
    or guarantees a delayed exec request cannot start later.
    """
    bounded = list(cmd)
    outer_timeout = timeout
    if cmd[:2] == ["docker", "exec"]:
        offset = 5 if cmd[2:4] == ["--user", "0"] else 3
        bounded[offset:offset] = ["/usr/bin/timeout", "--kill-after=5s", f"{timeout}s"]
        # Allow the inner deadline and KILL grace to finish before killing the CLI.
        outer_timeout += 10
    diagnostic = (
        f"VM host {vmhost.hostname!r} operation {cmd[:2]}: remote outcome unavailable; "
        "daemon work may remain active. Owner reconciliation required before retry or reuse."
    )
    try:
        result = vmhost.command(
            argv=["/usr/bin/timeout", "--kill-after=5s", f"{outer_timeout}s"] + bounded,
            module_ignore_errors=True,
        )
        valid = (
            isinstance(result, Mapping) and type(result.get("rc")) is int
            and result.get("unreachable", False) is False and result.get("skipped", False) is False
            and type(result.get("failed", False)) is bool
            and not (result.get("failed", False) and result["rc"] == 0)
            and "exception" not in result
        )
        rc = result["rc"] if valid else None
    except Exception:
        # Dispatcher/transport or malformed mapping access may raise before a
        # result exists. Never expose its raw payload or catch BaseException
        # interrupts. A lost response does not prove the daemon did no work.
        raise RemoteOutcomeUnavailable(diagnostic) from None
    if not valid:
        raise RemoteOutcomeUnavailable(diagnostic)
    # Even unchecked probes must not turn an unknown outcome into absence/skip.
    if rc in (124, 137):
        raise TimeoutError(
            f"VM host {vmhost.hostname} {shlex.join(cmd[:5])}: rc={rc}, "
            f"execution budget={timeout}s, outer={outer_timeout}s + 5s KILL grace. "
            "Remote outcome is indeterminate; daemon work may remain active. "
            "Do not retry or reuse until the owner reconciles it."
        )
    pytest_assert(rc not in (125, 126, 127),
                  f"VM host deadline/command unavailable: {cmd[:2]}, rc={rc}")
    if check:
        pytest_assert(rc == 0, f"VM host command failed: {cmd[:2]}, rc={rc}")
    return result


def _tcp_open(host, port, timeout=1.0):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _dut_port_closed(host, port, timeout):
    """Accept only active refusal, never arbitrary socket/route/DNS failure.

    This is endpoint evidence from the runner, not proof of process identity or
    secure erasure. A firewall can actively reject; native owner validation must
    establish that path. The current service contract uses a numeric IPv4 DUT IP.
    """
    try:
        socket.inet_pton(socket.AF_INET, host)
    except (OSError, TypeError):
        raise RuntimeError("DUT port closure requires a numeric IPv4 management address") from None
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return False
    except OSError as error:
        if error.errno == errno.ECONNREFUSED:
            return True
        raise RuntimeError(f"DUT {host!r} port {port}: closure unavailable; owner reconciliation required") from None


def _wait_dut_port_closed(host, port, timeout=15):
    """Bound local socket attempts; don't use the exception-swallowing poller."""
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError(f"DUT {host!r} port {port}: closure not confirmed within {timeout}s")
        if _dut_port_closed(host, port, min(1.0, remaining)):
            return
        time.sleep(min(0.5, max(0, deadline - time.monotonic())))


def _inspect_container(vmhost, name):
    result = _run(vmhost, ["docker", "inspect", name], check=False, timeout=15)
    if result["rc"] != 0:
        # Preserve legacy fallback policy, not proof that every nonzero means absence.
        return None
    try:
        inspected = json.loads(result["stdout"])
        if not isinstance(inspected, list) or len(inspected) != 1 or not isinstance(inspected[0], Mapping):
            raise ValueError
        # Validate the identity consumed by both reuse and post-create paths.
        # This is not a full Docker schema or exact hexadecimal-ID validator.
        identity = inspected[0].get("Id")
        if not isinstance(identity, str) or not identity.strip():
            raise ValueError
    except Exception:
        raise RemoteOutcomeUnavailable("Container inspection response or identity unavailable; "
                                       "owner reconciliation required") from None
    return inspected[0]


def _service_ports(container):
    """Resolve this container's published endpoints, not arbitrary listeners."""
    pytest_assert(container["State"]["Running"], "AttestZ container is not running")
    pytest_assert(
        container["HostConfig"]["NetworkMode"] == "bridge",
        "Redeploy the AttestZ service with bridge networking before reuse",
    )
    env = dict(item.split("=", 1) for item in container["Config"]["Env"] if "=" in item)
    ports = []
    for name, default in (("ENROLLZ_PORT", 9998), ("ATTESTZ_PORT", 9999)):
        internal = int(env.get(name, default))
        bindings = container["NetworkSettings"]["Ports"].get(f"{internal}/tcp") or []
        # The role/on-demand launcher publishes on all IPv4 interfaces. Reject
        # ambiguous or loopback-only bindings instead of guessing another host.
        published = {int(p["HostPort"]) for p in bindings if p["HostIp"] == "0.0.0.0"}
        pytest_assert(len(published) == 1, f"No unique IPv4 published port for {name}")
        external = published.pop()
        override = os.environ.get(f"SONIC_ATTESTZ_{name}")
        pytest_assert(
            not override or int(override) in (0, external),
            f"SONIC_ATTESTZ_{name} does not match the selected container's published port",
        )
        ports.append((internal, external))
    return ports


def _sut_host(vmhost):
    host = vmhost.mgmt_ip or vmhost.hostname
    explicit = os.environ.get("SONIC_ATTESTZ_SUT_HOST")
    if explicit and explicit != host:
        def addresses(name):
            return {item[4][0] for item in socket.getaddrinfo(name, None, socket.AF_INET)}
        pytest_assert(addresses(explicit) & addresses(host),
                      "SONIC_ATTESTZ_SUT_HOST must resolve to the inventory VM host")
    return explicit or host


def _container_ready(vmhost, container_id, ports):
    # Private network namespace: these listeners cannot belong to another vm_set.
    command = " && ".join(
        f"(exec 3<>/dev/tcp/127.0.0.1/{internal})" for internal, _ in ports
    )
    command += f" && test -s {CONTAINER_DATA_DIR}/certs/ownerca.crt"
    return _run(vmhost, ["docker", "exec", container_id, "/bin/bash", "-c", command],
                check=False, timeout=10)["rc"] == 0


def _wait_container_ready(vmhost, container_id, ports):
    # The shared wait_until catches Exception and pytest.fail.Exception. Capture
    # terminal outcomes and stop its loop, then re-raise outside that catch path.
    terminal = []

    def ready_or_terminal():
        try:
            return _container_ready(vmhost, container_id, ports)
        except (Exception, pytest.fail.Exception) as error:
            terminal.append(error)
            return True

    ready = wait_until(30, 1, 0, ready_or_terminal)
    if terminal:
        raise terminal[0]
    return ready


def _ensure_image(vmhost, image):
    inspect = _run(vmhost, ["docker", "image", "inspect", image], check=False, timeout=15)
    if inspect["rc"] == 0:
        return True
    return _run(vmhost, ["docker", "pull", image], check=False)["rc"] == 0


def _fetch_container_file(vmhost, container, source, remote_dir, local_dir, name):
    remote = f"{remote_dir}/{name}"
    _run(vmhost, ["docker", "cp", f"{container}:{source}", remote])
    vmhost.file(path=remote, mode="0600")
    local = os.path.join(local_dir, name)
    vmhost.fetch(src=remote, dest=local, flat=True)
    os.chmod(local, 0o600)
    return local


@contextmanager
def _preserve_manifest(vmhost, container, recovery=None):
    """Snapshot bytes/mode/ownership inside the container; restore even on setup failure.

    The mkdir lock excludes concurrent service tests. External policy writers must
    likewise be quiesced while this fixture temporarily changes the manifest.
    """
    manifest = f"{CONTAINER_DATA_DIR}/pcr_manifest.json"
    backup = f"{CONTAINER_DATA_DIR}/.sonic-mgmt-manifest-backup"
    recovery = recovery if recovery is not None else {}
    try:
        _run(vmhost, ["docker", "exec", "--user", "0", container, "mkdir", "-m", "0700", backup])
    except RemoteOutcomeUnavailable:
        recovery.update(uncertain=True, outcome_unavailable=True)
        raise
    # Root preserves preexisting UID/GID too (including old docker-cp files).
    saved = False
    try:
        # Paths are shell positional data, not interpolated shell source.
        snapshot = (
            'test ! -L "$1" && '
            'if test -e "$1"; then test -f "$1" && '
            'cp -p -- "$1" "$2/original"; else touch -- "$2/absent"; fi'
        )
        _run(vmhost, ["docker", "exec", "--user", "0", container, "sh", "-c",
                      snapshot, "manifest-snapshot", manifest, backup])
        saved = True
        yield
    except TimeoutError as error:
        # A daemon-owned exec/copy may continue beyond a deadline or response
        # loss. Do not race it with restore/delete; retain backup/lock for recovery.
        recovery["uncertain"] = True
        if isinstance(error, RemoteOutcomeUnavailable):
            recovery["outcome_unavailable"] = True
        raise
    finally:
        try:
            if not recovery.get("uncertain"):
                if saved:
                    restore = (
                        'if test -f "$2/absent"; then rm -f -- "$1"; '
                        'else mv -f -- "$2/original" "$1"; fi'
                    )
                    _run(vmhost, ["docker", "exec", "--user", "0", container, "sh", "-c",
                                  restore, "manifest-restore", manifest, backup])
                # On restore failure/timeout leave backup and lock for owner recovery.
                _run(vmhost, ["docker", "exec", "--user", "0", container, "rm", "-r", backup])
        except RemoteOutcomeUnavailable:
            recovery.update(uncertain=True, outcome_unavailable=True)
            raise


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
        if len(val) == digest_hex_len and all(c in "0123456789abcdef" for c in val):
            pcrs[key] = [val]
    return pcrs


def _merge_pcr_manifest(manifest, dut_ip, pcrs):
    updated = deepcopy(manifest)
    devices = updated.setdefault("devices", {})
    pytest_assert(isinstance(devices, dict), "PCR manifest devices must be an object")
    devices[dut_ip] = pcrs
    return updated


def _update_container_pcr_manifest(env, pcrs):
    if env["manifest_recovery"].get("uncertain"):
        raise TimeoutError("Manifest outcome remains indeterminate; owner reconciliation required before any update")
    try:
        _write_container_pcr_manifest(env, pcrs)
    except TimeoutError as error:
        # pytest resumes yield fixtures normally even when a test body failed;
        # persist uncertainty instead of relying on exception propagation there.
        env["manifest_recovery"]["uncertain"] = True
        if isinstance(error, RemoteOutcomeUnavailable):
            env["manifest_recovery"]["outcome_unavailable"] = True
        raise


def _container_manifest_present(vmhost, container):
    """Distinguish absence from a failed Docker exec or failed path lookup.

    Require successful enumeration of a readable/searchable nonsymlink data
    directory. A negative shell test alone is not evidence of absence. This
    assumes the existing quiesced-writer/trusted-filesystem contract, not atomic
    protection against privileged substitution between probe and copy.
    """
    probe = (
        'test ! -L "$1" && test -d "$1" && test -r "$1" && test -x "$1" || exit 1; '
        'entry=$(find "$1" -mindepth 1 -maxdepth 1 -name pcr_manifest.json -print) || exit 1; '
        'if test -z "$entry"; then printf "%s" ABSENT; '
        'elif test "$entry" = "$1/pcr_manifest.json" && test ! -L "$entry" '
        '&& test -f "$entry" && test -r "$entry"; then printf "%s" PRESENT; '
        'else exit 1; fi'
    )
    # command(argv) may expand $variables in EVERY argv element before Docker
    # runs, even inside shell quotes (older versions cannot disable that option).
    # Transport only octal bytes; POSIX printf reconstructs the fixed script
    # inside the container, after that preprocessing. No named/positional shell
    # variable references travel in argv. The fixed path is quoted as shell data.
    encoded = "".join(f"\\0{byte:03o}" for byte in probe.encode("ascii"))
    transport = (
        f'exec sh -c "$(printf \'%b\' {shlex.quote(encoded)})" '
        f"manifest-presence {shlex.quote(CONTAINER_DATA_DIR)}"
    )
    result = _run(vmhost, ["docker", "exec", container, "sh", "-c", transport,
                           "manifest-presence"])
    # Exactness is over Ansible's received stdout field, after its configured
    # CR/LF stripping; it is not raw process/wire-byte validation.
    token = result.get("stdout")
    if type(token) is not str or token not in ("PRESENT", "ABSENT"):
        raise RemoteOutcomeUnavailable("Manifest presence response unavailable or malformed; "
                                       "owner reconciliation required")
    return token == "PRESENT"


def _write_container_pcr_manifest(env, pcrs):
    vmhost, container = env["vmhost"], env["container_name"]
    remote_dir, workdir = env["remote_workdir"], env["workdir"]
    target = f"{CONTAINER_DATA_DIR}/pcr_manifest.json"
    present = _container_manifest_present(vmhost, container)
    manifest = {}
    if present:
        local = _fetch_container_file(vmhost, container, target, remote_dir, workdir, "manifest.json")
        with open(local, encoding="utf-8") as stream:
            manifest = json.load(stream)
    manifest = _merge_pcr_manifest(manifest, env["dut_ip"], pcrs)
    remote = f"{remote_dir}/manifest.json"
    vmhost.copy(content=json.dumps(manifest), dest=remote, mode="0600")
    staged = f"{CONTAINER_DATA_DIR}/.sonic-mgmt-manifest-backup/updated"
    _run(vmhost, ["docker", "cp", remote, f"{container}:{staged}"])
    # docker cp creates root-owned files. Use the existing service data UID/GID,
    # then publish atomically; the saved original remains untouched for teardown.
    _run(vmhost, ["docker", "exec", "--user", "0", container, "sh", "-c",
                  'chown --reference="$1" -- "$2" && chmod 0600 -- "$2" && mv -f -- "$2" "$3"',
                  "manifest-publish", CONTAINER_DATA_DIR, staged, target])


def _validated_pcrs(duthost, hash_algo):
    pcrs = _read_dut_pcrs(duthost, hash_algo)
    pytest_assert(
        set(pcrs) == {str(i) for i in PCR_INDICES},
        f"Failed to read complete {hash_algo} PCR[0..7] from DUT",
    )
    return pcrs


def _tamper_pcr_zero(pcrs):
    tampered = deepcopy(pcrs)
    digest = pcrs["0"][0]
    tampered["0"] = [format(int(digest[0], 16) ^ 1, "x") + digest[1:]]
    return tampered


def _create_dut_agent_dir(duthost):
    """Create, then validate a private root-owned directory before claiming it.

    Never remove a guessed path after failed/ambiguous creation. If creation's
    result or subsequent stat is unavailable, the owner must reconcile any
    orphan directory; no credentials have been staged there yet.
    """
    result = duthost.command(
        argv=["sudo", "mktemp", "-d", "--", DUT_AGENT_DIR_PREFIX + "XXXXXXXXXX"],
        module_ignore_errors=True,
    )
    pytest_assert(result["rc"] == 0, "Failed to create private DUT agent directory")
    path = result["stdout"].strip()
    suffix = path[len(DUT_AGENT_DIR_PREFIX):]
    pytest_assert(
        path.startswith(DUT_AGENT_DIR_PREFIX) and len(suffix) == 10
        and suffix.isascii() and suffix.isalnum(),
        "DUT mktemp did not return a single expected private directory path",
    )
    info = duthost.stat(path=path, follow=False)["stat"]
    pytest_assert(
        info.get("isdir", False) and not info.get("islnk", False)
        and info.get("uid") == 0 and info.get("mode") == "0700",
        "DUT agent directory must be a nonsymlink root-owned mode-0700 directory",
    )
    return path


def _remove_dut_agent_dir(duthost, agent_dir):
    """Remove only the validated owned directory and verify pathname absence.

    This is filesystem cleanup evidence, not credential revocation or proof that
    the agent stopped. Do not retry or inspect directory contents on failure.
    """
    diagnostic = f"DUT {duthost.hostname!r} owned agent directory {agent_dir!r}"
    try:
        result = duthost.command(argv=["sudo", "rm", "-rf", "--", agent_dir], module_ignore_errors=True)
    except Exception:
        raise RuntimeError(f"{diagnostic}: removal result unavailable; owner reconciliation required") from None
    if not (
        isinstance(result, Mapping) and type(result.get("rc")) is int and result["rc"] == 0
        and result.get("failed", False) is False and result.get("skipped", False) is False
        and result.get("unreachable", False) is False
    ):
        raise RuntimeError(f"{diagnostic}: removal failed or result invalid; owner reconciliation required")
    try:
        result = duthost.stat(path=agent_dir, follow=False, get_checksum=False, get_mime=False,
                              get_attributes=False, module_ignore_errors=True)
    except Exception:
        raise RuntimeError(f"{diagnostic}: absence verification unavailable; owner reconciliation required") from None
    if not (
        isinstance(result, Mapping) and result.get("failed", False) is False
        and result.get("skipped", False) is False and result.get("unreachable", False) is False
        and ("rc" not in result or (type(result["rc"]) is int and result["rc"] == 0))
        and isinstance(result.get("stat"), Mapping) and result["stat"].get("exists") is False
    ):
        raise RuntimeError(f"{diagnostic}: absence not confirmed; owner reconciliation required")


# ---------------------------------------------------------------------------
# Module fixture: service container + DUT agent + initial enrollment
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def attestz_service_env(duthosts, rand_one_dut_hostname, tbinfo, vmhost):
    """Attach to or launch docker-sonic-attestz service and enroll DUT."""
    duthost = duthosts[rand_one_dut_hostname]

    if DEFAULT_HASH_ALGO not in SUPPORTED_HASH_ALGOS:
        pytest.fail(
            f"Unsupported SONIC_ATTESTZ_HASH_ALGO={DEFAULT_HASH_ALGO!r}; "
            f"supported values: {sorted(SUPPORTED_HASH_ALGOS)}"
        )

    if not vmhost:
        pytest.skip("No inventory VM host for this testbed")
    if _run(vmhost, ["docker", "info"], check=False, timeout=15)["rc"] != 0:
        pytest.skip("Docker CLI/daemon unavailable on inventory VM host")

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

    # vm_set uses group-name, not the testbed's conf-name.
    existing_container = os.environ.get(
        "SONIC_ATTESTZ_CONTAINER", f"attestz_{tbinfo['group-name']}"
    )
    existing = _inspect_container(vmhost, existing_container)
    pytest_assert(existing or not os.environ.get("SONIC_ATTESTZ_CONTAINER"),
                  "Explicit SONIC_ATTESTZ_CONTAINER does not exist on vmhost")
    workdir = tempfile.mkdtemp(prefix="sonic-attestz-svc-")
    agent_pid = None
    manifest_recovery = {}

    with ExitStack() as cleanup:
        cleanup.callback(shutil.rmtree, workdir)
        remote_workdir = vmhost.tempfile(state="directory", prefix="sonic-attestz-svc-")["path"]

        def _cleanup_remote(exc_type, exc, traceback):
            if isinstance(exc, TimeoutError) or manifest_recovery.get("uncertain"):
                logger.warning("Indeterminate Docker operation: retain vmhost staging directory %s for recovery",
                               remote_workdir)
            else:
                vmhost.file(path=remote_workdir, state="absent")

        cleanup.push(_cleanup_remote)
        vmhost.file(path=remote_workdir, mode="0700")
        if existing:
            container_name = existing["Id"]
            logger.info("Reusing vm_set service container %s", existing_container)
        else:
            pytest_assert(_ensure_image(vmhost, DEFAULT_IMAGE),
                          f"Required container image {DEFAULT_IMAGE} could not be acquired on vmhost")
            name = f"sonic-attestz-svc-{uuid.uuid4().hex}"
            # Register before run, but do not race unavailable daemon completion
            # with container/volume deletion. Known return-code behavior stays
            # unchanged; owner reconciles lost responses and retained resources.

            def _cleanup_owned_container(exc_type, exc, traceback):
                if isinstance(exc, RemoteOutcomeUnavailable) or manifest_recovery.get("outcome_unavailable"):
                    manifest_recovery.update(uncertain=True, outcome_unavailable=True)
                    logger.warning("Remote outcome unavailable: retain test-owned container %s for recovery", name)
                else:
                    _run(vmhost, ["docker", "rm", "-fv", name])

            cleanup.push(_cleanup_owned_container)
            _run(vmhost, [
                "docker", "run", "-d", "--name", name, "--network=bridge",
                "-p", f"0.0.0.0:{DEFAULT_ENROLLZ_PORT}:9998",
                "-p", f"0.0.0.0:{DEFAULT_ATTESTZ_PORT}:9999",
                "-e", "ENROLLZ_PORT=9998", "-e", "ATTESTZ_PORT=9999",
                DEFAULT_IMAGE, "service",
            ])
            existing = _inspect_container(vmhost, name)
            pytest_assert(existing, "Started AttestZ container disappeared")
            container_name = existing["Id"]
            _run(vmhost, ["docker", "exec", container_name, "chmod", "0700", CONTAINER_DATA_DIR])

        ports = _service_ports(existing)
        sut_host = _sut_host(vmhost)
        enrollz_port, attestz_port = [external for _, external in ports]
        pytest_assert(
            _wait_container_ready(vmhost, container_name, ports),
            "Selected AttestZ container did not initialize its own listeners/certificates",
        )
        pytest_assert(
            wait_until(30, 1, 0, lambda: all(_tcp_open(sut_host, p) for p in (enrollz_port, attestz_port))),
            "Selected vmhost published service ports are unreachable from the runner",
        )
        cleanup.enter_context(_preserve_manifest(vmhost, container_name, manifest_recovery))

        # Docker copies land on vmhost; fetch explicitly crosses to the runner
        # before duthost.copy transfers the files to the DUT.
        for fname in ("sonic-attestz-agent", "ownerca.crt", "vendorca.crt", "vendorca.key"):
            source = ("/usr/local/bin/sonic-attestz-agent" if fname == "sonic-attestz-agent"
                      else f"{CONTAINER_DATA_DIR}/certs/{fname}")
            _fetch_container_file(vmhost, container_name, source, remote_workdir, workdir, fname)
        os.chmod(os.path.join(workdir, "sonic-attestz-agent"), 0o700)

        # mktemp runs as root; do not claim/delete any path until creation and
        # returned identity validation succeed. Never clear a shared fixed path.
        agent_dir = _create_dut_agent_dir(duthost)

        def _cleanup_agent():
            try:
                if agent_pid and agent_pid.isdigit():
                    duthost.shell(f"sudo kill {agent_pid} 2>/dev/null || true", module_ignore_errors=True)
                    _wait_dut_port_closed(dut_ip, DEFAULT_DUT_PORT)
            finally:
                _remove_dut_agent_dir(duthost, agent_dir)

        cleanup.callback(_cleanup_agent)
        # Stage only inside this invocation's validated private directory.
        for fname in (
            "sonic-attestz-agent",
            "ownerca.crt",
            "vendorca.crt",
            "vendorca.key",
        ):
            duthost.copy(
                src=os.path.join(workdir, fname),
                dest=f"{agent_dir}/{fname}",
                mode="0600",
                owner="root",
                group="root",
            )
        duthost.command(argv=["sudo", "chmod", "0700", "--", f"{agent_dir}/sonic-attestz-agent"])

        ev_check = duthost.shell(
            f"sudo test -r {EVENTLOG_PATH} && echo ok",
            module_ignore_errors=True,
        )
        has_eventlog = ev_check["rc"] == 0 and "ok" in ev_check["stdout"]

        agent_argv = [
            f"{agent_dir}/sonic-attestz-agent",
            f"--listen=0.0.0.0:{DEFAULT_DUT_PORT}",
            "--tpm_path=/dev/tpmrm0",
            f"--owner_ca_cert={agent_dir}/ownerca.crt",
            f"--vendor_ca_cert={agent_dir}/vendorca.crt",
            f"--vendor_ca_key={agent_dir}/vendorca.key",
            f"--card_serial={dut_hostname}",
            f"--san_ips=127.0.0.1,{dut_ip}",
            f"--san_dns=localhost,{dut_hostname}",
            f"--iak_hash_algo={DEFAULT_HASH_ALGO}",
            "--alsologtostderr",
        ]
        if has_eventlog:
            agent_argv.append(f"--eventlog_path={EVENTLOG_PATH}")

        # Quote the agent argv and redirection for the root shell, then quote
        # the entire script for the outer shell. Use the shell module so command
        # module argument-variable expansion cannot rewrite literal data.
        start_script = (
            f"nohup {shlex.join(agent_argv)} >{shlex.quote(agent_dir + '/agent.log')} "
            "2>&1 < /dev/null & echo $!"
        )
        start_res = duthost.shell(shlex.join(["sudo", "sh", "-c", start_script]))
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
            "remote_workdir": remote_workdir,
            "agent_dir": agent_dir,
            "vmhost": vmhost,
            "manifest_recovery": manifest_recovery,
            "hash_algo": DEFAULT_HASH_ALGO,
            "enroll_results": enroll_results,
        }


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

    pcrs = _validated_pcrs(duthost, hash_algo)
    _update_container_pcr_manifest(env, pcrs)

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
    _, _, hash_algo_enum = SUPPORTED_HASH_ALGOS[hash_algo]

    pcrs = _validated_pcrs(duthost, hash_algo)
    _update_container_pcr_manifest(env, _tamper_pcr_zero(pcrs))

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
