"""
OpenConfig EnrollZ + AttestZ remote attestation test for SONiC switches.

Validates the full TPM 2.0 trust lifecycle against a SONiC DUT equipped with
/dev/tpmrm0 (currently verified on KVM swtpm tpm-crb with SHA256; hardware
TPM 2.0 and SHA384 are untested):
  1. Deploys sonic-attestz-agent on the DUT bound to /dev/tpmrm0 and
     /sys/kernel/security/tpm0/binary_bios_measurements (when present).
  2. Runs OpenConfig EnrollZ (enrollz-cli) to verify Vendor IAK/IDevID and
     rotate the switch TLS identity from Vendor CA to Switch Owner CA (oIDevID).
  3. Runs OpenConfig AttestZ (attest-cli) over Owner-only mTLS to verify a
     freshly signed TPM 2.0 TPMS_ATTEST quote against expected PCR values
     (and replays the TCG Crypto Agile event log when available).
  4. Negative check: verifies that a tampered expected PCR digest is strictly
     rejected with a PCR policy mismatch error (fail-closed).

Usage:
  ./run_tests.sh -n <testbed> -d <dut> -c attestz/test_attestz.py -t any \
      -e "--disable_loganalyzer"
"""

import ipaddress
import json
import logging
import os
import shlex
import shutil
import socket
import subprocess
import tempfile

import pytest

from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import wait_until

pytestmark = [
    pytest.mark.topology("any"),
    pytest.mark.disable_loganalyzer,
]

logger = logging.getLogger(__name__)

DEFAULT_ATTESTZ_IMAGE = os.environ.get("SONIC_ATTESTZ_IMAGE", "sonic-attestz:latest")
DEFAULT_ATTESTZ_PORT = int(os.environ.get("SONIC_ATTESTZ_PORT", "4321"))
DEFAULT_ATTESTZ_HASH_ALGO = os.environ.get("SONIC_ATTESTZ_HASH_ALGO", "SHA256").upper()
SUPPORTED_HASH_ALGOS = {
    "SHA256": ("sha256", 64),
    "SHA384": ("sha384", 96),
}
REMOTE_AGENT_DIR_TEMPLATE = "/tmp/sonic-attestz-test.XXXXXX"
EVENTLOG_PATH = "/sys/kernel/security/tpm0/binary_bios_measurements"
AGENT_START_TIMEOUT = 15
AGENT_POLL_INTERVAL = 1
TCP_PROBE_TIMEOUT = 2
LOCAL_CMD_TIMEOUT = 60


def _format_host_port(host, port):
    """Format host:port, bracketing IPv6 addresses."""
    try:
        if ipaddress.ip_address(host).version == 6:
            return f"[{host}]:{port}"
    except ValueError:
        # Host is a hostname rather than an IP literal; leave unbracketed.
        return f"{host}:{port}"
    return f"{host}:{port}"


def _run_local(cmd, check=True, timeout=LOCAL_CMD_TIMEOUT):
    logger.info("Running local command: %s", " ".join(cmd))
    res = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    if check and res.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res


def _docker_available(image):
    if shutil.which("docker") is None:
        return False
    try:
        res = subprocess.run(
            ["docker", "image", "inspect", image],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=LOCAL_CMD_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        return False
    return res.returncode == 0


def _generate_pki(workdir):
    """Generate fresh ECC P-384 Vendor CA and Switch Owner CA for the test run."""
    for prefix, cn in [("vendor_ca", "SONiC Test Vendor Root CA"), ("owner_ca", "SONiC Test Owner Root CA")]:
        key = os.path.join(workdir, f"{prefix}.key")
        crt = os.path.join(workdir, f"{prefix}.crt")
        _run_local(["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", key])
        _run_local([
            "openssl", "req", "-x509", "-new", "-key", key, "-sha384",
            "-days", "7", "-subj", f"/O=SONiC-Test/CN={cn}", "-out", crt,
        ])
    return {
        "vendor_key": os.path.join(workdir, "vendor_ca.key"),
        "vendor_crt": os.path.join(workdir, "vendor_ca.crt"),
        "owner_key": os.path.join(workdir, "owner_ca.key"),
        "owner_crt": os.path.join(workdir, "owner_ca.crt"),
    }


def _is_agent_listening(host, port):
    """Return True when the DUT's sonic-attestz-agent gRPC port accepts TCP connections."""
    try:
        with socket.create_connection((host, port), timeout=TCP_PROBE_TIMEOUT):
            return True
    except OSError:
        return False


def _read_dut_pcrs(duthost, hash_algo, indices=(0, 1, 2, 3, 4, 5, 6, 7)):
    """Read live PCRs for the selected hash bank from the DUT using tpm2_pcrread."""
    tpm_bank, digest_hex_len = SUPPORTED_HASH_ALGOS[hash_algo]
    idx_list = ",".join(str(i) for i in indices)
    res = duthost.shell(f"sudo tpm2_pcrread {shlex.quote(tpm_bank)}:{idx_list}", module_ignore_errors=True)
    if res["rc"] != 0:
        return None, res
    pcrs = {}
    for line in res["stdout"].splitlines():
        line = line.strip()
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip()
        if not k.isdigit():
            continue
        v = v.strip().lower()
        if v.startswith("0x"):
            v = v[2:]
        if len(v) == digest_hex_len:
            pcrs[k] = v
    return (pcrs if pcrs else None), res


@pytest.fixture(scope="module")
def attestz_env(duthosts, rand_one_dut_hostname):
    duthost = duthosts[rand_one_dut_hostname]
    image = DEFAULT_ATTESTZ_IMAGE
    hash_algo = DEFAULT_ATTESTZ_HASH_ALGO

    if hash_algo not in SUPPORTED_HASH_ALGOS:
        pytest.skip(
            f"Unsupported SONIC_ATTESTZ_HASH_ALGO={hash_algo!r}; "
            f"supported values: {', '.join(sorted(SUPPORTED_HASH_ALGOS))}"
        )

    if not _docker_available(image):
        pytest.skip(f"Docker image {image!r} not available on test runner host")

    tpm_check = duthost.shell("test -c /dev/tpmrm0 && echo ok", module_ignore_errors=True)
    if tpm_check["rc"] != 0 or "ok" not in tpm_check["stdout"]:
        pytest.skip("DUT does not expose /dev/tpmrm0 (enable KVM UEFI + swtpm tpm-crb)")

    mgmt_ip = duthost.mgmt_ip
    if _is_agent_listening(mgmt_ip, DEFAULT_ATTESTZ_PORT):
        pytest.skip(
            f"Port {DEFAULT_ATTESTZ_PORT} is already in use on {mgmt_ip}; "
            "preserving existing listener (set SONIC_ATTESTZ_PORT to an unused port)"
        )

    eventlog_check = duthost.shell(f"sudo test -r {EVENTLOG_PATH} && echo ok", module_ignore_errors=True)
    has_eventlog = eventlog_check["rc"] == 0 and "ok" in eventlog_check["stdout"]

    workdir = tempfile.mkdtemp(prefix="sonic-attestz-")
    agent_bin_local = os.path.join(workdir, "sonic-attestz-agent")
    enrollz_bin_local = os.path.join(workdir, "enrollz-cli")
    attest_bin_local = os.path.join(workdir, "attest-cli")
    remote_agent_dir = None
    agent_pid = None

    try:
        pki = _generate_pki(workdir)

        # Extract static binaries from the sonic-attestz Docker image so tests
        # work seamlessly inside docker-sonic-mgmt (Docker-out-of-Docker) without
        # requiring host-path bind mounts into sibling containers.
        cid = _run_local(["docker", "create", image]).stdout.strip()
        try:
            _run_local(["docker", "cp", f"{cid}:/usr/local/bin/sonic-attestz-agent", agent_bin_local])
            _run_local(["docker", "cp", f"{cid}:/usr/local/bin/enrollz-cli", enrollz_bin_local])
            _run_local(["docker", "cp", f"{cid}:/usr/local/bin/attest-cli", attest_bin_local])
        finally:
            _run_local(["docker", "rm", "-f", cid], check=False)

        os.chmod(enrollz_bin_local, 0o700)
        os.chmod(attest_bin_local, 0o700)

        # Allocate a fresh root-owned 0700 directory on the DUT so an
        # unprivileged user cannot pre-create/symlink paths before root runs
        # the staged agent binary.
        mktemp_res = duthost.shell(
            f"sudo mktemp -d {shlex.quote(REMOTE_AGENT_DIR_TEMPLATE)}"
        )
        candidate_dir = mktemp_res["stdout"].strip()
        prefix = "/tmp/sonic-attestz-test."
        pytest_assert(
            candidate_dir.startswith(prefix) and len(candidate_dir) > len(prefix),
            f"Unexpected remote temp directory path: {candidate_dir!r}",
        )
        remote_agent_dir = candidate_dir
        duthost.shell(f"sudo chmod 0700 {shlex.quote(remote_agent_dir)}")

        remote_agent_bin = f"{remote_agent_dir}/sonic-attestz-agent"
        remote_agent_pid = f"{remote_agent_dir}/agent.pid"

        # Stage binary and test PKI onto the DUT.
        duthost.copy(src=agent_bin_local, dest=remote_agent_bin, mode="0700")
        duthost.copy(src=pki["owner_crt"], dest=f"{remote_agent_dir}/owner_ca.crt", mode="0644")
        duthost.copy(src=pki["vendor_crt"], dest=f"{remote_agent_dir}/vendor_ca.crt", mode="0644")
        duthost.copy(src=pki["vendor_key"], dest=f"{remote_agent_dir}/vendor_ca.key", mode="0600")

        card_serial = duthost.hostname

        agent_cmd = [
            remote_agent_bin,
            f"--listen=0.0.0.0:{DEFAULT_ATTESTZ_PORT}",
            "--tpm_path=/dev/tpmrm0",
            f"--owner_ca_cert={remote_agent_dir}/owner_ca.crt",
            f"--vendor_ca_cert={remote_agent_dir}/vendor_ca.crt",
            f"--vendor_ca_key={remote_agent_dir}/vendor_ca.key",
            f"--card_serial={card_serial}",
            f"--san_ips=127.0.0.1,{mgmt_ip}",
            f"--san_dns=localhost,{card_serial}",
            f"--iak_hash_algo={hash_algo}",
            "--alsologtostderr",
        ]
        if has_eventlog:
            agent_cmd.append(f"--eventlog_path={EVENTLOG_PATH}")

        quoted_cmd = " ".join(shlex.quote(c) for c in agent_cmd)
        launch_script = (
            f"nohup {quoted_cmd} >{shlex.quote(remote_agent_dir)}/agent.log 2>&1 < /dev/null & "
            f"echo $! > {shlex.quote(remote_agent_pid)} && cat {shlex.quote(remote_agent_pid)}"
        )
        launch_res = duthost.shell(f"sudo sh -c {shlex.quote(launch_script)}")
        pid_text = launch_res["stdout"].strip()
        pytest_assert(pid_text.isdigit(), f"Failed to capture sonic-attestz-agent PID: {pid_text!r}")
        agent_pid = pid_text

        pytest_assert(
            wait_until(
                AGENT_START_TIMEOUT,
                AGENT_POLL_INTERVAL,
                0,
                _is_agent_listening,
                mgmt_ip,
                DEFAULT_ATTESTZ_PORT,
            ),
            f"sonic-attestz-agent (PID {agent_pid}) did not start listening on "
            f"{_format_host_port(mgmt_ip, DEFAULT_ATTESTZ_PORT)} within {AGENT_START_TIMEOUT}s",
        )

        # Enroll once at module setup so both positive and negative tests can run independently.
        _run_local([
            enrollz_bin_local,
            f"--client_ip={mgmt_ip}",
            f"--port={DEFAULT_ATTESTZ_PORT}",
            f"--owner_ca_cert={workdir}/owner_ca.crt",
            f"--owner_ca_key={workdir}/owner_ca.key",
            f"--vendor_ca_trust_bundle={workdir}/vendor_ca.crt",
            "--alsologtostderr",
        ])

        pcrs, pcr_res = _read_dut_pcrs(duthost, hash_algo)
        yield {
            "duthost": duthost,
            "workdir": workdir,
            "enrollz_bin": enrollz_bin_local,
            "attest_bin": attest_bin_local,
            "pki": pki,
            "mgmt_ip": mgmt_ip,
            "port": DEFAULT_ATTESTZ_PORT,
            "hash_algo": hash_algo,
            "has_eventlog": has_eventlog,
            "pcrs": pcrs,
            "pcr_res": pcr_res,
        }
    finally:
        if agent_pid is not None:
            duthost.shell(
                f"sudo kill {shlex.quote(agent_pid)} 2>/dev/null || true",
                module_ignore_errors=True,
            )
            duthost.shell(
                f"if sudo kill -0 {shlex.quote(agent_pid)} 2>/dev/null; then "
                f"sudo kill -9 {shlex.quote(agent_pid)} 2>/dev/null || true; fi",
                module_ignore_errors=True,
            )
        if remote_agent_dir is not None:
            duthost.shell(f"sudo rm -rf {shlex.quote(remote_agent_dir)}", module_ignore_errors=True)
        shutil.rmtree(workdir, ignore_errors=True)


def test_sonic_enrollz_and_attestz_positive(attestz_env):
    """Verify AttestZ TPM 2.0 quote (+ eventlog replay if present) after EnrollZ rotation."""
    workdir = attestz_env["workdir"]
    mgmt_ip = attestz_env["mgmt_ip"]
    port = attestz_env["port"]
    hash_algo = attestz_env["hash_algo"]
    pcrs = attestz_env["pcrs"]
    pcr_res = attestz_env["pcr_res"]

    pytest_assert(
        pcrs,
        f"Failed to read {hash_algo} PCR digests via tpm2_pcrread "
        f"(rc={pcr_res.get('rc')}):\n"
        f"STDOUT:\n{pcr_res.get('stdout', '')}\n"
        f"STDERR:\n{pcr_res.get('stderr', '')}",
    )

    expected_pcrs = json.dumps(pcrs)
    attest_cmd = [
        attestz_env["attest_bin"],
        f"--addr={_format_host_port(mgmt_ip, port)}",
        f"--owner_ca_cert={workdir}/owner_ca.crt",
        f"--owner_ca_key={workdir}/owner_ca.key",
        f"--hash_algo={hash_algo}",
        "--control_card_role=CONTROL_CARD_ROLE_ACTIVE",
        f"--expected_pcrs={expected_pcrs}",
        "--alsologtostderr",
    ]
    if attestz_env["has_eventlog"]:
        attest_cmd.append("--verify_eventlog=true")

    res = _run_local(attest_cmd)
    pytest_assert(
        "Remote attestation verification succeeded" in (res.stdout + res.stderr),
        "Expected attestation verification success log",
    )


def test_sonic_attestz_tampered_pcr_rejected(attestz_env):
    """Verify AttestZ fails closed with a PCR policy mismatch when expected PCR[0] is tampered."""
    workdir = attestz_env["workdir"]
    mgmt_ip = attestz_env["mgmt_ip"]
    port = attestz_env["port"]
    hash_algo = attestz_env["hash_algo"]
    _, digest_hex_len = SUPPORTED_HASH_ALGOS[hash_algo]

    bogus_pcrs = json.dumps({"0": "deadbeef" * (digest_hex_len // 8)})
    res = _run_local(
        [
            attestz_env["attest_bin"],
            f"--addr={_format_host_port(mgmt_ip, port)}",
            f"--owner_ca_cert={workdir}/owner_ca.crt",
            f"--owner_ca_key={workdir}/owner_ca.key",
            f"--hash_algo={hash_algo}",
            "--control_card_role=CONTROL_CARD_ROLE_ACTIVE",
            f"--expected_pcrs={bogus_pcrs}",
            "--alsologtostderr",
        ],
        check=False,
    )
    output = res.stdout + res.stderr
    pytest_assert(res.returncode != 0, "AttestZ must reject mismatched PCR[0] digest")
    pytest_assert(
        "policy failure: PCR 0 expected" in output,
        f"Expected PCR[0] policy mismatch error, got:\n{output}",
    )
