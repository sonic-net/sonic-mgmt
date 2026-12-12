"""
OpenConfig EnrollZ + AttestZ remote attestation test for SONiC switches.

Validates the full TPM 2.0 trust lifecycle against a SONiC DUT equipped with
/dev/tpmrm0 (hardware TPM 2.0 or KVM swtpm tpm-crb):
  1. Deploys (or verifies) sonic-attestz-agent on the DUT bound to /dev/tpmrm0
     and /sys/kernel/security/tpm0/binary_bios_measurements (when present).
  2. Runs OpenConfig EnrollZ (enrollz-cli) to verify Vendor IAK/IDevID and
     rotate the switch TLS identity from Vendor CA to Switch Owner CA (oIDevID).
  3. Runs OpenConfig AttestZ (attest-cli) over Owner-only mTLS to verify a
     freshly signed TPM 2.0 TPMS_ATTEST quote against expected PCR values
     (and replays the TCG Crypto Agile event log when available).
  4. Negative check: verifies that a tampered expected PCR digest is strictly
     rejected (fail-closed).

Usage:
  pytest attestz/test_attestz.py <regular sonic-mgmt args> \
      --attestz_image sonic-attestz:latest
"""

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
DEFAULT_ATTESTZ_HASH_ALGO = os.environ.get("SONIC_ATTESTZ_HASH_ALGO", "SHA256")
REMOTE_AGENT_DIR = "/tmp/sonic-attestz-test"
REMOTE_AGENT_BIN = f"{REMOTE_AGENT_DIR}/sonic-attestz-agent"
EVENTLOG_PATH = "/sys/kernel/security/tpm0/binary_bios_measurements"
AGENT_START_TIMEOUT = 15
AGENT_POLL_INTERVAL = 1
TCP_PROBE_TIMEOUT = 2


def _run_local(cmd, check=True):
    logger.info("Running local command: %s", " ".join(cmd))
    res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if check and res.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res


def _docker_available(image):
    if shutil.which("docker") is None:
        return False
    res = subprocess.run(
        ["docker", "image", "inspect", image],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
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


def _read_dut_pcrs_sha256(duthost, indices=(0, 1, 2, 3, 4, 5, 6, 7)):
    """Read live SHA-256 PCRs from the DUT using tpm2_pcrread when installed."""
    idx_list = ",".join(str(i) for i in indices)
    res = duthost.shell(f"sudo tpm2_pcrread sha256:{idx_list}", module_ignore_errors=True)
    if res["rc"] != 0:
        return None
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
        if len(v) == 64:
            pcrs[k] = v
    return pcrs if pcrs else None


@pytest.fixture(scope="module")
def attestz_env(duthosts, rand_one_dut_hostname):
    duthost = duthosts[rand_one_dut_hostname]
    image = DEFAULT_ATTESTZ_IMAGE

    if not _docker_available(image):
        pytest.skip(f"Docker image {image!r} not available on test runner host")

    tpm_check = duthost.shell("test -c /dev/tpmrm0 && echo ok", module_ignore_errors=True)
    if tpm_check["rc"] != 0 or "ok" not in tpm_check["stdout"]:
        pytest.skip("DUT does not expose /dev/tpmrm0 (enable UEFI + swtpm tpm-crb or hardware TPM 2.0)")

    eventlog_check = duthost.shell(f"sudo test -r {EVENTLOG_PATH} && echo ok", module_ignore_errors=True)
    has_eventlog = eventlog_check["rc"] == 0 and "ok" in eventlog_check["stdout"]

    workdir = tempfile.mkdtemp(prefix="sonic-attestz-")
    agent_bin_local = os.path.join(workdir, "sonic-attestz-agent")
    enrollz_bin_local = os.path.join(workdir, "enrollz-cli")
    attest_bin_local = os.path.join(workdir, "attest-cli")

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

        os.chmod(enrollz_bin_local, 0o755)
        os.chmod(attest_bin_local, 0o755)

        # Stage binary and test PKI onto the DUT.
        duthost.shell(f"mkdir -p {REMOTE_AGENT_DIR}")
        duthost.copy(src=agent_bin_local, dest=REMOTE_AGENT_BIN, mode="0755")
        duthost.copy(src=pki["owner_crt"], dest=f"{REMOTE_AGENT_DIR}/owner_ca.crt", mode="0644")
        duthost.copy(src=pki["vendor_crt"], dest=f"{REMOTE_AGENT_DIR}/vendor_ca.crt", mode="0644")
        duthost.copy(src=pki["vendor_key"], dest=f"{REMOTE_AGENT_DIR}/vendor_ca.key", mode="0600")

        mgmt_ip = duthost.mgmt_ip
        card_serial = duthost.hostname

        agent_cmd = [
            "sudo", "nohup", REMOTE_AGENT_BIN,
            f"--listen=0.0.0.0:{DEFAULT_ATTESTZ_PORT}",
            "--tpm_path=/dev/tpmrm0",
            f"--owner_ca_cert={REMOTE_AGENT_DIR}/owner_ca.crt",
            f"--vendor_ca_cert={REMOTE_AGENT_DIR}/vendor_ca.crt",
            f"--vendor_ca_key={REMOTE_AGENT_DIR}/vendor_ca.key",
            f"--card_serial={card_serial}",
            f"--san_ips=127.0.0.1,{mgmt_ip}",
            f"--san_dns=localhost,{card_serial}",
            f"--iak_hash_algo={DEFAULT_ATTESTZ_HASH_ALGO}",
            "--alsologtostderr",
        ]
        if has_eventlog:
            agent_cmd.append(f"--eventlog_path={EVENTLOG_PATH}")

        duthost.shell("sudo pkill -f '[s]onic-attestz-agent' || true", module_ignore_errors=True)
        duthost.shell(
            f"{' '.join(shlex.quote(c) for c in agent_cmd)} >{REMOTE_AGENT_DIR}/agent.log 2>&1 < /dev/null &"
        )

        pytest_assert(
            wait_until(
                AGENT_START_TIMEOUT,
                AGENT_POLL_INTERVAL,
                0,
                _is_agent_listening,
                mgmt_ip,
                DEFAULT_ATTESTZ_PORT,
            ),
            f"sonic-attestz-agent did not start listening on {mgmt_ip}:{DEFAULT_ATTESTZ_PORT} "
            f"within {AGENT_START_TIMEOUT}s",
        )

        pcrs = _read_dut_pcrs_sha256(duthost)
        yield {
            "duthost": duthost,
            "workdir": workdir,
            "enrollz_bin": enrollz_bin_local,
            "attest_bin": attest_bin_local,
            "pki": pki,
            "mgmt_ip": mgmt_ip,
            "port": DEFAULT_ATTESTZ_PORT,
            "has_eventlog": has_eventlog,
            "pcrs_sha256": pcrs,
        }
    finally:
        duthost.shell("sudo pkill -f '[s]onic-attestz-agent' || true", module_ignore_errors=True)
        duthost.shell(f"sudo rm -rf {shlex.quote(REMOTE_AGENT_DIR)}", module_ignore_errors=True)
        shutil.rmtree(workdir, ignore_errors=True)


def test_sonic_enrollz_and_attestz_positive(attestz_env):
    """Verify EnrollZ TLS rotation and AttestZ TPM 2.0 quote (+ eventlog replay if present)."""
    workdir = attestz_env["workdir"]
    mgmt_ip = attestz_env["mgmt_ip"]
    port = attestz_env["port"]
    pcrs = attestz_env["pcrs_sha256"]

    # Step 1: EnrollZ — verify Vendor IAK/IDevID and rotate to Switch Owner oIAK/oIDevID.
    _run_local([
        attestz_env["enrollz_bin"],
        f"--client_ip={mgmt_ip}",
        f"--port={port}",
        f"--owner_ca_cert={workdir}/owner_ca.crt",
        f"--owner_ca_key={workdir}/owner_ca.key",
        f"--vendor_ca_trust_bundle={workdir}/vendor_ca.crt",
        "--alsologtostderr",
    ])

    # Step 2: AttestZ — verify TPM 2.0 quote over Owner-only mTLS.
    if not pcrs:
        pytest.skip("tpm2_pcrread not available on DUT to seed golden PCR digests")

    expected_pcrs = json.dumps(pcrs)
    attest_cmd = [
        attestz_env["attest_bin"],
        f"--addr={mgmt_ip}:{port}",
        f"--owner_ca_cert={workdir}/owner_ca.crt",
        f"--owner_ca_key={workdir}/owner_ca.key",
        f"--hash_algo={DEFAULT_ATTESTZ_HASH_ALGO}",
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
    """Verify AttestZ fails closed when expected PCR[0] does not match TPM quote."""
    workdir = attestz_env["workdir"]
    mgmt_ip = attestz_env["mgmt_ip"]
    port = attestz_env["port"]

    bogus_pcrs = json.dumps({"0": "deadbeef" * 8})
    res = _run_local(
        [
            attestz_env["attest_bin"],
            f"--addr={mgmt_ip}:{port}",
            f"--owner_ca_cert={workdir}/owner_ca.crt",
            f"--owner_ca_key={workdir}/owner_ca.key",
            f"--hash_algo={DEFAULT_ATTESTZ_HASH_ALGO}",
            "--control_card_role=CONTROL_CARD_ROLE_ACTIVE",
            f"--expected_pcrs={bogus_pcrs}",
            "--alsologtostderr",
        ],
        check=False,
    )
    pytest_assert(res.returncode != 0, "AttestZ must reject mismatched PCR[0] digest")
