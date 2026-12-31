# OpenConfig EnrollZ / AttestZ Remote Attestation Tests

This directory contains `sonic-mgmt` tests for verifying TPM 2.0 device identity enrollment (OpenConfig **EnrollZ**) and measured-boot remote attestation (OpenConfig **AttestZ**) against a SONiC DUT.

## What `test_attestz.py` Verifies

1. **Module setup (`attestz_env`)**:
   - Skips cleanly if `SONIC_ATTESTZ_IMAGE` is unavailable on the runner, `/dev/tpmrm0` is absent on the DUT, or `SONIC_ATTESTZ_PORT` is already in use (preserving any pre-existing listener).
   - Generates ephemeral ECC P-384 Vendor CA and Switch Owner CA certificates.
   - Extracts static `sonic-attestz-agent`, `enrollz-cli`, and `attest-cli` binaries from the `sonic-attestz` Docker image (Docker-out-of-Docker compatible inside `docker-sonic-mgmt`).
   - Stages and starts `sonic-attestz-agent` on the DUT bound to `/dev/tpmrm0` (and `/sys/kernel/security/tpm0/binary_bios_measurements` when present), tracking its exact PID for clean teardown.
   - Runs `enrollz-cli` to verify Vendor IAK/IDevID and rotate the switch TLS credentials to Switch Owner mTLS (`oIAK`/`oIDevID`).
2. **`test_sonic_enrollz_and_attestz_positive`**:
   - Reads live PCRs (`PCR[0..7]`) for the configured hash bank (`SHA256`, or `SHA384` — currently verified only with `SHA256` on KVM `swtpm`) via `tpm2_pcrread` and runs `attest-cli` over Owner-only mTLS to verify the TPM 2.0 `TPMS_ATTEST` quote (plus TCG Crypto Agile event log PCR replay when `binary_bios_measurements` is readable).
3. **`test_sonic_attestz_tampered_pcr_rejected`**:
   - Sends a tampered expected `PCR[0]` digest to `attest-cli` and asserts fail-closed rejection with the specific `policy failure: PCR 0 expected` error (safe to run standalone as well as in the full module).

## Prerequisites

1. **DUT with TPM 2.0 (`/dev/tpmrm0`)**:
   - A KVM SONiC VM booted with OVMF UEFI (optionally UEFI Secure Boot) + `swtpm` (`tpm-crb`). (Hardware TPM 2.0 and `SHA384` have not been verified yet.)
   - `tpm2-tools` (`tpm2_pcrread`) installed on the DUT for reading live PCRs.
   - For UEFI Secure Boot event log replay, `/sys/kernel/security/tpm0/binary_bios_measurements` must be readable by `root`.
2. **`sonic-attestz` Docker image on the test runner host**:
   - Build from [`yxieca/sonic-attestz`](https://github.com/yxieca/sonic-attestz):
     ```bash
     git clone https://github.com/yxieca/sonic-attestz.git
     cd sonic-attestz
     docker build -t sonic-attestz:latest .
     ```
   - Override the image name/tag with `SONIC_ATTESTZ_IMAGE` if needed.

If either `/dev/tpmrm0` on the DUT or the `sonic-attestz` image on the test runner is missing, the test cleanly skips without affecting other `sonic-mgmt` suites.

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `SONIC_ATTESTZ_IMAGE` | `sonic-attestz:latest` | Docker image containing `sonic-attestz-agent`, `enrollz-cli`, and `attest-cli` |
| `SONIC_ATTESTZ_PORT` | `4321` | gRPC port for `sonic-attestz-agent` on the DUT |
| `SONIC_ATTESTZ_HASH_ALGO` | `SHA256` | TPM quote / PCR hash algorithm (`SHA256` verified on KVM `swtpm`; `SHA384` implemented but untested) |

## Running the Test (`run_tests.sh`)

From inside the `sonic-mgmt` container (`/data/src/sonic-mgmt/tests`), use the standard `run_tests.sh` wrapper (compatible with nightly and PR checker jobs):

```bash
./run_tests.sh \
  -n <your-testbed-name> \
  -d <your-dut-hostname> \
  -c attestz/test_attestz.py \
  -f vtestbed.yaml \
  -i ../ansible/veos_vtb \
  -t any \
  -e "--disable_loganalyzer"
```

### Example Against a Standalone UEFI Secure Boot + `swtpm` KVM SONiC VM

```bash
SONIC_ATTESTZ_IMAGE=sonic-attestz:latest \
./run_tests.sh \
  -n vms-kvm-secboot-test \
  -d sonic-secboot-test \
  -c attestz/test_attestz.py \
  -f /tmp/tb_secboot.yaml \
  -i /tmp/inv_secboot.ini \
  -t any \
  -u \
  -e "--disable_loganalyzer --skip_sanity"
```

### Expected Output

```text
attestz/test_attestz.py::test_sonic_enrollz_and_attestz_positive PASSED  [ 50%]
attestz/test_attestz.py::test_sonic_attestz_tampered_pcr_rejected PASSED [100%]
```
