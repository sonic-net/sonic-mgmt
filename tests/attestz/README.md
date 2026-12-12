# OpenConfig EnrollZ / AttestZ Remote Attestation Tests

This directory contains `sonic-mgmt` tests for verifying TPM 2.0 device identity enrollment (OpenConfig **EnrollZ**) and measured-boot remote attestation (OpenConfig **AttestZ**) against a SONiC DUT.

## What `test_attestz.py` Verifies

1. **`test_sonic_enrollz_and_attestz_positive`**:
   - Generates ephemeral ECC P-384 Vendor CA and Switch Owner CA certificates.
   - Extracts static `sonic-attestz-agent`, `enrollz-cli`, and `attest-cli` binaries from the `sonic-attestz` Docker image (Docker-out-of-Docker compatible inside `docker-sonic-mgmt`).
   - Stages and starts `sonic-attestz-agent` on the DUT bound to `/dev/tpmrm0` (and `/sys/kernel/security/tpm0/binary_bios_measurements` when present).
   - Runs `enrollz-cli` to verify Vendor IAK/IDevID and rotate the switch TLS credentials to Switch Owner mTLS (`oIAK`/`oIDevID`).
   - Reads live SHA-256 `PCR[0..7]` from the DUT via `tpm2_pcrread` and runs `attest-cli` over Owner-only mTLS to verify the TPM 2.0 `TPMS_ATTEST` quote (plus TCG Crypto Agile event log PCR replay when `binary_bios_measurements` is readable).
2. **`test_sonic_attestz_tampered_pcr_rejected`**:
   - Sends a tampered expected `PCR[0]` digest to `attest-cli` and verifies fail-closed rejection (non-zero exit code).

## Prerequisites

1. **DUT with TPM 2.0 (`/dev/tpmrm0`)**:
   - Either hardware TPM 2.0 or a KVM SONiC VM booted with OVMF UEFI (optionally UEFI Secure Boot) + `swtpm` (`tpm-crb`).
   - `tpm2-tools` (`tpm2_pcrread`) installed on the DUT for reading live SHA-256 PCRs.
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
| `SONIC_ATTESTZ_HASH_ALGO` | `SHA256` | TPM quote / PCR hash algorithm (`SHA256`, `SHA384`, etc.) |

## Running the Test

From inside the `sonic-mgmt` container (`/data/src/sonic-mgmt/tests`):

```bash
pytest attestz/test_attestz.py \
  --inventory ../ansible/veos_vtb \
  --testbed <your-testbed-name> \
  --testbed_file vtestbed.yaml \
  --host-pattern <your-dut-hostname> \
  --module-path ../ansible/library \
  --disable_loganalyzer \
  -v
```

### Example Against a Standalone UEFI Secure Boot + `swtpm` KVM SONiC VM

```bash
ANSIBLE_CONFIG=../ansible/ansible.cfg \
ANSIBLE_MODULE_UTILS=../ansible/module_utils \
SONIC_ATTESTZ_IMAGE=sonic-attestz:latest \
pytest attestz/test_attestz.py \
  --inventory /tmp/inv_secboot.ini \
  --testbed vms-kvm-secboot-test \
  --testbed_file /tmp/tb_secboot.yaml \
  --host-pattern sonic-secboot-test \
  --module-path ../ansible/library \
  --disable_loganalyzer \
  --skip_sanity \
  -v
```

### Expected Output

```text
attestz/test_attestz.py::test_sonic_enrollz_and_attestz_positive PASSED  [ 50%]
attestz/test_attestz.py::test_sonic_attestz_tampered_pcr_rejected PASSED [100%]
```
