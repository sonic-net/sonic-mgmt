# SONiC TPM 2.0 AttestZ Test-Infrastructure Service Container (`docker-sonic-attestz`)

`tests/attestz/test_attestz_service.py` validates OpenConfig **EnrollZ** and
**AttestZ** against a SONiC KVM DUT using the `docker-sonic-attestz`
test-infrastructure service container (analogous to `docker-ptf` and
`docker-sonic-mgmt`).

## Architecture

- **`ansible/roles/vm_set/tasks/control_attestz_service.yml`**: Opt-in
  (`enable_attestz_service: true`) lifecycle role integrated into
  `add_topo.yml` and `remove_topo.yml` that starts and stops
  `attestz_<vm_set_name>` (`ghcr.io/yxieca/sonic-attestz:latest service`,
  `supervisord` managing `enrollz-sut` on `:9998` and `attestz-sut` on `:9999`).
- **`tests/attestz/test_attestz_service.py`**: Reuses the `vm_set`-managed
  `attestz_<vm_set_name>` service container when present, or starts a
  test-scoped `docker-sonic-attestz` service container on demand if running
  against an existing KVM testbed without redeploying the topology.
  - Invokes `openconfig.attestz.test.enrollz.Controller/EnrollDevice` over gRPC.
  - Hot-reloads the DUT's live `PCR[0..7]` manifest into the running service
    container and invokes `openconfig.attestz.test.attestz.Controller/AttestDevice`.
  - Verifies fail-closed rejection (`FAILED_PRECONDITION` + `PCR mismatches in indices [0]`)
    when `PCR[0]` is tampered in the manifest.

## Usage via `./run_tests.sh`

```bash
cd /data/src/sonic-mgmt/tests
./run_tests.sh \
  -n <testbed-name> \
  -d <dut-hostname> \
  -c attestz/test_attestz_service.py \
  -f <testbed.yaml> \
  -i <inventory> \
  -t any \
  -u \
  -e "--disable_loganalyzer --skip_sanity"
```

### Enabling `docker-sonic-attestz` via `testbed-cli.sh` (`vm_set`)

Pass `-e enable_attestz_service=true` when calling `testbed-cli.sh add-topo` /
`remove-topo` (optionally overriding `attestz_imagename`, `attestz_imagetag`,
`attestz_enrollz_port`, or `attestz_attestz_port`).
