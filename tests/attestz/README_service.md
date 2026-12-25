# TPM 2.0 AttestZ test-infrastructure service container

`test_attestz_service.py` exercises the OpenConfig EnrollZ and AttestZ SUT
controllers against a SONiC KVM DUT with `/dev/tpmrm0` (UEFI + swtpm) and
`tpm2_pcrread`. **The staged `sonic-attestz-agent` and SUT controllers are
out-of-tree tooling, not services shipped in SONiC or `sonic-vs.img`.**

## Scope and relationship to #29856

[#29856](https://github.com/sonic-net/sonic-mgmt/pull/29856) exercises the same
agent and enrollment/positive-attestation/tampered-PCR scenarios using extracted
`enrollz-cli` / `attest-cli` binaries and test-generated CAs. This PR exercises
the service-controller gRPC interfaces and vm_set-managed service lifecycle,
using service-owned CAs and a hot-reloaded PCR manifest. It is an alternative
execution path, not additional coverage of an in-tree SONiC daemon. Some PCR and
agent setup helpers overlap; consolidating those helpers across PRs is deferred.

The image defaults intentionally remain different: #29856 uses
`sonic-attestz:latest`; this service path uses
`ghcr.io/yxieca/sonic-attestz:latest`. `SONIC_ATTESTZ_IMAGE` overrides the on-demand
image; `attestz_imagename` and `attestz_imagetag` configure the role's image.
**Maintainer and TPM/security-SME approval of out-of-tree test scope, image source
ownership and immutable image selection is still a hold.** These lifecycle fixes
do not decide that policy or pin/change either image default.

## Lifecycle and endpoints

- The opt-in `enable_attestz_service: true` hooks in `vm_set` add/remove-topo
  manage `attestz_<vm_set_name>`, where `vm_set_name` is the testbed **group-name**,
  not its conf-name. The pytest fixture uses the inventory `vmhost` for Docker
  inspection, startup, copies and teardown, even when the runner is elsewhere.
- Each service uses a private bridge network namespace. Inside it, EnrollZ listens
  on 9998 and AttestZ on 9999. Docker allocates unused published IPv4 host ports
  by default (`attestz_enrollz_port=0`, `attestz_attestz_port=0`), avoiding per-vm_set
  collisions. Explicit nonzero host ports remain supported; a conflict fails
  startup instead of accepting another container's listener. Host port choices
  can change on recreation; discover them with Docker inspection.
- Readiness checks execute inside the exact started container ID and check both
  private listeners and initialized CA material. The fixture also checks runner
  connectivity to the inspected published ports on vmhost. Bridge routing from
  the controllers to the DUT and runner-to-vmhost reachability must be validated
  by the testbed owner; do not fall back silently to host networking.
- Reuse reads the container's `ENROLLZ_PORT` / `ATTESTZ_PORT` and Docker port
  bindings. `SONIC_ATTESTZ_ENROLLZ_PORT` / `SONIC_ATTESTZ_ATTESTZ_PORT` optionally
  request host ports for on-demand creation; on reuse, nonzero overrides must
  match the selected container's published endpoints. A mismatch fails rather
  than targeting a different listener. `SONIC_ATTESTZ_CONTAINER` explicitly
  selects an existing vmhost container (missing/stopped containers fail).
- `SONIC_ATTESTZ_SUT_HOST`, if set, must resolve to the inventory VM host.
  A runner's default gateway/loopback is not used to guess the Docker host.
- Legacy host-network deployments must be redeployed with this role before
  reuse. No existing container is deleted/replaced by pytest. If the default
  managed container is absent, pytest creates a UUID-named bridge container on
  vmhost and removes only that container and its anonymous volume at teardown.

## Data ownership and restoration

The role creates `attestz_data_dir` (default `/tmp/sonic-attestz-<vm_set_name>`)
with mode **0700**, owned by the existing image's runtime UID/GID **10001:10001**.
A root-owned mode-0600 `.sonic-mgmt-owner` marker records the container name.
Startup and stop reject preexisting unmarked, mismatched or symlink directories;
the testbed owner must inspect/migrate legacy data or choose a new nonexistent
path. Custom paths must have trusted parent directories. Stop removes marked
data only after successful container removal; it does not ignore removal errors.
Use the same data-directory configuration for add-topo and remove-topo.

For reuse, the fixture takes an exclusive manifest-backup directory lock before
staging the DUT. It saves the original manifest bytes and metadata (or absence),
changes only the selected DUT's entry, and preserves other devices, the default
policy and unrelated top-level fields. Teardown restores the exact saved file,
including when setup/enrollment or the negative test fails. A restoration failure
fails teardown and leaves the backup/lock for owner recovery. Do not modify the
manifest externally during the test. Concurrent fixtures on that service fail
rather than overwrite each other's snapshots. Runner/vmhost transfer directories
are private and removed by fixture cleanup; private keys are transferred with
mode 0600. The reused container remains running.

Both tests require complete PCR[0..7] readings; missing/empty/malformed readings
fail rather than skip. The negative test flips a bit in the live PCR[0] digest,
including for an all-zero PCR, and expects `FAILED_PRECONDITION` with
`PCR mismatches in indices [0]`.

## Owner execution and evidence gate

Enable the role via `testbed-cli.sh add-topo` / `remove-topo` with
`-e enable_attestz_service=true` and any image/port/data-directory overrides.
Then run through the standard runner:

```bash
cd /data/src/sonic-mgmt/tests
./run_tests.sh \
  -n <testbed-name> -d <dut-hostname> \
  -c attestz/test_attestz_service.py \
  -f <testbed.yaml> -i <inventory> -t any -u \
  -e "--disable_loganalyzer"
```

Do not treat CI with the flag disabled or without swtpm as this validation.
Required current-revision evidence remains: opt-in add-topo/remove-topo, sanity,
positive and standalone negative tests through actual managed reuse, on-demand
cleanup, two vm_sets on one host, configured-port collision/reuse, separate
runner/vmhost transfers, exact manifest restoration after injected failures,
and private data ownership/stop cleanup. No new live results are claimed here.
Policy approval and the live evidence gate are not waived.

Offline regression source (no DUT, Docker daemon or Ansible required):

```bash
python3 tests/attestz/unit_tests/unit_test_service_lifecycle.py
```

This harness is supplemental; it cannot establish bridge/DUT reachability,
swtpm behavior, actual Docker/Ansible compatibility, or clear the live gate.
