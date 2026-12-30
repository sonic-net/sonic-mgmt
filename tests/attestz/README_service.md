# TPM 2.0 AttestZ test-infrastructure service container

`test_attestz_service.py` exercises the OpenConfig EnrollZ and AttestZ SUT
controllers against a SONiC KVM DUT with `/dev/tpmrm0` (UEFI + swtpm) and
`tpm2_pcrread`. **The staged `sonic-attestz-agent` and SUT controllers are
out-of-tree tooling, not services shipped in SONiC or `sonic-vs.img`.**

## Scope and relationship to the CLI approach

The CLI approach described in [#29856](https://github.com/sonic-net/sonic-mgmt/pull/29856)
uses the same agent and enrollment/positive-attestation/tampered-PCR scenarios
with extracted `enrollz-cli` / `attest-cli` binaries and test-generated CAs. This module exercises
the service-controller gRPC interfaces and vm_set-managed service lifecycle,
using service-owned CAs and a hot-reloaded PCR manifest. It is an alternative
execution path, not additional coverage of an in-tree SONiC daemon. Some PCR and
agent setup helpers overlap; neither path tests an additional in-tree daemon.

The CLI example in #29856 uses `sonic-attestz:latest`; this service path defaults to
`ghcr.io/yxieca/sonic-attestz:latest`. `SONIC_ATTESTZ_IMAGE` overrides the on-demand
image; `attestz_imagename` and `attestz_imagetag` configure the role's image.
Deployment requires maintainer and TPM/security-SME approval of out-of-tree test
scope, image provenance/ownership and immutable image selection. Defaults and
examples are not that approval. Revision-specific decisions, review dispositions,
CI state and execution evidence belong in the PR body or owner validation record,
not this usage guide.

## Lifecycle and endpoints

- The opt-in `enable_attestz_service: true` hooks in `vm_set` add/remove-topo
  manage `attestz_<vm_set_name>`, where `vm_set_name` is the testbed **group-name**,
  not its conf-name. The pytest fixture uses the inventory `vmhost` for Docker
  inspection, startup, copies and teardown, even when the runner is elsewhere.
  `connect-topo` also invokes `vm_set_action: add_topo` through
  `ansible/testbed_connect_topo.yml`; the same opt-in and ownership prerequisites
  apply to that path.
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
  vmhost and normally removes only that container and its anonymous volume at
  teardown, subject to the indeterminate-outcome retention rules below.
- When the service test is selected, a known image inspection/pull failure fails
  setup rather than skipping. No-vmhost, unavailable-Docker, absent-TPM and
  preexisting-DUT-listener prerequisite skips are separate; an indeterminate
  Docker outcome remains terminal, never converted into an image/prerequisite skip.

### Address-family qualification

The current service path is IPv4-bound: Docker publishes on `0.0.0.0`, reuse
selects IPv4 bindings, SUT-host alias validation uses `AF_INET`, and the DUT agent
listens on `0.0.0.0`. Endpoint strings are built as `host:port` without IPv6 literal
brackets. Although `_tcp_open` uses family-aware `socket.create_connection`, that
alone does not qualify IPv6-only operation. Native IPv6-only readiness/routing is
not established by the IPv4 path; do not infer full IPv6 support or relax tests
by adding skips. Validate the actual address-family and routing environment
before execution. This limitation is not a TLS or cryptographic finding.

## Data ownership and restoration

The role creates `attestz_data_dir` (default
`/var/lib/sonic-attestz-services/<vm_set_name>`) with mode **0700**, owned by the
image-source runtime UID/GID **10001:10001**. The persistent default matches
`restart_policy: unless-stopped`; it must reside on persistent vmhost storage.
For the default only, the role checks `/var/lib` and any existing shared parent
as nonsymlink root:root directories with mode 0700, 0750 or 0755, and exclusively
creates a missing `/var/lib/sonic-attestz-services` parent as root, mode 0755,
on start. It never rewrites ownership of an unsafe existing parent, creates a
parent for a custom path, or removes the shared parent on stop. Custom paths
remain supported but require an owner-provisioned trusted persistent parent.
On start, an existing service must already use the configured bind-mount source;
a changed source, missing mount or different mount type requires owner migration,
not implicit container recreation against a new empty directory.
These checks assume trusted system ancestors and serialized lifecycle operations,
not protection against privileged substitution.
A root-owned mode-0600 `.sonic-mgmt-owner` marker records the container name.
Startup and stop reject preexisting unmarked, mismatched or symlink directories;
the testbed owner must inspect/migrate legacy data or choose a new nonexistent
path. Custom paths must have trusted parent directories. Stop removes marked
data only after successful container removal; it does not ignore removal errors.
Use the same data-directory configuration for add-topo and remove-topo. Require
nonoverlapping lifecycle operations and quiesced host-side writers (including
UID 10001) for these paths. Marker checks and exclusive initial mkdir are not
whole-lifecycle serialization, stable-path identity, or universal race protection.
The UID/GID comes from image source, not verification of a mutable image pulled
at runtime. Confirm the selected artifact's actual runtime ownership.

### Owner migration from the old temporary default

No automatic adoption, deletion or migration of legacy data occurs. Before
changing a live deployment, reserve the testbed and quiesce tests, topology
operations, service/daemon writes and host-side writers. Identify the selected
container, its actual bind mount, ownership marker and any manifest backup lock.
Reconcile outstanding writes/backup state using the procedure below before
moving anything. Have the authorized owner stop only that service and prevent
its automatic restart during migration. Do not rely on an old `/tmp` pathname
surviving reboot; an unmarked or recreated directory is not trusted original data.

The owner must provision/verify the persistent parent and migrate only validated
service-owned data, preserving UID/GID, 0700 directory permissions and the exact
root-owned 0600 marker for that vm_set. Do not fabricate a marker to bypass
refusal or copy uncertain state over another deployment. Reconcile missing or
ambiguous original data with its owner; stop rather than invent a baseline.
Use the same explicit data-path configuration for start/stop, or complete the
migration to the new default before invoking add/connect/remove-topo. The owner
must reconcile/recreate the selected service's binding as part of that controlled
migration; simply changing the variable does not authorize an automatic rebind. Confirm
mount identity and private ownership after controlled restart and validate
vmhost-reboot persistence. A custom `/tmp` override retains its volatility risk;
using it with automatic restart requires owner action, not an implied safeguard.

For reuse, the fixture takes an exclusive manifest-backup directory lock before
staging the DUT. It saves the original manifest bytes and metadata (or absence),
changes only the selected DUT's entry, and preserves other devices, the default
policy and unrelated top-level fields. Before each update a checked in-container
probe must return rc0 and a received stdout field exactly `PRESENT` or `ABSENT`.
The producer emits no newline, but command-module `strip_empty_ends` may strip
CR/LF before Python sees the field; this is not raw process/wire-byte validation.
It first requires a readable/searchable nonsymlink data directory and successful `find` enumeration
of its immediate `pcr_manifest.json` entry. An enumerated entry must be a readable
regular nonsymlink file to report present; only successful enumeration with no
such entry reports absent. Docker/process failures never manufacture an empty
manifest. Missing/malformed/unknown protocol output is an unavailable outcome,
persisting uncertainty and blocking later updates. The service image must supply
`find` with `-mindepth`/`-maxdepth` support; availability and native filesystem
semantics remain owner gates. The fixed probe program is transported as octal
bytes and reconstructed with POSIX `printf '%b'` inside the container, then
executed by its `sh -c`. This keeps `$entry` and positional-variable references
out of the argv processed by Ansible `expandvars`; shell quoting alone would not
protect those references from earlier Python expansion. Only the quoted fixed
data-directory path travels as shell data. No `expand_argument_vars` keyword
(added in core 2.16), stdin/interactive Docker change, global `_run` option or new
external decoder tool is introduced. The existing POSIX shell/printf and command
argv interfaces remain prerequisites; actual older/current runner and native
shell compatibility are not qualified by this source fix.
This is a supported-path check under a trusted filesystem and quiesced writers, not an atomic probe-and-copy transaction or
proof against privileged substitution, filesystem faults or later path changes. Teardown restores the exact saved file,
including ordinary setup/enrollment or negative-test assertion failures. An
indeterminate Docker timeout is different: do not race a potentially late write
with restoration. On reuse, retain the backup/lock and vmhost staging directory for owner
reconciliation, fail the operation, and do not reuse/retry automatically. A
restoration failure fails teardown and leaves the backup/lock for owner recovery. Do not modify the
manifest externally during the test. Concurrent fixtures on that service fail
rather than overwrite each other's snapshots. Runner/vmhost transfer directories
are private and normally removed by fixture cleanup (vmhost staging is retained
on indeterminate timeouts); private keys are transferred with
mode 0600. The reused container remains running.

DUT agent staging uses a fresh `sudo mktemp -d --
/tmp/sonic-attestz-svc.XXXXXXXXXX` directory per invocation, never deletion and
recreation of a shared fixed pathname. Before staging or registering cleanup,
the fixture validates the returned path and verifies a nonsymlink root-owned
mode-0700 directory. Binary/certificate/key copies are root-owned mode 0600;
the agent binary becomes 0700. All file destinations, agent arguments, log output
and cleanup use that returned path. The background-start script quotes arguments
and redirection for its root shell and quotes that script for the outer shell.
Cleanup is registered only after successful creation and identity validation and
removes only this invocation's directory, including after later setup failure.
Removal must return a valid successful command result; nonzero, failed, skipped,
unreachable, missing or malformed results fail teardown visibly. Only after
successful removal, a scoped `stat(follow=False)` must explicitly report the
owned pathname absent. Verification disables checksum, MIME and attribute probes;
it does not read key contents or follow symlinks. A remaining path or unavailable,
failed or malformed verification result also fails teardown. Fixed diagnostics
identify the DUT/owned path and operation, without raw command/stat outputs.
No automatic retry, expanded deletion or guessed-path cleanup is performed.
ExitStack still attempts independent manifest/container/transfer cleanup after
raised errors, though blocked operations can prevent progress and later failures
can supersede earlier exceptions. Path absence is filesystem evidence at that
instant, not credential revocation, secure erasure or proof of agent termination.
After invoking termination for the recorded owned PID, teardown polls the
configured DUT management endpoint for up to 15 seconds (each socket attempt at
most one second), accepting only `ECONNREFUSED` as closure evidence. A successful
connection is retried until the budget expires; timeout, unreachable routing,
reset, invalid address or another socket error fails teardown instead of being
called closed. This path requires the existing numeric IPv4 management address,
not DNS resolution. No killall, PID search or additional termination is issued.
A raised termination invocation already fails cleanup and does not claim closure;
owned-directory and independent callbacks are still attempted. Active refusal
is endpoint evidence only: firewall rejection can imitate it, it is not PID
identity, agent-stop, revocation or erasure proof, and a new listener can appear
after the check. Validate the network path and handback on the native testbed.
An ambiguous creation result or failed identity check does not authorize removal
of a guessed/unverified path; the owner may need to reconcile an orphan before
retrying. No credentials have been copied to that unverified path. This assumes
a normally root-owned sticky `/tmp`, trusted DUT utilities/Ansible transport,
and no competing privileged writer replacing the verified directory. It does
not serialize DUT agent ports or protect against root-level interference.

### Owner recovery of retained manifest state

A timeout, lost daemon reply or killed pytest can leave
`.sonic-mgmt-manifest-backup` and private transfer directories. The directory is
an exclusion/recovery lock, not a lease; age, an absent pytest PID or a completed
CLI command does **not** prove it is stale. Never blindly remove it to rerun.
Recovery is an owner-controlled maintenance operation, not an automatic fixture:

1. Reserve the testbed; prevent new tests/topology work, service restart and
   external manifest edits. Identify the exact vm_set, container ID and image,
   bind mount/volume, data path and root ownership marker. If identities disagree,
   stop and escalate rather than operate on a similar name/path.
2. Quiesce the service and host-side writers under that reservation. Establish
   that no queued/running Docker exec/copy/restore/remove or daemon transaction
   can still write; a timed-out client or dead pytest alone is insufficient.
   If that cannot be established, retain the lock and data and seek the owner or
   daemon administrator's reconciliation. Do not race recovery against late work.
3. Preserve a restricted recovery record/snapshot using the owner's approved
   method, without posting keys or raw runtime data. Inspect the types, ownership,
   paths and provenance of `original`, `absent`, any `updated`, and current
   `pcr_manifest.json`. Reject symlinks, conflicting original/absent indicators,
   unexpected owners and unresolved state. Never treat `updated` as the original.
4. If a valid saved `original` is established, restore that exact prior file with
   its metadata within the same owned data volume. If prior absence is established
   by the valid `absent` marker, reconcile/remove only the test-created current
   manifest. If neither remains (for example a restore may already have consumed
   `original`), verify the current state against independent prior evidence;
   don't assume restoration succeeded. Missing or ambiguous provenance requires
   escalation, not creation of a new policy/default manifest.
5. Verify the reconciled manifest state, service/container identity, ownership
   and absence of outstanding writers **before** removing only the verified
   recovery lock and this invocation's staging resources. Restart only under
   owner control, revalidate service health/policy, and record a clean handback
   before releasing the reservation or rerunning the test. This procedure does
   not authorize blanket directory deletion or reset of unrelated device entries.

### Architecture prerequisites

Two architectures matter independently: the service container must run on the
**vmhost**, and the extracted `sonic-attestz-agent` Linux ELF must run on the
**DUT**. A working container on vmhost is not evidence that its agent matches the
DUT, particularly for a mixed-architecture pair. Before execution, the artifact
owner must establish the selected image platform and the agent's ELF machine/ABI
compatibility with the DUT, along with provenance and the source revision.

The referenced source Dockerfile sets `CGO_ENABLED=0` and `GOOS=linux` but does
not pin `GOARCH`; its Go builds use the builder architecture. The source publish
workflow uses a plain Docker build and does not declare a multi-platform matrix.
This describes source build choices, not the platforms actually published in a
registry or a cross-architecture support guarantee. It does not justify an
amd64-only assertion or an unconditional arm64 skip. No architecture-selection
or emulation fallback is implemented here. Obtain matching artifact evidence
before enabling the suite; resolve a mismatch with the image owner rather than
interpreting a later listener failure as architecture detection. Buildability
for another target and native TPM validation must be established separately.

Both tests require complete PCR[0..7] readings; missing/empty/malformed readings
fail rather than skip. The negative test flips a bit in the live PCR[0] digest,
including for an all-zero PCR, and expects `FAILED_PRECONDITION` with
`PCR mismatches in indices [0]`.

## Remote execution budgets and indeterminate outcomes

The Linux vmhost and service image must provide GNU `/usr/bin/timeout`.
Repository command helpers already use remote `timeout` for execution bounds;
this fixture also uses `--kill-after=5s` so an ignored TERM is followed by KILL.

- Docker info/inspection: 15 seconds. Pull, create/copy/remove and manifest
  operations: 120 seconds. Container readiness: 10 seconds.
- Every `docker exec` also runs `timeout` **inside** the container, since killing
  a Docker CLI does not kill its daemon-owned exec process. The vmhost CLI budget
  for exec is the inner budget plus 10 seconds, with a further 5-second KILL
  grace. Role readiness uses 10 seconds inside / 20 seconds outside plus grace.
- Exit 124/137 is conservatively indeterminate, even for unchecked probes;
  the failure reports host, operation, rc and budget, without dumping runtime
  stdout/stderr. Missing/unusable timeout/command (125/126/127) is a hard failure.
  Python readiness captures terminal exceptions, stops the repository poller,
  and re-raises the original exception outside `wait_until` (whose default
  behavior catches exceptions and retries). Role readiness likewise does not
  retry these outcomes. Ordinary readiness failures
  retain bounded retries; their aggregate time is longer than a single budget.
- These are remote command-execution bounds, **not** caller-thread timeouts and
  **not** transaction cancellation. Daemon work (pull/create/copy/remove, or a
  delayed exec request) may continue after the CLI exits. The inner exec deadline
  begins only when Docker actually starts it. Uninterruptible kernel work is not
  guaranteed to terminate promptly. Owner recovery must reconcile container and
  manifest state, verify no outstanding writer, then restore/clean retained data.
  Do not infer success or repeat the operation blindly.
- `_run` accepts Mapping results (including historical `ModuleResult`/UserDict)
  only with an exact integer return code and consistent completion flags. Missing,
  malformed, skipped, unreachable or contradictory success results, module
  exception payloads and ordinary dispatcher/transport exceptions raise
  `RemoteOutcomeUnavailable`. It is a `TimeoutError` subclass solely to share
  uncertainty recovery, not evidence that an execution deadline elapsed. It
  emits a fixed diagnostic without raw result/exception text. KeyboardInterrupt,
  SystemExit and other BaseException interrupts are not reclassified. Known
  integer return-code behavior, including 124/137 and 125–127, remains unchanged.
  Successful inspection validates a JSON list containing one mapping with a
  usable nonblank string `Id`; empty/missing/invalid identities raise unavailable
  outcome before initial fallback or post-create admission. This bounded check
  is not full Docker-schema or exact hexadecimal-ID validation. The legacy `None`
  branch for valid known-nonzero inspection rc is preserved; it is not universal
  proof that a container is absent. Other inspected fields retain their existing
  downstream checks.
- Response loss during lock/snapshot/update/restore records persistent uncertainty.
  Later updates are rejected; conflicting restore and backup deletion are not
  attempted. A test-owned container/volume is also retained after an unavailable
  outcome, rather than racing daemon work with removal. Ordinary known-rc failure
  and deadline cleanup policies remain unchanged. Remote staging is retained for
  owner reconciliation; independent DUT/local cleanup still runs when it can.
  A reply lost after a write completed does not undo that write or prove it did
  not happen. Do not reuse the resources until the owner reconciles them.
- The grounded framework snapshot has a UserDict ModuleResult and a dispatcher
  that can raise on unreachable hosts before returning results. That historical
  source is not identification of the current installed runner. Safe helper
  diagnostics do not redact earlier framework logging or remove retained Python
  exception context; current-runner compatibility and logging review remain gates.
- ExitStack still attempts independent cleanup after a raised error; local
  staging cleanup proceeds, and indeterminate manifest updates retain remote
  recovery material for a reused service. Except after an unavailable remote
  outcome as described above, test-owned containers still undergo bounded
  removal (including their anonymous volume); a timed-out removal is an
  indeterminate failure, not proof of deletion. The fixture stores this state explicitly because pytest
  does not throw a test-body exception into a yield fixture during teardown.
  Once this module-scoped environment is uncertain, every subsequent manifest
  update fails before any Docker probe, fetch, upload, staging or publication.
  The flag and recovery material remain intact for owner reconciliation.
- Ansible transport/module startup, copy/fetch/file modules, DUT-side commands,
  DNS/RPC operations and the whole fixture are not bounded by this Docker helper.
  A stuck transport can prevent receiving even an already timed-out remote
  command result. The owner must supply an outer runner/job watchdog; a
  `wait_until` loop alone is not a hard aggregate wall-clock deadline.

## Owner execution and validation procedure

Enable the role via `testbed-cli.sh add-topo`, `connect-topo` or `remove-topo` with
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
The validation procedure includes: opt-in add-topo/remove-topo, sanity,
positive and standalone negative tests through actual managed reuse, on-demand
cleanup, two vm_sets on one host, configured-port collision/reuse, separate
runner/vmhost transfers, exact manifest restoration after injected failures,
private data ownership/stop cleanup, vmhost reboot persistence and DUT endpoint
closure after teardown. Record exact source/image pins, approvals and actual
results in the PR or owner validation record; offline controls are not native
service evidence and cannot decide out-of-tree/image policy.

Offline regression source (no DUT, Docker daemon or Ansible required): run only
as an unprivileged user in a controlled environment with a trusted temporary
parent and trusted system executables, PyYAML, and an owner-supplied whole-process
watchdog. Its local subprocess calls have a 10-second budget and restricted PATH;
this is not a filesystem/security sandbox. Temporary paths containing spaces,
quotes and shell metacharacters are passed as positional shell data.

```bash
python3 tests/attestz/unit_tests/unit_test_service_lifecycle.py
```

The harness performs real local file/directory creation, copy, replacement,
permission changes, symlink operations and removal, plus bounded local
sh/find/printf/test/mkdir/rm/chmod execution. Its normalization adapter models
per-argv `expandvars`/`expanduser` and command CR/LF stripping; it is not an actual
Ansible runtime. Added controls drive the actual helper and writer through that
adapter for module-environment `entry` empty/nonempty/unset and present/absent
manifests, preserving unrelated entries. Role checks inspect parsed task
structure and guards; they do not execute Ansible, Docker restart or a host reboot.
Closure controls use simulated sockets and an inert clock. Owner execution
requires the exact reviewed source and trusted tools; retain results separately.

The harness AST-loads the actual repository `wait_until` with an inert clock,
including its exception-catching behavior. Terminal-first-then-success cases
cover 124/137 and 125–127 without retry/admission or exception replacement.
Separate read-back, upload and publication timeout cases attempt a second update
on the same yielded environment before finalization and require zero new
operations and unchanged recovery material. Read the actual execution record
for results on a particular revision.

This harness is supplemental; it cannot establish bridge/DUT reachability,
swtpm behavior, actual Docker/Ansible compatibility, or clear the live gate.
