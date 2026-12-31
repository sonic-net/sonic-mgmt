# Offline remove-topo control-flow regression

From the repository root, in the validation owner's offline environment with
`pytest`, `PyYAML`, and the supported `ansible-core` installed:

```sh
python3 -m pytest -q ansible/roles/vm_set/tests/test_remove_topo.py
```

The harness copies the production removal tasks unchanged and uses fake local
Ansible actions. No fake action opens a connection or invokes libvirt, Docker,
OVS, SSH, or a DUT. Native Ansible handles dynamic includes, loops, facts,
block/rescue, assertions, conditional error tolerance and async polling control
flow. Service teardown and physical VLAN removal are no-op includes; physical
VLAN argument filtering is stubbed. These are not tests of those operations.
The subprocess has a 90-second bound; missing tools fail rather than skip.
This harness is not a sandbox: PATH, environment, Python/pytest hooks and Ansible
plugins are ambient. The authorized validation owner must use a controlled
offline environment without lab credentials or access, after candidate review
PASS. The subprocess timeout does not guarantee descendant-process cleanup.

Coverage includes:

- missing VM and insufficient-interface lookup failures in either position of
  a multi-DUT loop, all four port fact families, and pre-existing stale facts;
- PTF sync/async and IxANVL lookup/unbind paths;
- producer-owned successful facts despite high-priority stale/reset facts;
  the fake VLAN producer returns only front-panel facts, SIMX/8000e return
  front-panel/management facts, and omitted families must default empty;
- fatal alias, unexpected KVM and physical lookup errors;
- conditional tolerance of unbind failures, launch failure without a job ID,
  a nominally successful launch without an ID, failed polling, and failed
  polling without `finished`, with positive unbind-job poll-event and error-message assertions;
- strict normal/physical unbind behavior, successful removal, and BMC portless
  and Generic-container-absent control-flow smoke coverage.

This does **not** validate real async jobs, libvirt error messages, the Generic
sparse-map recovery, chassis wiring, BMC hardware, partial-unbind cleanup,
namespace deletion or native `remove-topo`/`add-topo` lifecycle behavior. Run
native missing-DUT and normal lifecycle validation separately on the exact
candidate revision through the testbed owner. Preserve error logs and verify
resource cleanup; an exit code of zero alone is insufficient after best-effort
unbind.
