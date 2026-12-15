# Unit Tests for tests/common/unit_tests

This directory contains unit tests for modules under `tests/common`.

## Running Unit Tests

### Run all unit tests in this directory
```bash
# From repository root
python3 -m pytest --noconftest tests/common/unit_tests/ -v
```

### Run a specific test file
```bash
python3 -m pytest --noconftest tests/common/unit_tests/fixtures/unit_test_conn_graph_facts.py -v
```

### Run a specific test case
```bash
python3 -m pytest --noconftest \
  tests/common/unit_tests/fixtures/unit_test_conn_graph_facts.py::test_get_graph_facts_matches_graph_group_for_trim_and_non_trim_inventory \
  -v
```

## Why `--noconftest`

`tests/conftest.py` pulls in integration-test dependencies (for example, `paramiko`) that are not needed for these isolated unit tests. Using `--noconftest` keeps the run lightweight and avoids unrelated import failures.

If your environment has the full sonic-mgmt test dependencies installed and you intentionally want global fixtures, you can remove `--noconftest`.

### DHCP relay cleanup regression

`unit_test_dhcp_relay_cleanup.py` exercises both DHCP relay cleanup blocks with
independent selected/standby relay modes, single/dual-ToR topologies, and config,
readiness, and socket failures. It extracts the cleanup code via `ast` to avoid
testbed dependencies; physical packet forwarding still requires a dual-ToR run.

```bash
python3 -m pytest --noconftest --confcutdir=tests/common/unit_tests \
  tests/common/unit_tests/unit_test_dhcp_relay_cleanup.py -v
```

The `--confcutdir` option also prevents collection of parent package setup that
imports Linux-only testbed utilities.

## Requirements

- Python 3
- `pytest`
- `unittest.mock` (built into Python standard library)

## BMC cooling-aware startup regression

`unit_test_bmcctld_startup.py` executes the startup assertions and power-loss test
method via AST without importing Linux/testbed dependencies. It covers both
air-cooled startup paths, liquid-cooled boot-relative delay thresholds, missing
or malformed evidence, reboot/health failures, platform API JSON boolean type checking,
and PDU outlet restoration after individual controller exceptions.
PDU resolution uses strict complete-wiring checks: lookup errors abort before
configuration access, and PSU fallback requires confirmed absence of wiring.
Approved SKUs dispatch through `PSU_POWER_CYCLE_HANDLERS`; handler preflight
returns a platform-specific command without cycling, leaving execution and
recovery verification to the shared cycle helper.
The startup test calls the selected handler directly before changing configuration;
the shared cycle helper also resolves an approved handler before issuing its command.
If no approved handler exists, the shared helper logs a warning and returns without
device operations; the startup test continues to skip unsupported unwired SKUs before mutation.
Handlers use `@register_psu_power_cycle(hwsku)` for exact, case-sensitive SKU
registration; duplicate registrations fail rather than replacing an approved handler.
It also exercises BMC-only cold reboot with an explicit nonzero delay, verifies
positive delay-bypass and host-isolation evidence, and checks configuration
restoration on success and failures. Failed or malformed delay snapshots must
abort before configuration changes, cleanup, or reboot.
Physical startup behavior still requires a BMC chassis with a wired PDU or the
allowlisted full-system PSU cycle API.

The PSU command runs synchronously. A disconnect is logged, but shutdown,
SSH recovery, and changed boot IDs on both devices are still required.
A blocked SSH call can delay shutdown observation and miss the shutdown window;
the helper does not provide process-tree cancellation.

```bash
python3 -m pytest --noconftest --confcutdir=tests/common/unit_tests \
  tests/common/unit_tests/unit_test_bmcctld_startup.py -q
```

## PTF daily TACACS provisioning regression

`helpers/unit_test_ptf_tacacs_provisioning.py` loads the topology task YAML and
evaluates its conditions for Docker networking enabled, disabled, and unset.
It covers both `add-topo` and `renumber-topo`, preserves the PTF-only scope and
MAC-change guard, and checks delegation to the PTF management address.
These isolated checks require `PyYAML` and `Jinja2`; they do not start a daemon
or replace a live testbed run.

```bash
python3 -m pytest --noconftest --confcutdir=tests/common/unit_tests \
  tests/common/unit_tests/helpers/unit_test_ptf_tacacs_provisioning.py -q
```

## Host-failure lifecycle regressions

Run the classifier unit tests and the real pytest lifecycle regressions together:

```bash
python3 -m pytest --noconftest --confcutdir=tests/common/unit_tests \
  tests/common/unit_tests/helpers/unit_test_host_failure_utils.py \
  tests/common/unit_tests/helpers/unit_test_host_failure_lifecycle.py -q
```

`--confcutdir` also excludes parent package setup, so these tests do not load
`tests/common/__init__.py` or require a SONiC container. The lifecycle tests extract
the production hooks from `tests/conftest.py` and run them in isolated pytest
subprocesses with real function/module/session fixtures. They cover teardown-first
unreachability, later cleanup failures, exit code 15, complete final `CustomMsg`
and captured cleanup logs, and preservation of normal test execution. Exception
coverage includes `pytest.fail`, `pytest.skip`, mixed exception groups, and
unchanged propagation of `SystemExit`, `KeyboardInterrupt`, and `pytest.exit`.
Mixed-group coverage also checks independent same-scope finalizers and errors
raised before the group, so completing ancestor scopes alone is not sufficient.

## Redis database access and dumps

`unit_test_native_reader_endpoint.py` checks configured native reader arguments for host and ASIC contexts, including numeric database IDs and socket quoting. `unit_test_local_redis_dump.py` checks database names, namespaces, filters and output paths used by the common dump and snapshot helpers. These component checks do not qualify installed images or hardware.

## Local socket and chassis transport regression

`unit_test_local_cli_transport.py` exercises the actual host/ASIC command builders
and local/chassis database helpers. It checks explicit socket selection, retained
ASIC namespaces and the explicit TCP path used by chassis helpers. These are
command checks without a DUT or chassis runtime.

```bash
python3 -m pytest --noconftest --confcutdir=tests/common/unit_tests \
  tests/common/unit_tests/unit_test_local_cli_transport.py -q
```
## QoS database callers

`unit_test_qos_database_callers.py` checks buffer and PFC command arguments, database selection and ASIC handling. It also checks that local QoS configuration commands use the named database CLI. Feature behavior still requires the corresponding QoS and buffer suites on a testbed.

## Ansible Redis callers

`unit_test_ansible_redis_callers.py` checks the configured native endpoints used
by neighbour and ECN tasks and the named commands used for parallel BGP updates.
It renders the changed task snippets and runs the BGP shell command with a fake
CLI. These checks do not run the affected playbooks on a switch.

```bash
python3 -m pytest --noconftest --confcutdir=tests/common/unit_tests \
  tests/common/unit_tests/unit_test_ansible_redis_callers.py -q
```

## SpyTest Redis callers

`unit_test_spytest_redis_cli.py` checks configured Unix sockets and positive TCP
ports, native scans, named writes and dumps, and protected transaction commands.
It also checks that deferred remote-DPU calls retain their existing port choices.
The fake SpyTest interface does not execute a feature suite on a switch.

```bash
python3 -m pytest --noconftest --confcutdir=tests/common/unit_tests \
  tests/common/unit_tests/unit_test_spytest_redis_cli.py -q
```
## Routing and switching database callers

`unit_test_network_database_callers.py` checks BGP presence-test output, VXLAN cleanup key/field arguments and local configuration commands. These isolated checks do not replace routing, forwarding or multi-ASIC testbed runs.
## Platform Redis callers

`unit_test_platform_redis_callers.py` checks the host-local module status query
with native and named CLI reply formats. `unit_test_redis_benchmark_cleanup.py`
executes the generated DUT Python cleanup command with mocked Redis and
authentication modules. It checks that cleanup uses available local credentials,
preserves unrelated routes and reports authentication or command failures. These
checks do not run the platform or gNMI feature suites on a switch.

## Redis write-protection acceptance checks

`unit_test_stock_cli_acceptance.py` checks that the acceptance helper requires
write denial on protected processes and successful writes during legacy
preflight. Connection failures and writes that changed data do not count as
proof of protection. Scope checks also reject missing protection unless the run
explicitly accepts matching configured TCP exceptions, and verify the expected
TCP listener state. `unit_test_single_host_redis_census.py` checks actual
process/socket inventory
and rejects mismatched TCP listeners, missing/extra processes and unexpected
sockets. The live DUT test is documented in `tests/redis/README.md`.

```bash
python3 -m pytest --noconftest --confcutdir=tests/common/unit_tests \
  tests/common/unit_tests/unit_test_stock_cli_acceptance.py \
  tests/common/unit_tests/unit_test_single_host_redis_census.py -q
```

### Redis mode lifecycle

`unit_test_redis_mode_control.py` exercises saved-setting restoration, complete
DUT preflight, partial setup failures and retries using fake DUTs.
`unit_test_redis_mode_runner.py` executes the runner's actual shell hooks with a
fake pytest process, including suite failures, required skips and TERM cleanup.
`unit_test_redis_mode_ci.py` checks paired image/source selection and preservation
of topology arguments. These checks do not reboot a DUT or validate provider CI.

## gNMI AAA TLS reuse

```bash
python3 -m pytest --noconftest --confcutdir=tests/common/unit_tests \
  tests/common/unit_tests/fixtures/unit_test_gnmi_aaa.py -q
```

These offline regressions extract production helpers to avoid testbed imports.
They independently model raw Redis hashes and cfggen-decoded role lists, including
empty fields and NULL sentinels. They exercise exact metadata restoration,
setup/body/cleanup failures, configuration-leak detection, strict certificate
cleanup, fresh public RPC channels, and real pytest fixture
ordering with mocked devices. They do not establish device authorization,
audit/rate-limit behavior, or a hardware performance improvement.
