"""Native pytest fixtures for the stock-dualtor-aa EVPN-MH overlay."""

import json
import shlex

import pytest

from tests.common.fixtures.ptfhost_utils import copy_ptftests_directory  # noqa: F401

from .checkpoint_restore import (
    snapshot_native_af, snapshot_native_vrfs,
    verify_native_af_restored, verify_native_vrfs_restored,
    snapshot_native_objects, restore_empty_native_objects,
)
from .dualtor_overlay import (
    OverlayCommandError,
    RollbackError,
    RollbackStack,
    assert_mux_overlay_restored,
    nic_forwarding_state,
    mux_service_active,
    prepare_mux_overlay,
    prepare_vxlan_path_bridges,
    require_ptf_backplane,
    resolve_mux_overlay,
    resolve_vxlan_path_bridges,
)
from .eos_overlay import (
    EosOverlayError,
    build_eos_overlay_plan,
    collect_remote_eos_evidence,
    configure_eos_remote_overlay,
    configure_eos_transit,
    eos_contains_value,
    eos_established_peers,
    eos_evpn_peers_ready,
    eos_svi_egress_mac,
    eos_transit_ready,
    probe_eos_overlay_capabilities,
    restore_eos_config,
    shutdown_eos_direct_peers,
    snapshot_eos_config,
)
from .lag import configure_ptf_segment, remove_ptf_segment
from .ptf_host import configure_ptf_single_homed, remove_ptf_single_homed
from .mac_sync import (
    FPM_MODE,
    KERNEL_MODE,
    MacSyncModeError,
    assert_mac_sync_mode,
    current_mac_sync_mode,
    enable_mac_over_fpm,
    mac_sync_mode_ready,
    probe_mac_over_fpm_capabilities,
    restart_bgp_for_mac_sync,
)
from .operations import wait_until
from .provision import (
    clear_evpn_mh_runtime_state,
    configure_evpn_mh,
    restart_caclmgrd,
    resolve_vxlan_ttl_mode,
    uses_frrcfgd,
    wait_evpn_mh_overlay,
)
from .state import (CommandJsonError, CommandUnavailableError, command_json,
                    established_peers, ethernet_segment, l3vni_binding_errors,
                    route_nexthop_count, vni_is_present,
                    walk_json)

from .topology import (
    TopologyContractError,
    ethernet_segments,
    evpn_mh_properties,
    is_evpn_mh_topology,
    resolve_dut_interfaces,
    resolve_dut_roles,
    resolve_neighbor_roles,
    resolve_ptf_ports,
    validate_stock_topology,
)
from .traffic import reap_stale_traffic_jobs


collect_ignore_glob = ["unit_tests/test_*.py"]


CHECKPOINT_NAME = "evpn_mh_baseline_before_suite"
Q200_PLATFORMS = frozenset((
    "x86_64-8101_32fh_o-r0",
    "x86_64-8101_32fh_o2-r0",
))


@pytest.fixture(scope="session")
def evpn_mh_mac_over_fpm(pytestconfig):
    """Return whether this invocation explicitly selected MAC-over-FPM."""
    return bool(pytestconfig.getoption("--evpn-mh-mac-over-fpm"))


@pytest.fixture(scope="session", autouse=True)
def evpn_mh_topology_contract(tbinfo):
    """Reject every topology except the exact stock dualtor-aa resource shape."""
    if not is_evpn_mh_topology(tbinfo):
        pytest.skip("EVPN-MH tests require the existing topo=dualtor-aa")
    try:
        return validate_stock_topology(tbinfo)
    except TopologyContractError as error:
        pytest.fail("dualtor-aa contract mismatch: {}".format(error))


@pytest.fixture(scope="session")
def evpn_mh_duts(upper_tor_host, lower_tor_host, tbinfo,
                 evpn_mh_topology_contract):
    """Require the supported Cisco Q200 pair before EVPN-MH setup."""
    duts = resolve_dut_roles((upper_tor_host, lower_tor_host), tbinfo)
    unsupported = []
    for role, dut in sorted(duts.items()):
        asic_type = dut.facts.get("asic_type")
        if not isinstance(asic_type, str) or not asic_type:
            pytest.fail("{} ASIC identity is unavailable before EVPN-MH setup".format(role))
        platform = dut.facts.get("platform")
        if not isinstance(platform, str) or not platform:
            pytest.fail("{} platform identity is unavailable before EVPN-MH setup".format(role))
        if asic_type != "cisco-8000" or platform not in Q200_PLATFORMS:
            unsupported.append(role)
    if unsupported:
        pytest.skip("EVPN-MH baseline tests currently require supported Cisco Q200 platforms on both ToRs: {}".format(
            ", ".join(unsupported)))
    return duts


@pytest.fixture(scope="session")
def evpn_mh_neighbors(nbrhosts, tbinfo, evpn_mh_topology_contract):
    """Three EOS underlay roles plus ARISTA04T1 as the remote EOS leaf."""
    return resolve_neighbor_roles(nbrhosts, tbinfo)


@pytest.fixture(scope="session")
def evpn_mh_remote_eos(evpn_mh_neighbors):
    return evpn_mh_neighbors["remote_leaf"]


@pytest.fixture(scope="session")
def evpn_mh_topology(tbinfo, evpn_mh_topology_contract):
    return evpn_mh_properties(tbinfo)


@pytest.fixture(scope="session")
def evpn_mh_ptf_ports(tbinfo, evpn_mh_topology_contract):
    return resolve_ptf_ports(tbinfo)


@pytest.fixture(scope="session")
def evpn_mh_interfaces(evpn_mh_duts, evpn_mh_ptf_ports, tbinfo):
    return resolve_dut_interfaces(evpn_mh_duts, tbinfo, evpn_mh_ptf_ports)


@pytest.fixture(scope="module")
def evpn_mh_capability_preflight(ptfhost, vmhost, mux_server_info, tbinfo,
                                 evpn_mh_neighbors, evpn_mh_duts,
                                 conn_graph_facts, nic_simulator_client,
                                 evpn_mh_mac_over_fpm, evpn_mh_topology):
    """Perform all non-mutating stock-topology/EOS feasibility checks first."""
    failures = []
    try:
        require_ptf_backplane(ptfhost)
    except OverlayCommandError as error:
        failures.append(str(error))

    if not mux_server_info or len(mux_server_info) != 3:
        failures.append("mux_server_info is unavailable")
    else:
        _server_ip, service_port, vm_set_name = mux_server_info
        if vm_set_name != tbinfo.get("group-name"):
            failures.append("MUX vm-set differs from tbinfo group-name")
        try:
            mux_service_active(vmhost, service_port)
        except OverlayCommandError as error:
            failures.append("MUX service-state binding: {}".format(error))
        try:
            # Use the same strict cable-type and identity checks as runtime setup.
            mapping = resolve_mux_overlay(
                vmhost, mux_server_info, tbinfo, evpn_mh_duts, conn_graph_facts,
            )
            for details in mapping.values():
                if details.get("soc_address"):
                    nic_forwarding_state(nic_simulator_client, details["soc_address"])
        except OverlayCommandError as error:
            failures.append("access bridge binding: {}".format(error))
        try:
            # Resolve all six A01--A03 DUT-facing bridges before any OVS
            # mutation.  This also proves exact VM/PTF/DUT port membership.
            resolve_vxlan_path_bridges(
                vmhost, vm_set_name, tbinfo, evpn_mh_duts,
                evpn_mh_neighbors, conn_graph_facts,
            )
        except OverlayCommandError as error:
            failures.append("VXLAN path binding: {}".format(error))

    failures.extend(probe_eos_overlay_capabilities(evpn_mh_neighbors))
    try:
        resolve_vxlan_ttl_mode(evpn_mh_duts, evpn_mh_topology)
    except RuntimeError as error:
        failures.append("VXLAN tunnel TTL compatibility: {}".format(error))
    for role, dut in sorted(evpn_mh_duts.items()):
        if not uses_frrcfgd(dut):
            failures.append(
                "{} lacks frrcfgd; legacy FRR state is outside checkpoint "
                "ownership".format(role)
            )
        try:
            peer_states = _bgp_peer_states(dut)
            if any(state.strip().lower() != "established"
                   for state in peer_states.values()):
                failures.append("{} stock BGP peers are not established".format(role))
            swss_states = _swss_process_states(dut)
            for process in ("orchagent", "intfmgrd", "portmgrd"):
                if swss_states.get(process) != "RUNNING":
                    failures.append("{} SWSS {} is not RUNNING".format(
                        role, process))
        except RuntimeError as error:
            failures.append("{} operational baseline: {}".format(role, error))
        if not _critical_services_ready(dut):
            failures.append(
                "{} critical services are not fully started".format(role))
        if evpn_mh_mac_over_fpm:
            capability_failures = probe_mac_over_fpm_capabilities(dut)
            failures.extend(
                "{} MAC-over-FPM {}".format(role, failure)
                for failure in capability_failures
            )
            if not capability_failures:
                try:
                    assert_mac_sync_mode(dut, current_mac_sync_mode(dut))
                except MacSyncModeError as error:
                    failures.append(
                        "{} MAC-sync baseline: {}".format(role, error))
        else:
            try:
                assert_mac_sync_mode(dut, KERNEL_MODE)
            except MacSyncModeError as error:
                failures.append(
                    "{} default run is not kernel MAC-sync mode: {}".format(
                        role, error))
    if failures:
        pytest.fail(
            "EVPN-MH fixture capability preflight failed before mutation: {}".format(
                "; ".join(failures)
            )
        )
    return True


@pytest.fixture(scope="module")
def evpn_mh_mac_sync_mode(evpn_mh_duts, evpn_mh_mac_over_fpm,
                          evpn_mh_capability_preflight,
                          evpn_mh_config_checkpoint):
    """Select the suite-wide MAC-sync mode inside checkpoint ownership."""
    if not evpn_mh_mac_over_fpm:
        return KERNEL_MODE
    try:
        enable_mac_over_fpm(evpn_mh_duts)
    except MacSyncModeError as error:
        pytest.fail("MAC-over-FPM setup failed: {}".format(error))
    return FPM_MODE


@pytest.fixture(scope="module")
def evpn_mh_dualtor_wiring(vmhost, mux_server_info, tbinfo,
                           evpn_mh_capability_preflight, evpn_mh_duts,
                           conn_graph_facts, evpn_mh_config_checkpoint,
                           nic_simulator_client, evpn_mh_mac_sync_mode):
    """Create independent upper/lower PTF legs and restore exact OVS state."""
    rollback_stack = RollbackStack()
    mapping = resolve_mux_overlay(
        vmhost, mux_server_info, tbinfo, evpn_mh_duts, conn_graph_facts
    )
    initially_active = mux_service_active(vmhost, mux_server_info[1])
    try:
        mapping = prepare_mux_overlay(
            vmhost, mux_server_info, tbinfo, rollback_stack,
            evpn_mh_duts, conn_graph_facts, mapping=mapping,
            nic_simulator_client=nic_simulator_client,
        )
        yield mapping
    finally:
        cleanup_failures = []
        try:
            rollback_stack.rollback()
        except RollbackError as error:
            cleanup_failures.append(str(error))
        if mapping:
            try:
                assert_mux_overlay_restored(vmhost, mapping)
            except OverlayCommandError as error:
                cleanup_failures.append(str(error))
        try:
            restored_active = mux_service_active(
                vmhost, mux_server_info[1])
        except OverlayCommandError as error:
            cleanup_failures.append(
                "MUX simulator service state is unverifiable: {}".format(error))
        else:
            if restored_active != initially_active:
                cleanup_failures.append(
                    "MUX simulator service state was not restored")
        # A body failure must never hide rollback evidence.  pytest will report
        # this finalizer failure as an additional teardown error.
        if cleanup_failures:
            pytest.fail("EVPN-MH wiring cleanup failed: {}".format(
                "; ".join(cleanup_failures)
            ))


@pytest.fixture(scope="module")
def evpn_mh_vxlan_paths(vmhost, mux_server_info, tbinfo, evpn_mh_duts,
                        evpn_mh_neighbors, conn_graph_facts,
                        evpn_mh_capability_preflight,
                        evpn_mh_dualtor_wiring):
    """Allow and mirror UDP/4789 on only the six A01--A03 T1 links."""
    rollback_stack = RollbackStack()
    mapping = resolve_vxlan_path_bridges(
        vmhost, mux_server_info[2], tbinfo, evpn_mh_duts,
        evpn_mh_neighbors, conn_graph_facts,
    )
    try:
        mapping = prepare_vxlan_path_bridges(
            vmhost, mux_server_info[2], tbinfo, evpn_mh_duts,
            evpn_mh_neighbors, conn_graph_facts, rollback_stack,
            mapping=mapping,
        )
        yield mapping
    finally:
        cleanup_failures = []
        try:
            rollback_stack.rollback()
        except RollbackError as error:
            cleanup_failures.append(str(error))
        if mapping:
            try:
                assert_mux_overlay_restored(vmhost, mapping)
            except OverlayCommandError as error:
                cleanup_failures.append(str(error))
        if cleanup_failures:
            pytest.fail("EVPN-MH VXLAN path cleanup failed: {}".format(
                "; ".join(cleanup_failures)
            ))


def _dut_transit_paths_ready(duts, topology):
    remote_vtep = topology["vtep_ip"]["remote_leaf"]
    expected_paths = len(topology["underlay_neighbor_names"])
    try:
        for dut in duts.values():
            routes = command_json(
                dut, "show ip route {}/32 json".format(remote_vtep)
            )
            if route_nexthop_count(routes) != expected_paths:
                return False
        return True
    except CommandJsonError:
        return False


@pytest.fixture(scope="module")
def evpn_mh_eos_configured(evpn_mh_neighbors, evpn_mh_duts, tbinfo,
                           evpn_mh_topology,
                           evpn_mh_capability_preflight,
                           evpn_mh_config_checkpoint,
                           evpn_mh_vxlan_paths):
    """Snapshot, configure, and exactly restore all four stock EOS VMs.

    The SONiC checkpoint fixture is deliberately an upstream dependency: it
    captures the stock BGP baseline before A04's direct DUT peers are disabled,
    and its finalizer therefore runs only after this fixture restores EOS.
    """
    roles = ("underlay0", "underlay1", "underlay2", "remote_leaf")
    snapshots = {}
    plan = None
    setup_error = None
    try:
        for role in roles:
            snapshots[role] = snapshot_eos_config(evpn_mh_neighbors[role])
        plan = build_eos_overlay_plan(
            evpn_mh_neighbors, tbinfo, evpn_mh_topology, snapshots
        )
        configure_eos_transit(plan, evpn_mh_topology)
        if not wait_until(
                180, 5, 0, eos_transit_ready,
                plan, evpn_mh_topology, False):
            raise EosOverlayError(
                "A01-A03/A04 transit BGP and VTEP routes did not converge "
                "before direct-peer shutdown"
            )
        shutdown_eos_direct_peers(plan, evpn_mh_topology)
        if not wait_until(
                180, 5, 0, eos_transit_ready,
                plan, evpn_mh_topology, True):
            raise EosOverlayError(
                "EOS transit routes did not survive A04 direct-peer shutdown"
            )
        if not wait_until(
                180, 5, 0, _dut_transit_paths_ready,
                evpn_mh_duts, evpn_mh_topology):
            raise EosOverlayError(
                "SONiC ToRs did not install the three A01-A03 paths "
                "to the A04 VTEP after direct-peer shutdown"
            )
        configure_eos_remote_overlay(plan, evpn_mh_topology)
    except Exception as error:
        setup_error = error

    if setup_error is not None:
        cleanup_failures = []
        for role in reversed(roles):
            if role not in snapshots:
                continue
            try:
                restore_eos_config(evpn_mh_neighbors[role], snapshots[role])
            except Exception as error:
                cleanup_failures.append("{}: {}".format(role, error))
        if cleanup_failures:
            pytest.fail(
                "EOS overlay setup failed: {}; rollback also failed: {}".format(
                    setup_error, "; ".join(cleanup_failures)
                )
            )
        raise setup_error

    try:
        yield plan
    finally:
        cleanup_failures = []
        for role in reversed(roles):
            try:
                restore_eos_config(evpn_mh_neighbors[role], snapshots[role])
            except Exception as error:
                cleanup_failures.append("{}: {}".format(role, error))
        # Teardown evidence remains visible even when the test body failed.
        if cleanup_failures:
            pytest.fail("EOS overlay cleanup failed: {}".format(
                "; ".join(cleanup_failures)
            ))


@pytest.fixture(scope="module")
def evpn_mh_clean_start(ptfhost, evpn_mh_duts, evpn_mh_ptf_ports,
                        evpn_mh_topology, evpn_mh_capability_preflight,
                        evpn_mh_config_checkpoint,
                        evpn_mh_mac_sync_mode):
    """Clear only task-owned endpoint/runtime learning from interrupted runs."""
    try:
        reap_stale_traffic_jobs(ptfhost)
    except Exception as error:
        pytest.fail("stale EVPN-MH PTF worker cleanup failed: {}".format(error))
    for name, attachment in evpn_mh_topology["single_homed_endpoints"].items():
        remove_ptf_single_homed(
            ptfhost, evpn_mh_ptf_ports, name, attachment,
            evpn_mh_topology["endpoints"][name])
    for segment in ethernet_segments(evpn_mh_topology).values():
        remove_ptf_segment(ptfhost, evpn_mh_ptf_ports, segment)
    segments = ethernet_segments(evpn_mh_topology)
    physical_roles = {
        role
        for segment in segments.values()
        for role in segment["ptf_member_roles"]
    }
    for endpoint_name, attachment in evpn_mh_topology.get(
            "single_homed_endpoints", {}).items():
        physical_roles.add(attachment.get(
            "ptf_port_role",
            evpn_mh_topology["endpoints"][endpoint_name].get(
                "ptf_port_role", endpoint_name),
        ))
    for role in sorted(physical_roles):
        result = ptfhost.shell(
            "ip link set eth{} up".format(evpn_mh_ptf_ports[role]),
            module_ignore_errors=True,
        )
        if result.get("rc", 1) != 0:
            pytest.fail("failed to restore PTF {} link before setup".format(role))
    backplane = ptfhost.shell(
        "ip link set backplane up", module_ignore_errors=True
    )
    if backplane.get("rc", 1) != 0:
        pytest.fail("failed to restore PTF backplane before setup")
    agent = ptfhost.shell(
        "supervisorctl restart ptf_nn_agent", module_ignore_errors=True
    )
    if agent.get("rc", 1) != 0:
        pytest.fail("failed to restart ptf_nn_agent before setup")
    clear_evpn_mh_runtime_state(evpn_mh_duts, evpn_mh_topology)
    return True


def _canonical_config_db(dut):
    result = dut.shell(
        "sonic-cfggen -d --print-data", module_ignore_errors=True
    )
    if result.get("rc", 1) != 0:
        raise RuntimeError(
            "{} CONFIG_DB snapshot failed: {}".format(
                dut.hostname,
                result.get("stderr", result.get("stdout", "")),
            )
        )
    try:
        payload = json.loads(result.get("stdout", ""))
    except (TypeError, ValueError) as error:
        raise RuntimeError(
            "{} CONFIG_DB snapshot is not JSON".format(dut.hostname)
        ) from error
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def _canonical_persistent_config_db(dut):
    result = dut.shell(
        "sudo cat /etc/sonic/config_db.json", module_ignore_errors=True
    )
    if result.get("rc", 1) != 0:
        raise RuntimeError(
            "{} persistent CONFIG_DB read failed: {}".format(
                dut.hostname,
                result.get("stderr", result.get("stdout", "")),
            )
        )
    try:
        payload = json.loads(result.get("stdout", ""))
    except (TypeError, ValueError) as error:
        raise RuntimeError(
            "{} persistent CONFIG_DB is not JSON".format(dut.hostname)
        ) from error
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def _bgp_peer_states(dut):
    result = dut.shell(
        "timeout --signal=TERM --kill-after=3s 25s docker exec bgp "
        "timeout --signal=TERM --kill-after=3s 20s "
        "vtysh -c 'show bgp summary json'",
        module_ignore_errors=True,
    )
    if result.get("rc", 1) != 0:
        raise RuntimeError("{} BGP summary failed".format(dut.hostname))
    try:
        payload = json.loads(result.get("stdout", ""))
    except (TypeError, ValueError) as error:
        raise RuntimeError(
            "{} BGP summary is not JSON".format(dut.hostname)) from error

    peers = {}

    def visit(value, path=()):
        if isinstance(value, dict):
            peer_table = value.get("peers")
            if isinstance(peer_table, dict):
                for peer, details in peer_table.items():
                    if not isinstance(details, dict):
                        continue
                    state = next((
                        details[key] for key in (
                            "state", "peerState", "bgpState")
                        if key in details
                    ), None)
                    if state is None and "pfxRcd" in details:
                        state = "Established"
                    peers["/".join(path + ("peers", str(peer)))] = str(
                        state or "unknown")
            for key, child in value.items():
                if key != "peers":
                    visit(child, path + (str(key),))
        elif isinstance(value, list):
            for index, child in enumerate(value):
                visit(child, path + (str(index),))

    visit(payload)
    if not peers:
        raise RuntimeError("{} BGP summary contains no peers".format(dut.hostname))
    return peers


def _swss_process_states(dut):
    result = dut.shell(
        "docker exec swss supervisorctl status", module_ignore_errors=True
    )
    # rc=3 includes normally completed startup tasks. Parse every state;
    # required daemons and exact baseline restoration must still be verified.
    if result.get("rc", 1) not in (0, 3):
        raise RuntimeError("{} SWSS supervisor query failed".format(dut.hostname))
    states = {}
    known_states = {
        "STOPPED", "STARTING", "RUNNING", "BACKOFF", "STOPPING",
        "EXITED", "FATAL", "UNKNOWN",
    }
    for line in result.get("stdout", "").splitlines():
        fields = line.split()
        if not fields:
            continue
        if len(fields) < 2 or fields[1] not in known_states:
            raise RuntimeError("{} SWSS supervisor returned malformed status".format(dut.hostname))
        states[fields[0].rsplit(":", 1)[-1]] = fields[1]
    if not states:
        raise RuntimeError("{} SWSS supervisor state is empty".format(dut.hostname))
    if result.get("rc") == 3 and all(state == "RUNNING" for state in states.values()):
        raise RuntimeError("{} SWSS supervisor rc=3 has no non-running program evidence".format(dut.hostname))
    return states


def _critical_services_ready(dut):
    check = getattr(dut, "critical_services_fully_started", None)
    if not callable(check):
        return False
    try:
        return bool(check())
    except Exception:
        return False


def _checkpoint_not_ready(failure, predicate, error=None):
    """Record the failed predicate without exposing configuration contents."""
    if failure is not None:
        failure["predicate"] = predicate
        if error is not None:
            failure["query_error_type"] = type(error).__name__
    return False


def _checkpoint_runtime_ready(dut, expected_config, failure=None):
    predicate = "live_config"
    try:
        if _canonical_config_db(dut) != expected_config["running"]:
            return _checkpoint_not_ready(failure, predicate)
        predicate = "bgp_peer_states"
        if _bgp_peer_states(dut) != expected_config["bgp_peers"]:
            return _checkpoint_not_ready(failure, predicate)
        predicate = "swss_process_states"
        if _swss_process_states(dut) != expected_config["swss_processes"]:
            return _checkpoint_not_ready(failure, predicate)
        predicate = "mac_sync_mode"
        if not mac_sync_mode_ready(dut, expected_config["mac_sync_mode"]):
            return _checkpoint_not_ready(failure, predicate)
    except RuntimeError as error:
        return _checkpoint_not_ready(failure, predicate, error)
    if not _critical_services_ready(dut):
        return _checkpoint_not_ready(failure, "critical_services")
    return True


def _checkpoint_restore_ready(dut, expected_config, failure=None):
    if not _checkpoint_runtime_ready(dut, expected_config, failure):
        return False
    try:
        if _canonical_persistent_config_db(dut) != expected_config["persistent"]:
            return _checkpoint_not_ready(failure, "persistent_config")
        return True
    except RuntimeError as error:
        # Persistent storage may be briefly unreadable while config save is
        # replacing the file.  Let wait_until retry instead of escaping the
        # finalizer and losing the explicit checkpoint-retention diagnostic.
        return _checkpoint_not_ready(failure, "persistent_config", error)


def _owned_feature_segments(role, topology, baseline, current):
    """Identify only test-owned attachments without modifying their parents."""
    owned = []
    for segment in ethernet_segments(topology).values():
        if role not in segment["leaf_roles"]:
            continue
        pc = segment["portchannel"]
        baseline_es = baseline.get("EVPN_ETHERNET_SEGMENT", {})
        current_es = current.get("EVPN_ETHERNET_SEGMENT", {})
        if pc in baseline_es:
            if current_es.get(pc) != baseline_es[pc]:
                raise RuntimeError("Refusing to detach a pre-existing ES: " + pc)
            continue
        if pc in current_es and (
                current_es[pc].get("type") != "TYPE_3_MAC_BASED"
                or current.get("PORTCHANNEL", {}).get(pc, {}).get("system_mac")
                != segment["system_mac"]):
            raise RuntimeError("Feature ES ownership differs: " + pc)
        owned.append(segment)
    return owned


def _feature_es_cleanup_command(dut, text):
    result = dut.shell(
        "timeout --signal=TERM --kill-after=3s 25s " + text,
        module_ignore_errors=True)
    if result.get("rc", 1) != 0:
        raise RuntimeError("{} ES cleanup command failed: {}".format(
            dut.hostname, text))
    return result.get("stdout", "")


def _feature_es_cleanup_json(dut, text, frr=False):
    if frr:
        text = ("docker exec bgp timeout --signal=TERM --kill-after=3s 20s "
                "vtysh -c " + shlex.quote(text))
    try:
        return json.loads(_feature_es_cleanup_command(dut, text))
    except (TypeError, ValueError) as error:
        raise RuntimeError("{} ES cleanup readback is not valid JSON".format(
            dut.hostname)) from error


def _feature_segments_absent(dut, segments):
    config = _feature_es_cleanup_json(dut, "sonic-cfggen -d --print-data")
    observed = _feature_es_cleanup_json(dut, "show evpn es json", frr=True)
    # Native FRR emits an array, including [] when all ESs have retired.
    # An unknown document or an ESI lacking locality must not prove absence.
    if (not isinstance(config, dict) or not isinstance(observed, list)
            or any(not isinstance(row, dict)
                   or not isinstance(row.get("esi", row.get("ESI")), str)
                   for row in observed)):
        raise RuntimeError("{} native ES cleanup shape is unverified".format(
            dut.hostname))
    return all(
        segment["portchannel"] not in config.get("EVPN_ETHERNET_SEGMENT", {})
        and ethernet_segment(observed, segment["esi"]) is None
        for segment in segments)


def _owned_feature_svis(topology, baseline, current):
    """Validate owned SVI intent while its native VNI parents still exist."""
    owned_svis = {}
    for vlan, vni in ((topology["mh_vlan"], topology["l2vni"]),
                      (topology["l3vni_vlan"], topology["l3vni"]),
                      (topology["remote_vlan"], topology["remote_l2vni"])):
        alias = "Vlan{}".format(int(vlan))

        def references(table):
            return any(key == alias or key.startswith(alias + "|")
                       for key in table)
        if references(baseline.get("VLAN_INTERFACE", {})):
            continue
        if not references(current.get("VLAN_INTERFACE", {})):
            continue
        if current.get("VLAN_INTERFACE", {}).get(alias, {}).get(
                "vrf_name") != topology["vrf"]:
            raise RuntimeError("Feature SVI ownership differs: " + alias)
        if not any(row.get("vlan") == alias and str(row.get("vni")) == str(vni)
                   for row in current.get("VXLAN_TUNNEL_MAP", {}).values()):
            raise RuntimeError("Feature VNI parent is already absent: " + alias)
        if alias in baseline.get("VLAN", {}):
            raise RuntimeError("Refusing to shut down a pre-existing VLAN: " + alias)
        owned_svis[alias] = int(vni)

    return owned_svis


def _feature_vni_parents_alive(dut, owned_svis):
    vnis = _feature_es_cleanup_json(dut, "show evpn vni json", frr=True)
    return all(vni_is_present(vnis, vni) for vni in owned_svis.values())


def _detach_feature_segments(duts, topology, snapshots):
    """Detach every local attachment before waiting for shared ES withdrawal."""
    plan = {}
    # Validate ownership on the whole pair before the first destructive step.
    for role, dut in sorted(duts.items()):
        baseline = json.loads(snapshots[role]["running"])
        current = _feature_es_cleanup_json(dut, "sonic-cfggen -d --print-data")
        if not isinstance(current, dict):
            raise RuntimeError("{} ES baseline shape is unverified".format(role))
        segments = _owned_feature_segments(role, topology, baseline, current)
        owned_svis = _owned_feature_svis(topology, baseline, current)
        if owned_svis and not _feature_vni_parents_alive(dut, owned_svis):
            raise RuntimeError(
                "{} feature VNI parents are not active before ES pair detach".format(role))
        plan[role] = (segments, current)
    failures = []
    for role, dut in sorted(duts.items()):
        segments, current = plan[role]
        for segment in segments:
            pc = segment["portchannel"]
            if pc not in current.get("EVPN_ETHERNET_SEGMENT", {}):
                continue
            try:
                _feature_es_cleanup_command(
                    dut, "sudo config interface shutdown " + shlex.quote(pc))
                _feature_es_cleanup_command(
                    dut, "sudo config interface evpn-esi del " + shlex.quote(pc))
            except RuntimeError as error:
                failures.append(str(error))
    # A peer can keep advertising the ES until its own local attachment is
    # removed.  Both sides have now been detached; require actual retirement.
    if failures:
        raise RuntimeError("; ".join(failures))
    for role, dut in sorted(duts.items()):
        segments, _current = plan[role]
        if segments and not wait_until(30, 1, 0, _feature_segments_absent, dut, segments):
            raise RuntimeError("{} feature ESs did not retire after pair detach".format(role))


def _quiesce_feature_dependencies(dut, role, topology, baseline_json):
    """Detach only newly owned ES/SVIs while their VNI parents still exist.

    Native ES deletion updates FRR before CONFIG_DB. A generic checkpoint
    delta cannot replace that lifecycle step. This ordering does not suppress
    a Zebra crash: any failed command/readback retains the checkpoint.
    """
    baseline = json.loads(baseline_json)

    def command(text):
        result = dut.shell(
            "timeout --signal=TERM --kill-after=3s 25s " + text,
            module_ignore_errors=True)
        if result.get("rc", 1) != 0:
            raise RuntimeError("{} dependency cleanup command failed: {}".format(
                dut.hostname, text))
        return result.get("stdout", "")

    def native_json(text, frr=False):
        if frr:
            text = (
                "docker exec bgp timeout --signal=TERM --kill-after=3s 20s "
                "vtysh -c " + shlex.quote(text))
        try:
            return json.loads(command(text))
        except (TypeError, ValueError) as error:
            raise RuntimeError(
                "{} dependency cleanup returned invalid JSON".format(
                    dut.hostname)) from error

    current = native_json("sonic-cfggen -d --print-data")
    owned_segments = _owned_feature_segments(role, topology, baseline, current)
    if owned_segments and not _feature_segments_absent(dut, owned_segments):
        raise RuntimeError("Feature ES pair detach has not completed")

    owned_svis = _owned_feature_svis(topology, baseline, current)

    def parents_alive():
        return _feature_vni_parents_alive(dut, owned_svis)

    if owned_svis and not parents_alive():
        raise RuntimeError("Feature VNI parents are not active before cleanup")
    # Drain SAG's intentional down/up MAC-change operation before the VLAN
    # is quiesced. Keep SAG|GLOBAL alive until its consumers finish.
    sag_svis = [alias for alias in owned_svis if str(current.get(
        "VLAN_INTERFACE", {}).get(alias, {}).get(
            "static_anycast_gateway", "false")).lower() == "true"]
    global_mac = str(current.get("DEVICE_METADATA", {}).get(
        "localhost", {}).get("mac", "")).lower()
    if sag_svis and not global_mac:
        raise RuntimeError("Global router MAC is unavailable for SAG cleanup")
    for alias in sag_svis:
        command("sudo config vlan static-anycast-gateway disable " + alias[4:])

    def sag_drained():
        config = native_json("sonic-cfggen -d --print-data")
        links = native_json("ip -j link show")
        for alias in sag_svis:
            if str(config.get("VLAN_INTERFACE", {}).get(alias, {}).get(
                    "static_anycast_gateway", "true")).lower() != "false":
                return False
            matches = [row for row in links if row.get("ifname") == alias]
            if len(matches) != 1 or matches[0].get("address", "").lower() != global_mac:
                return False
            observed = native_json(
                "show interface {} vrf all json".format(alias), frr=True)
            rows = [node[alias] for node in walk_json(observed)
                    if isinstance(node, dict) and alias in node
                    and isinstance(node[alias], dict)]
            if len(rows) != 1 or rows[0].get("hardwareAddress", "").lower() != global_mac:
                return False
        return parents_alive()

    if sag_svis and not wait_until(30, 1, 0, sag_drained):
        raise RuntimeError("Feature SAG MAC change did not drain before VLAN shutdown")

    for alias in owned_svis:
        # The generic port CLI rejects VLAN interfaces on some images.
        # Publish the native SVI field consumed by SWSS vlanmgrd instead;
        # the same CONFIG_DB/Linux/FRR readbacks below remain mandatory.
        script = (
            "from swsscommon.swsscommon import ConfigDBConnector; "
            "db = ConfigDBConnector(); db.connect(); "
            "db.mod_entry('VLAN', %r, {'admin_status': 'down'})"
            % alias)
        command("sudo python3 -c " + shlex.quote(script))

    def svis_down():
        config = native_json("sonic-cfggen -d --print-data")
        links = native_json("ip -j link show")
        for alias in owned_svis:
            if config.get("VLAN", {}).get(alias, {}).get(
                    "admin_status") != "down":
                return False
            matches = [row for row in links if row.get("ifname") == alias]
            if len(matches) != 1 or "UP" in matches[0].get("flags", []):
                return False
            observed = native_json(
                "show interface {} vrf all json".format(alias), frr=True)
            rows = [node[alias] for node in walk_json(observed)
                    if isinstance(node, dict) and alias in node
                    and isinstance(node[alias], dict)]
            if len(rows) != 1 or rows[0].get("administrativeStatus") != "down":
                return False
        return parents_alive()

    if owned_svis and not wait_until(30, 1, 0, svis_down):
        raise RuntimeError("Feature SVIs did not quiesce with live VNI parents")

    # Reverse only this fixture's native child creation before parent rollback.
    maps = {}
    for vlan, vni in ((topology["mh_vlan"], topology["l2vni"]),
                      (topology["l3vni_vlan"], topology["l3vni"]),
                      (topology["remote_vlan"], topology["remote_l2vni"])):
        alias = "Vlan{}".format(vlan)
        if alias in baseline.get("VLAN", {}):
            continue
        if any(key.split("|", 1)[0] == alias for key in baseline.get("VLAN_INTERFACE", {})):
            raise RuntimeError("Refusing to detach a pre-existing SVI: " + alias)
        rows = [(key, row) for key, row in current.get("VXLAN_TUNNEL_MAP", {}).items()
                if row.get("vlan") == alias]
        if not rows and alias not in owned_svis:
            continue
        if (alias not in current.get("VLAN", {}) or len(rows) != 1
                or rows[0][0] in baseline.get("VXLAN_TUNNEL_MAP", {})
                or rows[0][1] != {"vlan": alias, "vni": str(vni)}):
            raise RuntimeError("Feature VLAN-VNI ownership differs: " + alias)
        key = rows[0][0]
        tunnel, separator, name = key.partition("|")
        expected_names = ("map_{}_{}".format(vni, alias), "map_{}_{}".format(vni, alias[4:]))
        if not separator or not tunnel or name not in expected_names:
            raise RuntimeError("Feature VLAN-VNI native CLI key differs: " + key)
        maps[alias] = (key, tunnel, vni)
    if set(owned_svis) - set(maps):
        raise RuntimeError("Feature SVI lacks its owned VLAN-VNI map")
    if not maps:
        return
    vrf = topology["vrf"]
    current_vni = str(current.get("VRF", {}).get(vrf, {}).get("vni", "0"))
    if current_vni not in ("0", str(topology["l3vni"])):
        raise RuntimeError("Feature VRF-VNI ownership differs")
    clear_vni = current_vni == str(topology["l3vni"])
    if clear_vni:
        if str(baseline.get("VRF", {}).get(vrf, {}).get("vni", "0")) != "0":
            raise RuntimeError("Refusing to detach a pre-existing VRF-VNI binding")
        if "Vlan{}".format(topology["l3vni_vlan"]) not in maps:
            raise RuntimeError("Feature VRF VNI lacks its owned VLAN map")

    # Capture bounded native dependencies before deleting their VLAN parents.
    source = r"""
import json
import redis
from swsscommon import swsscommon as s

aliases = ALIASES_REPLACE
vnis = VNIS_REPLACE
result = {
    'vlans': {alias: [] for alias in aliases},
    'vlan_maps': {vni: [] for vni in vnis},
    'rifs': [], 'maps': [], 'interfaces': [], 'app_maps': [],
}
object_count = 0

def rows(db, pattern):
    global object_count
    for key in db.scan_iter(match=pattern, count=200):
        object_count += 1
        if object_count > 10000:
            raise RuntimeError('Native SVI dependency snapshot exceeded bound')
        yield key, db.hgetall(key)

def owned_map(row):
    fields = (
        ('VLAN_ID_KEY', aliases.values()), ('VLAN_ID_VALUE', aliases.values()),
        ('VNI_ID_KEY', vnis), ('VNI_ID_VALUE', vnis),
    )
    return any(str(row.get('SAI_TUNNEL_MAP_ENTRY_ATTR_' + field)) in values
               for field, values in fields)

for name in ('ASIC_DB', 'APPL_DB'):
    db = redis.Redis(unix_socket_path=s.SonicDBConfig.getDbSock(name),
                     db=s.SonicDBConfig.getDbId(name), decode_responses=True, socket_timeout=5)
    if name == 'ASIC_DB':
        for kind in ('VLAN', 'ROUTER_INTERFACE', 'TUNNEL_MAP_ENTRY'):
            prefix = 'ASIC_STATE:SAI_OBJECT_TYPE_' + kind + ':'
            for key, row in rows(db, prefix + '*'):
                if kind == 'VLAN':
                    alias = 'Vlan' + str(row.get('SAI_VLAN_ATTR_VLAN_ID'))
                    if alias in aliases:
                        result['vlans'][alias].append(key[len(prefix):])
                elif kind == 'ROUTER_INTERFACE':
                    result['rifs'].append(row.get('SAI_ROUTER_INTERFACE_ATTR_VLAN_ID'))
                elif owned_map(row):
                    result['maps'].append(key)
                    vni = str(row.get('SAI_TUNNEL_MAP_ENTRY_ATTR_VNI_ID_KEY'))
                    vlan = str(row.get('SAI_TUNNEL_MAP_ENTRY_ATTR_VLAN_ID_VALUE'))
                    if vni in vnis and vlan in aliases.values():
                        result['vlan_maps'][vni].append(vlan)
    else:
        for key, row in rows(db, 'INTF_TABLE:*'):
            if any(key == 'INTF_TABLE:' + alias or key.startswith('INTF_TABLE:' + alias + ':')
                   for alias in aliases):
                result['interfaces'].append(key)
        for key, row in rows(db, 'VXLAN_TUNNEL_MAP_TABLE:*'):
            if row.get('vlan') in aliases or str(row.get('vni')) in vnis:
                result['app_maps'].append(key)
vlans = {oid for matches in result['vlans'].values() for oid in matches}
result['rifs'] = [oid for oid in result['rifs'] if oid in vlans]
print(json.dumps(result))
""".replace('ALIASES_REPLACE', repr({alias: alias[4:] for alias in maps})).replace(
        'VNIS_REPLACE', repr(sorted(str(row[2]) for row in maps.values())))
    expected_parents = {
        alias: (dict(current["VLAN"][alias], admin_status="down")
                if alias in owned_svis else current["VLAN"][alias])
        for alias in maps
    }

    def dependencies():
        cfg = native_json("sonic-cfggen -d --print-data")
        state = native_json("sudo python3 -c " + shlex.quote(source))
        fields = {"vlans", "vlan_maps", "rifs", "maps", "interfaces", "app_maps"}
        if not isinstance(state, dict) or set(state) != fields:
            raise RuntimeError("Native SVI dependency query returned invalid data")
        for alias, expected in expected_parents.items():
            if (len(state["vlans"].get(alias, [])) != 1
                    or cfg.get("VLAN", {}).get(alias) != expected):
                raise RuntimeError("Feature VLAN parent changed during cleanup")
        return cfg, state

    _cfg, before = dependencies()

    def unchanged_parents(state):
        if state["vlans"] != before["vlans"]:
            raise RuntimeError("Feature native VLAN identity changed during cleanup")

    for alias in owned_svis:
        # Drain native neighbor references before removing the SVI binding.
        for key in current.get("VLAN_INTERFACE", {}):
            name, separator, prefix = key.partition("|")
            if name == alias and separator:
                command("sudo config interface ip remove {} {}".format(
                    shlex.quote(alias), shlex.quote(prefix)))
        command("sudo config interface vrf unbind " + shlex.quote(alias))

    def svis_removed():
        cfg, state = dependencies()
        unchanged_parents(state)
        configured = any(key.split("|", 1)[0] in owned_svis
                         for key in cfg.get("VLAN_INTERFACE", {}))
        if state["rifs"] or state["interfaces"] or configured:
            return False
        for alias in owned_svis:
            observed = native_json("show interface {} vrf all json".format(alias), frr=True)
            rows = [node[alias] for node in walk_json(observed)
                    if isinstance(node, dict) and isinstance(node.get(alias), dict)]
            if (observed and not rows) or any(row.get("vrfName") != "default" for row in rows):
                return False
        return True

    if not wait_until(60, 1, 0, svis_removed):
        raise RuntimeError("Feature native SVIs did not retire before map cleanup")
    if clear_vni:
        command("sudo config vrf del_vrf_vni_map " + shlex.quote(vrf))

    def maps_ready_for_delete():
        cfg, state = dependencies()
        unchanged_parents(state)
        if clear_vni and str(cfg.get("VRF", {}).get(vrf, {}).get("vni")) != "0":
            return False
        # VRF unbinding must finish its native L3-to-L2 map transition first.
        return all(state["vlan_maps"].get(str(vni)) == [alias[4:]]
                   for alias, (_key, _tunnel, vni) in maps.items())

    if not wait_until(60, 1, 0, maps_ready_for_delete):
        raise RuntimeError("Feature native VLAN maps are not ready for ordered deletion")
    for alias, (_key, tunnel, vni) in maps.items():
        command("sudo config vxlan map del {} {} {}".format(shlex.quote(tunnel), alias[4:], vni))

    def maps_removed():
        cfg, state = dependencies()
        unchanged_parents(state)
        configured = any(key in cfg.get("VXLAN_TUNNEL_MAP", {}) for key, _tunnel, _vni in maps.values())
        if state["maps"] or state["app_maps"] or configured:
            return False
        observed = native_json("show evpn vni json", frr=True)
        if not isinstance(observed, dict) or any(isinstance(row, dict) and "error" in row
                                                for row in walk_json(observed)):
            raise RuntimeError("Native VNI query returned invalid data during cleanup")
        return all(not vni_is_present(observed, vni) for _key, _tunnel, vni in maps.values())

    if not wait_until(60, 1, 0, maps_removed):
        raise RuntimeError("Feature native VLAN-VNI maps did not retire before checkpoint")


def _native_mux_state(dut, config):
    """Capture native state and the peer from fresh periodic hardware queries."""
    ports = sorted(port for port, row in config.get("MUX_CABLE", {}).items()
                   if row.get("cable_type") == "active-active")
    if not ports:
        return {}
    source = r"""
from datetime import datetime, timezone
import json
from swsscommon import swsscommon as s

db = s.DBConnector('STATE_DB', 0, False)
tables = {name: s.Table(db, name) for name in (
    'MUX_CABLE_TABLE', 'HW_MUX_CABLE_TABLE', 'MUX_CABLE_INFO')}
result = {}
for port in PORTS_REPLACE:
    rows = {name: dict(table.get(port)[1]) for name, table in tables.items()}
    info = rows['MUX_CABLE_INFO']
    posted = datetime.strptime(info.get('time_post', ''), '%Y-%b-%d %H:%M:%S.%f').replace(tzinfo=timezone.utc)
    age = (datetime.now(timezone.utc) - posted).total_seconds()
    # Periodic queries refresh INFO every 60 seconds, not the startup/event
    # HW peer cache. Require a current hardware response instead.
    if not 0 <= age <= 120:
        raise RuntimeError('{}: native MUX hardware query is not current (age={})'.format(port, age))
    if info.get('self_mux_direction') != rows['HW_MUX_CABLE_TABLE'].get('state'):
        raise RuntimeError('{}: native MUX query self={} differs from hardware state={}'.format(
            port, info.get('self_mux_direction'), rows['HW_MUX_CABLE_TABLE'].get('state')))
    result[port] = {
        'state': rows['MUX_CABLE_TABLE'].get('state'),
        'self': rows['HW_MUX_CABLE_TABLE'].get('state'),
        'peer': info.get('peer_mux_direction'),
        'grpc': rows['MUX_CABLE_INFO'].get('grpc_connection_status'),
    }
print(json.dumps(result))
""".replace("PORTS_REPLACE", repr(ports))
    result = dut.shell(
        "timeout --signal=TERM --kill-after=3s 25s sudo python3 -c " + shlex.quote(source),
        module_ignore_errors=True,
    )
    # Preserve a failed hardware query's cause before parsing its output.
    if result.get("rc", 1) != 0:
        raise RuntimeError("Native MUX state query failed (rc={}): {}".format(
            result.get("rc"), result.get("stderr", "").strip()))
    try:
        state = json.loads(result.get("stdout", ""))
    except (TypeError, ValueError) as error:
        raise RuntimeError("Native MUX state query returned invalid JSON") from error
    if (not isinstance(state, dict) or set(state) != set(ports)
            or any(not isinstance(row, dict) or set(row) != {"state", "self", "peer", "grpc"}
                   or row["state"] not in ("active", "standby")
                   or row["self"] != row["state"] or row["peer"] not in ("active", "standby")
                   or row["grpc"] != "READY" for row in state.values())):
        raise RuntimeError("Native MUX ports are not operational: {}".format(
            json.dumps(state, sort_keys=True)))
    return state


def _expected_native_mux_states(snapshots):
    """Match logical cables and use each ToR's own state for its peer target."""
    expected = {
        role: {port: dict(row) for port, row in snapshot["native_mux"].items()}
        for role, snapshot in snapshots.items()
    }
    if not any(expected.values()):
        return expected
    if len(snapshots) != 2:
        raise RuntimeError("Active-active MUX restoration requires two ToRs")
    by_soc = {}
    port_soc = {}
    for role, snapshot in snapshots.items():
        config = json.loads(snapshot["running"]).get("MUX_CABLE", {})
        by_soc[role], port_soc[role] = {}, {}
        for port, row in snapshot["native_mux"].items():
            address = config.get(port, {}).get("soc_ipv4")
            if not isinstance(address, str) or not address.split("/", 1)[0]:
                raise RuntimeError("Active-active MUX cable lacks a logical SoC address")
            address = address.split("/", 1)[0]
            if address in by_soc[role]:
                raise RuntimeError("Active-active MUX cable has duplicate logical SoC addresses")
            by_soc[role][address] = row["self"]
            port_soc[role][port] = address
    for role, ports in expected.items():
        peer = next(other for other in snapshots if other != role)
        for port, row in ports.items():
            address = port_soc[role][port]
            if address not in by_soc[peer]:
                raise RuntimeError("Active-active MUX cable is absent from the peer ToR")
            # Derive each peer target from the other ToR's captured own baseline.
            row["peer"] = by_soc[peer][address]
    return expected


def _restart_restored_mux_service(dut, service):
    """Record the DUT clock immediately before one bounded service restart."""
    if service not in ("pmon", "mux"):
        raise ValueError("Unexpected restored MUX service")
    source = r'''
import json
import subprocess
import time
started = time.time()
result = subprocess.run(
    ['timeout', '--signal=TERM', '--kill-after=5s', '90s',
     'systemctl', 'restart', SERVICE_REPLACE],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
print(json.dumps({'restart_epoch': started, 'rc': result.returncode,
                  'stderr': result.stderr[-1024:]}))
'''.replace("SERVICE_REPLACE", repr(service))
    result = dut.shell("sudo python3 -c " + shlex.quote(source),
                       module_ignore_errors=True)
    if result.get("rc", 1) != 0:
        raise RuntimeError("{} restart command failed".format(service))
    try:
        status = json.loads(result.get("stdout", ""))
        epoch = float(status["restart_epoch"])
    except (KeyError, TypeError, ValueError) as error:
        raise RuntimeError("{} restart result is unverified".format(service)) from error
    if status.get("rc", 1) != 0 or not epoch > 0:
        raise RuntimeError("{} restart failed: {}".format(service, status))
    return epoch


def _activate_restored_mux_ports(dut, snapshot):
    """Reload PMON inventory; the pair barrier precedes MUX activation."""
    if not snapshot["native_mux"]:
        return
    if not _checkpoint_restore_ready(dut, snapshot):
        raise RuntimeError("Original configuration is not restored before MUX activation")
    return _restart_restored_mux_service(dut, "pmon")


def _wait_restored_pmon_inventory(dut, snapshot, restart_epoch,
                                  require_baseline=True):
    """Prove fresh discovery, then the target after MUX consumers restart."""
    expected = {port: row["self"] for port, row in snapshot["native_mux"].items()}
    source = r'''
from datetime import datetime, timezone
import json
from swsscommon import swsscommon as s
db = s.DBConnector('STATE_DB', 0, False)
hardware = s.Table(db, 'HW_MUX_CABLE_TABLE')
information = s.Table(db, 'MUX_CABLE_INFO')
failures = {}
for port, target in EXPECTED_REPLACE.items():
    own = dict(hardware.get(port)[1]).get('state')
    info = dict(information.get(port)[1])
    observed = {'hardware_self': own,
                'query_self': info.get('self_mux_direction'),
                'grpc': info.get('grpc_connection_status')}
    try:
        posted = datetime.strptime(info.get('time_post', ''),
                                   '%Y-%b-%d %H:%M:%S.%f').replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - posted).total_seconds()
        fresh = posted.timestamp() >= EPOCH_REPLACE and 0 <= age <= 120
        observed['age_seconds'] = age
        observed['after_restart'] = posted.timestamp() >= EPOCH_REPLACE
    except (TypeError, ValueError):
        fresh = False
        observed['time_post'] = 'unavailable_or_invalid'
    # Discovery proves a fresh, valid hardware response. The MUX consumer
    # may still need to reconcile the direction with the restored config.
    # Require the original target in the second phase after both consumers
    # restart; retain full cache/self/peer verification before checkpoint deletion.
    if (observed['query_self'] not in ('active', 'standby')
            or (REQUIRE_BASELINE_REPLACE and observed['query_self'] != target)
            or observed['grpc'] != 'READY' or not fresh):
        failures[port] = {'expected_self': target, 'actual': observed}
print(json.dumps({'ready': not failures, 'ports': failures}))
'''.replace("EXPECTED_REPLACE", repr(expected)).replace(
        "EPOCH_REPLACE", repr(restart_epoch)).replace(
        "REQUIRE_BASELINE_REPLACE", repr(require_baseline))
    last_failure = {"predicate": "not_checked"}

    def discovered():
        try:
            if not dut.is_critical_processes_running_per_asic_or_host("pmon"):
                last_failure.clear()
                last_failure["predicate"] = "pmon_critical_processes"
                return False
            result = dut.shell(
                "timeout --signal=TERM --kill-after=3s 25s sudo python3 -c "
                + shlex.quote(source), module_ignore_errors=True)
            if result.get("rc", 1) != 0:
                last_failure.clear()
                last_failure.update(predicate="pmon_inventory_query", rc=result.get("rc"))
                return False
            state = json.loads(result.get("stdout", ""))
            if not isinstance(state, dict) or set(state) != {"ready", "ports"}:
                raise ValueError("Unexpected PMON inventory result")
            if not isinstance(state["ports"], dict) or state["ready"] is not (not state["ports"]):
                raise ValueError("Unverified PMON inventory readiness")
            last_failure.clear()
            last_failure.update(predicate="pmon_inventory", ports=state["ports"])
            return state["ready"]
        except Exception as error:
            last_failure.clear()
            last_failure.update(predicate="pmon_inventory_query", error_type=type(error).__name__)
            return False

    # Container startup and the first complete inventory are asynchronous.
    # Allow initialization plus the daemon's periodic telemetry cycles; a
    # running PMON process alone cannot satisfy the native checks above.
    if not wait_until(300, 3, 0, discovered):
        raise RuntimeError("Restored PMON inventory is not ready: {}".format(
            json.dumps(last_failure, sort_keys=True)))


def _verify_restored_mux_ports(dut, snapshot, expected):
    """Require native software, self, real peer and gRPC readiness together."""
    if not expected:
        return
    last_failure = {"stage": "not_checked"}

    def restored():
        last_failure.clear()
        last_failure["stage"] = "checkpoint_baseline"
        try:
            if not _checkpoint_restore_ready(dut, snapshot, last_failure):
                return False
            last_failure["stage"] = "native_mux_query"
            actual = _native_mux_state(dut, json.loads(snapshot["running"]))
            if actual != expected:
                last_failure["stage"] = "native_mux_comparison"
                last_failure["ports"] = [
                    {"port": port, "fields": {
                        field: {"expected": expected.get(port, {}).get(field),
                                "actual": actual.get(port, {}).get(field)}
                        for field in sorted(set(expected.get(port, {}))
                                            | set(actual.get(port, {})))
                        if expected.get(port, {}).get(field)
                        != actual.get(port, {}).get(field)}}
                    for port in sorted(set(actual) | set(expected))
                    if actual.get(port) != expected.get(port)
                ]
                return False
            return True
        except RuntimeError as error:
            last_failure["detail"] = str(error)
            return False

    if not wait_until(120, 3, 0, restored):
        raise RuntimeError(
            "Restored MUX ports did not return to their native baseline: {}".format(
                json.dumps(last_failure, sort_keys=True)))


def _checkpoint_exists(dut, checkpoint_name):
    """Inspect the native checkpoint path without replacing any artifact."""
    source = r'''import contextlib, io, json, os, sys
with contextlib.redirect_stdout(io.StringIO()):
    from generic_config_updater.generic_updater import Util
    path = Util().get_checkpoint_full_path(sys.argv[1])
print(json.dumps({"exists": os.path.lexists(path)}))
'''
    result = dut.shell(
        "sudo python3 -c {} {}".format(shlex.quote(source), shlex.quote(checkpoint_name)),
        module_ignore_errors=True,
    )
    if result.get("rc", 1) != 0:
        raise RuntimeError("{} checkpoint discovery failed".format(dut.hostname))
    try:
        row = json.loads(result.get("stdout", ""))
    except (TypeError, ValueError) as error:
        raise RuntimeError("{} checkpoint discovery returned invalid JSON".format(dut.hostname)) from error
    if not isinstance(row, dict) or set(row) != {"exists"} or type(row["exists"]) is not bool:
        raise RuntimeError("{} checkpoint discovery is unverified".format(dut.hostname))
    return row["exists"]


def _require_checkpoint_absent(duts, checkpoint_name):
    """Check every DUT before creation can overwrite retained recovery data."""
    failures = []
    for _role, dut in sorted(duts.items()):
        try:
            if _checkpoint_exists(dut, checkpoint_name):
                failures.append("{} already has checkpoint {}; recovery artifact preserved".format(
                    dut.hostname, checkpoint_name))
        except RuntimeError as error:
            failures.append(str(error))
    if failures:
        raise RuntimeError("DUT checkpoint creation blocked before mutation: " + "; ".join(failures))


@pytest.fixture(scope="module")
def evpn_mh_config_checkpoint(evpn_mh_duts, evpn_mh_capability_preflight,
                              evpn_mh_topology,
                              evpn_mh_mac_over_fpm):
    """Capture/checkpoint the stock SONiC baseline before EOS is mutated.

    ``evpn_mh_eos_configured`` depends on this fixture so teardown order is
    EOS exact restore first, then SONiC rollback and stock BGP/SWSS proof.
    """
    try:
        _require_checkpoint_absent(evpn_mh_duts, CHECKPOINT_NAME)
    except RuntimeError as error:
        pytest.fail(str(error))
    # A preceding module may reload the DUTs after its native cleanup proof.
    # Wait for both peers before capturing a baseline for new checkpoints.
    mux_readiness = {}

    def native_mux_ready():
        mux_readiness.clear()
        pair = {}
        try:
            for role, dut in sorted(evpn_mh_duts.items()):
                mux_readiness["role"] = role
                running = _canonical_config_db(dut)
                pair[role] = {
                    "running": running,
                    "native_mux": _native_mux_state(dut, json.loads(running)),
                }
            mux_readiness["role"] = "pair"
            actual = {role: row["native_mux"] for role, row in pair.items()}
            expected = _expected_native_mux_states(pair)
            if actual != expected:
                mux_readiness.update(actual=actual, expected=expected)
                return False
            return True
        except RuntimeError as error:
            mux_readiness["detail"] = str(error)
            return False

    if not wait_until(120, 3, 0, native_mux_ready):
        pytest.fail("Native MUX baseline did not become ready: {}".format(
            json.dumps(mux_readiness, sort_keys=True)))
    # CONFIG_DB alone cannot prove native AF, VRF and process restoration.
    snapshots = {
        role: {
            "running": _canonical_config_db(dut),
            "persistent": _canonical_persistent_config_db(dut),
            "bgp_peers": _bgp_peer_states(dut),
            "swss_processes": _swss_process_states(dut),
            "mac_sync_mode": current_mac_sync_mode(dut),
            "native_af": snapshot_native_af(dut),
            "native_vrfs": snapshot_native_vrfs(dut, (evpn_mh_topology["vrf"],)),
            "native_objects": snapshot_native_objects(dut, (
                evpn_mh_topology["mh_vlan"], evpn_mh_topology["l3vni_vlan"],
                evpn_mh_topology["remote_vlan"])),
        }
        for role, dut in sorted(evpn_mh_duts.items())
    }
    for role, dut in sorted(evpn_mh_duts.items()):
        snapshots[role]["native_mux"] = _native_mux_state(
            dut, json.loads(snapshots[role]["running"]))
    try:
        expected_mux = _expected_native_mux_states(snapshots)
        if {role: row["native_mux"] for role, row in snapshots.items()} != expected_mux:
            raise RuntimeError("Native MUX peer state changed while capturing checkpoint baseline")
    except RuntimeError as error:
        pytest.fail(str(error))
    mismatched = [
        role for role, snapshot in snapshots.items()
        if snapshot["running"] != snapshot["persistent"]
    ]
    if mismatched:
        pytest.fail(
            "running and persistent CONFIG_DB differ before mutation on {}"
            .format(", ".join(mismatched))
        )
    unhealthy = []
    required_swss = ("orchagent", "intfmgrd", "portmgrd")
    for role, dut in sorted(evpn_mh_duts.items()):
        snapshot = snapshots[role]
        down_peers = [
            peer for peer, state in snapshot["bgp_peers"].items()
            if state.strip().lower() != "established"
        ]
        if down_peers:
            unhealthy.append("{} BGP peers not established: {}".format(
                role, ", ".join(down_peers)))
        for process in required_swss:
            if snapshot["swss_processes"].get(process) != "RUNNING":
                unhealthy.append("{} SWSS {} is not RUNNING".format(
                    role, process))
        if not _critical_services_ready(dut):
            unhealthy.append("{} critical services are not fully started".format(
                role))
    if unhealthy:
        pytest.fail(
            "DUT checkpoint baseline is not operational: {}".format(
                "; ".join(unhealthy)))
    created = []
    for role, dut in evpn_mh_duts.items():
        result = dut.shell(
            "sudo config checkpoint {}".format(CHECKPOINT_NAME),
            module_ignore_errors=True,
        )
        if result.get("rc", 1) != 0:
            detail = "\n".join(
                str(result.get(field, "")) for field in ("stderr", "stdout", "msg")
            )
            cleanup_failures = []
            for _created_role, created_dut in created:
                deleted = created_dut.shell(
                    "sudo config delete-checkpoint {}".format(CHECKPOINT_NAME),
                    module_ignore_errors=True,
                )
                if deleted.get("rc", 1) != 0:
                    cleanup_failures.append(created_dut.hostname)
            cleanup_detail = (
                "; setup checkpoint deletion also failed on {}".format(
                    ", ".join(cleanup_failures)
                ) if cleanup_failures else ""
            )
            pytest.fail(
                "{} lacks required checkpoint capability: {}{}".format(
                    role, detail.strip(), cleanup_detail
                )
            )
        created.append((role, dut))

    yield

    failures = []
    restored_duts = []
    try:
        _detach_feature_segments(evpn_mh_duts, evpn_mh_topology, snapshots)
    except RuntimeError as error:
        pytest.fail(
            "EVPN-MH checkpoint cleanup failed: ES pair detach failed; "
            "checkpoints preserved: {}".format(error))
    for role, dut in created:
        try:
            mux_changed = (json.loads(_canonical_config_db(dut)).get("MUX_CABLE", {})
                           != json.loads(snapshots[role]["running"]).get("MUX_CABLE", {}))
            _quiesce_feature_dependencies(
                dut, role, evpn_mh_topology, snapshots[role]["running"])
        except RuntimeError as error:
            failures.append(
                "{} dependency cleanup failed; checkpoint preserved: {}".format(
                    dut.hostname, error))
            continue
        rollback = dut.shell(
            "sudo config rollback {}".format(CHECKPOINT_NAME),
            module_ignore_errors=True,
        )
        if rollback.get("rc", 1) != 0:
            failures.append(
                "{} rollback failed; checkpoint preserved: {}".format(
                    dut.hostname,
                    rollback.get("stderr", rollback.get("stdout", "")),
                )
            )
            continue
        if evpn_mh_mac_over_fpm:
            try:
                # CONFIG_DB rollback alone cannot change Zebra's startup
                # arguments.  Restart the owning BGP service before grading
                # the restored baseline.
                restart_bgp_for_mac_sync(dut)
            except MacSyncModeError as error:
                failures.append(
                    "{} restored MAC-sync mode failed; checkpoint preserved: {}"
                    .format(dut.hostname, error)
                )
                continue
        try:
            # Keep the explicit MUX ACL re-render and readiness check before
            # accepting the restored dualtor baseline.
            restart_caclmgrd(dut)
        except RuntimeError as error:
            failures.append(
                "{} restored MUX ACL rendering failed; checkpoint preserved: {}"
                .format(dut.hostname, error)
            )
            continue
        if not wait_until(
                180, 5, 0, _checkpoint_runtime_ready,
                dut, snapshots[role]):
            failures.append(
                "{} rollback did not restore exact live CONFIG_DB, stock BGP "
                "peer state, SWSS process state, and critical-service health; "
                "checkpoint preserved".format(dut.hostname)
            )
            continue
        # Prove native restoration before saving or deleting recovery checkpoints.
        try:
            restore_empty_native_objects(dut, snapshots[role]["native_objects"])
            verify_native_af_restored(dut, snapshots[role]["native_af"])
            verify_native_vrfs_restored(dut, snapshots[role]["native_vrfs"])
        except RuntimeError as error:
            failures.append(
                "{} native AF/VRF state differs after restore; checkpoint "
                "preserved: {}".format(dut.hostname, error))
            continue
        saved = dut.shell("sudo config save -y", module_ignore_errors=True)
        if saved.get("rc", 1) != 0:
            failures.append(
                "{} restored CONFIG_DB could not be persisted; checkpoint "
                "preserved: {}".format(
                    dut.hostname,
                    saved.get("stderr", saved.get("stdout", "")),
                )
            )
            continue
        if not wait_until(
                30, 2, 0, _checkpoint_restore_ready,
                dut, snapshots[role]):
            failures.append(
                "{} persistent CONFIG_DB differs after restore; checkpoint "
                "preserved".format(dut.hostname)
            )
            continue
        restored_duts.append((role, dut, mux_changed))
    # Restore both peers before restarting consumers or grading peer state.
    if not failures:
        # Both peers cache hardware observations at startup. A changed cable
        # inventory requires both observers to rediscover the restored pair.
        mux_pair_changed = any(changed and snapshots[role]["native_mux"]
                               for role, _dut, changed in restored_duts)
        if mux_pair_changed:
            pmon_epochs = {}
            # Complete hardware discovery on both peers before starting either
            # consumer against the restored cable inventory.
            for role, dut, _mux_changed in restored_duts:
                try:
                    pmon_epochs[role] = _activate_restored_mux_ports(dut, snapshots[role])
                except RuntimeError as error:
                    failures.append(
                        "{} restored MUX activation failed; checkpoint preserved: {}".format(
                            dut.hostname, error))
            if not failures:
                for role, dut, _mux_changed in restored_duts:
                    try:
                        _wait_restored_pmon_inventory(
                            dut, snapshots[role], pmon_epochs[role],
                            require_baseline=False)
                    except RuntimeError as error:
                        failures.append(
                            "{} restored PMON discovery failed; checkpoint preserved: {}".format(
                                dut.hostname, error))
            mux_epochs = {}
            if not failures:
                for role, dut, _mux_changed in restored_duts:
                    try:
                        mux_epochs[role] = _restart_restored_mux_service(dut, "mux")
                    except RuntimeError as error:
                        failures.append(
                            "{} restored MUX activation failed; checkpoint preserved: {}".format(
                                dut.hostname, error))
            if not failures:
                for role, dut, _mux_changed in restored_duts:
                    try:
                        # Keep the original target/freshness check after the
                        # owning consumer can restore it; require a new query.
                        _wait_restored_pmon_inventory(
                            dut, snapshots[role],
                            max(pmon_epochs[role], mux_epochs[role]))
                    except RuntimeError as error:
                        failures.append(
                            "{} restored PMON target failed; checkpoint preserved: {}".format(
                                dut.hostname, error))
        if not failures:
            for role, dut, _mux_changed in restored_duts:
                try:
                    verify_native_af_restored(dut, snapshots[role]["native_af"])
                    verify_native_vrfs_restored(dut, snapshots[role]["native_vrfs"])
                    _verify_restored_mux_ports(dut, snapshots[role], expected_mux[role])
                except RuntimeError as error:
                    failures.append(
                        "{} restored MUX state failed; checkpoint preserved: {}".format(
                            dut.hostname, error))
    if failures:
        pytest.fail("EVPN-MH checkpoint cleanup failed: {}".format("; ".join(failures)))
    for role, dut, _mux_changed in restored_duts:
        deleted = dut.shell(
            "sudo config delete-checkpoint {}".format(CHECKPOINT_NAME),
            module_ignore_errors=True,
        )
        if deleted.get("rc", 1) != 0:
            failures.append("{} delete-checkpoint: {}".format(
                dut.hostname, deleted.get("stderr", deleted.get("stdout", ""))
            ))
    if failures:
        pytest.fail("EVPN-MH checkpoint cleanup failed: {}".format(
            "; ".join(failures)
        ))


@pytest.fixture(scope="module")
def evpn_mh_ptf_lags(ptfhost, evpn_mh_ptf_ports, evpn_mh_topology,
                     evpn_mh_duts, evpn_mh_dut_configured,
                     evpn_mh_dualtor_wiring):
    """Create addressed hosts after OVS isolation and DUT attachments."""
    segments = ethernet_segments(evpn_mh_topology)
    configured = []
    single_homed = []
    try:
        bonds = {}
        for name, segment in segments.items():
            # Append before mutation so a partial configure is still cleaned.
            configured.append(segment)
            bonds[name] = configure_ptf_segment(
                ptfhost, evpn_mh_ptf_ports, segment,
                evpn_mh_topology["endpoints"], evpn_mh_duts,
            )
        for name, attachment in evpn_mh_topology["single_homed_endpoints"].items():
            # Register before mutation so a partial host setup is cleaned.
            single_homed.append((name, attachment))
            configure_ptf_single_homed(
                ptfhost, evpn_mh_ptf_ports, name, attachment,
                evpn_mh_topology["endpoints"][name])
        yield bonds
    finally:
        failures = []
        for name, attachment in reversed(single_homed):
            try:
                remove_ptf_single_homed(
                    ptfhost, evpn_mh_ptf_ports, name, attachment,
                    evpn_mh_topology["endpoints"][name])
            except Exception as error:
                failures.append(str(error))
        for segment in reversed(configured):
            try:
                remove_ptf_segment(ptfhost, evpn_mh_ptf_ports, segment)
            except Exception as error:
                failures.append(str(error))
        agent = ptfhost.shell(
            "supervisorctl restart ptf_nn_agent", module_ignore_errors=True
        )
        if agent.get("rc", 1) != 0:
            failures.append("ptf_nn_agent restart failed")
        if failures:
            pytest.fail("PTF LAG cleanup failed: {}".format("; ".join(failures)))


@pytest.fixture(scope="module")
def evpn_mh_ptf_lag(evpn_mh_ptf_lags, evpn_mh_topology):
    """Compatibility accessor for cases that deliberately target one ES."""
    primary = evpn_mh_topology["primary_test_segment"]
    try:
        return evpn_mh_ptf_lags[primary]
    except KeyError as error:
        raise RuntimeError(
            "primary_test_segment {!r} has no configured PTF bond".format(
                primary)
        ) from error


@pytest.fixture(scope="module")
def evpn_mh_routed_egress(evpn_mh_control_plane, evpn_mh_remote_eos,
                          evpn_mh_topology):
    """Resolve remote routed egress only for cases that send routed traffic.

    Depend on the configured control plane so Vlan20 exists.  This fixture
    adds read-only packet expectation facts and never changes a device.
    """
    topology = evpn_mh_topology
    # Publish routed packet expectations only after both native L3 bindings exist.
    failures = []
    for role, dut in evpn_mh_control_plane.items():
        try:
            failures.extend("{}: {}".format(role, error)
                            for error in _l3vni_binding_failures(dut, topology))
        except CommandUnavailableError as error:
            failures.append("{}: {}".format(role, error))
    if failures:
        pytest.fail("EVPN-MH routed L3VNI readiness failed: {}".format(
            "; ".join(failures)))
    previous = topology.get("routed_egress_macs")
    present = "routed_egress_macs" in topology
    vlan = int(topology["remote_vlan"])
    mac = eos_svi_egress_mac(evpn_mh_remote_eos, vlan)
    topology["routed_egress_macs"] = {"remote_leaf": {str(vlan): mac}}
    try:
        yield topology["routed_egress_macs"]
    finally:
        if present:
            topology["routed_egress_macs"] = previous
        else:
            topology.pop("routed_egress_macs", None)


def _l3vni_binding_failures(dut, topology, timeout=90):
    """Allow native L3VNI convergence and retain the last failure details."""
    errors = []

    def ready():
        try:
            bgp_vrf = command_json(dut, "show bgp vrf {} vni json".format(
                topology["vrf"]))
            evpn_vni = command_json(dut, "show evpn vni {} json".format(
                topology["l3vni"]))
        except CommandUnavailableError:
            raise
        except CommandJsonError as error:
            errors[:] = [str(error)]
            return False
        errors[:] = l3vni_binding_errors(
            bgp_vrf, evpn_vni, topology["vrf"], topology["l3vni"])
        return not errors

    if wait_until(timeout, 3, 0, ready):
        return []
    return ["L3VNI did not converge within {}s: {}".format(timeout, error)
            for error in errors]


@pytest.fixture(scope="module")
def evpn_mh_control_plane(evpn_mh_duts, evpn_mh_remote_eos,
                          evpn_mh_topology, evpn_mh_configured):
    """Require local SONiC EVPN JSON support; EOS checks stay EOS-specific."""
    failures = []
    leaf_roles = ("mh_leaf0", "mh_leaf1")
    for role, duthost in evpn_mh_duts.items():
        try:
            summary = command_json(duthost, "show bgp l2vpn evpn summary json")
            command_json(duthost, "show bgp l2vpn evpn route json")
            command_json(duthost, "show evpn vni json")
            command_json(duthost, "show evpn es json")
        except CommandUnavailableError as error:
            failures.append("{}: {}".format(role, error))
            continue
        peer_role = next(item for item in leaf_roles if item != role)
        expected = {
            evpn_mh_topology["vtep_ip"][peer_role],
            evpn_mh_topology["vtep_ip"]["remote_leaf"],
        }
        missing = expected - established_peers(summary)
        if missing:
            failures.append("{} lacks established EVPN peers {}".format(
                role, ", ".join(sorted(missing))))
    try:
        evidence = collect_remote_eos_evidence(evpn_mh_remote_eos)
        expected = {
            evpn_mh_topology["vtep_ip"]["mh_leaf0"],
            evpn_mh_topology["vtep_ip"]["mh_leaf1"],
        }
        missing = expected - eos_established_peers(evidence["summary"])
        if missing:
            failures.append(
                "remote EOS lacks established EVPN peers {}".format(
                    ", ".join(sorted(missing))))
        for vni in (
                evpn_mh_topology["l2vni"],
                evpn_mh_topology["remote_l2vni"],
                evpn_mh_topology["l3vni"]):
            if not eos_contains_value(evidence["vni"], vni):
                failures.append("remote EOS lacks VNI {}".format(vni))
    except EosOverlayError as error:
        failures.append("remote EOS: {}".format(error))
    if failures:
        pytest.fail("EVPN-MH control-plane capability failed: {}".format(
            "; ".join(failures)
        ))
    return evpn_mh_duts


@pytest.fixture(scope="module")
def evpn_mh_dut_configured(evpn_mh_duts, evpn_mh_interfaces,
                           evpn_mh_topology,
                           evpn_mh_clean_start, evpn_mh_config_checkpoint,
                           evpn_mh_dualtor_wiring,
                           evpn_mh_eos_configured):
    """Configure the two SONiC MH leaves after independent legs exist.

    EOS/underlay provisioning is owned by ``evpn_mh_eos_configured``; no EOS
    object is inserted into ``evpn_mh_duts`` as a fake SONiC host.
    """
    configure_evpn_mh(evpn_mh_duts, evpn_mh_interfaces, evpn_mh_topology)
    return True


@pytest.fixture(scope="module")
def evpn_mh_configured(evpn_mh_duts, evpn_mh_ptf_lag, evpn_mh_topology,
                       evpn_mh_remote_eos):
    if not wait_evpn_mh_overlay(evpn_mh_duts, evpn_mh_topology, timeout=240):
        raise RuntimeError("EVPN-MH overlay did not converge after PTF LACP setup")
    expected_remote_peers = {
        evpn_mh_topology["vtep_ip"]["mh_leaf0"],
        evpn_mh_topology["vtep_ip"]["mh_leaf1"],
    }
    if not wait_until(
            60, 5, 0, eos_evpn_peers_ready,
            evpn_mh_remote_eos, expected_remote_peers):
        raise RuntimeError(
            "A04 did not establish EVPN peers {}".format(
                ", ".join(sorted(expected_remote_peers))))
    return True
