"""Offline control-flow checks using the production tasks and fake local actions.

These tests do not use libvirt, Docker, OVS, SSH, or a DUT. They do not establish
that a missing-VM teardown removes real interfaces, bridges, or namespaces.
Run explicitly with pytest from the repository root; see README.remove_topo.md.
"""
from importlib.metadata import version
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest
import yaml


TASKS = Path(__file__).resolve().parents[1] / "tasks"
# Fake action plugins return module-shaped results without invoking a connection
# or async wrapper. Native Ansible still executes includes, loops, facts, rescue,
# assertions, conditional ignore_errors and until processing.
FAKE_ACTION = '''
import json
from ansible.plugins.action import ActionBase
from ansible.release import __version__ as core_version


class ActionModule(ActionBase):
    _supports_async = True

    def run(self, tmp=None, task_vars=None):
        variables = task_vars or {}
        action = self._task.action
        args = self._task.args
        event = {"action": action, "args": args}
        with open(variables["event_log"], "a") as stream:
            stream.write(json.dumps(event) + "\\n")
        if action == "command":
            return {"changed": False, "rc": 0, "stdout": "3.11"}
        if action == "docker_container_info":
            return {"changed": False, "exists": False}
        if action == "docker_container":
            return {"changed": True}
        dut = variables.get("dut_name", "")
        failure = variables.get("lookup_failures", {}).get(dut, "")
        if action == "port_alias":
            if failure == "alias":
                return {"failed": True, "msg": "invalid HWSKU"}
            return {"ansible_facts": {
                "front_panel_port_alias": [["Ethernet0", 0]],
                "midplane_port_alias": [], "inband_port_alias": []}}
        if action in ("kvm_port", "vlan_port", "mellanox_simx_port", "cisco_8000e_port"):
            if failure == "missing":
                return {"failed": True, "msg": "failed to iflist dom " + dut}
            if failure == "short":
                return {"failed": True,
                        "msg": "No enough ethernet ports for " + dut + "\\n[]\\n[]\\n[]"}
            if failure:
                return {"failed": True, "msg": "unexpected discovery error"}
            if action == "vlan_port":
                return {"ansible_facts": {"dut_fp_ports": {"0": dut + "-fp"}}}
            if action in ("mellanox_simx_port", "cisco_8000e_port"):
                return {"ansible_facts": {
                    "dut_fp_ports": {"0": dut + "-fp"}, "dut_mgmt_port": dut + "-mgmt"}}
            return {"ansible_facts": {
                "dut_fp_ports": {"0": dut + "-fp"},
                "dut_mgmt_port": dut + "-mgmt",
                "dut_midplane_ports": [dut + "-mid"],
                "dut_inband_ports": [dut + "-inband"]}}
        if action == "vm_topology":
            if args["cmd"] == "destroy":
                if self._task.async_val:
                    return {"ansible_job_id": "destroy-job"}
                return {"changed": True}
            if args["cmd"] != "unbind":
                return {"failed": True, "msg": "Unexpected topology command"}
            mode = variables.get("unbind_failure", "")
            if self._task.async_val:
                if mode == "launch":
                    return {"failed": True, "msg": "launch failed"}
                if mode == "no_id":
                    return {"changed": True}
                if mode == "null_id":
                    return {"changed": True, "ansible_job_id": None}
                return {"ansible_job_id": "unbind-job"}
            if mode:
                return {"failed": True, "msg": "unbind failed"}
            return {"changed": True}
        if action == "async_status":
            # The real async_status action normalizes status flags to bool from
            # core 2.19 onward. Use this process's installed core, not task vars.
            finished = True if tuple(map(int, core_version.split(".")[:2])) >= (2, 19) else 1
            result = {"finished": finished, "changed": True}
            if args["jid"] == "unbind-job":
                mode = variables.get("unbind_failure", "")
                if mode == "poll_no_finished":
                    result = {"failed": True, "msg": "poll failed without finished"}
                if mode == "poll":
                    result = {"failed": True, "finished": finished, "msg": "unbind job failed"}
            with open(variables["event_log"], "a") as stream:
                stream.write(json.dumps({"action": "async_status_result", "args": args,
                                         "core_version": core_version, "result": result}) + "\\n")
            return result
        return {"failed": True, "msg": "Unexpected fake action " + action}
'''


@pytest.fixture
def removal(tmp_path):
    executable = shutil.which("ansible-playbook")
    if executable is None:
        pytest.fail("ansible-playbook is required; missing tooling is not a validation PASS")
    task_dir = tmp_path / "tasks"
    task_dir.mkdir()
    for name in ("remove_topo.yml", "get_dut_port_for_removal.yml", "get_dut_port.yml"):
        shutil.copyfile(TASKS / name, task_dir / name)
    # Unrelated service teardown is not under test. Other production includes
    # remain absent so unexpected branch execution fails rather than being hidden.
    (task_dir / "ptf_portchannel.yml").write_text("- debug:\n    msg: offline service stub\n")
    (task_dir / "remove_dut_port.yml").write_text("- debug:\n    msg: offline VLAN removal stub\n")
    plugins = tmp_path / "action_plugins"
    plugins.mkdir()
    for action in ("kvm_port", "port_alias", "vlan_port", "vm_topology", "async_status",
                   "docker_container", "docker_container_info", "command", "mellanox_simx_port", "cisco_8000e_port"):
        (plugins / (action + ".py")).write_text(FAKE_ACTION)
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\nstdout_callback = default\nretry_files_enabled = False\n")

    def run(failures=None, unbind_failure="", async_mode=False, container="PTF",
            duts=("dut1", "dut2"), physical=False, topo="t0", dut_types=None):
        log = tmp_path / "events.jsonl"
        variables = {
            "event_log": str(log), "lookup_failures": failures or {},
            "unbind_failure": unbind_failure, "duts_name": ",".join(duts),
            "topo": topo, "topology": {}, "vm_set_name": "offline",
            "VM_hosts": ["VM0000"], "VM_targets": ["VM0000"], "VM_base": "VM0000",
            "vm_type": "veos", "max_fp_num": 1, "topo_is_multi_vrf": False,
            "enable_async": async_mode, "ansible_become": False,
        }
        if container == "IxANVL":
            variables["ptf_imagename"] = "docker-ptf-anvl"
        if physical:
            variables["external_port"] = "offline-trunk"
            variables["device_vlan_map_list"] = {dut: {} for dut in duts}
            # The lookup's filter is exercised separately by physical testbeds;
            # this fake filter only allows rendering the vlan_port arguments.
            filters = tmp_path / "filter_plugins"
            filters.mkdir(exist_ok=True)
            (filters / "offline.py").write_text(
                "class FilterModule:\n"
                "    def filters(self):\n"
                "        return {'filter_by_dut_interfaces': lambda value, interfaces: value}\n")
        inventory = {"all": {"hosts": {
            "localhost": {"ansible_connection": "local"},
            **{dut: {"type": "physical" if physical else (dut_types or {}).get(dut, "kvm"),
                     "hwsku": "offline"} for dut in duts},
        }}}
        # Pre-seed stale facts to catch both aggregate and per-DUT leakage.
        stale = {"dut_fp_ports": {"0": "stale"}, "dut_mgmt_port": "stale",
                 "dut_midplane_ports": ["stale"], "dut_inband_ports": ["stale"],
                 "duts_fp_ports": {"stale": {}}, "duts_midplane_ports": {"stale": []},
                 "duts_inband_ports": {"stale": []}, "duts_mgmt_port": ["stale"],
                 "remove_topo_failed_kvm_duts": ["stale"]}
        play = [{"hosts": "localhost", "gather_facts": False, "vars": variables,
                 "tasks": [{"set_fact": stale},
                           {"include_tasks": str(task_dir / "remove_topo.yml")}]}]
        inventory_path = tmp_path / "inventory.yml"
        play_path = tmp_path / "play.yml"
        inventory_path.write_text(yaml.safe_dump(inventory))
        play_path.write_text(yaml.safe_dump(play))
        env = dict(os.environ, ANSIBLE_CONFIG=str(config), ANSIBLE_NOCOLOR="1",
                   ANSIBLE_ACTION_PLUGINS=str(plugins),
                   ANSIBLE_FILTER_PLUGINS=str(tmp_path / "filter_plugins"))
        result = subprocess.run([executable, "-i", str(inventory_path), str(play_path)],
                                cwd=str(tmp_path), env=env, text=True, capture_output=True, timeout=90)
        events = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        polls = [event for event in events if event["action"] == "async_status"]
        responses = [event for event in events if event["action"] == "async_status_result"]
        assert [event["args"]["jid"] for event in responses] == [event["args"]["jid"] for event in polls]
        for event in responses:
            # Require the playbook process and this controlled pytest environment
            # to agree on installed identity; no ambient contract override.
            assert event["core_version"] == version("ansible-core")
            modern_core = tuple(map(int, event["core_version"].split(".")[:2])) >= (2, 19)
            response = event["result"]
            if unbind_failure == "poll_no_finished" and event["args"]["jid"] == "unbind-job":
                assert "finished" not in response
                assert response["failed"] is True
                assert response["msg"] == "poll failed without finished"
            else:
                # bool is an int subclass: equality to 1 alone cannot check this contract.
                assert type(response["finished"]) is (bool if modern_core else int)
                assert response["finished"] == (True if modern_core else 1)
        return result, events

    return run


def unbinds(events):
    return [event["args"] for event in events
            if event["action"] == "vm_topology" and event["args"]["cmd"] == "unbind"]


def removed_container(events):
    return any(event["action"] == "docker_container" and event["args"]["state"] == "absent"
               for event in events)


@pytest.mark.parametrize("container,async_mode", [("PTF", False), ("PTF", True), ("IxANVL", False)])
@pytest.mark.parametrize("failed_dut", ["dut1", "dut2"])
@pytest.mark.parametrize("failure", ["missing", "short"])
def test_lookup_failure_isolated_per_dut(removal, container, async_mode, failed_dut, failure):
    result, events = removal({failed_dut: failure}, container=container, async_mode=async_mode)
    assert result.returncode == 0, result.stdout + result.stderr
    calls = unbinds(events)
    assert calls
    for call in calls:
        good = "dut2" if failed_dut == "dut1" else "dut1"
        assert call["duts_fp_ports"] == {failed_dut: {}, good: {"0": good + "-fp"}}
        assert call["duts_midplane_ports"] == {failed_dut: [], good: [good + "-mid"]}
        assert call["duts_inband_ports"] == {failed_dut: [], good: [good + "-inband"]}
        assert call["duts_mgmt_port"] == ["" if dut == failed_dut else dut + "-mgmt"
                                          for dut in ("dut1", "dut2")]
    assert removed_container(events)
    assert "complete interface/namespace cleanup is not guaranteed" in result.stdout


@pytest.mark.parametrize("failure,physical", [("alias", False), ("unexpected", False), ("missing", True)])
def test_other_lookup_errors_are_fatal(removal, failure, physical):
    result, events = removal({"dut2": failure}, physical=physical)
    assert result.returncode != 0
    assert not unbinds(events)
    assert not removed_container(events)
    assert "Reject failures other than the expected KVM port lookup failures" in result.stdout


@pytest.mark.parametrize("async_mode,failure", [(False, "sync"), (True, "launch"), (True, "no_id"),
                                                (True, "null_id"), (True, "poll"), (True, "poll_no_finished")])
@pytest.mark.parametrize("missing_lookup", [False, True])
def test_unbind_tolerance_requires_failed_lookup(removal, async_mode, failure, missing_lookup):
    result, events = removal({"dut2": "missing"} if missing_lookup else {},
                             unbind_failure=failure, async_mode=async_mode)
    assert (result.returncode == 0) == missing_lookup, result.stdout + result.stderr
    assert bool(unbinds(events))
    assert removed_container(events) == missing_lookup
    if failure in ("launch", "no_id", "null_id"):
        assert not any(event["action"] == "async_status" and
                       event["args"].get("jid") != "destroy-job" for event in events)
    if failure in ("no_id", "null_id"):
        assert "Unbind launch did not return a job ID" in result.stdout
    if failure in ("poll", "poll_no_finished"):
        assert any(event["action"] == "async_status" and
                   event["args"].get("jid") == "unbind-job" for event in events)
        diagnostic = "unbind job failed" if failure == "poll" else "poll failed without finished"
        assert diagnostic in result.stdout


@pytest.mark.parametrize("container,physical", [("PTF", True), ("IxANVL", True), ("IxANVL", False)])
def test_other_unbind_paths_stay_strict(removal, container, physical):
    result, events = removal(unbind_failure="sync", container=container, physical=physical)
    assert result.returncode != 0
    assert unbinds(events)
    assert not removed_container(events)


def test_ixanvl_failed_lookup_allows_unbind_failure(removal):
    result, events = removal({"dut1": "missing"}, unbind_failure="sync", container="IxANVL")
    assert result.returncode == 0, result.stdout + result.stderr
    assert removed_container(events)


@pytest.mark.parametrize("container,async_mode,physical,topo", [
    ("PTF", False, False, "t0"), ("PTF", True, False, "t0"),
    ("IxANVL", False, False, "t0"), ("PTF", False, True, "generic"),
    ("PTF", False, False, "bmc-shared-mgmt"),
])
def test_normal_removal_and_portless_branch(removal, container, async_mode, physical, topo):
    result, events = removal(container=container, async_mode=async_mode, physical=physical, topo=topo)
    assert result.returncode == 0, result.stdout + result.stderr
    assert removed_container(events)
    calls = unbinds(events)
    if "bmc" in topo:
        assert not calls
        assert not any(event["action"] in ("kvm_port", "port_alias") for event in events)
    else:
        assert calls
        for call in calls:
            assert call["duts_fp_ports"] == {dut: {"0": dut + "-fp"} for dut in ("dut1", "dut2")}
            assert call["duts_mgmt_port"] == ["" if physical else dut + "-mgmt" for dut in ("dut1", "dut2")]
            assert call["duts_midplane_ports"] == {
                dut: [] if physical else [dut + "-mid"] for dut in ("dut1", "dut2")}
            assert call["duts_inband_ports"] == {
                dut: [] if physical else [dut + "-inband"] for dut in ("dut1", "dut2")}


@pytest.mark.parametrize("failure", ["alias", "unexpected"])
def test_previous_missing_dut_does_not_mask_later_discovery_error(removal, failure):
    result, events = removal({"dut1": "missing", "dut2": failure})
    assert result.returncode != 0
    assert not unbinds(events)
    assert not removed_container(events)


@pytest.mark.parametrize("producer", ["simx", "8000e"])
@pytest.mark.parametrize("container", ["PTF", "IxANVL"])
def test_selected_producer_defaults_omitted_families(removal, producer, container):
    result, events = removal(container=container, dut_types={"dut2": producer})
    assert result.returncode == 0, result.stdout + result.stderr
    assert removed_container(events)
    calls = unbinds(events)
    assert calls
    expected_action = "mellanox_simx_port" if producer == "simx" else "cisco_8000e_port"
    assert any(event["action"] == expected_action and event["args"]["vmname"] == "dut2" for event in events)
    for call in calls:
        assert call["duts_fp_ports"] == {dut: {"0": dut + "-fp"} for dut in ("dut1", "dut2")}
        assert call["duts_mgmt_port"] == ["dut1-mgmt", "dut2-mgmt"]
        assert call["duts_midplane_ports"] == {"dut1": ["dut1-mid"], "dut2": []}
        assert call["duts_inband_ports"] == {"dut1": ["dut1-inband"], "dut2": []}
