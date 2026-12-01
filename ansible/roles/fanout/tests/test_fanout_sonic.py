import copy
import os
from pathlib import Path
import subprocess

import pytest
import yaml


@pytest.mark.parametrize("build_version,extra_vars,expected", [
    ("20260510.11", {}, "sonic/fanout_sonic_202511.yml"),
    ("202605.1166406-18a25e93d", {}, "sonic/fanout_sonic_202511.yml"),
    ("20251110.11", {}, "sonic/fanout_sonic_202511.yml"),
    ("20250510.11", {}, "sonic/fanout_sonic_202505.yml"),
    ("20260510.11", {"is_cisco_env": True}, "cisco/fanout_sonic_cisco_minimal.yml"),
    ("20260510.11", {"incremental": True}, None),
    ("20260510.11", {"dry_run": True}, None),
])
def test_native_fanout_deployment_dispatch(tmp_path, build_version, extra_vars, expected):
    source = Path(__file__).parents[1] / "tasks" / "fanout_sonic.yml"
    tasks = yaml.safe_load(source.read_text())
    dispatch = [copy.deepcopy(task) for task in tasks if "block" in task or "include_tasks" in task]
    for task in dispatch:
        for included in task.get("block", [task]):
            name = included["include_tasks"].strip()
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            body = [] if "console" in name or name == "sonic/login.yml" else [{
                "ansible.builtin.set_fact": {
                    "selected_deployments": "{{ selected_deployments + [" + repr(name) + "] }}",
                },
            }]
            path.write_text(yaml.safe_dump(body))
    variables = {
        "fanout_sonic_version": {"build_version": build_version},
        "is_cisco_env": False,
        "selected_deployments": [],
    }
    variables.update(extra_vars)
    dispatch.append({
        "ansible.builtin.assert": {
            "that": ["selected_deployments == expected_deployments"],
        },
        "vars": {"expected_deployments": [expected] if expected else []},
    })
    playbook = tmp_path / "dispatch.yml"
    playbook.write_text(yaml.safe_dump([{
        "hosts": "localhost",
        "gather_facts": False,
        "vars": variables,
        "tasks": dispatch,
    }]))
    config = tmp_path / "ansible.cfg"
    config.write_text("[defaults]\nretry_files_enabled = False\n")
    environment = dict(os.environ, ANSIBLE_CONFIG=str(config), ANSIBLE_NOCOLOR="1")
    result = subprocess.run(
        ["ansible-playbook", "-i", "localhost,", "-c", "local", str(playbook)],
        cwd=tmp_path, env=environment, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
