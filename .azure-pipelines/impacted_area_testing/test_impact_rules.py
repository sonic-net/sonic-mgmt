#!/usr/bin/env python3
"""Unit tests for impact_rules.py."""

import copy
import json
import os
import re
import shutil
import subprocess
import sys

import pytest
import yaml

sys.path.insert(0, os.path.dirname(__file__))

from constant import (  # noqa: E402
    CEOS_NEIGHBOR_CHECKERS,
    EXCLUDED_PATHS,
    MULTI_ASIC_T1_CHECKER,
    PR_CHECKER_TOPOLOGIES,
    SONIC_NEIGHBOR_CHECKERS,
)
from get_test_scripts import VPP_TOPOLOGY_CHECKERS  # noqa: E402
from impact_rules import select_impacted_scripts  # noqa: E402

PIPELINES = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MARK_FILE = "tests/common/plugins/conditional_mark/tests_mark_conditions.yaml"
PR_TEST_SCRIPTS_FILE = ".azure-pipelines/pr_test_scripts.yaml"
EOS = "ansible/roles/eos/templates/"
LEAF = "topology: {}\nconfiguration_properties:\n  common:\n    swrole: leaf\n"
SPINE = "topology: {}\nconfiguration_properties:\n  common:\n    swrole: spine\n"
HWSKU = "slot0:\n  ASIC0:\n    topology: {}\n"

MARKS = {
    "acl": {"skip": {"reason": "a"}},
    "bgp/test_bgp_fact.py": {"skip": {"reason": "b"}},
}
PR_TEST_SCRIPTS = {
    "t0": ["bgp/test_bgp_fact.py"],
    "t0-sonic": ["bgp/test_bgp_fact.py"],
    "t0-vpp": ["arp/test_arp.py", "bgp/test_bgp_fact.py"],
    "specific_param": {"t0-vpp": [{"name": "arp/test_arp.py", "param": "--foo"}]},
}

# A repository with the parts of sonic-mgmt that the rules read.
FILES = {
    "tests/conftest.py": 'pytest_plugins = ("tests.decap",)\n',
    "tests/test_pretest.py": "",
    "tests/common/helpers.py": "from tests.acl import acl_utils\n",
    MARK_FILE: yaml.safe_dump(MARKS, sort_keys=False),
    "tests/scripts/run.sh": "",
    "tests/templates/x.j2": "",
    "tests/acl/test_acl.py": "from tests.bgp.bgp_helpers import x\n",
    "tests/acl/acl_utils.py": "",
    "tests/acl/templates/acltb_table.j2": "",
    "tests/arp/test_arp.py": "",
    "tests/arp/arp_py2.py": 'import tests.bgp.bgp_helpers\nprint "python 2"\n',
    "tests/bgp/test_bgp_fact.py": "",
    "tests/bgp/test_bgp_unlisted.py": "",
    "tests/bgp/bgp_helpers.py": "",
    "tests/bgp/templates/bgp.j2": "",
    "tests/bgp/unit_tests/unit_test_bgp.py": "",
    "tests/decap/__init__.py": "",
    "tests/decap/test_decap.py": "",
    "tests/saitests/py3/sai_base_test.py": "",
    "tests/saitests/mock/ut/test_mock.py": "",
    "tests/show_techsupport/test_techsupport.py": "",
    "ansible/vars/topo_t0.yml": LEAF,
    "ansible/vars/topo_t0-64-32.yml": LEAF,
    "ansible/vars/topo_t1-lag.yml": SPINE,
    "ansible/vars/topo_t1-8-lag.yml": SPINE,
    "ansible/vars/topo_unused.yml": LEAF,
    "ansible/vars/topo_msft_four_asic_vs.yml": HWSKU,
    EOS + "t0-leaf.j2": "{% include 'ceos_converged.j2' %}\n",
    EOS + "ceos_converged.j2": "",
    EOS + "t1-lag-spine.j2": "",
    EOS + "ceos_bp_compat.j2": "",
    EOS + "unused-leaf.j2": "",
    "ansible/roles/eos/tasks/main.yml": "",
    "ansible/roles/sonic/tasks/main.yml": "",
    "ansible/library/topo_facts.py": "",
    PR_TEST_SCRIPTS_FILE: yaml.safe_dump(PR_TEST_SCRIPTS, sort_keys=False),
    ".azure-pipelines/test_plan.py": "",
    "azure-pipelines.yml": "",
    "setup-container.sh": "",
}
LINKS = {
    "tests/show_techsupport/templates/acltb_table.j2": "../../acl/templates/acltb_table.j2",
    "ansible/vars/topo_t0-vpp.yml": "topo_t0.yml",
    "ansible/vars/topo_t1-lag-vpp.yml": "topo_t1-lag.yml",
    EOS + "t0-vpp-leaf.j2": "t0-leaf.j2",
    EOS + "t1-lag-vpp-spine.j2": "t1-lag-spine.j2",
    EOS + "t1-8-lag-spine.j2": "t1-lag-spine.j2",
}

# Every script of the checkers whose topologies the repository has.
FULL = {
    "t0_checker": ["acl/test_acl.py", "arp/test_arp.py", "bgp/test_bgp_fact.py", "decap/test_decap.py"],
    "t0-2vlans_checker": ["bgp/test_bgp_fact.py"],
    "t0-sonic_checker": ["bgp/test_bgp_fact.py"],
    "t0-vpp_checker": ["arp/test_arp.py", "bgp/test_bgp_fact.py"],
    "t1_checker": ["acl/test_acl.py", "bgp/test_bgp_fact.py", "show_techsupport/test_techsupport.py"],
    "t1-lag-vpp_checker": ["bgp/test_bgp_fact.py"],
}
T0 = ["t0_checker", "t0-2vlans_checker", "t0-vpp_checker"]
T1 = ["t1_checker", "t1-lag-vpp_checker"]


def _only(*scripts):
    """The selection of scripts on the checkers listing them."""
    selected = {checker: [script for script in listed if script in scripts] for checker, listed in FULL.items()}
    return {checker: kept for checker, kept in selected.items() if kept}


def _full(*checkers):
    return {checker: FULL[checker] for checker in checkers}


def _git(root, *args):
    subprocess.run(["git", "-C", root, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
                   + list(args), check=True, capture_output=True)


class _Repo(object):

    def __init__(self, root):
        self.root = root

    def write(self, path, content="# changed\n"):
        full = os.path.join(self.root, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as f:
            f.write(content)

    def append(self, path):
        with open(os.path.join(self.root, path), "a") as f:
            f.write("# changed\n")

    def remove(self, path):
        full = os.path.join(self.root, path)
        if os.path.isdir(full):
            shutil.rmtree(full)
        else:
            os.remove(full)

    def commit(self):
        _git(self.root, "add", "-A")
        _git(self.root, "commit", "-q", "--no-verify", "--allow-empty", "-m", "change")

    def select(self, full_lists=FULL, diff_base="HEAD~1", location="tests"):
        """Commit the changes and select the scripts they impact."""
        self.commit()
        return select_impacted_scripts(copy.deepcopy(full_lists), diff_base, os.path.join(self.root, location))


@pytest.fixture(scope="module")
def base_repo(tmp_path_factory):
    root = str(tmp_path_factory.mktemp("base"))
    _git(root, "init", "-q")
    repo = _Repo(root)
    for path, content in FILES.items():
        repo.write(path, content)
    for path, target in LINKS.items():
        os.makedirs(os.path.dirname(os.path.join(root, path)), exist_ok=True)
        os.symlink(target, os.path.join(root, path))
    repo.commit()
    return root


@pytest.fixture
def repo(base_repo, tmp_path):
    root = str(tmp_path / "repo")
    shutil.copytree(base_repo, root, symlinks=True)
    return _Repo(root)


# ── Files under tests ─────────────────────────────────────

class TestTestsFiles:

    @pytest.mark.parametrize("path, expected", [
        ("tests/bgp/test_bgp_fact.py", ["bgp/test_bgp_fact.py"]),
        ("tests/bgp/templates/bgp.j2", ["bgp/test_bgp_fact.py"]),
        # Imported by a script of acl, and by a python 2 module of arp.
        ("tests/bgp/bgp_helpers.py", ["acl/test_acl.py", "arp/test_arp.py", "bgp/test_bgp_fact.py"]),
        # A symlink of show_techsupport points to it.
        ("tests/acl/templates/acltb_table.j2", ["acl/test_acl.py", "show_techsupport/test_techsupport.py"]),
        ("tests/bgp/test_bgp_unlisted.py", []),
        ("tests/bgp/unit_tests/unit_test_bgp.py", []),
        ("tests/saitests/mock/ut/test_mock.py", []),
    ])
    def test_selects_impacted_scripts(self, repo, path, expected):
        repo.append(path)
        assert repo.select() == _only(*expected)

    @pytest.mark.parametrize("path", [
        "tests/test_pretest.py",
        "tests/conftest.py",
        "tests/common/helpers.py",
        "tests/scripts/run.sh",
        "tests/templates/x.j2",
        # saitests has no test scripts but unit tests.
        "tests/saitests/py3/sai_base_test.py",
        # Loaded by the pytest_plugins of tests/conftest.py.
        "tests/decap/__init__.py",
        # Imported by tests/common.
        "tests/acl/acl_utils.py",
        # A folder without test scripts.
        "tests/newfeat/helper.py",
    ])
    def test_shared_code_selects_every_script(self, repo, path):
        repo.write(path)
        assert repo.select() == FULL

    def test_new_feature_selects_its_scripts(self, repo):
        repo.write("tests/newfeat/test_new.py")
        repo.write("tests/newfeat/helper.py")
        full_lists = dict(FULL, t1_checker=FULL["t1_checker"] + ["newfeat/test_new.py"])
        assert repo.select(full_lists) == {"t1_checker": ["newfeat/test_new.py"]}

    def test_removed_feature_selects_nothing(self, repo):
        repo.remove("tests/arp")
        full_lists = {checker: [script for script in scripts if not script.startswith("arp/")]
                      for checker, scripts in FULL.items()}
        assert repo.select(full_lists) == {}


# ── tests_mark_conditions.yaml ────────────────────────────

def _marks(**changes):
    marks = dict(MARKS)
    marks.update(changes)
    return marks


class TestMarkConditions:

    @pytest.mark.parametrize("marks, expected", [
        (_marks(acl={"skip": {"reason": "c"}}), ["acl/test_acl.py"]),
        (_marks(**{"arp/test_arp.py": {"skip": {"reason": "c"}}}), ["arp/test_arp.py"]),
        # A script that several keys match may get the marks of another key.
        (dict(reversed(list(MARKS.items()))), ["acl/test_acl.py", "bgp/test_bgp_fact.py"]),
        (_marks(**{"bgp/test_bgp_.*": {"regex": True}}), ["bgp/test_bgp_fact.py"]),
        (_marks(**{"bgp/test_bgp_facts?.py": {"regex": True}}), ["bgp/test_bgp_fact.py"]),
        (_marks(**{r"^acl/test_acl\.py|^arp/": {"regex": True}}), ["acl/test_acl.py", "arp/test_arp.py"]),
        # The plugin never matches it.
        (_marks(**{"arp/.*": {"regex": False}}), []),
    ])
    def test_selects_matched_scripts(self, repo, marks, expected):
        repo.write(MARK_FILE, yaml.safe_dump(marks, sort_keys=False))
        assert repo.select() == _only(*expected)

    @pytest.mark.parametrize("content", [
        # Run by every test plan.
        yaml.safe_dump(_marks(**{"test_pretest.py": {"skip": {"reason": "c"}}})),
        yaml.safe_dump(_marks(**{".*acl.*": {"regex": True}})),
        yaml.safe_dump(_marks(**{"arp/test_arp.py": "skip"})),
        # A new key without a value.
        yaml.safe_dump(MARKS, sort_keys=False) + "arp/test_arp.py:\n",
        "",
    ])
    def test_unknown_matches_select_every_script(self, repo, content):
        repo.write(MARK_FILE, content)
        assert repo.select() == FULL


# ── pr_test_scripts.yaml ──────────────────────────────────

def _write_pr_test_scripts(repo, **changes):
    pr_test_scripts = copy.deepcopy(PR_TEST_SCRIPTS)
    pr_test_scripts.update(changes)
    repo.write(PR_TEST_SCRIPTS_FILE, yaml.safe_dump(pr_test_scripts, sort_keys=False))


class TestPrTestScripts:

    def test_added_script_selected_on_checkers_of_test_set(self, repo):
        _write_pr_test_scripts(repo, **{"t0-vpp": PR_TEST_SCRIPTS["t0-vpp"] + ["acl/test_acl.py"]})
        full_lists = dict(FULL, **{"t0-vpp_checker": FULL["t0-vpp_checker"] + ["acl/test_acl.py"]})
        assert repo.select(full_lists) == {"t0-vpp_checker": ["acl/test_acl.py"]}

    @pytest.mark.parametrize("changes", [
        {"t0-vpp": ["bgp/test_bgp_fact.py"]},
        # The t0-sonic job reads the test set of its topology, t0-64-32.
        {"t0-sonic": ["bgp/test_bgp_fact.py", "acl/test_acl.py"]},
    ])
    def test_removed_or_unread_scripts_select_nothing(self, repo, changes):
        _write_pr_test_scripts(repo, **changes)
        assert repo.select() == {}

    @pytest.mark.parametrize("specific_param, expected", [
        ({"t0-vpp": [{"name": "arp/test_arp.py", "param": "--bar"}]}, {"t0-vpp_checker": ["arp/test_arp.py"]}),
        # Read by the jobs deploying t0.
        (dict(PR_TEST_SCRIPTS["specific_param"], t0=[{"name": "bgp", "param": "--bar"}]),
         {"t0_checker": ["bgp/test_bgp_fact.py"], "t0-2vlans_checker": ["bgp/test_bgp_fact.py"]}),
    ])
    def test_changed_specific_param_selects_its_scripts(self, repo, specific_param, expected):
        _write_pr_test_scripts(repo, specific_param=specific_param)
        assert repo.select() == expected

    @pytest.mark.parametrize("changes", [
        {"t0": "bgp/test_bgp_fact.py"},
        {"specific_param": {"t0-vpp": [{"param": "--bar"}]}},
    ])
    def test_malformed_changes_select_every_script(self, repo, changes):
        _write_pr_test_scripts(repo, **changes)
        assert repo.select() == FULL


# ── Testbed deployment ────────────────────────────────────

class TestDeployment:

    @pytest.mark.parametrize("path, checkers", [
        # topo_t0-vpp.yml links to it.
        ("ansible/vars/topo_t0.yml", T0),
        ("ansible/vars/topo_t1-lag.yml", T1),
        ("ansible/vars/topo_unused.yml", []),
        # t0-vpp-leaf.j2 links to it.
        (EOS + "t0-leaf.j2", T0),
        # t0-leaf.j2 includes it.
        (EOS + "ceos_converged.j2", T0),
        (EOS + "t1-lag-spine.j2", T1),
        (EOS + "unused-leaf.j2", []),
        (EOS + "ceos_bp_compat.j2", T0 + T1),
        ("ansible/roles/eos/tasks/main.yml", T0 + T1),
        ("ansible/roles/sonic/tasks/main.yml", ["t0_checker", "t0-sonic_checker"]),
    ])
    def test_selects_full_lists_of_deploying_checkers(self, repo, path, checkers):
        repo.append(path)
        assert repo.select() == _full(*checkers)

    def test_template_included_by_variable_may_be_any(self, repo):
        repo.write(EOS + "t0-leaf.j2", "{% include neighbor_template %}\n")
        repo.commit()
        repo.append(EOS + "unused-leaf.j2")
        assert repo.select() == _full(*T0)

    @pytest.mark.parametrize("content", [None, "- leaf\n"])
    def test_removed_or_invalid_topology_selects_every_script(self, repo, content):
        if content is None:
            repo.remove("ansible/vars/topo_unused.yml")
        else:
            repo.write("ansible/vars/topo_unused.yml", content)
        assert repo.select() == FULL

    @pytest.mark.parametrize("path", ["ansible/vars/topo_msft_four_asic_vs.yml", "ansible/vars/topo_new_hwsku.yml"])
    def test_hwsku_topology_selects_every_script(self, repo, path):
        """topo_facts.py loads topo_<hwsku>.yml for the DUTs of that HwSKU."""
        repo.write(path, HWSKU + "# changed\n")
        assert repo.select() == FULL


# ── Other files ───────────────────────────────────────────

class TestOtherFiles:

    @pytest.mark.parametrize("path", [
        "README.md",
        "tests/bgp/README.md",
        "docs/testbed/topo.png",
        ".github/workflows/x.yml",
        "sdn_tests/x.py",
        "spytest/x.py",
        "pylintrc",
        "ansible/roles/fanout/tasks/main.yml",
        ".azure-pipelines/markers_check/check.py",
        ".azure-pipelines/impacted_area_testing/test_get_test_scripts.py",
    ])
    def test_no_impact(self, repo, path):
        repo.write(path)
        assert repo.select() == {}

    @pytest.mark.parametrize("path", [
        "ansible/library/topo_facts.py",
        "ansible/devutil/devices/sonic.py",
        "azure-pipelines.yml",
        "setup-container.sh",
        ".azure-pipelines/test_plan.py",
        ".azure-pipelines/impacted_area_testing/get_test_scripts.py",
    ])
    def test_shared_files_select_every_script(self, repo, path):
        repo.write(path)
        assert repo.select() == FULL

    def test_empty_diff_selects_every_script(self, repo):
        """The baseline builds a commit of the target branch."""
        assert repo.select(diff_base="HEAD") == FULL

    @pytest.mark.parametrize("diff_base, location", [("no-such-commit", "tests"), ("HEAD~1", "")])
    def test_failure_selects_every_script(self, repo, diff_base, location):
        repo.append("tests/bgp/test_bgp_fact.py")
        assert repo.select(diff_base=diff_base, location=location) == FULL


def test_cli_prints_the_selection(repo):
    """Same arguments as get-impacted-area.yml passes in a PR build."""
    repo.write("tests/bgp/test_bgp_fact.py", "import pytest\npytestmark = [pytest.mark.topology('t0')]\n")
    repo.commit()
    script = os.path.join(os.path.dirname(__file__), "get_test_scripts.py")

    result = subprocess.run(
        [sys.executable, script, "--location", os.path.join(repo.root, "tests"), "--diff-base", "HEAD~1",
         "--dedup-control-plane"],
        check=True, capture_output=True, text=True)

    selected = json.loads(result.stdout)
    assert selected["t0_checker"] == ["bgp/test_bgp_fact.py"]
    assert all(scripts == ["bgp/test_bgp_fact.py"] for scripts in selected.values())
    assert "M tests/bgp/test_bgp_fact.py: the script" in result.stderr


# ── The rules match the pipelines ─────────────────────────

class TestPipelines:

    @pytest.fixture
    def run_test_steps(self):
        """The checkers and the parameters of the run-test step of each job in pr_test_template.yml."""
        with open(os.path.join(PIPELINES, "pr_test_template.yml")) as f:
            jobs = yaml.safe_load(f)["jobs"]
        steps = []
        for job in jobs:
            checkers = re.findall(r"PR_CHECKERS'\], '([^']+)'\)", job.get("condition", ""))
            # The multi-asic-t1 job may read a copy of t1_checker.
            checkers = [checker for checker in checkers if checker != MULTI_ASIC_T1_CHECKER]
            steps.extend((checkers, step["parameters"]) for step in job["steps"]
                         if step.get("template") == "run-test-elastictest-template.yml")
        return steps

    def test_checker_topologies(self, run_test_steps):
        topologies = {}
        for checkers, parameters in run_test_steps:
            for checker in checkers:
                topologies.setdefault(checker, set()).add(parameters["TOPOLOGY"])
        assert topologies == {checker: set(topologies) for checker, topologies in PR_CHECKER_TOPOLOGIES.items()}

    def test_neighbor_checkers(self, run_test_steps):
        with open(os.path.join(PIPELINES, "run-test-elastictest-template.yml")) as f:
            parameters = yaml.safe_load(f)["parameters"]
        default = next(parameter["default"] for parameter in parameters if parameter["name"] == "VM_TYPE")
        roles = {"eos": set(), "sonic": set()}
        for checkers, parameters in run_test_steps:
            vm_type = parameters.get("VM_TYPE", default)
            roles[{"ceos": "eos", "veos": "eos", "csonic": "sonic", "vsonic": "sonic"}[vm_type]].update(checkers)
        assert roles == {"eos": set(CEOS_NEIGHBOR_CHECKERS), "sonic": set(SONIC_NEIGHBOR_CHECKERS)}

    def test_vpp_test_sets(self):
        """The VPP checkers take their full lists from the test sets named by their topologies."""
        for test_set, checker in VPP_TOPOLOGY_CHECKERS.items():
            assert test_set in PR_CHECKER_TOPOLOGIES[checker]

    def test_excluded_paths_cover_pr_trigger(self):
        with open(os.path.join(os.path.dirname(PIPELINES), "azure-pipelines.yml")) as f:
            excluded = yaml.safe_load(f)["pr"]["paths"]["exclude"]
        for pattern in excluded:
            path = pattern.replace("**", "a").replace("*", "b")
            assert re.search(EXCLUDED_PATHS, path) or re.search(EXCLUDED_PATHS, path + "/c"), pattern
