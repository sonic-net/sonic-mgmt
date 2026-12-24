#!/usr/bin/env python3
"""Unit tests for impact_rules.py."""

import base64
import copy
import gzip
import json
import logging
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
from impact_rules import _parse_imports, select_impacted_scripts  # noqa: E402

PIPELINES = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MARK_FILE = "tests/common/plugins/conditional_mark/tests_mark_conditions.yaml"
EXTRA_MARK_FILE = "tests/common/plugins/conditional_mark/tests_mark_conditions_extra.yaml"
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
TECHSUPPORT = '''import importlib

RULES = "acl/templates/acltb_test_rules.j2"


def load_events(name):
    module = "tests.acl.events.%s" % name
    return importlib.import_module(module)
'''

# A repository with the parts of sonic-mgmt that the rules read.
FILES = {
    "tests/conftest.py": 'pytest_plugins = ("tests.decap",)\n',
    "tests/test_pretest.py": "",
    # Mentions of a path that load nothing.
    "tests/common/helpers.py": ('"""Helpers, such as for bgp/templates/bgp.j2."""\nfrom tests.acl import acl_utils\n\n'
                                "# Renders bgp/templates/bgp.j2.\nVRF_TEMPLATE = 'vrf_bgp/templates/bgp.j2'\n"),
    "tests/common/arp_utils.py": 'FERRET = "arp/files/ferret.py"\n',
    "tests/common/plugins/loader.py": 'import importlib\n\nPLUGIN = importlib.import_module("tests.arp.arp_plugin")\n',
    MARK_FILE: yaml.safe_dump(MARKS, sort_keys=False),
    EXTRA_MARK_FILE: yaml.safe_dump({"arp/arp_py2.py": {"skip": {"reason": "c"}}}),
    "tests/scripts/run.sh": "",
    "tests/templates/x.j2": "",
    "tests/acl/test_acl.py": "from tests.bgp.bgp_helpers import x\n",
    "tests/acl/acl_utils.py": "",
    "tests/acl/events/__init__.py": "",
    "tests/acl/events/acl_events.py": "",
    "tests/acl/templates/acltb_table.j2": "",
    "tests/acl/templates/acltb_test_rules.j2": "",
    "tests/arp/test_arp.py": "from tests.bgp.plugins import loader\n",
    "tests/arp/arp_plugin.py": "",
    "tests/arp/arp_py2.py": 'import tests.bgp.bgp_helpers\nprint "python 2"\n',
    "tests/arp/files/ferret.py": "",
    "tests/bgp/test_bgp_fact.py": "",
    "tests/bgp/test_bgp_unlisted.py": "",
    "tests/bgp/bgp_base.py": "",
    "tests/bgp/bgp_helpers.py": "from tests.bgp import bgp_base\n",
    "tests/bgp/plugins/bgp_plugin.py": "",
    # A name that the analysis cannot tell, taken as a module of the folder.
    "tests/bgp/plugins/loader.py": "import importlib\n\n\ndef load(name):\n    return importlib.import_module(name)\n",
    "tests/bgp/templates/bgp.j2": "",
    "tests/bgp/unit_tests/unit_test_bgp.py": "",
    "tests/decap/__init__.py": "",
    "tests/decap/test_decap.py": "",
    "tests/saitests/py3/sai_base_test.py": "",
    "tests/saitests/mock/ut/test_mock.py": "",
    "tests/show_techsupport/test_techsupport.py": TECHSUPPORT,
    "ansible/vtestbed.yaml": yaml.safe_dump([{"conf-name": "vms-kvm-" + topo, "topo": topo}
                                             for topo in ("t0", "wan-pub", "wan-ecmp")]),
    "ansible/vars/topo_t0.yml": LEAF,
    "ansible/vars/topo_t0-64-32.yml": LEAF,
    "ansible/vars/topo_t1-lag.yml": SPINE,
    "ansible/vars/topo_t1-8-lag.yml": SPINE,
    "ansible/vars/topo_unused.yml": LEAF,
    "ansible/vars/topo_wan-pub.yml": LEAF,
    "ansible/vars/topo_wan-base.yml": LEAF,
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
    "ansible/vars/topo_wan-ecmp.yml": "topo_wan-base.yml",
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
    return subprocess.run(["git", "-C", root, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
                          + list(args), check=True, capture_output=True).stdout.decode().strip()


# A template expression or macro, which ADO would substitute into the script text.
STEP_MACRO = r"\$\{\{|\$\(\w+(?:\.\w+)+\)"


def _impacted_area_step(display_name):
    with open(os.path.join(os.path.dirname(__file__), "get-impacted-area.yml")) as f:
        steps = yaml.safe_load(f)["steps"]
    step = next(step for step in steps if step.get("displayName") == display_name)
    assert not re.search(STEP_MACRO, step["script"])
    return step


def _step_env(step, parameters, variables):
    """The environment of a script step: the variables, as ADO exports them, and the env of the step."""
    env = dict(os.environ)
    env.update((name.upper().replace(".", "_"), value) for name, value in variables.items())
    for name, value in (step.get("env") or {}).items():
        value = re.sub(r"\$\{\{ parameters\.(\w+) \}\}", lambda match: parameters[match.group(1)], str(value))
        env[name] = re.sub(r"\$\((\w+(?:\.\w+)+)\)", lambda match: variables[match.group(1)], value)
        assert not re.search(STEP_MACRO, env[name]), name
    return env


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

    def select(self, full_lists=FULL, diff_base="HEAD~1", location="tests", include_jobs="all"):
        """Commit the changes and select the scripts they impact."""
        self.commit()
        return select_impacted_scripts(copy.deepcopy(full_lists), diff_base, os.path.join(self.root, location),
                                       include_jobs)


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
        # Imported by bgp_helpers.py.
        ("tests/bgp/bgp_base.py", ["acl/test_acl.py", "arp/test_arp.py", "bgp/test_bgp_fact.py"]),
        # A symlink of show_techsupport points to it.
        ("tests/acl/templates/acltb_table.j2", ["acl/test_acl.py", "show_techsupport/test_techsupport.py"]),
        # show_techsupport has its path.
        ("tests/acl/templates/acltb_test_rules.j2", ["acl/test_acl.py", "show_techsupport/test_techsupport.py"]),
        # show_techsupport imports tests.acl.events.<name>, which runs tests/acl/events/__init__.py.
        ("tests/acl/events/acl_events.py", ["acl/test_acl.py", "show_techsupport/test_techsupport.py"]),
        ("tests/acl/events/__init__.py", ["acl/test_acl.py", "show_techsupport/test_techsupport.py"]),
        # Imported by bgp/plugins/loader.py, which arp imports.
        ("tests/bgp/plugins/bgp_plugin.py", ["arp/test_arp.py", "bgp/test_bgp_fact.py"]),
        # A conditional mark file names it, without loading it.
        ("tests/arp/arp_py2.py", ["arp/test_arp.py"]),
        ("tests/bgp/test_bgp_unlisted.py", []),
        ("tests/bgp/unit_tests/unit_test_bgp.py", []),
        ("tests/saitests/mock/ut/test_mock.py", []),
    ])
    def test_selects_impacted_scripts(self, repo, path, expected):
        repo.append(path)
        assert repo.select() == _only(*expected)

    @pytest.mark.parametrize("call", [
        'importlib.import_module(".acl_events", package="tests.acl.events")',
        # A package that the analysis cannot tell.
        'importlib.import_module(".acl_events", PACKAGES[0])',
    ])
    def test_relative_import_of_another_package(self, repo, call):
        repo.write("tests/decap/test_decap.py", "import importlib\n\nEVENTS = {}\n".format(call))
        repo.commit()
        repo.append("tests/acl/events/acl_events.py")
        assert repo.select() == _only("acl/test_acl.py", "decap/test_decap.py", "show_techsupport/test_techsupport.py")

    @pytest.mark.parametrize("source, path", [
        ("from tests.acl.events import *\n", "tests/acl/events/acl_events.py"),
        # A star import of a package imports the submodules that its __all__ names, such as a subpackage.
        ("from tests.acl import *\n", "tests/acl/events/__init__.py"),
        ('__import__("tests.acl.events", fromlist=["acl_events"])\n', "tests/acl/events/acl_events.py"),
        ('__import__("tests.acl.events", globals(), locals(), ["*"])\n', "tests/acl/events/acl_events.py"),
    ])
    def test_import_of_package_submodules(self, repo, source, path):
        repo.write("tests/decap/test_decap.py", source)
        repo.commit()
        repo.append(path)
        assert repo.select() == _only("acl/test_acl.py", "decap/test_decap.py", "show_techsupport/test_techsupport.py")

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
        # Imported by tests/common by an import_module call.
        "tests/arp/arp_plugin.py",
        # tests/common has its path.
        "tests/arp/files/ferret.py",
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
        repo.remove("tests/show_techsupport")
        full_lists = {checker: [script for script in scripts if not script.startswith("show_techsupport/")]
                      for checker, scripts in FULL.items()}
        assert repo.select(full_lists) == {}


@pytest.mark.parametrize("source, patterns", [
    ('import pytest\npytest.importorskip(modname="scapy.all")\n', [(0, "scapy.all")]),
    ('from importlib import import_module\nimport_module(".x", package=__package__)\n', [(1, "x")]),
    # import_module resolves a relative name against the package it gets.
    ('importlib.import_module(".arp_plugin", package="tests.arp")\n', [(0, "tests.arp.arp_plugin")]),
    ('PACKAGE = "tests.acl.events"\nimportlib.import_module("..acl_utils", PACKAGE)\n', [(0, "tests.acl.acl_utils")]),
    ('def load(package):\n    return importlib.import_module(".x", package)\n', [(0, "*.x")]),
    ('def load(name):\n    return importlib.import_module(name, "tests.arp")\n', [(0, None)]),
    # __import__ resolves the name against the package of the globals it gets.
    ('__import__("x", globals(), locals(), [], 1)\n', [(0, None)]),
    ('__import__("tests.a", globals(), locals(), [], 0)\n', [(0, "tests.a")]),
    # The fromlist of __import__ imports the submodules it names, any of them if it cannot be traced.
    ('__import__("tests.acl", fromlist=["acl_utils", "events"])\n',
     [(0, "tests.acl"), (0, "tests.acl.acl_utils"), (0, "tests.acl.events")]),
    ('def load(names):\n    return __import__("tests.acl", fromlist=names)\n', [(0, "tests.acl"), (0, "tests.acl.*")]),
    ('__import__("tests.a", fromlist=None)\n', [(0, "tests.a")]),
    # A name that cannot be traced at all already matches the submodules under the caller's folder.
    ('def load(name):\n    return __import__(name, fromlist=["x"])\n', [(0, "*")]),
    ('def load(kind):\n    return __import__(f"saitests.probe.{kind}_probing_executor")\n',
     [(0, "saitests.probe.*_probing_executor")]),
    ('PREFIX = "tests.acl."\n\n\ndef load(name, v6):\n'
     '    module = PREFIX + ("%s_v6" % name if v6 else "{}_v4".format(name))\n'
     '    return importlib.import_module(module)\n', [(0, "tests.acl.*_v4"), (0, "tests.acl.*_v6")]),
    # The names of a class body are not visible in its methods.
    ('MODULE = "tests.a"\n\n\nclass Loader:\n    MODULE = "tests.b"\n\n'
     '    def load(self):\n        return importlib.import_module(MODULE)\n', [(0, "tests.a")]),
    ('def load(name):\n    return importlib.import_module(name)\n', [(0, "*")]),
    ('module = "tests.a"\nfor module in modules:\n    importlib.import_module(module)\n', [(0, "*")]),
    ('MODULE = "tests.a"\n\n\ndef select(name):\n    global MODULE\n    MODULE = name\n\n\n'
     'def load():\n    return importlib.import_module(MODULE)\n', [(0, "*")]),
    # *names may give a package that makes the name relative.
    ("importlib.import_module(*names)\n", [(0, None)]),
    # Too many names to list, so it may be any module.
    ('name = "a" if x else "b"\nimportlib.import_module(name + name + name + name + name)\n', [(0, None)]),
    ('import importlib\nprint "python 2"\nimportlib.import_module("tests.a")\n', [(0, "*")]),
])
def test_dynamic_import_patterns(source, patterns):
    assert _parse_imports(source.encode())[1] == patterns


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

    @pytest.mark.parametrize("path", [
        "ansible/vars/topo_wan-pub.yml",
        # topo_wan-ecmp.yml links to it.
        "ansible/vars/topo_wan-base.yml",
    ])
    def test_testbed_topology_selects_every_script(self, repo, path):
        """tests/common/testbed.py parses the topology of every testbed in the testbed file."""
        repo.append(path)
        assert repo.select() == FULL

    @pytest.mark.parametrize("in_testbed_file", [True, False])
    def test_topology_deployed_only_by_optional_jobs(self, repo, in_testbed_file):
        """dualtor_vpp_job, the only job of dualtor-vpp_checker, runs with continueOnError: true."""
        full = dict(FULL)
        full["dualtor-vpp_checker"] = ["arp/test_arp.py"]
        repo.write("ansible/vars/topo_dualtor-vpp.yml", LEAF)
        if in_testbed_file:
            repo.write("ansible/vtestbed.yaml", yaml.safe_dump([{"conf-name": "vms-kvm-dualtor-vpp",
                                                                 "topo": "dualtor-vpp"}]))
        repo.commit()
        repo.append("ansible/vars/topo_dualtor-vpp.yml")
        expected = full if in_testbed_file else {"dualtor-vpp_checker": ["arp/test_arp.py"]}
        assert repo.select(full_lists=full) == expected

    @pytest.mark.parametrize("include_jobs, deploying_job_enabled", [
        ("all", True),
        ("t0_job", True),
        # topo_t0-vpp.yml links to it.
        ("T1_JOB, T0_VPP_JOB", True),
        # cSONiC deploys it with continueOnError: true.
        ("t0_csonic_job,t1_job", False),
        ("t1_job", False),
    ])
    def test_testbed_topology_deployed_by_no_enabled_required_job(self, repo, include_jobs, deploying_job_enabled):
        repo.append("ansible/vars/topo_t0.yml")
        expected = _full(*T0) if deploying_job_enabled else FULL
        assert repo.select(include_jobs=include_jobs) == expected

    @pytest.mark.parametrize("empty", [False, True])
    def test_testbed_topology_of_checkers_without_scripts(self, repo, empty):
        """A job does not run, and deploys nothing, when its checker has no scripts."""
        others = {checker: scripts for checker, scripts in FULL.items() if checker not in T0}
        full = {**others, **{checker: [] for checker in T0}} if empty else others
        repo.append("ansible/vars/topo_t0.yml")
        assert repo.select(full_lists=full) == others

    @pytest.mark.parametrize("content", [None, "{}\n"])
    def test_unreadable_testbed_file_selects_every_script(self, repo, content, caplog):
        if content is None:
            repo.remove("ansible/vtestbed.yaml")
        else:
            repo.write("ansible/vtestbed.yaml", content)
        repo.commit()
        repo.append("ansible/vars/topo_unused.yml")
        with caplog.at_level(logging.INFO):
            assert repo.select() == FULL
        # Not by a failure to classify the change.
        assert "topo_unused.yml: cannot read the topologies of ansible/vtestbed.yaml" in caplog.text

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
        ".azure-pipelines/elastictest-template-source.yml",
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
        [sys.executable, script, "--location", os.path.join(repo.root, "tests"), "--include-jobs", "all",
         "--diff-base", "HEAD~1", "--dedup-control-plane"],
        check=True, capture_output=True, text=True)

    selected = json.loads(result.stdout)
    assert selected["t0_checker"] == ["bgp/test_bgp_fact.py"]
    assert all(scripts == ["bgp/test_bgp_fact.py"] for scripts in selected.values())
    assert "M tests/bgp/test_bgp_fact.py: the script" in result.stderr


# ── The diff base of get-impacted-area.yml ────────────────

class TestDiffBase:

    @pytest.fixture
    def step(self):
        return _impacted_area_step("Get diff base")

    @pytest.fixture
    def commits(self, tmp_path):
        """A PR merge commit, checked out, whose first parent is the target branch tip, master."""
        root = str(tmp_path)
        _git(root, "init", "-q")
        _git(root, "commit", "-q", "--allow-empty", "-m", "base")
        base = _git(root, "rev-parse", "HEAD")
        tree = _git(root, "rev-parse", "HEAD^{tree}")
        tip = _git(root, "commit-tree", "-p", base, "-m", "tip", tree)
        pr = _git(root, "commit-tree", "-p", base, "-m", "pr", tree)
        merge = _git(root, "commit-tree", "-p", tip, "-p", pr, "-m", "merge", tree)
        _git(root, "checkout", "-q", "--detach", merge)
        # A checkout whose origin/master is behind the target branch tip.
        _git(root, "update-ref", "refs/remotes/origin/master", base)
        return root, {"base": base, "tip": tip, "merge": merge}

    @pytest.mark.parametrize("source_branch, source_version, expected", [
        ("refs/pull/1/merge", "merge", "tip"),
        ("refs/heads/gh-readonly-queue/master/pr-1", "merge", "base"),
        # sonic-buildimage runs the PR tests on a sonic-mgmt checkout, whatever its diff is.
        ("refs/pull/1/merge", "0" * 40, ""),
    ])
    def test_diff_base(self, step, commits, source_branch, source_version, expected):
        root, commit = commits
        variables = {
            "VerifyParams.TEST_SCRIPTS": "",
            "VerifyParams.PR_CHECKERS": "",
            "Build.Repository.Name": "sonic-net/sonic-buildimage",
            "Build.SourceBranch": source_branch,
            "Build.SourceVersion": commit.get(source_version, source_version),
        }
        env = _step_env(step, {"BUILD_BRANCH": "master"}, variables)

        result = subprocess.run(["bash", "-c", step["script"]], cwd=root, check=True, capture_output=True, text=True,
                                env=env)

        assert re.findall(r"##vso\[task\.setvariable variable=DIFF_BASE\](.*)", result.stdout) == \
            [commit.get(expected, expected)]


# ── The selection of get-impacted-area.yml ────────────────

@pytest.mark.skipif(shutil.which("jq") is None, reason="the step checks the selection with jq")
@pytest.mark.parametrize("build_reason", ["Manual", "PullRequest"])
def test_impacted_area_step_passes_include_jobs(repo, build_reason):
    """Only the PR builds deduplicate, but INCLUDE_JOBS also reaches the rules in the others."""
    step = _impacted_area_step("Get impacted area")
    variables = {"VerifyParams.TEST_SCRIPTS": "", "VerifyParams.PR_CHECKERS": "", "Build.Reason": build_reason}
    env = _step_env(step, {"INCLUDE_JOBS": "t0_csonic_job,t1_job"}, variables)
    # Run get_test_scripts.py of this folder, without installing its packages.
    stubs = 'sudo() { :; }\npython3() { shift; "%s" "%s" "$@"; }\n' % (
        sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "get_test_scripts.py"))
    repo.write("tests/bgp/test_bgp_fact.py", "import pytest\npytestmark = [pytest.mark.topology('t0', 't1')]\n")
    repo.commit()
    repo.append("ansible/vars/topo_t0.yml")
    repo.commit()
    env["DIFF_BASE"] = _git(repo.root, "rev-parse", "HEAD~1")

    result = subprocess.run(["bash", "-c", stubs + step["script"]], cwd=repo.root, check=True, capture_output=True,
                            text=True, env=env)

    assert "--include-jobs t0_csonic_job,t1_job" in result.stderr
    encoded = re.findall(r"##vso\[task\.setvariable variable=TEST_SCRIPTS;isOutput=true\](.*)", result.stdout)
    selected = json.loads(gzip.decompress(base64.b64decode(encoded[0])))
    # The cSONiC job, the only enabled job deploying t0, does not fail the build.
    assert "t1_checker" in selected


@pytest.mark.parametrize("include_jobs, accepted", [
    ("all", True),
    ("ALL", True),
    ("T0_CSONIC_JOB, T1_Job", True),
    ("t0_job,t1_job,t2_job,t0_2vlans_job,t0_sonic_job,dualtor_job,dpu_job,t1_multi_asic_job,"
     "t0_vpp_job,t1_lag_vpp_job,dualtor_aa_vpp_job,dualtor_vpp_job", True),
    ("t0_job;t1_job", False),
    ("t0_job,unknown_job", False),
    ("", False),
])
def test_setup_step_checks_include_jobs(tmp_path, include_jobs, accepted):
    """INCLUDE_JOBS ignores case, as the job conditions do, but only names the PR test jobs."""
    step = _impacted_area_step("Setup environment")
    env = _step_env(step, {"BUILD_BRANCH": "master", "INCLUDE_JOBS": include_jobs}, {})

    result = subprocess.run(["bash", "-c", "sudo() { :; }\n" + step["script"]], cwd=str(tmp_path),
                            capture_output=True, text=True, env=env)

    assert (result.returncode == 0) == accepted, result.stderr


# ── The rules match the pipelines ─────────────────────────

class TestPipelines:

    def test_test_plan_source_follows_job_template(self):
        """Bind every test-plan helper to the template source, independently of the checkout toggle."""
        with open(os.path.join(PIPELINES, "pr_test_template.yml")) as f:
            pr_template = yaml.safe_load(f)
        default = next(p["default"] for p in pr_template["parameters"] if p["name"] == "TEST_PLAN_TEMPLATE_SOURCE")
        assert default == "sonic-mgmt"
        self_binding = "${{ eq(parameters.TEST_PLAN_TEMPLATE_SOURCE, 'self') }}"
        for job in pr_template["jobs"]:
            for step in job["steps"]:
                if step.get("template") != "run-test-elastictest-template.yml":
                    continue
                assert step["parameters"]["TEST_PLAN_FROM_SELF"] == self_binding
                assert {
                    "template": "elastictest-template-source.yml",
                    "parameters": {"SOURCE": "${{ parameters.TEST_PLAN_TEMPLATE_SOURCE }}"},
                } in job["variables"]

    def test_test_plan_version_is_bound_to_resolved_resource(self):
        """Use the resource's resolved version, not its ref or the branch under test."""
        with open(os.path.join(PIPELINES, "elastictest-template-source.yml")) as f:
            source = yaml.safe_load(f)
        [binding] = source["variables"]
        [variables] = binding.values()
        version = next(v for v in variables if v["name"] == "ELASTICTEST_TEMPLATE_VERSION")
        assert version["value"] == "$[ resources.repositories['sonic-mgmt'].version ]"
        assert version["readonly"] is True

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
