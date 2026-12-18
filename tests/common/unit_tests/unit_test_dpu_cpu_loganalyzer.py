"""Exercise DPU CPU log ignores without testbed dependencies."""

import ast
import logging
import re
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock

import pytest


ROOT = Path(__file__).resolve().parents[3]
PLUGIN = ROOT / "tests" / "common" / "plugins" / "loganalyzer" / "__init__.py"
PARSER = ROOT / "ansible" / "roles" / "test" / "files" / "tools" / "loganalyzer" / "loganalyzer.py"


@pytest.fixture
def analyzer_fixture(monkeypatch):
    tree = ast.parse(PLUGIN.read_text())
    functions = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                 and node.name in {"_add_dpu_cpu_ignore", "loganalyzer"}]
    for function in functions:
        function.decorator_list = []

    tests_module = ModuleType("tests")
    tests_module.__path__ = []
    conftest_module = ModuleType("tests.conftest")
    conftest_module.get_specified_dpus = Mock(return_value=["dpu"])
    monkeypatch.setitem(sys.modules, "tests", tests_module)
    monkeypatch.setitem(sys.modules, "tests.conftest", conftest_module)

    def make_analyzer(**kwargs):
        return SimpleNamespace(ignore_regex=[], load_common_config=Mock())

    namespace = {
        "logging": logging,
        "re": re,
        "LogAnalyzer": make_analyzer,
        "parallel_run": Mock(return_value={}),
        "analyzer_add_marker": Mock(),
    }
    exec(compile(ast.Module(body=functions, type_ignores=[]), str(PLUGIN), "exec"), namespace)

    npu = Mock(hostname="str3-msn4280-02")
    npu.get_facts.return_value = {"modular_chassis": False}
    dpu_hosts = [SimpleNamespace(hostname="str3.msn4280-02-dpu-0"),
                 SimpleNamespace(hostname="str3-msn4280-02-dpu-3")]
    request = Mock()
    request.config.getoption.return_value = False
    request.keywords = {}
    request.node.name = "case"
    request.getfixturevalue.return_value = dpu_hosts
    generator = namespace["loganalyzer"]([npu], request, None)
    analyzers = next(generator)
    yield analyzers, npu, dpu_hosts
    generator.close()


@pytest.fixture
def matches_line():
    tree = ast.parse(PARSER.read_text())
    parser = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "AnsibleLogAnalyzer")
    method = next(node for node in parser.body if isinstance(node, ast.FunctionDef) and node.name == "line_matches")
    namespace = {}
    exec(compile(ast.Module(body=[method], type_ignores=[]), str(PARSER), "exec"), namespace)

    def check(analyzer, line):
        ignore = re.compile("|".join(analyzer.ignore_regex)) if analyzer.ignore_regex else None
        return namespace["line_matches"](Mock(), line, re.compile(r"\bERR\b"), ignore)

    return check


def cpu_line(hostname, subject=None, message=None):
    subject = hostname if subject is None else subject
    message = message or "cpu user usage of 90.1% matches resource limit [cpu user usage > 90.0%]"
    return "2026 Dec 5 03:12:43.225083 {} ERR monit[1410]: '{}' {}".format(hostname, subject, message)


def test_cpu_ignore_is_installed_only_for_each_dpu(analyzer_fixture, matches_line):
    """Only a DPU analyzer ignores the matching CPU log from its own hostname."""
    analyzers, npu, dpuhosts = analyzer_fixture
    assert not analyzers[npu.hostname].ignore_regex
    for dpuhost in dpuhosts:
        assert len(analyzers[dpuhost.hostname].ignore_regex) == 1
        assert not matches_line(analyzers[dpuhost.hostname], cpu_line(dpuhost.hostname))
        assert matches_line(analyzers[npu.hostname], cpu_line(dpuhost.hostname))
    assert matches_line(analyzers[dpuhosts[0].hostname], cpu_line(dpuhosts[1].hostname))


@pytest.mark.parametrize("line", [
    cpu_line("str3-msn4280-02"),
    cpu_line("str3Xmsn4280-02-dpu-0"),
    cpu_line("str3.msn4280-02-dpu-0", subject="another-service"),
    cpu_line("str3.msn4280-02-dpu-0", message="memory usage of 90.1% matches resource limit [memory usage > 90.0%]"),
    cpu_line("str3.msn4280-02-dpu-0",
             message="cpu system usage of 90.1% matches resource limit [cpu system usage > 90.0%]"),
    cpu_line("str3.msn4280-02-dpu-0", message="cpu user usage of 90.1% has recovered"),
    "2026 Dec 5 03:12:43.225083 str3.msn4280-02-dpu-0 ERR kernel: cpu user usage is high",
])
def test_unrelated_errors_remain_visible(analyzer_fixture, matches_line, line):
    """Keep NPU, lookalike hostname, other resource and service errors visible."""
    analyzers, _, dpuhosts = analyzer_fixture
    assert matches_line(analyzers[dpuhosts[0].hostname], line)


@pytest.mark.parametrize("usage,limit", [("90.0", "90.0"), ("100", "90"), ("99.75", "95.5")])
def test_dpu_cpu_values_are_matched(analyzer_fixture, matches_line, usage, limit):
    """Recognize Monit user-CPU utilization messages with integer or decimal values."""
    analyzers, _, dpuhosts = analyzer_fixture
    hostname = dpuhosts[0].hostname
    message = "cpu user usage of {}% matches resource limit [cpu user usage > {}%]".format(usage, limit)
    assert not matches_line(analyzers[hostname], cpu_line(hostname, message=message))
