import runpy
from pathlib import Path

import pytest


pytestmark = pytest.mark.topology("any")

LOGANALYZER = Path(__file__).resolve().parents[3] / "ansible/roles/test/files/tools/loganalyzer"
DUT = "2026 Dec 11 19:21:32.622000 dut"
VS = "Dec  9 08:10:42.000001 dut"
INVOCATION = "python3.11[123]: ansible-ansible.legacy.file Invoked with "


@pytest.fixture(scope="module")
def common_patterns():
    cls = runpy.run_path(str(LOGANALYZER / "loganalyzer.py"))["AnsibleLogAnalyzer"]
    analyzer = cls("unit_test_loganalyzer", False)
    match, _ = analyzer.create_msg_regex([LOGANALYZER / "loganalyzer_common_match.txt"])
    ignore, _ = analyzer.create_msg_regex([LOGANALYZER / "loganalyzer_common_ignore.txt"])
    return analyzer, match, ignore


@pytest.mark.parametrize(
    ("line", "reported"),
    [
        pytest.param(f"{DUT} INFO {INVOCATION}path=/tmp/tmp.ERRAbc1234", False, id="mktemp"),
        pytest.param(f"{VS} INFO {INVOCATION}src=/var/tmp/ansible/.source.ERRab123", False, id="copy-staging"),
        pytest.param(
            f"{DUT} ERR swss#orchagent: failed to process INFO {INVOCATION}path=/tmp/tmp.ERRAbc1234",
            True,
            id="err-with-quoted-invocation",
        ),
        pytest.param(f"{DUT} INFO {INVOCATION}contents=[SAI_UTILS.ERR]", True, id="non-path-err"),
        pytest.param(f"{DUT} INFO {INVOCATION}path=/var/crash/report", True, id="unrelated-crash-match"),
    ],
)
def test_common_analyzer_ignores_only_ansible_temp_path_invocations(common_patterns, line, reported):
    """Keep invocation noise separate from genuine errors and other common matches."""
    analyzer, match, ignore = common_patterns
    assert analyzer.line_matches(line, match, ignore) is reported
