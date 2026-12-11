"""Offline regression checks for VOQ member-flap selection and peer cleanup."""

import ast
import logging
from pathlib import Path
import re
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest


ROOT = Path(__file__).parents[2]
SCRIPT = ROOT / "pc/test_po_voq.py"
HELPERS = ROOT / "generic_config_updater/add_cluster/portchannel_helpers.py"


def _assert(condition, message):
    if not condition:
        pytest.fail(message)


def _load_functions(path, names, namespace):
    tree = ast.parse(path.read_text())
    functions = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    assert {node.name for node in functions} == names
    for node in functions:
        node.decorator_list = []
    exec(compile(ast.fix_missing_locations(ast.Module(body=functions, type_ignores=[])), str(path), "exec"), namespace)


@pytest.fixture
def harness():
    namespace = {
        "pytest": pytest,
        "pytest_assert": _assert,
        "logger": logging.getLogger(__name__),
        "random": SimpleNamespace(choice=lambda values: values[0]),
        "re": re,
        "EosHost": SimpleNamespace,
    }
    _load_functions(HELPERS, {
        "get_peer_portchannel_min_links", "set_peer_portchannel_min_links", "restore_peer_portchannel_min_links",
    }, namespace)
    _load_functions(SCRIPT, {"_get_random_asic_with_pc", "_select_portchannel", "single_member_peer"}, namespace)
    return namespace


def _dut(member_counts):
    asics = [SimpleNamespace(asic_index=index) for index in range(len(member_counts))]
    facts = [
        {"PORTCHANNEL": {"PortChannel1": {"members": ["Ethernet{}".format(port) for port in range(count)]}}}
        for count in member_counts
    ]
    return SimpleNamespace(
        asics=asics,
        config_facts=lambda source, asic_index: {"ansible_facts": facts[asic_index]},
    )


@pytest.mark.parametrize("min_members,expected_asic", [(1, 0), (2, 1)])
def test_member_flap_selection_does_not_restrict_other_cases(harness, min_members, expected_asic):
    dut = _dut([1, 2])
    asic, _, _, members = harness["_select_portchannel"](dut, min_members)
    assert asic.asic_index == expected_asic
    assert len(members) == min_members


def test_single_member_only_bed_skips_only_member_flap_selection(harness):
    dut = _dut([1])
    assert harness["_select_portchannel"](dut, 1)[3] == ["Ethernet0"]
    with pytest.raises(pytest.skip.Exception, match="at least 2 members"):
        harness["_select_portchannel"](dut, 2)


@pytest.fixture
def peer_fixture(harness):
    state = {"minimum": 2, "failure": None}

    def configure(lines, parents):
        minimum = int(lines[0].split()[-1])
        if not (minimum == 1 and state["failure"] == "readback"):
            state["minimum"] = minimum
        if minimum == 1 and state["failure"] == "command":
            raise RuntimeError("configuration command failed")
        return {}

    def read_config(commands):
        setting = "" if state["minimum"] is None else "\n port-channel min-links {}".format(state["minimum"])
        return {"stdout": ["interface Port-Channel1{}".format(setting)]}

    peer = SimpleNamespace(
        hostname="peer", get_portchannel_by_member=Mock(return_value="Port-Channel1"),
        eos_command=Mock(side_effect=read_config), eos_config=Mock(side_effect=configure),
    )
    dut = SimpleNamespace(get_extended_minigraph_facts=lambda tbinfo: {
        "minigraph_neighbors": {
            "Ethernet0": {"name": "peer", "port": "Ethernet1"},
            "Ethernet4": {"name": "peer", "port": "Ethernet2"},
        },
    })
    fixture = harness["single_member_peer"](
        (None, None, ["Ethernet0", "Ethernet4"]), {"dut": dut}, "dut", {"peer": {"host": peer}}, {},
    )
    return state, peer, fixture


@pytest.mark.parametrize("failure", [None, "command", "readback", "body"])
def test_peer_policy_is_restored_even_when_setup_or_test_fails(peer_fixture, failure):
    state, peer, fixture = peer_fixture
    state["failure"] = failure
    if failure in ("command", "readback"):
        with pytest.raises((RuntimeError, pytest.fail.Exception)):
            next(fixture)
    else:
        next(fixture)
        assert state["minimum"] == 1
        if failure == "body":
            with pytest.raises(RuntimeError, match="test failed"):
                fixture.throw(RuntimeError("test failed"))
        else:
            with pytest.raises(StopIteration):
                next(fixture)
    assert state["minimum"] == 2
    assert [call.kwargs["lines"] for call in peer.eos_config.call_args_list] == [
        ["port-channel min-links 1"], ["port-channel min-links 2"],
    ]


@pytest.mark.parametrize("original", [None, 1])
def test_peer_default_or_single_member_policy_is_left_unchanged(peer_fixture, original):
    state, peer, fixture = peer_fixture
    state["minimum"] = original
    next(fixture)
    with pytest.raises(StopIteration):
        next(fixture)
    assert state["minimum"] == original
    peer.eos_config.assert_not_called()


def test_failed_peer_restoration_is_reported(peer_fixture):
    _, peer, fixture = peer_fixture
    next(fixture)
    peer.eos_config.side_effect = lambda **kwargs: {}
    with pytest.raises(pytest.fail.Exception, match="read-back does not match 2"):
        next(fixture)


@pytest.mark.parametrize("member_count", [1, 2])
def test_module_fixture_switches_selection_without_overlapping_temporary_lags(tmp_path, member_count):
    test_file = tmp_path / "test_fixture_lifecycle.py"
    test_file.write_text("""
import ast
import logging
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

logger = logging.getLogger(__name__)
random = SimpleNamespace(choice=lambda values: values[0])
voq_lag = SimpleNamespace(TMP_PC="PortChannel999")
verify_no_routes_from_nexthop = Mock()
active = []
events = []


def configure_portchannel(name, action):
    events.append(action)
    if action == "add":
        assert not active, "A previous temporary LAG was not cleaned up"
        active.append(name)
    else:
        assert active.pop() == name


@pytest.fixture(scope="module")
def duthosts():
    asic = Mock(asic_index=0)
    asic.config_portchannel.side_effect = configure_portchannel
    facts = {
        "PORTCHANNEL": {"PortChannel1": {"members": ["Ethernet" + str(i) for i in range(MEMBER_COUNT)]}},
        "PORTCHANNEL_INTERFACE": {"PortChannel1": {"10.0.0.0/31": {}}},
        "BGP_NEIGHBOR": {"10.0.0.1": {"local_addr": "10.0.0.0"}},
    }
    return {"dut": SimpleNamespace(
        asics=[asic], config_facts=lambda **kwargs: {"ansible_facts": facts},
    )}


@pytest.fixture(scope="module")
def enum_rand_one_per_hwsku_frontend_hostname():
    return "dut"


@pytest.fixture(scope="module", autouse=True)
def verify_cleanup():
    yield
    assert not active
    assert events == ["add", "del"] * (2 if MEMBER_COUNT == 2 else 1)


tree = ast.parse(Path(SCRIPT).read_text())
names = {"_get_random_asic_with_pc", "_select_portchannel", "setup_teardown"}
functions = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
member_down = next(node for node in tree.body
                   if isinstance(node, ast.FunctionDef) and node.name == "test_voq_po_member_down_update")
member_down.args = ast.parse("def f(setup_teardown, flap_method): pass").body[0].args
member_down.body = ast.parse("assert len(setup_teardown[2]) >= 2").body
functions.append(member_down)
exec(compile(ast.fix_missing_locations(ast.Module(body=functions, type_ignores=[])), SCRIPT, "exec"))


def test_other_cases_accept_single_members(setup_teardown):
    assert len(setup_teardown[2]) == MEMBER_COUNT
""".replace("MEMBER_COUNT", str(member_count)).replace("SCRIPT", repr(str(SCRIPT))))
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "--confcutdir", str(tmp_path), "-o", "addopts=", "-q", str(test_file)],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert ("3 passed" if member_count == 2 else "1 passed, 2 skipped") in result.stdout
