"""Offline tests for the CMIS transceiver check in test_config_interface_speed_40G_100G.

The production helpers and the test method are extracted from
test_iface_namingmode.py with ast, so no SONiC dependencies are needed.

The application_advertisement fixtures follow the STATE_DB format used by
sonic-utilities (tests/mock_tables/state_db.json, tests/sfputil_test.py): the
str() of a dict keyed by application id, each value holding
host_electrical_interface_id, module_media_interface_id, media_lane_count,
host_lane_count (int), host_lane_assignment_options and
media_lane_assignment_options. Some entries carry only
host_electrical_interface_id.
"""

import ast
import re
from pathlib import Path
from unittest.mock import Mock

import pytest


TEST_MODULE_PATH = Path(__file__).resolve().parents[1] / "test_iface_namingmode.py"

HELPER_FUNCTIONS = {
    "parse_port_lane_count",
    "get_port_lane_count",
    "parse_cmis_advertised_speeds",
    "get_cmis_advertised_speeds",
}
TEST_METHOD = "test_config_interface_speed_40G_100G"


class RecordingLogger:
    """
    Stands in for the module logger in the AST namespace. The repo's pytest
    log_format uses a custom funcNamewithModule field that only the repo's
    conftest-installed record factory provides, so real logging calls would
    raise KeyError under --noconftest.
    """

    def __init__(self):
        self.records = []

    def _log(self, level, msg, *args):
        self.records.append((level, msg % args if args else msg))

    def debug(self, msg, *args, **kwargs):
        self._log("DEBUG", msg, *args)

    def info(self, msg, *args, **kwargs):
        self._log("INFO", msg, *args)

    def warning(self, msg, *args, **kwargs):
        self._log("WARNING", msg, *args)

    def error(self, msg, *args, **kwargs):
        self._log("ERROR", msg, *args)

    def warnings(self):
        return [msg for level, msg in self.records if level == "WARNING"]


class PastSkipCheck(Exception):
    """Raised by the fake DUT right after the CMIS skip check has passed."""


def _load_production_code():
    tree = ast.parse(TEST_MODULE_PATH.read_text())
    nodes = []
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "CMIS_HOST_INTERFACE_SPEED_TOKENS" for t in node.targets):
            nodes.append(node)
        elif isinstance(node, ast.FunctionDef) and node.name in HELPER_FUNCTIONS:
            nodes.append(node)
        elif isinstance(node, ast.ClassDef) and node.name == "TestConfigInterface":
            nodes.extend(
                item for item in node.body
                if isinstance(item, ast.FunctionDef) and item.name == TEST_METHOD)
    namespace = {
        "ast": ast,
        "logger": RecordingLogger(),
        "pytest": pytest,
        "re": re,
        "fanout_switch_port_lookup": lambda fanouthosts, hostname, interface: (fanouthosts["fanout"], "Ethernet1"),
    }
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(TEST_MODULE_PATH), "exec"), namespace)
    missing = (HELPER_FUNCTIONS | {TEST_METHOD, "CMIS_HOST_INTERFACE_SPEED_TOKENS"}) - set(namespace)
    assert not missing, "production code not found: {}".format(sorted(missing))
    return namespace


@pytest.fixture
def prod():
    return _load_production_code()


def app(host_if, lanes="__absent__"):
    entry = {
        "host_electrical_interface_id": host_if,
        "module_media_interface_id": "Active Cable assembly",
        "media_lane_count": 4,
        "host_lane_assignment_options": 1,
        "media_lane_assignment_options": 1,
    }
    if lanes != "__absent__":
        entry["host_lane_count"] = lanes
    return entry


CAUI4 = "CAUI-4 C2M (Annex 83E)"
GAUI2 = "100GAUI-2 C2M (Annex 135G)"
GAUI1 = "100GAUI-1 C2M (Annex 120G)"
XLAUI = "XLAUI C2M (Annex 83A)"


# ---------------------------------------------------------------- lane parsing

@pytest.mark.parametrize("lanes, expected", [
    ("0,1,2,3", 4),
    ("0", 1),
    ("8,9", 2),
    ("0,1,2,3,4,5,6,7", 8),
    (" 0, 1 ,2,3 ", 4),
    ("", None),
    (None, None),
    (4, None),
    ("N/A", None),
    ("0,,1", None),
    ("0,1,", None),
    ("0,a,2", None),
    ("0,0,1,1", None),
])
def test_parse_port_lane_count(prod, lanes, expected):
    assert prod["parse_port_lane_count"](lanes) == expected


# --------------------------------------------------- per-application matching

def S(*speeds):
    return set(speeds)


@pytest.mark.parametrize("advertisement, port_lanes, confirmed, undecided", [
    # 4-lane port, 100G 4-lane application: supported
    ({1: app(CAUI4, 4)}, 4, S("100000"), S()),
    # 4-lane port, only 100G 2-lane / 1-lane applications: unsupported
    ({1: app(GAUI2, 2)}, 4, S(), S()),
    ({1: app(GAUI1, 1)}, 4, S(), S()),
    ({1: app(GAUI2, 2), 2: app(GAUI1, 1)}, 4, S(), S()),
    # several advertisements, one matching both speed and lane count
    ({1: app(GAUI2, 2), 2: app(GAUI1, 1), 3: app(CAUI4, 4)}, 4, S("100000"), S()),
    # matching lane count, wrong speed
    ({1: app("200GAUI-4 C2M (Annex 120E)", 4)}, 4, S(), S()),
    # speed from one application is never combined with lanes of another
    ({1: app(GAUI2, 2), 2: app("200GAUI-4 C2M (Annex 120E)", 4)}, 4, S(), S()),
    # 40G
    ({1: app(XLAUI, 4)}, 4, S("40000"), S()),
    ({1: app("XLPPI", 4)}, 4, S("40000"), S()),
    ({1: app("40GBASE-CR4 (Clause 85)", 4)}, 4, S("40000"), S()),
    ({1: app(XLAUI, 2)}, 4, S(), S()),
    ({1: app(XLAUI, 4)}, 2, S(), S()),
    # 40G and 100G both usable on a 4-lane port
    ({1: app(XLAUI, 4), 2: app(CAUI4, 4), 3: app(GAUI2, 2)}, 4, S("40000", "100000"), S()),
    # 2-lane port: 100GAUI-2 matches, CAUI-4 does not
    ({1: app(GAUI2, 2), 2: app(CAUI4, 4)}, 2, S("100000"), S()),
    # lane count stored as a numeric string
    ({1: app(CAUI4, "4")}, 4, S("100000"), S()),
    ({1: app(GAUI2, "2")}, 4, S(), S()),
    # usable advertisement without any 40G/100G family
    ({1: app("400GAUI-8 C2M (Annex 120E)", 8)}, 8, S(), S()),
])
def test_parse_cmis_advertised_speeds_matches_speed_and_lanes(prod, advertisement, port_lanes, confirmed, undecided):
    assert prod["parse_cmis_advertised_speeds"](advertisement, port_lanes) == (confirmed, undecided)


@pytest.mark.parametrize("advertisement, confirmed", [
    # Without a known port lane count only the speed family is checked,
    # exactly as before.
    ({1: app(GAUI2, 2)}, S("100000")),
    ({1: app(CAUI4, 4)}, S("100000")),
    ({1: app(CAUI4)}, S("100000")),
    ({1: app(XLAUI, 4)}, S("40000")),
    ({1: app("400GAUI-8 C2M (Annex 120E)", 8)}, S()),
])
def test_parse_cmis_advertised_speeds_unknown_port_lanes_keeps_speed_only_behavior(prod, advertisement, confirmed):
    assert prod["parse_cmis_advertised_speeds"](advertisement) == (confirmed, S())
    assert prod["parse_cmis_advertised_speeds"](advertisement, None) == (confirmed, S())


@pytest.mark.parametrize("lane_value", [
    "__absent__", None, "", "N/A", "abc", "0", 0, -4, "-4", 4.5, True, [4],
])
def test_parse_cmis_advertised_speeds_undecidable_app_lane_count_is_not_confirmed(prod, lane_value):
    """With a known port lane count, missing/zero/malformed lanes never confirm a speed."""
    advertisement = {1: app(CAUI4, lane_value)}
    assert prod["parse_cmis_advertised_speeds"](advertisement, 4) == (S(), S("100000"))


@pytest.mark.parametrize("advertisement, confirmed, undecided", [
    # unknown 40G app is undecided for 40G only; the 100G mismatch stays definite
    ({1: app(XLAUI), 2: app(GAUI2, 2)}, S(), S("40000")),
    # unknown app for one speed does not touch a confirmed match for the other
    ({1: app(XLAUI), 2: app(CAUI4, 4)}, S("100000"), S("40000")),
    # confirmed match wins over an unknown app of the same speed
    ({1: app(CAUI4), 2: app(CAUI4, 4)}, S("100000"), S()),
    # unknown app plus a definite mismatch of the same speed: still undecided
    ({1: app(CAUI4, "N/A"), 2: app(CAUI4, 2)}, S(), S("100000")),
    # unknown app of an unrelated family is neither confirmed nor undecided
    ({1: app("400GAUI-8 C2M (Annex 120E)"), 2: app(GAUI2, 2)}, S(), S()),
    ({1: app(XLAUI), 2: app(CAUI4), 3: app(GAUI2, 2)}, S(), S("40000", "100000")),
])
def test_parse_cmis_advertised_speeds_mixed_known_and_unknown_entries(prod, advertisement, confirmed, undecided):
    assert prod["parse_cmis_advertised_speeds"](advertisement, 4) == (confirmed, undecided)


@pytest.mark.parametrize("advertisement", [
    None, "N/A", "", [], 7, {}, {1: "x"}, {1: {}}, {1: {"host_lane_count": 4}},
    {1: {"host_electrical_interface_id": ""}}, {1: {"host_electrical_interface_id": None}},
])
@pytest.mark.parametrize("port_lanes", [None, 4])
def test_parse_cmis_advertised_speeds_unusable_advertisement_returns_none(prod, advertisement, port_lanes):
    assert prod["parse_cmis_advertised_speeds"](advertisement, port_lanes) is None


# ------------------------------------------------------------ DB retrieval

class FakeDut:
    """duthost whose shell() answers from a {db-name: stdout} table and records commands."""

    def __init__(self, advertisement_stdout, lanes_stdout, asic_cli="sonic-db-cli asic1"):
        self.commands = []
        self.asic_indexes = []
        self._asic_cli = asic_cli
        self._stdout = {"STATE_DB": advertisement_stdout, "CONFIG_DB": lanes_stdout}

    def asic_instance(self, asic_index):
        self.asic_indexes.append(asic_index)
        return Mock(sonic_db_cli=self._asic_cli)

    def shell(self, cmd, module_ignore_errors=False):
        self.commands.append(cmd)
        for db, stdout in self._stdout.items():
            if " {} HGET ".format(db) in cmd:
                return {"stdout": stdout}
        raise AssertionError("unexpected command: {}".format(cmd))


def ad_str(advertisement):
    return str(advertisement)


def test_get_port_lane_count_reads_config_db_with_asic_aware_cli(prod):
    dut = FakeDut(None, "0,1,2,3\n")
    assert prod["get_port_lane_count"](dut, 1, "Ethernet0") == 4
    assert dut.asic_indexes == [1]
    assert dut.commands == ['sudo sonic-db-cli asic1 CONFIG_DB HGET "PORT|Ethernet0" lanes']


@pytest.mark.parametrize("stdout, expected", [("0,1", 2), ("", None), ("garbage", None)])
def test_get_port_lane_count_missing_or_malformed(prod, stdout, expected):
    assert prod["get_port_lane_count"](FakeDut(None, stdout), 0, "Ethernet0") == expected


def test_get_cmis_advertised_speeds_reads_state_db_and_config_db(prod):
    dut = FakeDut(ad_str({1: app(GAUI2, 2), 2: app(CAUI4, 4)}), "0,1,2,3")
    assert prod["get_cmis_advertised_speeds"](dut, 1, "Ethernet0") == ({"100000"}, set())
    assert dut.asic_indexes == [1, 1]
    assert dut.commands == [
        'sudo sonic-db-cli asic1 STATE_DB HGET "TRANSCEIVER_INFO|Ethernet0" application_advertisement',
        'sudo sonic-db-cli asic1 CONFIG_DB HGET "PORT|Ethernet0" lanes',
    ]


def test_get_cmis_advertised_speeds_lane_mismatch_is_rejected(prod):
    dut = FakeDut(ad_str({1: app(GAUI2, 2), 2: app(GAUI1, 1)}), "0,1,2,3")
    assert prod["get_cmis_advertised_speeds"](dut, 0, "Ethernet0") == (set(), set())


@pytest.mark.parametrize("lanes_stdout", ["", "N/A", "0,,1", "x,y"])
def test_get_cmis_advertised_speeds_missing_or_bad_port_lanes_falls_back_to_speed_only(prod, lanes_stdout):
    dut = FakeDut(ad_str({1: app(GAUI2, 2)}), lanes_stdout)
    assert prod["get_cmis_advertised_speeds"](dut, 0, "Ethernet0") == ({"100000"}, set())


@pytest.mark.parametrize("raw", ["N/A", "{1: {'host_electrical_interface_id': ", "not a dict"])
def test_get_cmis_advertised_speeds_malformed_advertisement_is_none_and_warns(prod, raw):
    dut = FakeDut(raw, "0,1,2,3")
    assert prod["get_cmis_advertised_speeds"](dut, 0, "Ethernet0") is None
    warnings = prod["logger"].warnings()
    assert len(warnings) == 1
    assert "Ethernet0" in warnings[0] and raw.strip() in warnings[0]
    assert len(dut.commands) == 1


@pytest.mark.parametrize("raw", ["", "   "])
def test_get_cmis_advertised_speeds_absent_advertisement_is_none_without_warning(prod, raw):
    assert prod["get_cmis_advertised_speeds"](FakeDut(raw, "0,1,2,3"), 0, "Ethernet0") is None
    assert prod["logger"].warnings() == []


def test_get_cmis_advertised_speeds_absent_advertisement_does_not_query_lanes(prod):
    dut = FakeDut("", "0,1,2,3")
    assert prod["get_cmis_advertised_speeds"](dut, 0, "Ethernet0") is None
    assert len(dut.commands) == 1


# --------------------------------------------- skip decision in the real test

def run_speed_test(prod, native_speed, advertisement_stdout, lanes_stdout):
    """
    Run the extracted test_config_interface_speed_40G_100G up to the CMIS skip
    check. Returns normally if the test got past it (PastSkipCheck is raised
    by get_port_fec, the first call after the check); raises pytest's Skipped
    if the CMIS check skipped.
    """
    interface = "Ethernet0"
    dut = FakeDut(advertisement_stdout, lanes_stdout)
    dut.hostname = "dut"
    dut.facts = {"platform": "x86_64-test"}
    dut.get_supported_speeds = lambda intf: ["40000", "100000"]

    def get_port_fec(intf):
        raise PastSkipCheck()

    dut.get_port_fec = get_port_fec
    fanout = Mock()
    fanout.get_supported_speeds.return_value = ["40000", "100000"]
    sample_intf = {
        "default": interface, "native_speed": native_speed, "cli_ns_option": "", "asic_index": 1,
        "alias": interface,
    }
    try:
        prod[TEST_METHOD](
            None, (Mock(), "default", "default"), sample_intf, {"dut": dut}, {"fanout": fanout}, "dut")
    except PastSkipCheck:
        return dut
    raise AssertionError("test method returned without reaching get_port_fec")


def assert_proceeds(*args):
    """Like run_speed_test, but a skip is a failure instead of a skipped test."""
    try:
        return run_speed_test(*args)
    except pytest.skip.Exception as exc:
        pytest.fail("test unexpectedly skipped: {}".format(exc), pytrace=False)


def test_speed_test_proceeds_100G_to_40G_when_matching_application_advertised(prod):
    stdout = ad_str({1: app(GAUI2, 2), 2: app(XLAUI, 4)})
    dut = assert_proceeds(prod, "100000", stdout, "0,1,2,3")
    assert any("TRANSCEIVER_INFO|Ethernet0" in c for c in dut.commands)


def test_speed_test_proceeds_40G_to_100G_when_matching_application_advertised(prod):
    stdout = ad_str({1: app(XLAUI, 4), 2: app(CAUI4, 4)})
    assert_proceeds(prod, "40000", stdout, "0,1,2,3")


def test_speed_test_skips_100G_target_when_only_lower_lane_count_applications(prod):
    stdout = ad_str({1: app(XLAUI, 4), 2: app(GAUI2, 2), 3: app(GAUI1, 1)})
    with pytest.raises(pytest.skip.Exception, match="target speed 100000"):
        run_speed_test(prod, "40000", stdout, "0,1,2,3")


def test_speed_test_skips_40G_target_when_lane_count_differs(prod):
    stdout = ad_str({1: app(CAUI4, 4), 2: app(XLAUI, 2)})
    with pytest.raises(pytest.skip.Exception, match="target speed 40000"):
        run_speed_test(prod, "100000", stdout, "0,1,2,3")


def test_speed_test_skips_when_target_speed_family_absent(prod):
    stdout = ad_str({1: app("400GAUI-8 C2M (Annex 120E)", 8)})
    with pytest.raises(pytest.skip.Exception):
        run_speed_test(prod, "100000", stdout, "0,1,2,3")


@pytest.mark.parametrize("native, advertisement, warns", [
    ("100000", "", False),
    ("100000", "N/A", True),
    ("40000", "{1: {'host_electrical", True),
    ("100000", ad_str({1: {"host_lane_count": 4}}), False),
])
def test_speed_test_does_not_skip_when_advertisement_missing_or_unusable(prod, native, advertisement, warns):
    assert_proceeds(prod, native, advertisement, "0,1,2,3")
    assert bool(prod["logger"].warnings()) == warns


@pytest.mark.parametrize("lanes_stdout", ["", "N/A", "0,,1"])
def test_speed_test_does_not_skip_on_speed_match_when_port_lanes_unknown(prod, lanes_stdout):
    # 100GAUI-2 only, but the port lane count is unknown: behaves as before.
    stdout = ad_str({1: app(XLAUI, 4), 2: app(GAUI2, 2)})
    assert_proceeds(prod, "40000", stdout, lanes_stdout)


def test_speed_test_does_not_skip_when_target_application_lane_count_missing(prod):
    # The only 100G application has no host_lane_count: undecidable, so no skip.
    stdout = ad_str({1: app(XLAUI, 4), 2: app(CAUI4)})
    assert_proceeds(prod, "40000", stdout, "0,1,2,3")


def test_speed_test_does_not_skip_when_target_application_lane_count_malformed(prod):
    stdout = ad_str({1: app(XLAUI, 4), 2: app(CAUI4, "N/A"), 3: app(GAUI2, 2)})
    assert_proceeds(prod, "40000", stdout, "0,1,2,3")


def test_speed_test_unrelated_incomplete_application_does_not_hide_target_mismatch(prod):
    # Target is 100G: the only 100G-family application is a definite lane mismatch.
    # The 40G application without host_lane_count is irrelevant to the target.
    stdout = ad_str({1: app(XLAUI), 2: app(GAUI2, 2)})
    with pytest.raises(pytest.skip.Exception, match="target speed 100000"):
        run_speed_test(prod, "40000", stdout, "0,1,2,3")


def test_speed_test_unrelated_incomplete_application_does_not_hide_40G_target_mismatch(prod):
    stdout = ad_str({1: app(CAUI4), 2: app(XLAUI, 2)})
    with pytest.raises(pytest.skip.Exception, match="target speed 40000"):
        run_speed_test(prod, "100000", stdout, "0,1,2,3")


def test_speed_test_proceeds_when_target_confirmed_despite_other_unknown_entries(prod):
    stdout = ad_str({1: app(XLAUI), 2: app(CAUI4, 4), 3: app(GAUI2, 2)})
    assert_proceeds(prod, "40000", stdout, "0,1,2,3")
