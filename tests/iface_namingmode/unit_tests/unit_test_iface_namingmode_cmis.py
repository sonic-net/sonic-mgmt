"""Offline tests for the CMIS transceiver check in test_config_interface_speed_40G_100G.

The production helpers and the test method are extracted from
test_iface_namingmode.py with ast, so no SONiC dependencies are needed.

Gearbox fixtures follow what gearsyncd writes to APPL_DB
(sonic-swss gearsyncd/gearboxparser.cpp) and what xcvrd reads
(sonic-platform-daemons xcvr_table_helper.get_gearbox_line_lanes_dict):
_GEARBOX_TABLE:interface:<alias or index> hashes with name (the logical
port), index, alias, phy_id, system_lanes and a comma-separated line_lanes.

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
import shlex
from pathlib import Path
from unittest.mock import Mock

import pytest


TEST_MODULE_PATH = Path(__file__).resolve().parents[1] / "test_iface_namingmode.py"

HELPER_FUNCTIONS = {
    "parse_port_lane_count",
    "scan_asic_gearbox_line_lanes",
    "get_gearbox_line_lane_count",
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
        "shlex": shlex,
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

GEARBOX_KEYS_RE = re.compile(r'^sudo sonic-db-cli asic(\d+) APPL_DB KEYS "_GEARBOX_TABLE:interface:\*"$')
GEARBOX_HGET_RE = re.compile(r"^sudo sonic-db-cli asic(\d+) APPL_DB HGET (\S+) (\w+)$")


def gearbox_entry(name, line_lanes, alias=None, **extra):
    """An APPL_DB _GEARBOX_TABLE:interface:* hash as written by gearsyncd."""
    entry = {"name": name, "index": "200", "phy_id": "1", "system_lanes": "300,301,302,303"}
    entry["alias"] = alias or entry["index"]
    if line_lanes is not None:
        entry["line_lanes"] = line_lanes
    entry.update(extra)
    return entry


class FakeDut:
    """
    duthost whose shell() answers from fixed tables and records commands.

    gearbox is {asic_index: {redis key suffix: {field: value}}}, the content of
    each ASIC's APPL_DB _GEARBOX_TABLE:interface:* hashes. frontend_asic_ids
    is what get_frontend_asic_ids() reports; the default, [], is a DUT whose
    only ASIC is the port's own. Commands containing any of the `failing`
    substrings return rc=1.
    """

    def __init__(self, advertisement_stdout, lanes_stdout, gearbox=None, failing=(), frontend_asic_ids=()):
        self.commands = []
        self.asic_indexes = []
        self.gearbox = gearbox or {}
        self.failing = failing
        self.frontend_asic_ids = list(frontend_asic_ids)
        self._stdout = {"STATE_DB": advertisement_stdout, "CONFIG_DB": lanes_stdout}

    def get_frontend_asic_ids(self):
        return list(self.frontend_asic_ids)

    def asic_instance(self, asic_index):
        # Like MultiAsicSonicHost.asic_instance, None is the first (only) ASIC.
        self.asic_indexes.append(asic_index)
        return Mock(sonic_db_cli="sonic-db-cli asic{}".format(0 if asic_index is None else asic_index))

    def shell(self, cmd, module_ignore_errors=False):
        self.commands.append(cmd)
        if any(substring in cmd for substring in self.failing):
            return {"rc": 1, "stdout": "", "stderr": "simulated failure"}
        return {"rc": 0, "stdout": self._stdout_for(cmd)}

    def _stdout_for(self, cmd):
        keys_match = GEARBOX_KEYS_RE.match(cmd)
        if keys_match:
            table = self.gearbox.get(int(keys_match.group(1)), {})
            return "\n".join("_GEARBOX_TABLE:interface:{}".format(key) for key in table)
        hget_match = GEARBOX_HGET_RE.match(cmd)
        if hget_match:
            asic, key, field = int(hget_match.group(1)), hget_match.group(2), hget_match.group(3)
            prefix = "_GEARBOX_TABLE:interface:"
            assert key.startswith(prefix), cmd
            return self.gearbox.get(asic, {}).get(key[len(prefix):], {}).get(field, "")
        for db, stdout in self._stdout.items():
            if " {} HGET ".format(db) in cmd:
                return stdout
        raise AssertionError("unexpected command: {}".format(cmd))

    def gearbox_commands(self):
        return [c for c in self.commands if " APPL_DB " in c]


def ad_str(advertisement):
    return str(advertisement)


def test_get_port_lane_count_reads_config_db_with_asic_aware_cli(prod):
    dut = FakeDut(None, "0,1,2,3\n")
    assert prod["get_port_lane_count"](dut, 1, "Ethernet0") == 4
    assert set(dut.asic_indexes) == {1}
    assert dut.commands == [
        'sudo sonic-db-cli asic1 APPL_DB KEYS "_GEARBOX_TABLE:interface:*"',
        'sudo sonic-db-cli asic1 CONFIG_DB HGET "PORT|Ethernet0" lanes',
    ]


@pytest.mark.parametrize("stdout, expected", [("0,1", 2), ("", None), ("garbage", None)])
def test_get_port_lane_count_missing_or_malformed(prod, stdout, expected):
    assert prod["get_port_lane_count"](FakeDut(None, stdout), 0, "Ethernet0") == expected


def test_get_cmis_advertised_speeds_reads_state_db_and_config_db(prod):
    dut = FakeDut(ad_str({1: app(GAUI2, 2), 2: app(CAUI4, 4)}), "0,1,2,3")
    assert prod["get_cmis_advertised_speeds"](dut, 1, "Ethernet0") == ({"100000"}, set())
    assert set(dut.asic_indexes) == {1}
    assert dut.commands == [
        'sudo sonic-db-cli asic1 STATE_DB HGET "TRANSCEIVER_INFO|Ethernet0" application_advertisement',
        'sudo sonic-db-cli asic1 APPL_DB KEYS "_GEARBOX_TABLE:interface:*"',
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


# ------------------------------------------------------ gearbox line lanes

# Ethernet0's CONFIG_DB lanes are the 2 NPU-side lanes; the gearbox line side has 4.
NPU_LANES_2 = "0,1"
LINE_LANES_4 = "304,305,306,307"
LINE_LANES_2 = "304,305"


def gearbox_dut(line_lanes, npu_lanes=NPU_LANES_2, advertisement_stdout=None, name="Ethernet0", asic=0, **kwargs):
    gearbox = {asic: {"200": gearbox_entry(name, line_lanes)}}
    return FakeDut(advertisement_stdout, npu_lanes, gearbox=gearbox, **kwargs)


def test_get_gearbox_line_lane_count_normal_port_has_no_gearbox_entry(prod):
    dut = FakeDut(None, "0,1,2,3")
    assert prod["get_gearbox_line_lane_count"](dut, 0, "Ethernet0") == (False, None)
    assert dut.commands == ['sudo sonic-db-cli asic0 APPL_DB KEYS "_GEARBOX_TABLE:interface:*"']


@pytest.mark.parametrize("line_lanes, expected", [
    ("304,305,306,307", 4),
    ("304,305", 2),
    ("304", 1),
    ("304,305,306,307,308,309,310,311", 8),
])
def test_get_gearbox_line_lane_count_counts_line_lanes_not_npu_lanes(prod, line_lanes, expected):
    dut = gearbox_dut(line_lanes)
    assert prod["get_gearbox_line_lane_count"](dut, 0, "Ethernet0") == (True, expected)
    assert dut.commands == [
        'sudo sonic-db-cli asic0 APPL_DB KEYS "_GEARBOX_TABLE:interface:*"',
        'sudo sonic-db-cli asic0 APPL_DB HGET _GEARBOX_TABLE:interface:200 name',
        'sudo sonic-db-cli asic0 APPL_DB HGET _GEARBOX_TABLE:interface:200 line_lanes',
    ]


def test_get_gearbox_line_lane_count_matches_name_field_not_key_suffix(prod):
    # The key suffix is the gearbox alias/index; only the 'name' field names the port.
    gearbox = {0: {
        "Ethernet0": gearbox_entry("Ethernet8", LINE_LANES_2, alias="Ethernet0"),
        "7": gearbox_entry("Ethernet0", LINE_LANES_4, alias="7"),
        "9": gearbox_entry("Ethernet16", LINE_LANES_2, alias="9"),
    }}
    dut = FakeDut(None, NPU_LANES_2, gearbox=gearbox)
    assert prod["get_gearbox_line_lane_count"](dut, 0, "Ethernet0") == (True, 4)
    assert dut.commands[-1] == 'sudo sonic-db-cli asic0 APPL_DB HGET _GEARBOX_TABLE:interface:7 line_lanes'
    assert prod["get_gearbox_line_lane_count"](FakeDut(None, "", gearbox=gearbox), 0, "Ethernet16") == (True, 2)


def test_get_gearbox_line_lane_count_other_ports_only_means_normal_port(prod):
    dut = gearbox_dut(LINE_LANES_4, name="Ethernet8")
    assert prod["get_gearbox_line_lane_count"](dut, 0, "Ethernet0") == (False, None)
    assert not any("line_lanes" in c for c in dut.commands)


@pytest.mark.parametrize("line_lanes", [None, "", "N/A", "304,,305", "304,305,", "304,x", "304,304"])
def test_get_gearbox_line_lane_count_missing_or_malformed_line_lanes_is_unknown(prod, line_lanes):
    dut = gearbox_dut(line_lanes)
    assert prod["get_gearbox_line_lane_count"](dut, 0, "Ethernet0") == (True, None)
    warnings = prod["logger"].warnings()
    assert len(warnings) == 1 and "Ethernet0" in warnings[0] and "line_lanes" in warnings[0]


@pytest.mark.parametrize("gearbox, failing", [
    # an entry whose name is empty or absent can't be ruled out as this port's
    ({0: {"1": gearbox_entry("", LINE_LANES_4)}}, ()),
    ({0: {"1": {"line_lanes": LINE_LANES_4}}}, ()),
    # an entry whose name can't be read
    ({0: {"1": gearbox_entry("Ethernet8", LINE_LANES_4)}}, ("HGET _GEARBOX_TABLE:interface:1 name",)),
    # the key listing itself fails
    ({0: {"1": gearbox_entry("Ethernet8", LINE_LANES_4)}}, ("APPL_DB KEYS",)),
])
def test_get_gearbox_line_lane_count_incomplete_lookup_is_unknown(prod, gearbox, failing):
    dut = FakeDut(None, "0,1,2,3", gearbox=gearbox, failing=failing)
    assert prod["get_gearbox_line_lane_count"](dut, 0, "Ethernet0") == (True, None)


def test_get_gearbox_line_lane_count_line_lanes_read_failure_is_unknown(prod):
    dut = gearbox_dut(LINE_LANES_4, failing=("line_lanes",))
    assert prod["get_gearbox_line_lane_count"](dut, 0, "Ethernet0") == (True, None)


def test_get_gearbox_line_lane_count_unreadable_entry_does_not_hide_a_match(prod):
    gearbox = {0: {"1": {"line_lanes": LINE_LANES_2}, "2": gearbox_entry("Ethernet0", LINE_LANES_4)}}
    assert prod["get_gearbox_line_lane_count"](FakeDut(None, "", gearbox=gearbox), 0, "Ethernet0") == (True, 4)


def test_get_gearbox_line_lane_count_single_asic_reads_one_database_once(prod):
    # A single-ASIC DUT: the frontend id list is [None], the port's asic_index is 0.
    dut = gearbox_dut(LINE_LANES_4, frontend_asic_ids=[None])
    assert prod["get_gearbox_line_lane_count"](dut, 0, "Ethernet0") == (True, 4)
    dut = FakeDut(None, "0,1,2,3", frontend_asic_ids=[None])
    assert prod["get_gearbox_line_lane_count"](dut, 0, "Ethernet0") == (False, None)
    assert dut.commands == ['sudo sonic-db-cli asic0 APPL_DB KEYS "_GEARBOX_TABLE:interface:*"']


# ----------------------------------------------- multi-ASIC gearbox discovery

FRONTEND_ASICS = [0, 1]


def multi_asic_dut(gearbox, **kwargs):
    return FakeDut(None, kwargs.pop("npu_lanes", NPU_LANES_2), gearbox=gearbox,
                   frontend_asic_ids=kwargs.pop("frontend_asic_ids", FRONTEND_ASICS), **kwargs)


def test_get_gearbox_line_lane_count_own_asic_mapping_wins_without_reading_other_asics(prod):
    gearbox = {
        0: {"200": gearbox_entry("Ethernet0", LINE_LANES_2)},
        1: {"200": gearbox_entry("Ethernet0", LINE_LANES_4)},
    }
    dut = multi_asic_dut(gearbox)
    assert prod["get_gearbox_line_lane_count"](dut, 1, "Ethernet0") == (True, 4)
    assert len(dut.commands) == 3 and all("asic1" in c for c in dut.commands)


@pytest.mark.parametrize("port_asic, mapping_asic", [(1, 0), (0, 1)])
def test_get_gearbox_line_lane_count_finds_mapping_stored_in_another_namespace(prod, port_asic, mapping_asic):
    dut = multi_asic_dut({mapping_asic: {"200": gearbox_entry("Ethernet0", LINE_LANES_4)}})
    assert prod["get_gearbox_line_lane_count"](dut, port_asic, "Ethernet0") == (True, 4)
    assert dut.commands == [
        'sudo sonic-db-cli asic{} APPL_DB KEYS "_GEARBOX_TABLE:interface:*"'.format(port_asic),
        'sudo sonic-db-cli asic{} APPL_DB KEYS "_GEARBOX_TABLE:interface:*"'.format(mapping_asic),
        'sudo sonic-db-cli asic{} APPL_DB HGET _GEARBOX_TABLE:interface:200 name'.format(mapping_asic),
        'sudo sonic-db-cli asic{} APPL_DB HGET _GEARBOX_TABLE:interface:200 line_lanes'.format(mapping_asic),
    ]


def test_get_gearbox_line_lane_count_other_namespace_entries_for_other_ports_are_skipped(prod):
    gearbox = {
        0: {"1": gearbox_entry("Ethernet8", LINE_LANES_2), "2": gearbox_entry("Ethernet0", LINE_LANES_4)},
        1: {"3": gearbox_entry("Ethernet16", LINE_LANES_2)},
    }
    assert prod["get_gearbox_line_lane_count"](multi_asic_dut(gearbox), 1, "Ethernet0") == (True, 4)
    assert prod["get_gearbox_line_lane_count"](multi_asic_dut(gearbox), 0, "Ethernet16") == (True, 2)


def test_get_gearbox_line_lane_count_no_mapping_in_any_frontend_asic_is_a_normal_port(prod):
    gearbox = {
        0: {"1": gearbox_entry("Ethernet8", LINE_LANES_2)},
        1: {"2": gearbox_entry("Ethernet16", LINE_LANES_2)},
    }
    dut = multi_asic_dut(gearbox)
    assert prod["get_gearbox_line_lane_count"](dut, 1, "Ethernet0") == (False, None)
    keys_commands = [c for c in dut.commands if " KEYS " in c]
    assert len(keys_commands) == 2 and {"asic0", "asic1"} == {c.split()[2] for c in keys_commands}


def test_get_gearbox_line_lane_count_does_not_scan_backend_asics(prod):
    # xcvrd only reads the front-end namespaces; asic2 is a backend ASIC here.
    dut = multi_asic_dut({2: {"200": gearbox_entry("Ethernet0", LINE_LANES_4)}})
    assert prod["get_gearbox_line_lane_count"](dut, 1, "Ethernet0") == (False, None)
    assert not any("asic2" in c for c in dut.commands)


@pytest.mark.parametrize("gearbox, failing", [
    # the key listing fails on the other namespace
    ({}, ("asic0 APPL_DB KEYS",)),
    # the key listing fails on the port's own namespace
    ({}, ("asic1 APPL_DB KEYS",)),
    # an unreadable or nameless entry on the other namespace could be this port's
    ({0: {"1": {"line_lanes": LINE_LANES_4}}}, ()),
    ({0: {"1": gearbox_entry("Ethernet8", LINE_LANES_4)}}, ("asic0 APPL_DB HGET _GEARBOX_TABLE:interface:1 name",)),
])
def test_get_gearbox_line_lane_count_incomplete_discovery_in_any_asic_is_unknown(prod, gearbox, failing):
    dut = multi_asic_dut(gearbox, failing=failing)
    assert prod["get_gearbox_line_lane_count"](dut, 1, "Ethernet0") == (True, None)


@pytest.mark.parametrize("failing", [("asic0 APPL_DB KEYS",), ("asic1 APPL_DB KEYS",)])
def test_get_gearbox_line_lane_count_match_wins_over_a_failed_scan_of_another_asic(prod, failing):
    mapping_asic = 1 if "asic0" in failing[0] else 0
    dut = multi_asic_dut({mapping_asic: {"200": gearbox_entry("Ethernet0", LINE_LANES_4)}}, failing=failing)
    assert prod["get_gearbox_line_lane_count"](dut, 1, "Ethernet0") == (True, 4)


@pytest.mark.parametrize("line_lanes", [None, "", "304,,305"])
def test_get_gearbox_line_lane_count_other_namespace_mapping_with_bad_line_lanes_is_unknown(prod, line_lanes):
    dut = multi_asic_dut({0: {"200": gearbox_entry("Ethernet0", line_lanes)}})
    assert prod["get_gearbox_line_lane_count"](dut, 1, "Ethernet0") == (True, None)


def test_get_port_lane_count_other_namespace_mapping_uses_line_lanes_not_config_db(prod):
    dut = multi_asic_dut({0: {"200": gearbox_entry("Ethernet0", LINE_LANES_4)}})
    assert prod["get_port_lane_count"](dut, 1, "Ethernet0") == 4
    assert not any("CONFIG_DB" in c for c in dut.commands)


def test_get_port_lane_count_multi_asic_normal_port_reads_config_db_of_its_own_asic(prod):
    dut = multi_asic_dut({0: {"1": gearbox_entry("Ethernet8", LINE_LANES_2)}}, npu_lanes="0,1,2,3")
    assert prod["get_port_lane_count"](dut, 1, "Ethernet0") == 4
    assert dut.commands[-1] == 'sudo sonic-db-cli asic1 CONFIG_DB HGET "PORT|Ethernet0" lanes'


def test_get_port_lane_count_multi_asic_failed_discovery_never_uses_npu_lanes(prod):
    dut = multi_asic_dut({}, npu_lanes="0,1,2,3", failing=("asic0 APPL_DB KEYS",))
    assert prod["get_port_lane_count"](dut, 1, "Ethernet0") is None
    assert not any("CONFIG_DB" in c for c in dut.commands)


def test_get_port_lane_count_gearbox_port_uses_line_lanes_without_reading_config_db(prod):
    dut = gearbox_dut(LINE_LANES_4)
    assert prod["get_port_lane_count"](dut, 0, "Ethernet0") == 4
    assert not any("CONFIG_DB" in c for c in dut.commands)


@pytest.mark.parametrize("line_lanes", [None, "", "304,,305"])
def test_get_port_lane_count_gearbox_port_with_unknown_line_lanes_never_uses_npu_lanes(prod, line_lanes):
    dut = gearbox_dut(line_lanes, npu_lanes="0,1,2,3")
    assert prod["get_port_lane_count"](dut, 0, "Ethernet0") is None
    assert not any("CONFIG_DB" in c for c in dut.commands)


def test_get_port_lane_count_lookup_failure_never_uses_npu_lanes(prod):
    dut = FakeDut(None, "0,1,2,3", failing=("APPL_DB KEYS",))
    assert prod["get_port_lane_count"](dut, 0, "Ethernet0") is None


def test_get_port_lane_count_normal_port_next_to_gearbox_ports_uses_config_db(prod):
    gearbox = {0: {"200": gearbox_entry("Ethernet200", LINE_LANES_2)}}
    dut = FakeDut(None, "0,1,2,3", gearbox=gearbox)
    assert prod["get_port_lane_count"](dut, 0, "Ethernet0") == 4
    assert dut.commands[-1] == 'sudo sonic-db-cli asic0 CONFIG_DB HGET "PORT|Ethernet0" lanes'


@pytest.mark.parametrize("advertisement, confirmed", [
    # 4 line lanes (2 NPU lanes): the 4-lane application matches, the 2-lane one doesn't
    ({1: app(CAUI4, 4)}, S("100000")),
    ({1: app(GAUI2, 2)}, S()),
    ({1: app(GAUI2, 2), 2: app(CAUI4, 4)}, S("100000")),
    ({1: app(XLAUI, 4), 2: app(GAUI2, 2)}, S("40000")),
])
def test_get_cmis_advertised_speeds_gearbox_port_matches_line_lanes(prod, advertisement, confirmed):
    dut = gearbox_dut(LINE_LANES_4, advertisement_stdout=ad_str(advertisement))
    assert prod["get_cmis_advertised_speeds"](dut, 0, "Ethernet0") == (confirmed, S())


def test_get_cmis_advertised_speeds_gearbox_port_with_two_line_lanes(prod):
    advertisement = ad_str({1: app(GAUI2, 2), 2: app(CAUI4, 4)})
    dut = gearbox_dut(LINE_LANES_2, npu_lanes="0,1,2,3", advertisement_stdout=advertisement)
    assert prod["get_cmis_advertised_speeds"](dut, 0, "Ethernet0") == ({"100000"}, set())


def test_get_cmis_advertised_speeds_gearbox_application_without_lane_count_is_undecided(prod):
    dut = gearbox_dut(LINE_LANES_4, advertisement_stdout=ad_str({1: app(CAUI4), 2: app(XLAUI, 4)}))
    assert prod["get_cmis_advertised_speeds"](dut, 0, "Ethernet0") == ({"40000"}, {"100000"})


@pytest.mark.parametrize("line_lanes", [None, "", "304,,305"])
def test_get_cmis_advertised_speeds_gearbox_with_unknown_line_lanes_matches_speed_only(prod, line_lanes):
    # NPU lanes "0,1,2,3" would reject the 2-lane application; with the line
    # lanes unknown the NPU count must not decide anything.
    dut = gearbox_dut(line_lanes, npu_lanes="0,1,2,3", advertisement_stdout=ad_str({1: app(GAUI2, 2)}))
    assert prod["get_cmis_advertised_speeds"](dut, 0, "Ethernet0") == ({"100000"}, set())


def test_get_cmis_advertised_speeds_gearbox_lookup_failure_matches_speed_only(prod):
    dut = FakeDut(ad_str({1: app(GAUI2, 2)}), "0,1,2,3", failing=("APPL_DB KEYS",))
    assert prod["get_cmis_advertised_speeds"](dut, 0, "Ethernet0") == ({"100000"}, set())


def test_get_cmis_advertised_speeds_multi_asic_uses_the_ports_asic_for_every_lookup(prod):
    gearbox = {
        0: {"200": gearbox_entry("Ethernet0", LINE_LANES_2)},
        1: {"200": gearbox_entry("Ethernet0", LINE_LANES_4)},
    }
    dut = FakeDut(ad_str({1: app(CAUI4, 4)}), NPU_LANES_2, gearbox=gearbox, frontend_asic_ids=FRONTEND_ASICS)
    assert prod["get_cmis_advertised_speeds"](dut, 1, "Ethernet0") == ({"100000"}, set())
    assert dut.commands and all("asic1" in c and "asic0" not in c for c in dut.commands)


@pytest.mark.parametrize("advertisement, expected", [
    # the mapping lives in asic0, the port in asic1: 4 line lanes vs 2 NPU lanes
    ({1: app(CAUI4, 4)}, ({"100000"}, set())),
    ({1: app(GAUI2, 2)}, (set(), set())),
    ({1: app(CAUI4), 2: app(XLAUI, 4)}, ({"40000"}, {"100000"})),
])
def test_get_cmis_advertised_speeds_other_namespace_mapping_matches_line_lanes(prod, advertisement, expected):
    dut = FakeDut(ad_str(advertisement), NPU_LANES_2, frontend_asic_ids=FRONTEND_ASICS,
                  gearbox={0: {"200": gearbox_entry("Ethernet0", LINE_LANES_4)}})
    assert prod["get_cmis_advertised_speeds"](dut, 1, "Ethernet0") == expected
    assert not any("CONFIG_DB" in c for c in dut.commands)


# --------------------------------------------- skip decision in the real test

def run_speed_test(prod, native_speed, advertisement_stdout, lanes_stdout, **dut_kwargs):
    """
    Run the extracted test_config_interface_speed_40G_100G up to the CMIS skip
    check. Returns normally if the test got past it (PastSkipCheck is raised
    by get_port_fec, the first call after the check); raises pytest's Skipped
    if the CMIS check skipped.
    """
    interface = "Ethernet0"
    dut = FakeDut(advertisement_stdout, lanes_stdout, **dut_kwargs)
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


def assert_proceeds(*args, **kwargs):
    """Like run_speed_test, but a skip is a failure instead of a skipped test."""
    try:
        return run_speed_test(*args, **kwargs)
    except pytest.skip.Exception as exc:
        raise pytest.fail.Exception("test unexpectedly skipped: {}".format(exc), pytrace=False) from None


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


# ----------------------------------------- skip decision for gearbox ports

def test_speed_test_gearbox_port_proceeds_when_application_matches_line_lanes(prod):
    # 2 NPU lanes, 4 line lanes: the 4-lane CAUI-4 application is a match. Matching
    # on the NPU lanes would have rejected it and skipped the test.
    stdout = ad_str({1: app(XLAUI, 4), 2: app(CAUI4, 4)})
    dut = assert_proceeds(prod, "40000", stdout, NPU_LANES_2,
                          gearbox={1: {"200": gearbox_entry("Ethernet0", LINE_LANES_4)}})
    assert not any("CONFIG_DB" in c for c in dut.commands)
    assert dut.gearbox_commands() and all("asic1" in c for c in dut.commands)


def test_speed_test_gearbox_port_proceeds_to_40G_when_application_matches_line_lanes(prod):
    stdout = ad_str({1: app(XLAUI, 4), 2: app(CAUI4, 4)})
    assert_proceeds(prod, "100000", stdout, NPU_LANES_2,
                    gearbox={1: {"200": gearbox_entry("Ethernet0", LINE_LANES_4)}})


def test_speed_test_gearbox_port_skips_when_only_npu_lane_count_application(prod):
    # The only 100G application has 2 lanes, equal to the NPU lanes but not the
    # 4 line lanes: unsupported, the test is skipped.
    stdout = ad_str({1: app(XLAUI, 4), 2: app(GAUI2, 2)})
    with pytest.raises(pytest.skip.Exception, match="target speed 100000"):
        run_speed_test(prod, "40000", stdout, NPU_LANES_2,
                       gearbox={1: {"200": gearbox_entry("Ethernet0", LINE_LANES_4)}})


def test_speed_test_gearbox_port_skips_40G_target_when_lane_count_differs_from_line_lanes(prod):
    stdout = ad_str({1: app(CAUI4, 4), 2: app(XLAUI, 2)})
    with pytest.raises(pytest.skip.Exception, match="target speed 40000"):
        run_speed_test(prod, "100000", stdout, NPU_LANES_2,
                       gearbox={1: {"200": gearbox_entry("Ethernet0", LINE_LANES_4)}})


@pytest.mark.parametrize("line_lanes", [None, "", "304,,305"])
def test_speed_test_gearbox_port_with_unknown_line_lanes_does_not_skip_on_npu_lanes(prod, line_lanes):
    # NPU lanes "0,1,2,3" would reject the only 100G (2-lane) application.
    stdout = ad_str({1: app(XLAUI, 4), 2: app(GAUI2, 2)})
    assert_proceeds(prod, "40000", stdout, "0,1,2,3",
                    gearbox={1: {"200": gearbox_entry("Ethernet0", line_lanes)}})


def test_speed_test_gearbox_lookup_failure_does_not_skip_on_npu_lanes(prod):
    stdout = ad_str({1: app(XLAUI, 4), 2: app(GAUI2, 2)})
    assert_proceeds(prod, "40000", stdout, "0,1,2,3", failing=("APPL_DB KEYS",))


def test_speed_test_gearbox_port_target_application_lane_count_missing_is_undecided(prod):
    stdout = ad_str({1: app(XLAUI, 4), 2: app(CAUI4)})
    assert_proceeds(prod, "40000", stdout, NPU_LANES_2,
                    gearbox={1: {"200": gearbox_entry("Ethernet0", LINE_LANES_4)}})


def test_speed_test_other_ports_gearbox_entries_leave_normal_port_on_config_db_lanes(prod):
    stdout = ad_str({1: app(XLAUI, 4), 2: app(GAUI2, 2)})
    with pytest.raises(pytest.skip.Exception, match="target speed 100000"):
        run_speed_test(prod, "40000", stdout, "0,1,2,3",
                       gearbox={1: {"200": gearbox_entry("Ethernet200", LINE_LANES_2)}})


def test_speed_test_multi_asic_gearbox_is_read_from_the_ports_asic(prod):
    # asic0's table says 2 line lanes for the same name; the port is on asic1 (4 line lanes).
    stdout = ad_str({1: app(XLAUI, 4), 2: app(CAUI4, 4)})
    assert_proceeds(prod, "40000", stdout, NPU_LANES_2, frontend_asic_ids=FRONTEND_ASICS,
                    gearbox={0: {"200": gearbox_entry("Ethernet0", LINE_LANES_2)},
                             1: {"200": gearbox_entry("Ethernet0", LINE_LANES_4)}})


def test_speed_test_gearbox_mapping_in_another_namespace_proceeds_on_line_lane_match(prod):
    # The port is on asic1 but its gearbox mapping is in asic0's APPL_DB. Reading
    # only asic1 would have used the 2 NPU lanes and skipped on the 4-lane CAUI-4.
    stdout = ad_str({1: app(XLAUI, 4), 2: app(CAUI4, 4)})
    dut = assert_proceeds(prod, "40000", stdout, NPU_LANES_2, frontend_asic_ids=FRONTEND_ASICS,
                          gearbox={0: {"200": gearbox_entry("Ethernet0", LINE_LANES_4)}})
    assert not any("CONFIG_DB" in c for c in dut.commands)


def test_speed_test_gearbox_mapping_in_another_namespace_skips_unsupported_application(prod):
    stdout = ad_str({1: app(XLAUI, 4), 2: app(GAUI2, 2)})
    with pytest.raises(pytest.skip.Exception, match="target speed 100000"):
        run_speed_test(prod, "40000", stdout, NPU_LANES_2, frontend_asic_ids=FRONTEND_ASICS,
                       gearbox={0: {"200": gearbox_entry("Ethernet0", LINE_LANES_4)}})


@pytest.mark.parametrize("failing", [("asic0 APPL_DB KEYS",), ("asic1 APPL_DB KEYS",)])
def test_speed_test_failed_discovery_on_any_asic_does_not_skip_on_npu_lanes(prod, failing):
    stdout = ad_str({1: app(XLAUI, 4), 2: app(GAUI2, 2)})
    assert_proceeds(prod, "40000", stdout, "0,1,2,3", frontend_asic_ids=FRONTEND_ASICS, failing=failing)


def test_speed_test_multi_asic_normal_port_still_uses_config_db_lanes(prod):
    stdout = ad_str({1: app(XLAUI, 4), 2: app(GAUI2, 2)})
    with pytest.raises(pytest.skip.Exception, match="target speed 100000"):
        run_speed_test(prod, "40000", stdout, "0,1,2,3", frontend_asic_ids=FRONTEND_ASICS,
                       gearbox={0: {"200": gearbox_entry("Ethernet200", LINE_LANES_2)}})
