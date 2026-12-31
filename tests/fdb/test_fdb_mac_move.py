import ast
import contextlib
import json
import logging
import os
import re
import time
import math
import pytest

from tests.common.broadcom_data import is_broadcom_dnx_device
from tests.common.utilities import wait_until
from tests.common.gu_utils import apply_patch, expect_op_success, generate_tmpfile, delete_tmpfile
from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.syslog_helpers import (
    disable_swss_rsyslog_rate_limit,
    restore_swss_rsyslog_rate_limit,
)
from .utils import MacToInt, IntToMac, fdb_cleanup, get_crm_resources, send_arp_request, get_fdb_dynamic_mac_count

TOTAL_FDB_ENTRIES = 12000
FDB_POPULATE_SLEEP_TIMEOUT = 2
BASE_MAC_ADDRESS = "02:11:22:{:02x}:00:00"

LOOP_TIMES_LEVEL_MAP = {
    'debug': 1,
    'basic': 10,
    'confident': 50,
    'thorough': 100,
    'diagnose': 200
}

# Storm sender (PTF-side script) constants
STORM_SENDER_SCRIPT = "fdb_mac_move_storm.py"
STORM_SENDER_LOCAL_PATH = os.path.join(os.path.dirname(__file__), "files", STORM_SENDER_SCRIPT)
STORM_SENDER_REMOTE_PATH = "/tmp/" + STORM_SENDER_SCRIPT
STORM_SENDER_LOG = "/tmp/fdb_mac_move_storm.log"
# MAC_MOVE_GUARD counts moves per individual MAC, so the storm rotates a tiny
# pool of source MACs to ensure each one accumulates well over the configured
# threshold within the detect_interval.
STORM_NUM_MACS = 4
STORM_MAC_BASE = "02:11:22:33:00:00"
STORM_REPORT_INTERVAL = 10
# Dedicated VLAN the MAC_MOVE_GUARD tests configure for the storm. The selected
# ports are made tagged members of it and storm frames are 802.1Q-tagged with
# this VID, so the OUTER_VLAN_ID qualifier at the ACL stage (PRE_INGRESS/VFP or
# INGRESS/iPMF) sees the VID directly, instead of relying on the DUT's port-PVID
# classification (which is keyed on incoming VID = 0 for untagged frames in some
# Broadcom VFP key configurations).
STORM_VLAN_TAG = 100
# The storm needs at least two ports for a MAC to move between; the tests
# provision up to STORM_L2_PORT_COUNT of them into STORM_VLAN_TAG and fail if
# fewer than STORM_MIN_L2_PORTS usable ports exist. Do not rely on the DUT
# already having L2 ports: on L3-only topologies (and on broadcom-dnx testbeds
# in general) there may be no VLAN configured at all.
STORM_MIN_L2_PORTS = 2
STORM_L2_PORT_COUNT = 4
# A VLAN's mtu when its VLAN row sets none; members may not go below it.
DEFAULT_VLAN_MTU = 9100
# Seconds to let the VLAN / L2 port reconfiguration settle before storming.
STORM_L2_CONFIG_SETTLE_SECONDS = 10
# Seconds to let an FDB flush drain before tearing the VLAN membership down.
STORM_FDB_FLUSH_SETTLE_SECONDS = 5
# Upper bound on waiting for the dynamic FDB to reach zero after a flush.
STORM_FDB_FLUSH_TIMEOUT = 60

# MAC_MOVE_GUARD configuration applied during the tests
MAC_MOVE_GUARD_THRESHOLD = 100
# Keep the threshold attainable on dataplanes that publish FDB moves through
# a rate-limited notification path rather than directly from packet learning.
MAC_MOVE_GUARD_DETECT_INTERVAL = 20
# VPP reports a MAC's moves from a periodic L2 FIB scan, at most once per
# scan, and on a loaded KVM DUT the scans can be a second apart. orchagent
# also merges identical FDB notifications that queue up while its main loop is
# busy, before MAC_MOVE_GUARD counts them. On such a DUT the guard has counted
# as few as 0.7 moves per second per MAC, so on VPP
# test_fdb_mac_move_guard_disable_port trips it at one move every 3 seconds.
VPP_MAC_MOVE_GUARD_THRESHOLD = 20
VPP_MAC_MOVE_GUARD_DETECT_INTERVAL = 60
# Some sonic-mac-move-guard.yang versions require action_interval >= 120.
MAC_MOVE_GUARD_ACTION_INTERVAL = 120
# Rate limit applied to the storm sender. The guard trips when a single MAC
# moves MAC_MOVE_GUARD_THRESHOLD times inside MAC_MOVE_GUARD_DETECT_INTERVAL,
# i.e. THRESHOLD / DETECT_INTERVAL moves per second per MAC. Sending faster
# adds nothing to what these tests assert, but every storm frame is also
# copied to the CPU by the arp_req trap and shows up as a kernel-bridge FDB
# move on RTNLGRP_NEIGH, which overruns the netlink receive queue of the swss
# syncd daemons. Pace the sender at a fixed multiple of the required rate: the
# guard still trips within the detection window while the punted copies stay
# below the CoPP arp_req policer.
STORM_MOVE_RATE_MARGIN = 5


def _storm_pps(num_ifaces, threshold=MAC_MOVE_GUARD_THRESHOLD,
               detect_interval=MAC_MOVE_GUARD_DETECT_INTERVAL):
    """Aggregate send rate (frames/s) that moves each MAC STORM_MOVE_RATE_MARGIN
    times faster than the guard needs to trip.

    One round sends every MAC once on each of ``num_ifaces`` storm interfaces.
    Counting the wrap from the last interface back to the first, that is
    ``num_ifaces`` moves per MAC per round, one per frame, with or without
    side dwell. The rate below budgets ``num_ifaces / (num_ifaces - 1)`` frames
    per move, so it over-delivers by that factor (2x with two interfaces).
    """
    moves_per_sec_per_mac = STORM_MOVE_RATE_MARGIN * int(math.ceil(
        float(threshold) / detect_interval))
    return int(math.ceil(
        moves_per_sec_per_mac * STORM_NUM_MACS * num_ifaces / float(num_ifaces - 1)))


# VPP reports L2 MAC moves from a periodic FDB scan. Keep each side visible
# across multiple scan intervals instead of sending both sides back-to-back.
VPP_STORM_SIDE_DWELL_SECONDS = 0.02

# Action interval used by the DISABLE_LEARN_ON_MAC_WITH_ACL test. Kept high so
# the bad MAC is not auto-released while we drive the storm and observe
# orchagent quiescence. The test reconfigures this to a small value after the
# storm is stopped to drive the cleanup phase.
DISABLE_LEARN_ON_MAC_ACTION_INTERVAL = 600
# Short action_interval reapplied after the storm is stopped to force the
# bad-MAC tracking entry / ACL entry to age out promptly. 120 is the lowest
# value every sonic-mac-move-guard.yang version accepts; the orchagent
# recovery timer ticks every 30 s, so release lands in [120, 150] s.
DISABLE_LEARN_ON_MAC_CLEANUP_ACTION_INTERVAL = 120


def _build_mmg_config(action, action_interval,
                      threshold=MAC_MOVE_GUARD_THRESHOLD,
                      detect_interval=MAC_MOVE_GUARD_DETECT_INTERVAL):
    return {
        "MAC_MOVE_GUARD": {
            "GLOBAL": {
                "enabled": "true",
                "threshold": str(threshold),
                "detect_interval": str(detect_interval),
                "action": action,
                "action_interval": str(action_interval),
            }
        }
    }


MAC_MOVE_GUARD_CONFIG = _build_mmg_config("DISABLE_PORT", MAC_MOVE_GUARD_ACTION_INTERVAL)
VPP_MAC_MOVE_GUARD_CONFIG = _build_mmg_config(
    "DISABLE_PORT", MAC_MOVE_GUARD_ACTION_INTERVAL,
    threshold=VPP_MAC_MOVE_GUARD_THRESHOLD,
    detect_interval=VPP_MAC_MOVE_GUARD_DETECT_INTERVAL)
DISABLE_LEARN_ON_MAC_GUARD_CONFIG = _build_mmg_config(
    "DISABLE_LEARN_ON_MAC_WITH_ACL", DISABLE_LEARN_ON_MAC_ACTION_INTERVAL)
DISABLE_LEARN_ON_MAC_CLEANUP_GUARD_CONFIG = _build_mmg_config(
    "DISABLE_LEARN_ON_MAC_WITH_ACL",
    DISABLE_LEARN_ON_MAC_CLEANUP_ACTION_INTERVAL)
MMG_CONFIG_REMOTE_PATH = "/tmp/mac_move_guard.json"
MMG_TIMEOUT = 300

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology('any')
]


@pytest.fixture(autouse=True)
def ignore_vlan_member_teardown_errors(duthosts, loganalyzer):
    """Ignore the benign orchagent ERR emitted while the storm VLAN is removed.

    When the VLAN membership created by :func:`_provision_l2_storm_ports` is
    torn down, the vlan-member object is sometimes already gone by the time
    orchagent gets to it, and SAI answers ITEM_NOT_FOUND. swss explicitly
    treats that as success, but it logs the failure at ERR level first, and
    loganalyzer fails the test on it. From /var/log/syslog on a DNX DUT:

        ERR    orchagent: :- remove: remove status: SAI_STATUS_ITEM_NOT_FOUND
        NOTICE orchagent: :- meta_remove_should_release: ... object already gone
        ERR    orchagent: :- removeVlanMember: Failed to remove member
                             Ethernet36 from VLAN Vlan100 vid:64 vmid:...
        NOTICE orchagent: :- handleSaiRemoveStatus: Returning success for
                             remove operation, SAI API: SAI_API_VLAN,
                             status: SAI_STATUS_ITEM_NOT_FOUND
        NOTICE orchagent: :- removeVlanMember: Remove member Ethernet36 from
                             VLAN Vlan100 lid:64 vmid:...

    i.e. the member does end up removed. Scoped to the storm VLAN so a genuine
    vlan-member failure on any other VLAN still fails the test.

    Moving the routed ports into the storm VLAN can leave no BGP nexthop
    resolvable (on VS t1/t2 they are every peer link). zebra then holds the BGP
    groups as kernel blackholes until bgpd withdraws, and rsyslog forwarding
    over the default route gets EINVAL from sendto() in that window.
    """
    if loganalyzer:
        ignore_errors = [
            r".*ERR swss#orchagent.*removeVlanMember: Failed to remove member "
            r"\S+ from VLAN Vlan{}\b.*".format(STORM_VLAN_TAG),
            r".*ERR swss#orchagent.*remove: remove status: SAI_STATUS_ITEM_NOT_FOUND.*",
            r".*ERR rsyslogd: omfwd: socket \d+: error 22 sending via udp: Invalid argument.*",
            r".*ERR rsyslogd: omfwd/udp: socket \d+: sendto\(\) error: Invalid argument.*",
        ]
        for duthost in duthosts:
            loganalyzer[duthost.hostname].ignore_regex.extend(ignore_errors)
            if is_broadcom_dnx_device(duthost):
                loganalyzer[duthost.hostname].ignore_regex.extend(DNX_VLAN_MEMBER_TEARDOWN_REGEXES)
    yield


# syncd's side of the same ITEM_NOT_FOUND vlan-member remove on DNX. These
# lines carry no VLAN, so unlike the orchagent pattern they cannot be scoped
# to the storm VLAN.
DNX_VLAN_MEMBER_TEARDOWN_REGEXES = [
    (r".*ERR syncd#syncd:.*SAI_API_VLAN:_brcm_sai_dnx_remove_from_vlan_flood_group:\d+ "
     r"remove port from flood group failed with error Entry not found.*"),
    (r".*ERR syncd#syncd:.*SAI_API_VLAN:brcm_sai_dnx_remove_vlan_member:\d+ "
     r"remove port from vlan flood group failed with error -7.*"),
    (r".*ERR syncd#syncd:.*sendApiResponse: api SAI_COMMON_API_REMOVE failed in syncd mode: "
     r"SAI_STATUS_ITEM_NOT_FOUND.*"),
]


# Multi-die DNX SAI re-adds each learned or moved MAC on every core.
# An add that lands during an FDB flush is rejected by HW (MACT FLUSH_DROP) and
# logged at ERR, and SAI drops it without notifying NOS, so the DBs stay
# consistent. The first line is not specific to multi-die; the repo has no
# die-count check, so it is gated on DNX and, in test_fdb_mac_move, on the
# flush windows.
DNX_FDB_FLUSH_RACE_REGEXES = [
    (r".*ERR syncd#syncd:.*SAI_API_FDB:brcm_sai_bcm_l2_addr_add:\d+ Create FDB failed "
     r"with error Internal error.*"),
    (r".*ERR syncd#syncd:.*SAI_API_FDB:brcm_sai_fdb_event_handler_for_multi_die_system:\d+ "
     r"Error\(-1\) (Moving|Learning) FDB.*"),
]
FLUSH_MARKER_TAG = "fdb_mac_move"
FLUSH_RACE_EXTRACT_PATH = "/tmp/fdb_mac_move_flush_race.log"


def _ignore_dnx_fdb_flush_race(duthost, loganalyzer):
    """Add DNX_FDB_FLUSH_RACE_REGEXES to the test's loganalyzer on DNX. Returns
    True when it did, i.e. when the race lines can occur and are not checked."""
    if not (loganalyzer and is_broadcom_dnx_device(duthost)):
        return False
    loganalyzer[duthost.hostname].ignore_regex.extend(DNX_FDB_FLUSH_RACE_REGEXES)
    return True


def _log_marker(duthost, run_id, marker):
    duthost.shell("logger -t {} '{} {}'".format(FLUSH_MARKER_TAG, run_id, marker))


@contextlib.contextmanager
def _flush_window(duthost, run_id):
    """Bracket an FDB flush with syslog markers. No-op when ``run_id`` is None."""
    if run_id:
        _log_marker(duthost, run_id, "flush-start")
    try:
        yield
    finally:
        if run_id:
            _log_marker(duthost, run_id, "flush-end")


def _flush_race_lines_outside_windows(duthost, run_id):
    """Return the DNX flush-race lines logged after ``run_id``'s begin marker
    but outside its flush windows.

    extract_log stitches the rotated syslog files (.gz included) back together;
    syslog line numbers cannot be used here because rotate_syslog runs
    logrotate -f every 60 s.
    """
    duthost.extract_log(directory='/var/log', file_prefix='syslog',
                        start_string="{} begin".format(run_id),
                        target_filename=FLUSH_RACE_EXTRACT_PATH)
    res = duthost.shell("grep -F -e '{}' -e 'Create FDB failed' -e 'multi_die_system' {}".format(
        run_id, FLUSH_RACE_EXTRACT_PATH), module_ignore_errors=True)
    duthost.file(path=FLUSH_RACE_EXTRACT_PATH, state="absent")
    race = re.compile("|".join(DNX_FDB_FLUSH_RACE_REGEXES))
    outside = []
    in_window = False
    for line in (res.get('stdout') or '').splitlines():
        if "{} flush-start".format(run_id) in line:
            in_window = True
        elif "{} flush-end".format(run_id) in line:
            in_window = False
        elif not in_window and race.match(line):
            outside.append(line)
    return outside


def get_fdb_dict(ptfadapter, vlan_table, dummay_mac_count):
    """
    :param ptfadapter: PTF adapter object
    :param vlan_table: VLAN table map: VLAN subnet -> list of VLAN members
    :return: FDB table map : VLAN member -> MAC addresses set
    """

    fdb = {}
    vlan = list(vlan_table.keys())[0]

    for member in vlan_table[vlan]:
        if 'port_index' not in member or 'tagging_mode' not in member:
            continue
        if not member['port_index']:
            continue

        port_index = member['port_index'][0]

        fdb[port_index] = {}

        dummy_macs = []
        base_mac = BASE_MAC_ADDRESS.format(port_index)
        for i in range(dummay_mac_count):
            mac_address = IntToMac(MacToInt(base_mac) + i)
            dummy_macs.append(mac_address)
        fdb[port_index] = dummy_macs
    return fdb


# rotate_syslog enum-parametrizes this test, so on active-standby dualtor only an enum-ToR marker sets up the mux.
@pytest.mark.dualtor_active_standby_toggle_to_enum_tor_manual_mode
def test_fdb_mac_move(ptfadapter, duthosts, fanouthosts, enum_rand_one_per_hwsku_frontend_hostname, ptfhost,
                      tbinfo, get_function_completeness_level, rotate_syslog, loganalyzer):
    """Learn TOTAL_FDB_ENTRIES MACs on the storm ports, flush, and repeat with
    the MACs moved to the next port.

    On DNX the DNX_FDB_FLUSH_RACE_REGEXES lines are tolerated only between the
    flush-start/flush-end syslog markers and fail the test anywhere else. When
    a flush runs, the test's own MACs were all learned seconds before it; the
    adds that race the flush are for background MACs outside the test VLAN,
    relearned as soon as the flush removes them.
    """
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]
    run_id = None
    if _ignore_dnx_fdb_flush_race(duthost, loganalyzer):
        run_id = "fdb-mac-move-{}".format(int(time.time()))
        _log_marker(duthost, run_id, "begin")

    # Perform FDB clean up before each test
    with _flush_window(duthost, run_id):
        fdb_cleanup(duthosts, enum_rand_one_per_hwsku_frontend_hostname, fanouthosts)

    normalized_level = get_function_completeness_level
    if normalized_level is None:
        normalized_level = "debug"
    loop_times = LOOP_TIMES_LEVEL_MAP[normalized_level]

    conf_facts = duthost.config_facts(host=duthost.hostname, source="persistent")['ansible_facts']
    mg_facts = duthost.get_extended_minigraph_facts(tbinfo)
    router_mac = duthost.facts['router_mac']

    # Provision our own L2 ports rather than depending on the DUT already having
    # a VLAN with members - on an L3-only topology conf_facts has no 'VLAN' key
    # at all. Frames are 802.1Q-tagged with STORM_VLAN_TAG to match.
    vlan_id = STORM_VLAN_TAG
    storm_ports = _select_storm_ports(conf_facts, ptfhost, mg_facts)
    dut_ports = [p[0] for p in storm_ports]
    vlan_table = {vlan_id: [{'port_index': [p[1]], 'tagging_mode': 'tagged'}
                            for p in storm_ports]}
    logger.info("MAC-move test on vlan %d (tagged) with ports %s", vlan_id, storm_ports)

    removed_ips, removed_lags = _provision_l2_storm_ports(
        duthost, conf_facts, vlan_id, dut_ports)
    logger.info("Created VLAN %d with tagged members %s (removed L3 addresses: %s)",
                vlan_id, dut_ports, removed_ips)

    try:
        # reinitialize data plane due to above changes on PTF interfaces
        ptfadapter.reinit()

        vlan_member_count = len(vlan_table[vlan_id])
        total_fdb_entries = min(TOTAL_FDB_ENTRIES, (
                get_crm_resources(duthost, "fdb_entry", "available") - get_crm_resources(duthost, "fdb_entry", "used")))
        dummay_mac_count = int(math.floor(total_fdb_entries / vlan_member_count))

        fdb = get_fdb_dict(ptfadapter, vlan_table, dummay_mac_count)
        port_list = list(fdb.keys())
        dummy_mac_list = list(fdb.values())

        for loop_time in range(0, loop_times):
            port_index_start = (0 + loop_time) % len(port_list)

            # Use actual port numbers from port_list instead of calculating indices
            for i in range(len(port_list)):
                port_index = port_list[(port_index_start + i) % len(port_list)]
                dummy_mac_set = dummy_mac_list[(port_index_start + i) % len(port_list)]
                for dummy_mac in dummy_mac_set:
                    send_arp_request(ptfadapter, port_index, dummy_mac, router_mac, vlan_id)

            time.sleep(FDB_POPULATE_SLEEP_TIMEOUT)
            pytest_assert(
                wait_until(20, 1, 0, lambda: get_fdb_dynamic_mac_count(duthost) > vlan_member_count),
                (
                    "FDB Table Add failed. Expected FDB dynamic MAC count to be greater than {}."
                ).format(vlan_member_count)
            )
            # Flush dataplane
            ptfadapter.dataplane.flush()
            time.sleep(10)
            with _flush_window(duthost, run_id):
                fdb_cleanup(duthosts, enum_rand_one_per_hwsku_frontend_hostname, fanouthosts)
            # Wait for 10 seconds before starting next loop
            time.sleep(10)
    finally:
        with _flush_window(duthost, run_id):
            fdb_cleanup(duthosts, enum_rand_one_per_hwsku_frontend_hostname, fanouthosts)
            _restore_storm_ports(duthost, vlan_id, dut_ports, removed_ips, removed_lags)

    if run_id:
        stray = _flush_race_lines_outside_windows(duthost, run_id)
        pytest_assert(not stray, "DNX FDB flush-race errors outside an FDB flush:\n{}".format(
            "\n".join(stray)))


def _select_storm_ports(conf_facts, ptfhost, mg_facts, count=STORM_L2_PORT_COUNT):
    """Pick up to ``count`` DUT ports to put into L2 for the MAC-move storm.

    Returns a list of ``(dut_port, ptf_idx, ptf_iface)`` tuples, at least
    ``STORM_MIN_L2_PORTS`` long. Selection does not require the DUT to have any
    VLAN configured - :func:`_provision_l2_storm_ports` converts whatever is
    picked. Requirements per port:

      * mapped to a PTF port (``mg_facts['minigraph_ptf_indices']``),
      * admin-up in CONFIG_DB,
      * not a sub-interface parent and not VRF-bound - neither can become a
        VLAN member without extra teardown.

    Ports that are already VLAN members are preferred, since those need no L3
    teardown at all. PortChannel members come last: they are usable, but
    :func:`_provision_l2_storm_ports` has to pull them out of their LAG first.
    All-LAG topologies (t2-single-node-min and friends) map every PTF port to a
    LAG member, so excluding them outright leaves nothing to storm.

    PTF interface names are conventionally ``eth<idx>``; ``ifaces_map`` (when
    present in extra_vars) is used as an override.
    """
    dut_to_ptf = mg_facts.get('minigraph_ptf_indices', {}) or {}
    pytest_assert(dut_to_ptf,
                  "minigraph_ptf_indices is empty; cannot map DUT ports to PTF ports")

    extra_vars = ptfhost.host.options['variable_manager'].extra_vars or {}
    ifaces_map = extra_vars.get("ifaces_map") or {}

    lag_members = set()
    for pc in conf_facts.get('PORTCHANNEL', {}).values():
        lag_members.update(pc.get('members', []))
    vlan_member_ports = set()
    for members in conf_facts.get('VLAN_MEMBER', {}).values():
        vlan_member_ports.update(members.keys())
    subintf_parents = set(
        k.split('.', 1)[0] for k in conf_facts.get('VLAN_SUB_INTERFACE', {}) if '.' in k)
    interfaces = conf_facts.get('INTERFACE', {})
    ports = conf_facts.get('PORT', {})

    preferred, fallback, lag_fallback = [], [], []
    for name in sorted(dut_to_ptf, key=lambda p: dut_to_ptf[p]):
        if name in subintf_parents:
            continue
        # Recycle/inband ports (role Rec/Inb) can be PTF-indexed but cannot join a VLAN.
        if ports.get(name, {}).get('role', 'Ext') != 'Ext':
            continue
        if ports.get(name, {}).get('admin_status', 'down') != 'up':
            continue
        if (interfaces.get(name) or {}).get('vrf_name'):
            continue
        if name in lag_members:
            lag_fallback.append(name)
        else:
            (preferred if name in vlan_member_ports else fallback).append(name)

    selected = (preferred + fallback + lag_fallback)[:count]
    pytest_assert(
        len(selected) >= STORM_MIN_L2_PORTS,
        "Need at least {} admin-up PTF-mapped ports for the MAC-move storm; "
        "got {}".format(STORM_MIN_L2_PORTS, selected)
    )
    return [(name, dut_to_ptf[name],
             ifaces_map.get(dut_to_ptf[name]) or "eth{}".format(dut_to_ptf[name]))
            for name in selected]


def _port_l3_addresses(conf_facts, port):
    """Configured IP prefixes on ``port`` per the INTERFACE table; ``[]`` for a
    port that carries no L3 address."""
    return [k for k in (conf_facts.get('INTERFACE', {}).get(port) or {}) if '/' in k]


def _running_port_mtu(duthost, port):
    # Running CONFIG_DB, not persistent: `config vlan member add` checks the former.
    out = duthost.shell("sonic-db-cli CONFIG_DB HGET 'PORT|{}' mtu".format(port))['stdout'].strip()
    return int(out) if out else DEFAULT_VLAN_MTU


def _match_vlan_mtu_to_ports(duthost, vlan_id, dut_ports):
    """Lower ``vlan_id``'s mtu to its smallest member's, since a member's mtu may
    not be below its VLAN's (9100 when unset). MACsec beds run ports at 9068."""
    mtu = min(_running_port_mtu(duthost, port) for port in dut_ports)
    if mtu >= DEFAULT_VLAN_MTU:
        return
    tmpfile = generate_tmpfile(duthost)
    try:
        output = apply_patch(duthost, json_data=[{
            "op": "add",
            "path": "/VLAN/Vlan{}/mtu".format(vlan_id),
            "value": str(mtu),
        }], dest_file=tmpfile)
        expect_op_success(duthost, output)
    finally:
        delete_tmpfile(duthost, tmpfile)


def _provision_l2_storm_ports(duthost, conf_facts, vlan_id, dut_ports):
    """Create ``vlan_id`` and make every port in ``dut_ports`` a tagged member.

    A port is pulled out of its PortChannel and stripped of its L3 addresses
    first - it cannot be a LAG member or routed and a VLAN member at the same
    time. Returns ``(removed_ips, removed_lag_members)``: the ``(port, prefix)``
    and ``(portchannel, port)`` pairs that were undone, to be handed back to
    :func:`_restore_storm_ports`.
    """
    lag_of_port = {}
    for pc, pc_cfg in (conf_facts.get('PORTCHANNEL') or {}).items():
        for member in pc_cfg.get('members', []):
            lag_of_port[member] = pc
    removed_lag_members = []
    removed_ips = []
    try:
        for port in dut_ports:
            pc = lag_of_port.get(port)
            if pc:
                duthost.shell("config portchannel member del {} {}".format(pc, port))
                removed_lag_members.append((pc, port))
        for port in dut_ports:
            for prefix in _port_l3_addresses(conf_facts, port):
                duthost.shell("config interface ip remove {} {}".format(port, prefix))
                removed_ips.append((port, prefix))
        duthost.shell("config vlan add {}".format(vlan_id))
        _match_vlan_mtu_to_ports(duthost, vlan_id, dut_ports)
        for port in dut_ports:
            # `config vlan member add` adds as tagged by default (omit -u).
            duthost.shell("config vlan member add {} {}".format(vlan_id, port))
        time.sleep(STORM_L2_CONFIG_SETTLE_SECONDS)
        return removed_ips, removed_lag_members
    except Exception:
        # A later step failed after some members/IPs were already removed.
        # Unwind with whatever we recorded so the DUT is not left with a
        # half-empty PortChannel; then re-raise so the test still fails.
        _restore_storm_ports(duthost, vlan_id, dut_ports, removed_ips,
                             removed_lag_members)
        raise


def _restore_storm_ports(duthost, vlan_id, dut_ports, removed_ips, removed_lag_members=()):
    """Undo :func:`_provision_l2_storm_ports`: drop the VLAN, then put back any
    L3 addresses and LAG memberships that were removed."""
    # Flush the FDB and let it drain before dropping the membership, so the
    # teardown is not competing with a 12k-entry FDB still being aged out.
    duthost.shell("sonic-clear fdb all", module_ignore_errors=True)
    if not wait_until(STORM_FDB_FLUSH_TIMEOUT, 2, 0,
                      lambda: get_fdb_dynamic_mac_count(duthost) == 0):
        logger.warning("Dynamic FDB entries still present %ds after flush",
                       STORM_FDB_FLUSH_TIMEOUT)
    time.sleep(STORM_FDB_FLUSH_SETTLE_SECONDS)
    for port in dut_ports:
        duthost.shell("config vlan member del {} {}".format(vlan_id, port),
                      module_ignore_errors=True)
    duthost.shell("config vlan del {}".format(vlan_id),
                  module_ignore_errors=True)
    for port, prefix in removed_ips:
        duthost.shell("config interface ip add {} {}".format(port, prefix),
                      module_ignore_errors=True)
    # LAG membership last: the member must be back in the PortChannel before
    # the PortChannel's own L3 address means anything.
    for pc, port in removed_lag_members:
        duthost.shell("config portchannel member add {} {}".format(pc, port),
                      module_ignore_errors=True)


def _start_storm_sender(ptfhost, ifaces, router_mac, vlan_tag=None, pps=None,
                        num_macs=STORM_NUM_MACS, mac_base=STORM_MAC_BASE,
                        side_dwell=0.0):
    """Copy the storm script to ptfhost and launch it in background. Returns the pid.

    ``ifaces`` is the list of PTF interfaces (two or more) the storm rotates
    each source MAC across. If ``vlan_tag`` is provided, frames are 802.1Q-tagged
    with that VID.

    ``pps`` caps the aggregate send rate across all storm interfaces so the storm
    stays just above the rate MAC_MOVE_GUARD needs in order to trip. ``None``
    derives it from the guard config and ``len(ifaces)`` via :func:`_storm_pps`.

    ``side_dwell`` keeps each interface's FDB state visible before moving the
    MACs to the next interface.
    """
    if pps is None:
        pps = _storm_pps(len(ifaces))
    ptfhost.copy(src=STORM_SENDER_LOCAL_PATH, dest=STORM_SENDER_REMOTE_PATH, mode="0755")
    ptfhost.shell("rm -f {}".format(STORM_SENDER_LOG), module_ignore_errors=True)
    vlan_arg = "--vlan-tag {} ".format(vlan_tag) if vlan_tag is not None else ""
    cmd = (
        "nohup python3 {script} --ifaces {ifaces} --router-mac {rmac} "
        "--num-macs {n} --mac-base {base} --report-interval {ri} --pps {pps} "
        "--side-dwell {side_dwell} {vlan}> {log} 2>&1 & echo $!"
    ).format(
        script=STORM_SENDER_REMOTE_PATH, ifaces=",".join(ifaces), rmac=router_mac,
        n=num_macs, base=mac_base, ri=STORM_REPORT_INTERVAL,
        vlan=vlan_arg, pps=pps, side_dwell=side_dwell,
        log=STORM_SENDER_LOG,
    )
    res = ptfhost.shell(cmd)
    pid = res['stdout_lines'][-1].strip()
    pytest_assert(pid.isdigit(), "Failed to launch MAC-move storm sender: {}".format(res['stdout']))
    # Confirm the process is actually alive
    alive = ptfhost.shell("kill -0 {}".format(pid), module_ignore_errors=True)
    pytest_assert(alive.get('rc', 1) == 0,
                  "MAC-move storm sender (pid {}) is not running; log:\n{}".format(
                      pid, ptfhost.shell("cat " + STORM_SENDER_LOG,
                                         module_ignore_errors=True).get('stdout', '')))
    return pid


def _stop_storm_sender(ptfhost, pid):
    ptfhost.shell("kill {} 2>/dev/null || true".format(pid), module_ignore_errors=True)
    # Give it a moment to exit cleanly, then force-kill if still around
    time.sleep(2)
    ptfhost.shell("kill -9 {} 2>/dev/null || true".format(pid), module_ignore_errors=True)


def _apply_mac_move_guard_config(duthost, config):
    """Write the MAC_MOVE_GUARD|GLOBAL entry into CONFIG_DB via sonic-cfggen."""
    duthost.copy(content=json.dumps(config, indent=2),
                 dest=MMG_CONFIG_REMOTE_PATH)
    res = duthost.shell("sonic-cfggen -j {} --write-to-db".format(MMG_CONFIG_REMOTE_PATH))
    pytest_assert(res.get('rc') == 0,
                  "sonic-cfggen failed to apply MAC_MOVE_GUARD config: {}".format(res))


def _remove_mac_move_guard_config(duthost):
    duthost.shell('sonic-db-cli CONFIG_DB DEL "MAC_MOVE_GUARD|GLOBAL"',
                  module_ignore_errors=True)
    duthost.shell("rm -f {}".format(MMG_CONFIG_REMOTE_PATH), module_ignore_errors=True)


def _get_port_oper_status(duthost, port_name):
    """Return APPL_DB PORT_TABLE oper_status for the given DUT port (or '' if unset)."""
    res = duthost.shell(
        'sonic-db-cli APPL_DB HGET "PORT_TABLE:{}" oper_status'.format(port_name),
        module_ignore_errors=True)
    return (res.get('stdout') or '').strip()


def _disabled_ports(duthost, port_names):
    """Return the subset of port_names whose APPL_DB oper_status is 'down'."""
    return [p for p in port_names if _get_port_oper_status(duthost, p) == 'down']


def test_fdb_mac_move_guard_disable_port(duthosts, fanouthosts, rand_one_dut_hostname,
                                         ptfhost, tbinfo, loganalyzer):
    """
    Validate the MAC_MOVE_GUARD feature end-to-end:

      1. Configure a dedicated VLAN with a minimum number of tagged L2 member
         ports (see :func:`_provision_l2_storm_ports`).
      2. Configure MAC_MOVE_GUARD (GLOBAL) with action=DISABLE_PORT,
         threshold=100, detect_interval=20s (20 and 60s on VPP),
         action_interval=120s.
      3. Drive a MAC-move storm from PTF across those ports so the per-MAC move
         count crosses the configured threshold.
      4. Verify that one of the storm ports is disabled by the guard.
      5. Stop the storm and verify the disabled port auto-recovers after
         action_interval (120s).
    """

    fdb_cleanup(duthosts, rand_one_dut_hostname, fanouthosts)

    duthost = duthosts[rand_one_dut_hostname]
    _skip_if_mmg_action_unsupported(duthost, "DISABLE_PORT")
    # The guard's port-down flush races the storm's MOVE and LEARN adds.
    _ignore_dnx_fdb_flush_race(duthost, loganalyzer)
    conf_facts = duthost.config_facts(host=duthost.hostname, source="persistent")['ansible_facts']
    mg_facts = duthost.get_extended_minigraph_facts(tbinfo)
    router_mac = duthost.facts['router_mac']

    vlan_id = STORM_VLAN_TAG
    storm_ports = _select_storm_ports(conf_facts, ptfhost, mg_facts)
    candidate_ports = [p[0] for p in storm_ports]
    ptf_ifaces = [p[2] for p in storm_ports]
    logger.info("MAC_MOVE_GUARD test on vlan %d (tagged) with storm ports %s",
                vlan_id, storm_ports)

    removed_ips, removed_lags = _provision_l2_storm_ports(duthost, conf_facts, vlan_id,
                                                          candidate_ports)
    logger.info("Created VLAN %d with tagged members %s (removed L3 addresses: %s)",
                vlan_id, candidate_ports, removed_ips)
    is_vpp = duthost.facts.get("asic_type") == "vpp"
    mmg_config = VPP_MAC_MOVE_GUARD_CONFIG if is_vpp else MAC_MOVE_GUARD_CONFIG

    pid = None
    try:
        _apply_mac_move_guard_config(duthost, mmg_config)
        logger.info("Applied MAC_MOVE_GUARD config: {}".format(mmg_config))

        pps = _storm_pps(len(ptf_ifaces), VPP_MAC_MOVE_GUARD_THRESHOLD,
                         VPP_MAC_MOVE_GUARD_DETECT_INTERVAL) if is_vpp else None
        pid = _start_storm_sender(
            ptfhost, ptf_ifaces, router_mac, vlan_tag=STORM_VLAN_TAG, pps=pps,
            side_dwell=VPP_STORM_SIDE_DWELL_SECONDS if is_vpp else 0.0)
        logger.info("MAC-move storm sender started on ptfhost (pid={})".format(pid))

        # Phase 1: wait for the guard to disable one of the storm ports.
        pytest_assert(
            wait_until(MMG_TIMEOUT, 1, 0,
                       lambda: bool(_disabled_ports(duthost, candidate_ports))),
            "MAC_MOVE_GUARD did not disable any of {} within {}s"
            .format(candidate_ports, MMG_TIMEOUT)
        )
        first_disabled = _disabled_ports(duthost, candidate_ports)
        # The guard disables one of the ports on which the moves are seen.
        disabled_port = first_disabled[0]
        disable_time = time.time()
        logger.info("MAC_MOVE_GUARD disabled port: {}".format(disabled_port))

        # Phase 2: stop the storm and verify the disabled port auto-recovers
        # after action_interval. The storm is paused so the recovery window is
        # observable - otherwise the per-MAC threshold would be re-crossed
        # within milliseconds of the port coming back up.
        _stop_storm_sender(ptfhost, pid)
        pid = None
        recovery_remaining = max(
            5, MMG_TIMEOUT - int(time.time() - disable_time))
        pytest_assert(
            wait_until(recovery_remaining, 2, 0,
                       lambda: _get_port_oper_status(duthost, disabled_port) == 'up'),
            "Port {} did not recover to oper-up within {}s of being disabled"
            .format(disabled_port, MMG_TIMEOUT)
        )
        logger.info("Port {} recovered to oper-up after action_interval"
                    .format(disabled_port))
    finally:
        if pid is not None:
            _stop_storm_sender(ptfhost, pid)
        tail = ptfhost.shell("tail -n 20 {} || true".format(STORM_SENDER_LOG),
                             module_ignore_errors=True)
        logger.info("storm sender log tail:\n{}".format(tail.get('stdout', '')))
        _remove_mac_move_guard_config(duthost)
        # Force any guard-disabled port back to admin-up so subsequent tests see a clean state.
        for p in candidate_ports:
            duthost.shell("config interface startup {}".format(p),
                          module_ignore_errors=True)
        _restore_storm_ports(duthost, vlan_id, candidate_ports, removed_ips, removed_lags)
        fdb_cleanup(duthosts, rand_one_dut_hostname, fanouthosts)


def _parse_sonic_db_cli_hash(raw):
    """Parse the stdout of ``sonic-db-cli ... HGETALL``.

    sonic-db-cli emits HGETALL as a Python-dict repr (single-quoted, see
    ``formatDictReply`` in swss-common/redisreply.cpp), e.g.
    ``{'action': 'DISABLE_LEARN_ON_MAC', 'acl_entry_id': '0x8000abcd'}``.
    That is NOT valid JSON, so ``json.loads`` would fail. ``ast.literal_eval``
    handles both Python dict repr and JSON-like input (for hash field values,
    which are always strings here, JSON happens to be a Python literal too).
    Returns an empty dict on parse failure (raw is also logged so the caller
    can see what came back).
    """
    s = (raw or '').strip()
    if not s:
        return {}
    try:
        val = ast.literal_eval(s)
    except (ValueError, SyntaxError):
        logger.warning("Could not parse sonic-db-cli hash output: %r", s[:500])
        return {}
    return val if isinstance(val, dict) else {}


def _asic_db_key_exists(duthost, key):
    res = duthost.shell(
        'sonic-db-cli ASIC_DB EXISTS "{}"'.format(key),
        module_ignore_errors=True)
    return (res.get('stdout') or '').strip() == '1'


def _asic_db_hgetall(duthost, key):
    res = duthost.shell(
        'sonic-db-cli ASIC_DB HGETALL "{}"'.format(key),
        module_ignore_errors=True)
    return _parse_sonic_db_cli_hash(res.get('stdout'))


def _asic_db_keys(duthost, pattern):
    """Return the list of ASIC_DB keys matching ``pattern`` (Redis KEYS glob)."""
    res = duthost.shell(
        "sonic-db-cli ASIC_DB KEYS '{}'".format(pattern),
        module_ignore_errors=True)
    out = (res.get('stdout') or '').strip()
    return [k.strip() for k in out.splitlines() if k.strip()] if out else []


def _find_learn_disable_acl_table(duthost):
    """Return ``(bare_hex_oid, expected_stage)`` for the ACL table macmoveguard
    bound to a switch ACL slot, or ``(None, None)`` if neither slot is bound.

    The stage is platform-dependent: macmoveguard probes
    ``SAI_ACL_ACTION_TYPE_SET_DO_NOT_LEARN`` at PRE_INGRESS first (XGS/VFP) and
    falls back to INGRESS on platforms with no PRE_INGRESS ACL stage
    (broadcom-dnx / iPMF), binding the table to the matching switch slot. So we
    check both slots rather than assuming PRE_INGRESS.

    Used by the DLOMWA test to discover the table OID without consulting
    STATE_DB. The orch creates the table and writes the bind at config-apply
    time, so this becomes non-null as soon as the
    ``DISABLE_LEARN_ON_MAC_WITH_ACL`` action is configured.
    """
    for sw_key in _asic_db_keys(duthost, "ASIC_STATE:SAI_OBJECT_TYPE_SWITCH:*"):
        attrs = _asic_db_hgetall(duthost, sw_key)
        for slot, stage in (('SAI_SWITCH_ATTR_PRE_INGRESS_ACL',
                             'SAI_ACL_STAGE_PRE_INGRESS'),
                            ('SAI_SWITCH_ATTR_INGRESS_ACL',
                             'SAI_ACL_STAGE_INGRESS')):
            raw = attrs.get(slot)
            if not raw or not raw.startswith('oid:'):
                continue
            oid = raw[len('oid:'):]
            if not oid or oid == '0x0':
                continue
            # Nothing else binds the PRE_INGRESS slot, but the INGRESS slot is
            # shared with regular switch-bound ACLs, so match our table's
            # action-type signature before claiming it as ours.
            if stage == 'SAI_ACL_STAGE_INGRESS' and not _acl_table_sets_do_not_learn(duthost, oid):
                continue
            return oid, stage
    return None, None


def _acl_table_sets_do_not_learn(duthost, table_oid):
    """True if the ASIC_DB ACL table ``table_oid`` (bare hex) advertises
    ``SAI_ACL_ACTION_TYPE_SET_DO_NOT_LEARN`` in its action-type list."""
    attrs = _asic_db_hgetall(
        duthost, "ASIC_STATE:SAI_OBJECT_TYPE_ACL_TABLE:oid:" + table_oid)
    return 'SAI_ACL_ACTION_TYPE_SET_DO_NOT_LEARN' in attrs.get(
        'SAI_ACL_TABLE_ATTR_ACL_ACTION_TYPE_LIST', '')


def _find_dlomwa_acl_entry(duthost, table_oid):
    """Return ``(entry_oid, attrs)`` for any ASIC_DB ACL entry whose
    ``SAI_ACL_ENTRY_ATTR_TABLE_ID`` references ``table_oid`` (a bare hex
    string). Returns ``(None, None)`` if no such entry exists yet.

    Used by the DLOMWA test to discover a bad-MAC ACL entry that the orch
    has installed in response to the storm.
    """
    expected_table_id = "oid:" + table_oid
    for entry_key in _asic_db_keys(
            duthost, "ASIC_STATE:SAI_OBJECT_TYPE_ACL_ENTRY:*"):
        attrs = _asic_db_hgetall(duthost, entry_key)
        if attrs.get('SAI_ACL_ENTRY_ATTR_TABLE_ID') != expected_table_id:
            continue
        prefix = "ASIC_STATE:SAI_OBJECT_TYPE_ACL_ENTRY:oid:"
        if not entry_key.startswith(prefix):
            continue
        return entry_key[len(prefix):], attrs
    return None, None


def _syslog_line_count(duthost):
    res = duthost.shell("sudo wc -l /var/log/syslog | awk '{print $1}'",
                        module_ignore_errors=True)
    try:
        return int((res.get('stdout') or '0').strip())
    except ValueError:
        return 0


def _get_orchagent_loglevel(duthost):
    """Return the current LOGLEVEL_DB value for orchagent, or '' if unset
    (i.e., the binary's compiled-in default — NOTICE)."""
    res = duthost.shell(
        'sonic-db-cli LOGLEVEL_DB HGET "orchagent" "LOGLEVEL"',
        module_ignore_errors=True)
    return (res.get('stdout') or '').strip()


def _set_orchagent_loglevel(duthost, level):
    """Set orchagent's log level via LOGLEVEL_DB. swss-common's logger
    watches that table and applies changes without a restart. Pass ``None``
    or '' to clear the override (reverts to the binary default)."""
    if level:
        duthost.shell(
            'sonic-db-cli LOGLEVEL_DB HSET "orchagent" "LOGLEVEL" "{}"'.format(level),
            module_ignore_errors=True)
    else:
        duthost.shell(
            'sonic-db-cli LOGLEVEL_DB HDEL "orchagent" "LOGLEVEL"',
            module_ignore_errors=True)


def _mmg_action_supported(duthost, action):
    """Return whether MAC_MOVE_GUARD supports ``action`` per the capability
    row macmoveguardorch publishes to STATE_DB at orchagent init.

    Layout in STATE_DB:
        MMG_CAPABILITY_TABLE|ACTIONS
            DISABLE_PORT:                  "true"
            DISABLE_LEARN_ON_MAC_WITH_ACL: "true" | "false"
            ... (one field per known action)

    Returns:
      True  - row present and ``action`` is listed with value "true"
      False - row present but ``action`` is absent or set to anything
              other than "true" (action not supported on this platform
              or this image)
      None  - row absent entirely (MAC_MOVE_GUARD feature is not present
              in this image — orchagent does not contain macmoveguardorch
              or the capability publish step has not run yet)
    """
    res = duthost.shell(
        'sonic-db-cli STATE_DB HGETALL "MMG_CAPABILITY_TABLE|ACTIONS"',
        module_ignore_errors=True)
    parsed = _parse_sonic_db_cli_hash(res.get('stdout'))
    if not parsed:
        return None
    val = parsed.get(action)
    if val is None:
        return False
    return val.strip().lower() == 'true'


def _skip_if_mmg_action_unsupported(duthost, action):
    """Skip the calling test if MAC_MOVE_GUARD ``action`` is not supported.

    Treats both "capability row absent" (MMG not in this image) and "row
    present but action not listed as 'true'" as unsupported.
    """
    if _mmg_action_supported(duthost, action) is not True:
        pytest.skip(
            "MAC_MOVE_GUARD action '{}' is not supported".format(action))


def _count_syslog_matches_in_range(duthost, start_line, end_line, regex):
    """Count /var/log/syslog lines in the inclusive 1-indexed range
    [start_line, end_line] that match ``regex`` (a precompiled
    :class:`re.Pattern`).

    Returns 0 if the range is empty (``end_line < start_line``). If the
    file rotated and ``end_line`` is now below ``start_line`` (line
    numbering reset), the caller should handle that by re-anchoring; this
    helper just reports zero matches for the empty range.

    The regex is applied in Python rather than via ``grep`` on the DUT so
    the pattern text never appears in the remote shell command. SONiC's
    sudo / sshd audit logging echoes executed commands back into
    /var/log/syslog; if the pattern were on the command line, every poll
    would log its own search string and the next poll would match it,
    producing a spurious +1 in the match count per iteration.
    """
    if end_line < start_line:
        return 0
    cmd = "sudo sed -n '{},{}p' /var/log/syslog 2>/dev/null".format(
        start_line, end_line)
    res = duthost.shell(cmd, module_ignore_errors=True)
    out = res.get('stdout') or ''
    return sum(1 for line in out.splitlines() if regex.search(line))


#  Quiescence window: once the ACL entry takes effect, orchagent should stop
#  emitting "BAD MAC ... continues to move" for the tracked MAC. The test
#  polls syslog and considers the system quiescent if no new matching lines
#  appear for this many consecutive seconds.
LEARN_DISABLE_LOG_QUIESCE_SECONDS = 60

# Upper bound on how long to wait for orchagent to reach the quiescent state
# while the storm is still running. Sized for slow platforms and long FDB
# notification queues; well below DISABLE_LEARN_ON_MAC_ACTION_INTERVAL so the
# bad MAC cannot age out underneath us.
LEARN_DISABLE_QUIESCE_TIMEOUT_SECONDS = 300

# Polling cadence for the quiescence loop.
LEARN_DISABLE_QUIESCE_POLL_SECONDS = 5


def test_fdb_mac_move_guard_disable_mac_learning(duthosts, fanouthosts,
                                                 rand_one_dut_hostname,
                                                 ptfhost, tbinfo):
    """
    Validate the MAC_MOVE_GUARD DISABLE_LEARN_ON_MAC_WITH_ACL action.
    All assertions are made against ASIC_DB; DLOMWA writes nothing to
    STATE_DB.

      0. Configure a dedicated VLAN with a minimum number of tagged L2 member
         ports (see :func:`_provision_l2_storm_ports`) and use those to cause
         the MAC moves.
      1. Configure MAC_MOVE_GUARD with action=DISABLE_LEARN_ON_MAC_WITH_ACL
         and a long action_interval so the bad MAC cannot age out while we
         observe orchagent behaviour.
      2. Wait for the orch to create the learn-disable ACL table and bind it
         to its stage's switch ACL slot (PRE_INGRESS on XGS, INGRESS on
         broadcom-dnx); capture its OID. Verify the table's stage / match
         fields / action_list in ASIC_DB.
      3. Drive a MAC-move storm so a per-MAC threshold is crossed; wait
         for an ACL entry to appear in ASIC_DB whose TABLE_ID points at
         our table. Extract its SRC_MAC as the tracked MAC and verify the
         remaining attributes (OUTER_VLAN_ID, SET_DO_NOT_LEARN action).
      4. With the storm still running, poll syslog for "BAD MAC ...
         continues to move" lines for the tracked MAC and wait until no new
         such lines have appeared for a full quiescence window. This proves
         that once the ACL entry takes effect, orchagent stops re-flagging
         the MAC.
      5. Stop the storm.
      6. Reconfigure MAC_MOVE_GUARD with a short action_interval so the
         tracked MAC's ACL entry ages out promptly; verify it has been
         removed from ASIC_DB.
    """

    fdb_cleanup(duthosts, rand_one_dut_hostname, fanouthosts)

    duthost = duthosts[rand_one_dut_hostname]
    conf_facts = duthost.config_facts(host=duthost.hostname,
                                      source="persistent")['ansible_facts']
    mg_facts = duthost.get_extended_minigraph_facts(tbinfo)
    router_mac = duthost.facts['router_mac']

    _skip_if_mmg_action_unsupported(duthost, "DISABLE_LEARN_ON_MAC_WITH_ACL")

    # The storm tags frames with STORM_VLAN_TAG; the DUT classifies them into
    # that VLAN at ingress (the storm ports are made tagged members of it), so
    # all FDB moves and the ACL entry are scoped to STORM_VLAN_TAG.
    vlan_id = STORM_VLAN_TAG
    storm_ports = _select_storm_ports(conf_facts, ptfhost, mg_facts)
    vlan_members = [p[0] for p in storm_ports]
    ptf_ifaces = [p[2] for p in storm_ports]
    logger.info("DISABLE_LEARN_ON_MAC test on vlan %d (tagged) with storm ports %s",
                vlan_id, storm_ports)

    removed_ips, removed_lags = _provision_l2_storm_ports(duthost, conf_facts, vlan_id,
                                                          vlan_members)
    logger.info("Created VLAN %d with tagged members %s (removed L3 addresses: %s)",
                vlan_id, vlan_members, removed_ips)

    original_loglevel = _get_orchagent_loglevel(duthost)
    pid = None
    rate_limit_edited = []
    try:
        _apply_mac_move_guard_config(duthost, DISABLE_LEARN_ON_MAC_GUARD_CONFIG)
        logger.info("Applied MAC_MOVE_GUARD config: %s",
                    DISABLE_LEARN_ON_MAC_GUARD_CONFIG)

        # Disable rsyslog rate-limiting in swss container(s) so the quiet-tail
        # assertion in PHASE 4 is not skewed by dropped "continues to move" lines.
        rate_limit_edited = disable_swss_rsyslog_rate_limit(duthost)
        logger.info("Disabled swss rsyslog rate-limiting on containers: %s",
                    rate_limit_edited)

        # The "BAD MAC ... continues to move" log used by the PHASE 4 quiescence
        # check is emitted at INFO level by macmoveguardorch (NOTICE would flood
        # the log under a real storm). Bump orchagent's log level to INFO so
        # those lines reach syslog while the test is running.
        _set_orchagent_loglevel(duthost, "INFO")
        logger.info("Bumped orchagent log level to INFO (was %r)",
                    original_loglevel or "default")

        is_vpp = duthost.facts.get("asic_type") == "vpp"
        side_dwell = VPP_STORM_SIDE_DWELL_SECONDS if is_vpp else 0.0
        pid = _start_storm_sender(ptfhost, ptf_ifaces, router_mac,
                                  vlan_tag=STORM_VLAN_TAG, side_dwell=side_dwell)
        logger.info("MAC-move storm sender started on ptfhost (pid=%s, vlan_tag=%d)",
                    pid, STORM_VLAN_TAG)

        # Phase 1: wait for the orch to create the learn-disable ACL table and
        # bind it to the switch ACL slot for its stage. This happens at
        # config-apply time (independently of any storm-induced detection),
        # so it's the earliest observable proof that the DLOMWA action is
        # active. Captures the table OID we'll need for Phases 2 and 3, plus
        # the stage the platform resolved to.
        logger.info("===== PHASE 1: waiting (up to %ds) for learn-disable ACL "
                    "table to be created and bound in ASIC_DB =====",
                    MMG_TIMEOUT)
        acl_table_oid_holder = {}

        def _table_bound():
            oid, stage = _find_learn_disable_acl_table(duthost)
            if oid:
                acl_table_oid_holder['oid'] = oid
                acl_table_oid_holder['stage'] = stage
                return True
            return False

        pytest_assert(
            wait_until(MMG_TIMEOUT, 2, 0, _table_bound),
            "MAC_MOVE_GUARD did not bind a learn-disable ACL table within {}s"
            .format(MMG_TIMEOUT)
        )
        acl_table_oid = acl_table_oid_holder['oid']
        expected_acl_stage = acl_table_oid_holder['stage']
        logger.info("===== PHASE 1: DONE (learn-disable ACL table OID: %s, "
                    "stage: %s) =====", acl_table_oid, expected_acl_stage)

        # Phase 2: verify the shared ACL table exists in ASIC_DB with the
        # expected stage, match fields, and action_list.
        logger.info("===== PHASE 2: verifying ACL table %s in ASIC_DB =====",
                    acl_table_oid)
        # _find_learn_disable_acl_table returns the OID as bare hex; ASIC_DB
        # keys it with the "oid:" prefix.
        table_key = ("ASIC_STATE:SAI_OBJECT_TYPE_ACL_TABLE:oid:" +
                     acl_table_oid)
        pytest_assert(_asic_db_key_exists(duthost, table_key),
                      "ACL table {} not present in ASIC_DB".format(table_key))
        table_attrs = _asic_db_hgetall(duthost, table_key)
        # The table's stage must agree with the switch ACL slot it was bound to
        # (PRE_INGRESS/VFP on XGS, INGRESS/iPMF on broadcom-dnx).
        pytest_assert(
            table_attrs.get('SAI_ACL_TABLE_ATTR_ACL_STAGE') == expected_acl_stage,
            "ACL table {} stage is not {}: {}"
            .format(table_key, expected_acl_stage, table_attrs)
        )
        for fld in ('SAI_ACL_TABLE_ATTR_FIELD_SRC_MAC',
                    'SAI_ACL_TABLE_ATTR_FIELD_OUTER_VLAN_ID'):
            pytest_assert(
                table_attrs.get(fld) == 'true',
                "ACL table {} missing match field {}: {}"
                .format(table_key, fld, table_attrs)
            )
        # macmoveguardorch installs the table with action_list =
        # { SAI_ACL_ACTION_TYPE_SET_DO_NOT_LEARN }.
        action_type_list = table_attrs.get(
            'SAI_ACL_TABLE_ATTR_ACL_ACTION_TYPE_LIST', '')
        pytest_assert(
            'SAI_ACL_ACTION_TYPE_SET_DO_NOT_LEARN' in action_type_list,
            "ACL table {} action-type list missing SET_DO_NOT_LEARN: {}"
            .format(table_key, action_type_list)
        )
        logger.info("===== PHASE 2: DONE (ACL table attributes verified) =====")

        # Phase 3: wait until the storm pushes at least one MAC over the
        # threshold and the orch installs an ACL entry against our table.
        # The bad-MAC OID is unknown a priori, so we discover the first
        # entry whose TABLE_ID points at acl_table_oid and use its SRC_MAC
        # as the tracked MAC for subsequent phases.
        logger.info("===== PHASE 3: waiting (up to %ds) for a per-MAC ACL "
                    "entry against table %s =====",
                    MMG_TIMEOUT, acl_table_oid)
        entry_holder = {}

        def _entry_installed():
            entry_oid, attrs = _find_dlomwa_acl_entry(duthost, acl_table_oid)
            if entry_oid:
                entry_holder['oid'] = entry_oid
                entry_holder['attrs'] = attrs
                return True
            return False

        pytest_assert(
            wait_until(MMG_TIMEOUT, 2, 0, _entry_installed),
            "No ACL entry referencing table {} appeared in ASIC_DB within {}s"
            .format(acl_table_oid, MMG_TIMEOUT)
        )
        acl_entry_oid = entry_holder['oid']
        entry_attrs = entry_holder['attrs']
        entry_key = ("ASIC_STATE:SAI_OBJECT_TYPE_ACL_ENTRY:oid:" +
                     acl_entry_oid)

        # SRC_MAC attribute is stored as "<mac>&mask=<mask>"; parse the MAC.
        src_mac_attr = entry_attrs.get(
            'SAI_ACL_ENTRY_ATTR_FIELD_SRC_MAC', '')
        target_mac = src_mac_attr.split('&', 1)[0].strip().lower()
        pytest_assert(
            target_mac,
            "ACL entry {} has empty/unparseable SRC_MAC field: {!r}"
            .format(entry_key, src_mac_attr)
        )

        vlan_attr = entry_attrs.get(
            'SAI_ACL_ENTRY_ATTR_FIELD_OUTER_VLAN_ID', '')
        pytest_assert(
            str(vlan_id) in vlan_attr,
            "ACL entry {} OUTER_VLAN_ID field {} does not match vlan {}"
            .format(entry_key, vlan_attr, vlan_id)
        )
        pytest_assert(
            'SAI_ACL_ENTRY_ATTR_ACTION_SET_DO_NOT_LEARN' in entry_attrs,
            "ACL entry {} missing ACTION_SET_DO_NOT_LEARN: {}"
            .format(entry_key, entry_attrs)
        )
        logger.info("ACL entry %s for bad MAC %s verified in ASIC_DB",
                    acl_entry_oid, target_mac)
        logger.info("===== PHASE 3: DONE (ACL entry attributes verified) =====")

        # Phase 4: with the storm still running, poll syslog and wait until
        # orchagent has emitted no new "BAD MAC ... continues to move" lines
        # for the tracked MAC for a full LEARN_DISABLE_LOG_QUIESCE_SECONDS
        # window. That proves the ACL entry has taken effect.
        logger.info("===== PHASE 4: waiting for orchagent to go quiet on "
                    "'continues to move' for %s (no new line for %ds; "
                    "overall timeout %ds, storm still running) =====",
                    target_mac, LEARN_DISABLE_LOG_QUIESCE_SECONDS,
                    LEARN_DISABLE_QUIESCE_TIMEOUT_SECONDS)

        log_regex = re.compile("BAD MAC " + target_mac + ".*continues to move")
        # Incremental cursor: only the new line range [last_line+1, cur_line]
        # is fetched each iteration, so we transfer just the syslog delta
        # rather than re-pulling everything since the baseline.
        last_line = _syslog_line_count(duthost)
        match_total = 0
        last_change_ts = time.time()
        quiesce_deadline = last_change_ts + \
            LEARN_DISABLE_QUIESCE_TIMEOUT_SECONDS
        quiesced = False
        while time.time() < quiesce_deadline:
            time.sleep(LEARN_DISABLE_QUIESCE_POLL_SECONDS)
            cur_line = _syslog_line_count(duthost)
            # Guard against log rotation (cur_line < last_line). Treat the
            # new file's lines from 1..cur_line as the next range to scan;
            # we may miss anything that was in the rotated-away tail, but
            # we won't run sed against bogus line numbers.
            if cur_line < last_line:
                logger.warning("syslog appears to have rotated "
                               "(line count %d -> %d); re-anchoring",
                               last_line, cur_line)
                last_line = 0
            new_matches = _count_syslog_matches_in_range(
                duthost, last_line + 1, cur_line, log_regex)
            last_line = cur_line
            now = time.time()
            if new_matches > 0:
                match_total += new_matches
                logger.info("'continues to move' for %s: +%d new "
                            "(total %d, elapsed %.0fs)", target_mac,
                            new_matches, match_total,
                            now - last_change_ts)
                last_change_ts = now
                continue
            silent_for = now - last_change_ts
            logger.info("'continues to move' for %s: no new matches "
                        "(total %d, silent for %.0fs/%ds)",
                        target_mac, match_total, silent_for,
                        LEARN_DISABLE_LOG_QUIESCE_SECONDS)
            if silent_for >= LEARN_DISABLE_LOG_QUIESCE_SECONDS:
                quiesced = True
                break
        pytest_assert(
            quiesced,
            "Orchagent never went quiet on 'continues to move' for {} "
            "within {}s (total matches {}, silent for {:.0f}s)".format(
                target_mac, LEARN_DISABLE_QUIESCE_TIMEOUT_SECONDS,
                match_total, time.time() - last_change_ts)
        )
        logger.info("===== PHASE 4: DONE (no new 'continues to move' for "
                    "%s for %ds) =====", target_mac,
                    LEARN_DISABLE_LOG_QUIESCE_SECONDS)

        # Phase 5: stop the storm, then reconfigure MAC_MOVE_GUARD with a
        # short action_interval so the tracking entry / ACL entry age out
        # promptly, and verify they are removed.
        logger.info("===== PHASE 5: stopping storm sender (pid=%s) =====",
                    pid)
        _stop_storm_sender(ptfhost, pid)
        pid = None
        logger.info("===== PHASE 5: DONE (storm stopped) =====")

        logger.info("===== PHASE 6: reapplying MAC_MOVE_GUARD with "
                    "action_interval=%ds and waiting for cleanup =====",
                    DISABLE_LEARN_ON_MAC_CLEANUP_ACTION_INTERVAL)
        _apply_mac_move_guard_config(
            duthost, DISABLE_LEARN_ON_MAC_CLEANUP_GUARD_CONFIG)
        logger.info("Reapplied MAC_MOVE_GUARD config: %s",
                    DISABLE_LEARN_ON_MAC_CLEANUP_GUARD_CONFIG)

        # Allow the new action_interval (plus a generous grace period for
        # the orchagent recovery tick) for the entry to age out.
        cleanup_timeout = DISABLE_LEARN_ON_MAC_CLEANUP_ACTION_INTERVAL + 60
        pytest_assert(
            wait_until(cleanup_timeout, 5, 0,
                       lambda: not _asic_db_key_exists(duthost, entry_key)),
            "ACL entry {} for bad MAC {} was not removed from ASIC_DB "
            "within {}s after reconfiguring action_interval={}s"
            .format(entry_key, target_mac, cleanup_timeout,
                    DISABLE_LEARN_ON_MAC_CLEANUP_ACTION_INTERVAL)
        )
        logger.info("ACL entry %s cleaned up after reconfigured "
                    "action_interval", acl_entry_oid)
        logger.info("===== PHASE 6: DONE (cleanup verified) =====")
    finally:
        if pid is not None:
            _stop_storm_sender(ptfhost, pid)
        tail = ptfhost.shell("tail -n 20 {} || true".format(STORM_SENDER_LOG),
                             module_ignore_errors=True)
        logger.info("storm sender log tail:\n%s", tail.get('stdout', ''))
        _remove_mac_move_guard_config(duthost)
        _set_orchagent_loglevel(duthost, original_loglevel)
        restore_swss_rsyslog_rate_limit(duthost, rate_limit_edited)
        _restore_storm_ports(duthost, vlan_id, vlan_members, removed_ips, removed_lags)
        fdb_cleanup(duthosts, rand_one_dut_hostname, fanouthosts)
