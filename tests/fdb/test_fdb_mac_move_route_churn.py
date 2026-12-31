# Copyright 2026 Nexthop Systems Inc. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""MAC moves of L3 neighbors during route add/remove churn.

Moving a neighbor's MAC between ports updates that neighbor's next hop in
hardware while routes through those neighbors are being added and removed.
A platform that does not serialize these two hardware updates can corrupt its
route table, so that a later route operation crashes syncd.
"""
import ipaddress
import logging
import time

import pytest
from _pytest.outcomes import OutcomeException

from tests.common.config_reload import config_reload
from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import wait_until
from .test_fdb_mac_move import (
    _provision_l2_storm_ports,
    _restore_storm_ports,
    _select_storm_ports,
    _start_storm_sender,
    _stop_storm_sender,
    STORM_REPORT_INTERVAL,
    STORM_SENDER_LOG,
)
from .utils import IntToMac, MacToInt

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology('any'),
    # The storm floods syslog with MAC-move/ARP noise; failures are judged by
    # the targeted checks below instead.
    pytest.mark.disable_loganalyzer,
]

VLAN_ID = 3999
SVI_PREFIX = "10.98.0.1/22"
NEIGH_BASE = ipaddress.ip_address("10.98.0.10")
ROUTE_BASE = ipaddress.ip_address("198.18.0.0")
NUM_NEIGHBORS = 1000
NEIGH_MAC_BASE = "02:56:00:00:00:00"
STORM_PPS = 100000
# Below this rate the storm is treated as stalled; the threshold leaves
# headroom for pacing jitter on the PTF host.
STORM_MIN_PPS = STORM_PPS // 4
ROUTE_HOLD_SECONDS = 2
# Bounds the wait for all routes to reach or leave ASIC_DB; independent of the
# hold so a short hold does not report slow programming as a missed cycle.
ROUTE_PROGRAM_TIMEOUT = 60
IP_BATCH_LINES = 400
# Each cycle moves the neighbors to fresh MACs and restarts the storm on them, so every cycle repeats
# the storm-start burst: learn-thread FEC updates while the cycle's routes are written.
# Upper bound on the storm getting all of a cycle's new neighbor MACs learned.
STORM_LEARN_WARMUP = 180

# Each round churns for ROUND_CHURN_SECONDS, then tears down and reloads the
# config. Crashes cluster in the first minutes after a storm starts, and the
# reload's route-table teardown trips on corruption the churn left latent, so
# short rounds beat one long run.
ROUND_CHURN_SECONDS = 300
DEFAULT_LEVEL = 'confident'
ROUNDS_LEVEL_MAP = {
    'debug': 1,
    'basic': 1,
    'confident': 2,
    'thorough': 5,
    'diagnose': 10,
}

# Route or next-hop programming errors reported by syncd.
FAILURE_REGEX = r"(ERR|CRIT|ALERT|EMERG) syncd[#]syncd: .*SAI_API_(ROUTE|NEIGHBOR|NEXT_HOP)\b"


def _neighbors(mac_base=NEIGH_MAC_BASE):
    mac_base = MacToInt(mac_base)
    return [(NEIGH_BASE + i, IntToMac(mac_base + i)) for i in range(NUM_NEIGHBORS)]


def _ip_batch(duthost, lines):
    for start in range(0, len(lines), IP_BATCH_LINES):
        chunk = "\n".join(lines[start:start + IP_BATCH_LINES])
        duthost.shell("sudo ip -force -batch - <<'EOF'\n{}\nEOF".format(chunk),
                      module_ignore_errors=True)


def _set_neighbors(duthost, neighbors, action):
    dev = "Vlan{}".format(VLAN_ID)
    if action == "add":
        lines = ["neigh replace {} lladdr {} dev {} nud permanent".format(ip, mac, dev)
                 for ip, mac in neighbors]
    else:
        lines = ["neigh del {} dev {}".format(ip, dev) for ip, _ in neighbors]
    _ip_batch(duthost, lines)


def _set_routes(duthost, neighbors, action):
    verb = "replace" if action == "add" else "del"
    lines = ["route {} {}/32 via {}".format(verb, ROUTE_BASE + i, ip)
             for i, (ip, _) in enumerate(neighbors)]
    _ip_batch(duthost, lines)


def _asic_route_count(duthost):
    # -1 on a failed read, so it never passes for "all routes removed".
    res = duthost.shell(
        "sonic-db-cli ASIC_DB KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:*\"dest\":\"198.18.*'",
        module_ignore_errors=True)
    if res['rc'] != 0:
        return -1
    return sum(1 for line in res['stdout_lines'] if '"dest"' in line)


def _syncd_state(duthost):
    # A dead syncd may be restarted (autorestart on) or leave the container
    # stopped or running without the process (autorestart off); detect all.
    started = duthost.shell("docker inspect -f '{{.State.StartedAt}}' syncd",
                            module_ignore_errors=True)['stdout'].strip()
    alive = duthost.shell("docker exec syncd pgrep -x syncd",
                          module_ignore_errors=True)['rc'] == 0
    return started, alive


def _orchagent_alive(duthost):
    return duthost.shell("docker exec swss pgrep -x orchagent", module_ignore_errors=True)['rc'] == 0


def _crash_cores(duthost):
    # Names, not a count: core cleanup can delete old cores while new ones appear.
    out = duthost.shell("ls /var/core/ 2>/dev/null | grep -E '^(syncd|orchagent)' || true")['stdout']
    return set(out.split())


def _failure_lines(duthost):
    # Read rotated files too: the storm can rotate syslog mid-test. Returned as
    # a set so a line read twice during rotation counts once, and comparing
    # against the baseline set ignores pre-existing lines rotating away.
    # "syncd[#]" keeps the syslog record of this very command from matching.
    out = duthost.shell(
        "sudo zgrep -hE '{}' /var/log/syslog* 2>/dev/null".format(FAILURE_REGEX),
        module_ignore_errors=True)['stdout']
    return set(line for line in out.splitlines() if line.strip())


def _storm_status(ptfhost, pid, started):
    """Return (ok, detail). The sender logs "pkts=<n> pps=<rate>" every
    STORM_REPORT_INTERVAL and keeps looping on send errors, so a live process
    alone does not prove frames are leaving; require the log to have been
    written within two intervals, a rate report once an interval has passed since
    ``started``, a sufficient last rate and no send errors."""
    alive = ptfhost.shell("kill -0 {}".format(pid), module_ignore_errors=True)['rc'] == 0
    res = ptfhost.shell("echo $(( $(date +%s) - $(stat -c %Y {log}) )); cat {log}".format(log=STORM_SENDER_LOG),
                        module_ignore_errors=True)
    lines = res['stdout'].splitlines()
    log_age = int(lines[0]) if lines and lines[0].lstrip('-').isdigit() else None
    rates = [int(line.split("pps=")[1]) for line in lines if line.startswith("pkts=") and "pps=" in line]
    send_errors = sum(1 for line in lines if line.startswith("send error"))
    last_pps = rates[-1] if rates else 0
    fresh = log_age is not None and log_age <= 2 * STORM_REPORT_INTERVAL
    # Slack for the sender's start-up and for a report that lands at the end of a send round.
    reported = rates or time.time() - started < STORM_REPORT_INTERVAL + 5
    ok = alive and fresh and reported and (not rates or last_pps >= STORM_MIN_PPS) and send_errors == 0
    detail = "alive={} log_age={}s reports={} last_pps={} send_errors={}".format(
        alive, log_age, len(rates), last_pps, send_errors)
    return ok, detail


def _learned_neighbor_macs(duthost, samples=3, mac_base=NEIGH_MAC_BASE):
    # A single FDB snapshot can catch a MAC mid-move, so count the union of
    # a few snapshots.
    out = duthost.shell(
        "for i in $(seq {n}); do show mac -v {vlan}; sleep 1; done | grep -oi '{prefix}[0-9a-f:]*'".format(
            n=samples, vlan=VLAN_ID, prefix=mac_base[:9]),
        module_ignore_errors=True)['stdout']
    return len(set(out.lower().split()))


def _dut_health(duthost, baseline):
    started, alive = _syncd_state(duthost)
    return {
        "syncd_alive": alive,
        "orchagent_alive": _orchagent_alive(duthost),
        "syncd_restarted": started != baseline["syncd_started_at"],
        "new_crash_cores": sorted(_crash_cores(duthost) - baseline["crash_cores"]),
        "new_failure_lines": _failure_lines(duthost) - baseline["failure_lines"],
    }


def _crashed(health):
    return not (health["syncd_alive"] and health["orchagent_alive"]) \
        or health["syncd_restarted"] or bool(health["new_crash_cores"])


def _churn_round(duthost, ptfhost, conf_facts, dut_ports, ptf_ifaces, label, first_cycle):
    """Churn for ROUND_CHURN_SECONDS, then tear down and reload the config.

    Fails at once on a crash or a stalled storm. Returns (cycles run, failure
    lines, missed cycles, syncd or orchagent cores written during the teardown or
    reload)."""
    neighbors = _neighbors()
    mac_base = NEIGH_MAC_BASE
    baseline = {
        "syncd_started_at": _syncd_state(duthost)[0],
        "crash_cores": _crash_cores(duthost),
        "failure_lines": _failure_lines(duthost),
    }
    removed_ips, removed_lags = _provision_l2_storm_ports(duthost, conf_facts, VLAN_ID, dut_ports)
    storm_pid = None
    routes_added = False
    round_failed = True
    missed_cycles = []
    failure_lines = set()
    cycle = first_cycle
    try:
        duthost.shell("config interface ip add Vlan{} {}".format(VLAN_ID, SVI_PREFIX))
        svi_ip = SVI_PREFIX.split("/")[0]
        pytest_assert(wait_until(30, 2, 0, lambda: svi_ip in duthost.shell(
            "ip -4 addr show Vlan{}".format(VLAN_ID), module_ignore_errors=True)['stdout']),
            "SVI address {} not applied to Vlan{}".format(SVI_PREFIX, VLAN_ID))
        _set_neighbors(duthost, neighbors, "add")
        storm_pid = _start_storm_sender(ptfhost, ptf_ifaces, duthost.facts['router_mac'],
                                        vlan_tag=VLAN_ID, pps=STORM_PPS,
                                        num_macs=NUM_NEIGHBORS, mac_base=NEIGH_MAC_BASE)
        round_start = storm_started = time.time()
        logger.info("%s: storm on %s (DUT %s)", label, ptf_ifaces, dut_ports)

        while time.time() - round_start < ROUND_CHURN_SECONDS:
            if cycle > first_cycle:
                _stop_storm_sender(ptfhost, storm_pid)
                storm_pid = None
                mac_base = IntToMac(MacToInt(NEIGH_MAC_BASE) + (cycle % 256 << 24))
                neighbors = _neighbors(mac_base)
                _set_neighbors(duthost, neighbors, "add")
                storm_pid = _start_storm_sender(ptfhost, ptf_ifaces, duthost.facts['router_mac'],
                                                vlan_tag=VLAN_ID, pps=STORM_PPS,
                                                num_macs=NUM_NEIGHBORS, mac_base=mac_base)
                storm_started = time.time()
            cycle += 1
            routes_added = True
            _set_routes(duthost, neighbors, "add")
            programmed = wait_until(ROUTE_PROGRAM_TIMEOUT, 2, 0,
                                    lambda: _asic_route_count(duthost) >= NUM_NEIGHBORS)
            time.sleep(ROUTE_HOLD_SECONDS)
            _set_routes(duthost, neighbors, "del")
            routes_added = False
            removed = wait_until(ROUTE_PROGRAM_TIMEOUT, 2, 0,
                                 lambda: _asic_route_count(duthost) == 0)
            learned = []
            learn_ok = wait_until(STORM_LEARN_WARMUP, 5, 0, lambda: learned.append(
                _learned_neighbor_macs(duthost, mac_base=mac_base)) or learned[-1] == NUM_NEIGHBORS)
            health = _dut_health(duthost, baseline)
            failure_lines |= health.pop("new_failure_lines")
            storm_ok, storm_detail = _storm_status(ptfhost, storm_pid, storm_started)
            logger.info("%s cycle %d: programmed=%s removed=%s storm(%s) learned_neighbor_macs=%s "
                        "failure_lines=%d %s", label, cycle, programmed, removed, storm_detail,
                        learned[-1] if learned else None, len(failure_lines), health)
            pytest_assert(not _crashed(health),
                          "{} cycle {}: syncd/orchagent crashed: {}; failure lines:\n{}".format(
                              label, cycle, health, "\n".join(sorted(failure_lines))))
            pytest_assert(storm_ok, "{} cycle {}: MAC-move storm not running ({})".format(
                label, cycle, storm_detail))
            pytest_assert(learn_ok, "{} cycle {}: only {}/{} neighbor MACs learned in the FDB".format(
                label, cycle, learned[-1] if learned else None, NUM_NEIGHBORS))
            if not (programmed and removed):
                missed_cycles.append(cycle)
        round_failed = False
    finally:
        def stop_storm():
            if storm_pid:
                _stop_storm_sender(ptfhost, storm_pid)
                logger.info("storm log tail:\n%s", ptfhost.shell(
                    "tail -n 5 {}".format(STORM_SENDER_LOG), module_ignore_errors=True)['stdout'])

        teardown = [
            stop_storm,
            lambda: routes_added and _set_routes(duthost, neighbors, "del"),
            lambda: _set_neighbors(duthost, neighbors, "del"),
            lambda: duthost.shell("config interface ip remove Vlan{} {}".format(VLAN_ID, SVI_PREFIX),
                                  module_ignore_errors=True),
            lambda: _restore_storm_ports(duthost, VLAN_ID, dut_ports, removed_ips, removed_lags),
            lambda: config_reload(duthost, safe_reload=True),
        ]
        # Run every step, so the reload still happens after an earlier step fails.
        # config_reload fails through pytest.fail, an OutcomeException.
        teardown_errors = []
        for step in teardown:
            try:
                step()
            except (Exception, OutcomeException) as e:
                logger.exception("%s: teardown step failed", label)
                teardown_errors.append(e)
        # Do not let a teardown error replace the round's own failure. Report every
        # teardown error together with any new core, since a crash during the
        # reload is the usual reason the reload fails.
        if teardown_errors and not round_failed:
            pytest.fail("{}: teardown failed; new syncd or orchagent cores {}; errors:\n{}".format(
                label, sorted(_crash_cores(duthost) - baseline["crash_cores"]),
                "\n".join("{}: {}".format(type(e).__name__, e) for e in teardown_errors)))
    # Counted after the reload: a core can be written after syncd exits. The churn
    # checks already failed on any earlier core, so new ones are from the teardown or reload.
    return cycle, failure_lines, missed_cycles, sorted(_crash_cores(duthost) - baseline["crash_cores"])


def test_fdb_mac_move_route_churn(duthosts, rand_one_dut_hostname, ptfhost, tbinfo,
                                  get_function_completeness_level):
    """Flap the MACs of 1000 neighbors between two ports while repeatedly adding
    and removing a /32 route through each neighbor, in rounds that each end in
    a config reload.

    A syncd or orchagent crash, the storm stopping, a neighbor MAC missing from
    the FDB, or a syncd or orchagent core written during a round's teardown or
    reload fails the test in that round. A logged route/next-hop programming error, or a cycle whose
    routes did not reach or leave ASIC_DB in time, fails it after the last round.
    """
    duthost = duthosts[rand_one_dut_hostname]
    if duthost.is_multi_asic:
        pytest.skip("Liveness checks assume a single syncd/swss container")
    level = (get_function_completeness_level or DEFAULT_LEVEL).lower()
    rounds = ROUNDS_LEVEL_MAP.get(level, ROUNDS_LEVEL_MAP[DEFAULT_LEVEL])

    conf_facts = duthost.config_facts(host=duthost.hostname, source="persistent")['ansible_facts']
    mg_facts = duthost.get_extended_minigraph_facts(tbinfo)
    storm_ports = _select_storm_ports(conf_facts, ptfhost, mg_facts, count=2)
    dut_ports = [p[0] for p in storm_ports]
    ptf_ifaces = [p[2] for p in storm_ports]

    cycles = 0
    failure_lines = set()
    missed_cycles = []
    for rnd in range(rounds):
        label = "round {}/{}".format(rnd + 1, rounds)
        cycles, lines, missed, reload_cores = _churn_round(
            duthost, ptfhost, conf_facts, dut_ports, ptf_ifaces, label, cycles)
        failure_lines |= lines
        missed_cycles += missed
        pytest_assert(not reload_cores,
                      "{}: syncd or orchagent crashed during teardown or reload (new cores {})".format(
                          label, reload_cores))

    problems = []
    if failure_lines:
        problems.append("{} route/next-hop programming error lines logged:\n{}".format(
            len(failure_lines), "\n".join(sorted(failure_lines))))
    if missed_cycles:
        problems.append("cycles {} did not program/remove all routes in ASIC_DB in time".format(missed_cycles))
    pytest_assert(not problems, "{} rounds ({} cycles) without a crash, but {}".format(
        rounds, cycles, "; ".join(problems)))
