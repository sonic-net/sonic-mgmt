# flake8: noqa: F403, F401, F405
"""
Test Case 4 - Congestion control for STORAGE RoCEv2 traffic (PFC vs DCQCN).

Objective:
    Validate congestion control for RoCEv2 storage workloads using PFC and
    ECN/CNP, comparing a PFC-controlled phase (DCQCN off) with a DCQCN-controlled
    phase (DCQCN on). Roles T0/T1/T2.

Topology:
    Test Topology 1 (single DUT, 4 TGEN ports), 3:1 incast (Rank0/1/2 -> Rank3),
    100% line rate. Lossless Q3/Q4; lossy = plan Q0/Q1/Q2 derived per-DUT from the DSCP->TC
    map (a priority the DUT doesn't map is dropped -- this SKU has no TC2, so Q0/Q1 here);
    CNP -> Q5, ACK/NAK -> Q6.
    DSCPs come from the DUT DSCP->TC map (random pick when several map to a queue).
    Storage profile: 1 MB messages, 4K IB MTU. Data is ECT in BOTH phases.

Parametrized:
    mode     - "pfc"   : DCQCN off -> sender ignores CNP, congestion handled by PFC.
               "dcqcn" : DCQCN on  -> sender rate-reacts to CNP, PFC minimal.
    scenario - "q3_single" (both lossless ranks on Q3) / "q3q4_dual" (Q3 + Q4).
    endpoints- "ep1"  : 1 QP per lossless sender  - the functional matrix, run by default.
               "ep4k" : 4096 QPs per sender (T2 4K scale) - marked stress_test, runs only
                        under --run-stress-tests.

Case matrix: 2 modes x 2 scenarios = 4 functional cases at ep1 (default), plus the same
4 at ep4k scale = 8 total.

Expected results (per the test plan) -> encoded as checks:
    Both modes: all messages complete, no loss (message_fail==0 & frame_delta==0),
                no NAK/sequence errors; ACK present + matching DUT Q6; ECN-CE
                present; CNP present + matching DUT Q5; latency asserted vs a
                MODE-appropriate DUT congestion cap (hard at ep1 in BOTH modes -
                dcqcn uses the ECN marking depth, pfc the deeper PFC-queue depth;
                informational only at ep4k scale).
    pfc mode  : PFC observed on the lossless queue(s) (DUT Tx PFC > 0).
    dcqcn mode: few/no PFC on the lossless queue(s) (DUT Tx PFC <= tolerance).

Traffic is duration-based (sustained 100% incast) rather than the plan's fixed 4 GB
per rank pair - 4 GB is a small fraction of the run window at line rate.

NOTE: ECN-CE is validated on the tester side AND cross-checked against the DUT's own
per-queue EcnMarked counter (the WRED_ECN_QUEUE flex counter, `show queue wredcounters`)
where available. That counter is off by default (the test enables it) and unsupported on
some ASICs; where it stays N/A the cross-check falls back to the tester-side presence.
"""
import pytest
import logging
import sys

from snappi_tests.rocev2.files.helper import *   # lib + re-exported fixtures

logger = logging.getLogger(__name__)

pytestmark = [pytest.mark.topology('multidut-tgen', 'tgen')]

TRAFFIC_DURATION = 30      # seconds (duration-based; see module docstring)
LOSSY_QUEUES = [0, 1, 2]   # lossy DATA source list (plan Q0/Q1/Q2); active set derived per-DUT
#                            via select_lossy_queues() -> drops a priority the DUT map lacks
#                            (e.g. B-O128 has no TC 2). Never includes ACK_QUEUE/CNP_QUEUE.
ACK_QUEUE = 6              # ACK/NAK control queue (per plan)
CNP_QUEUE = 5              # CNP control queue; its DSCP comes from the DUT DSCP->TC map
LINE_RATE_PCT = 100        # % - each Tx sends at full rate to create the incast
COUNTER_TOLERANCE_PCT = 2  # CNP/ACK vs DUT counter skew allowed (in-flight at stop)
PFC_TOLERANCE_FRAMES = 100  # "few or no" PFC under DCQCN
RATE_SAMPLE_START = 12
BANDWIDTH_MIN_FRAC = 0.90   # aggregate rx must reach this fraction of rx-port line rate (TO CALIBRATE)
ENDPOINTS_PER_PAIR = {"ep1": 1, "ep4k": 4096}   # QPs per lossless sender (ep4k = T2 scale, plan step 12)
MAX_QP_PER_PORT = 8192      # IxNetwork per-port QP limit (4096*2); rx aggregates all senders' QPs
# ---- PFC-mode latency cap -----------------------------------------------------------------
# PFC keeps the lossless queue deep (to avoid drops), so PFC latency is far higher than DCQCN's
# and needs its own cap. We store it as a queue DEPTH (bytes) - the speed-independent quantity -
# and the ns cap is computed from the live rx speed (see below), so changing only the PORT SPEED
# on a DUT needs no edit; the cap auto-rescales. Values below are calibrated on a 400G DUT
# (worst avg ~1.31 ms -> ~100 MB, worst max ~1.88 ms -> ~140 MB).
#
# RECALIBRATE only when moving to a DUT with a very different BUFFER profile. Steps:
#   0. If pfc ep1 passes latency -> do nothing. If it fails:
#        - loss/NAK also failed -> real drops, NOT a cap issue; investigate the DUT, don't edit.
#        - only latency failed    -> cap too tight for this buffer; recalibrate below.
#   1. From the "Lossless latency" log table note worst avg & max latency (ns); from the
#      "PFC latency caps:" log line note the rx speed (line_gbps).
#   2. depth_bytes = worst_latency_ns * line_gbps / 8 * 1.5      (1.5 = safety margin)
#   3. Put the avg/max results in the two constants below, then re-run pfc ep1 to confirm.
PFC_AVG_DEPTH_BYTES = 100_000_000
PFC_MAX_DEPTH_BYTES = 140_000_000

# (lossless_queue, message_size_mb) per rank, cycled across lossless Tx ports.
STORAGE_SCENARIOS = {
    "q3_single": [(3, 1)],
    "q3q4_dual": [(3, 1), (4, 1)],
}


def _conn(ack_nak_q, ecn_value, priority_to_dscp):
    return {
        "choice": "reliable_connection",
        "reliable_connection": {
            "ack": {"ip_dscp": priority_to_dscp[ack_nak_q], "ecn_value": ecn_value},
            "nak": {"ip_dscp": priority_to_dscp[ack_nak_q], "ecn_value": ecn_value},
            "enable_retransmission_timeout": True,
            "retransmission_timeout_value": 5000,
            "retransmission_retry_count": 254,
        },
    }


@pytest.mark.parametrize("scenario", list(STORAGE_SCENARIOS), ids=list(STORAGE_SCENARIOS))
@pytest.mark.parametrize("mode", ["pfc", "dcqcn"])
@pytest.mark.parametrize("ecn_ce", ["ect_1"])   # ECN-capable codepoints 10/01 (plan)
@pytest.mark.parametrize("endpoints", [
    pytest.param("ep1", id="ep1"),
    pytest.param("ep4k", id="ep4k", marks=pytest.mark.stress_test),  # T2 4K scale (step 12); --run-stress-tests
])
def test_rocev2_storage_congestion(
                                    request,
                                    snappi_api,
                                    conn_graph_facts,
                                    fanout_graph_facts_multidut,
                                    get_snappi_ports,
                                    duthosts,
                                    mode,
                                    scenario,
                                    ecn_ce,
                                    endpoints,
                                ):
    """
    Storage 3:1 incast, ECT data in both phases. pfc mode: DCQCN off -> PFC controls;
    dcqcn mode: DCQCN on -> few PFC. Both: no loss/NAK, ACK/ECN-CE/CNP observed.
    """
    snappi_port_list = get_snappi_ports
    pytest_require(len(snappi_port_list) >= 4, "Need minimum of 4 ports")

    # TC4 is Test Topology 1: ONE logical DUT - a single box, or a modular chassis (one
    # switch whose V1/V2/V3 internal datapaths are valid; it may appear as several
    # per-linecard duthosts, so allow it through). For a NON-modular multi-box testbed,
    # scope the incast to ONE box's >=4 tester ports (a cross-box path = Topology 2 / fabric).
    # Must run BEFORE snappi_dut_base_config so the config is built on the scoped subset.
    is_modular = bool(duthosts[0].get_facts().get("modular_chassis"))
    if not is_modular:
        by_host = {}
        for p in snappi_port_list:
            by_host.setdefault(getattr(p["duthost"], "hostname", str(p["duthost"])), []).append(p)
        one_box = next((ps for ps in by_host.values() if len(ps) >= 4), None)
        pytest_require(one_box is not None,
                       f"TC4 Topology 1 needs >=4 tester ports on one non-modular box; "
                       f"per-box counts: {[(h, len(ps)) for h, ps in by_host.items()]}")
        snappi_port_list = one_box

    # Read the DSCP->TC map from THE BOX the traffic runs on, not the prio_dscp_map fixture
    # (which reads a rand_one_dut host that can be a different box on a multi-box testbed). On
    # a mixed-SKU testbed the chosen box's own map is what the config AND the checks must agree
    # on. For a modular chassis snappi_port_list is the full list; its first linecard shares the
    # one chassis-wide DSCP->TC map, so reading from port[0]'s duthost is correct in both cases.
    one_box_duthost = snappi_port_list[0]["duthost"]
    one_box_prio_dscp_map = prio_dscp_map_from_dut(one_box_duthost)
    pytest_require(one_box_prio_dscp_map is not None,
                   "DUT DSCP->TC map unavailable (need exactly one DSCP_TO_TC_MAP profile)")

    tconfig, plist, sports = snappi_dut_base_config(duthosts, snappi_port_list, snappi_api)
    snappi_dut_port_map = snappi_dut_port_mapping(sports)
    port_ids = [pc.id for pc in plist]
    priority_to_dscp = derive_priority_to_dscp(one_box_prio_dscp_map)
    lossy_qs = select_lossy_queues(priority_to_dscp, LOSSY_QUEUES, logger)
    pytest_require(lossy_qs, f"No lossy queues from {LOSSY_QUEUES} are in the DUT DSCP->TC map")
    lossless_spec = STORAGE_SCENARIOS[scenario]

    dcqcn_on = (mode == "dcqcn")
    ecn = ecn_ce    # ECT codepoint (ect_1=01 / ect_0=10); ECT in BOTH phases, mode only toggles DCQCN
    port_cfg = {"transmit_type": "target_line_rate", "target_line_rate": LINE_RATE_PCT}
    cnp_dscp = priority_to_dscp[CNP_QUEUE]
    logger.info(f"CNP on queue {CNP_QUEUE} -> DSCP {cnp_dscp} (from DUT DSCP->TC map)")
    cnp_cfg = {"ip_dscp": cnp_dscp, "ecn_value": ecn}

    n_qp = ENDPOINTS_PER_PAIR[endpoints]
    # One rx + (len(port_ids)-1) tx; last tx is lossy, the rest lossless senders whose QPs all
    # land on the rx. Cap n_qp so the rx aggregate stays within the IxNetwork per-port QP limit.
    num_lossless_senders = max(1, len(port_ids) - 2)   # exclude the rx and the lossy sender
    qp_cap = (MAX_QP_PER_PORT - len(lossy_qs)) // num_lossless_senders
    if n_qp > qp_cap:
        logger.info(f"Capping endpoints per lossless pair {n_qp} -> {qp_cap} to stay within the "
                    f"IxNetwork {MAX_QP_PER_PORT} QP/port limit")
        n_qp = qp_cap
    orig_recursion_limit = sys.getrecursionlimit()
    at_scale = n_qp > 100
    logger.info(f"[{mode}/{scenario}/{endpoints}] endpoints(QPs) per lossless pair = {n_qp}")

    def lossless_cfg(q, size_mb):
        return {
            "mtu": 5000,
            "qp_configs": [{"message_size_unit": "mb", "message_size": size_mb,
                            "dscp": priority_to_dscp[q], "ecn": ecn}
                           for _ in range(n_qp)],
            "cnp": cnp_cfg,
            "dcqcn_settings": {"enable_dcqcn": dcqcn_on},
            "connection_type": _conn(ACK_QUEUE, ecn, priority_to_dscp),   # ACK/NAK on Q6
            "rocev2_port_config": port_cfg,
        }

    lossy_cfg = {
        "mtu": 5000,
        "qp_configs": [{"message_size_unit": "mb", "message_size": 1,
                        "dscp": priority_to_dscp[q], "ecn": ecn} for q in lossy_qs],
        "cnp": cnp_cfg,
        "dcqcn_settings": {"enable_dcqcn": dcqcn_on},
        "connection_type": _conn(ACK_QUEUE, ecn, priority_to_dscp),
        "rocev2_port_config": port_cfg,
    }

    topology, rx, last_tx, used = build_incast_topology(port_ids, lossless_cfg, lossless_spec, lossy_cfg)
    used_lossless = sorted({q for q, _ in used})
    lossless_dscps = [priority_to_dscp[q] for q in used_lossless]
    lossy_dscps = [priority_to_dscp[q] for q in lossy_qs]
    logger.info(f"[{mode}/{scenario}] storage incast rx={rx} last_tx={last_tx} "
                f"lossless_qs={used_lossless}\n{topology}")

    # ---- run summary banner (attributes every stats table below to its config) ----
    logger.info(
        "\n===== TC4 storage congestion run summary =====\n"
        f"  mode            : {mode}  (DCQCN {'ON' if dcqcn_on else 'OFF'})\n"
        f"  scenario        : {scenario}\n"
        f"  incast          : 3:1  (rx=Port {rx}, senders -> last_tx=Port {last_tx})\n"
        f"  data ECN        : {ecn}  (ECT in both phases)\n"
        f"  line rate       : {LINE_RATE_PCT}%   duration: {TRAFFIC_DURATION}s\n"
        f"  lossless queues : {used_lossless} -> DSCPs {lossless_dscps}\n"
        f"  lossy queues    : {lossy_qs} -> DSCPs {lossy_dscps}\n"
        f"  CNP queue       : {CNP_QUEUE} -> DSCP {cnp_dscp}\n"
        f"  ACK/NAK queue   : {ACK_QUEUE} -> DSCP {priority_to_dscp[ACK_QUEUE]}\n"
        f"  PFC expectation : {'few/no PFC (<= %d)' % PFC_TOLERANCE_FRAMES if dcqcn_on else 'PFC present (> 0)'} "
        f"on {used_lossless}\n"
        "=============================================="
    )

    # correlate ECN-CE against the DUT's OWN per-queue EcnMarked counter
    # ('show queue wredcounters'), not just the tester side. Data is ECT in both phases,
    # so the DUT marks under congestion in both modes. Enabled only where the SKU
    # advertises the 'wredqueue' poll; N/A -> fall back to the tester-side presence check.
    # Enable INSIDE the try so a failure (e.g. on a 2nd DUT) still reaches the finally, which
    # restores the poll state on every DUT (and the recursion limit); otherwise an earlier
    # DUT's poll / a raised recursion limit would leak into later tests.
    ecn_poll_saved = {}
    try:
        if at_scale:
            # snappi_ixnetwork validates the config graph recursively; a large QP count exceeds
            # Python's default recursion limit (1000). Raise it INSIDE the try so an earlier
            # KeyError (e.g. priority_to_dscp[q] on a SKU that doesn't map a TC) can't skip the
            # finally that restores the limit.
            sys.setrecursionlimit(50000)
        # Pass ecn_poll_saved so a partial failure still leaves the finally something to restore.
        enable_ecn_marked_counterpoll(snappi_dut_port_map, saved=ecn_poll_saved)
        # wred counters keep their own snapshot; sonic-clear queuecounters (in run_rocev2_step)
        # does NOT clear them, so clear here for a per-run reading.
        clear_ecn_marked_counters(snappi_dut_port_map)
        qids = [f"UC{q}" for q in used_lossless + lossy_qs + [ACK_QUEUE, CNP_QUEUE]]
        merged_df, _, dut_queue_df, _, _ = collect_flow_queue_stats(
            snappi_api=snappi_api, duthosts=duthosts, plist=plist, tconfig=tconfig,
            snappi_dut_port_map=snappi_dut_port_map, topology=topology,
            prio_dscp_map=one_box_prio_dscp_map, queue_ids=qids, traffic_duration=TRAFFIC_DURATION,
            sample_start=RATE_SAMPLE_START, config_name=request.node.name)
        ecn_marked_df = ecn_marked_counters(snappi_dut_port_map, used_lossless)
        logger.info(f"DUT ECN-marked (wredcounters):\n"
                    f"{tabulate(ecn_marked_df, headers='keys', tablefmt='psql')}")
        # Cross-check DUT EcnMarked on the congested egress (rx) port vs tester ecn_ce_rx per
        # lossless queue. Asserted where the counter is populated; N/A logs + falls back.
        rx_label = f"Port {rx}"
        if not ecn_marked_df.empty:
            marked = ecn_marked_df.set_index("snappi_port")
            for q in used_lossless:
                col = f"EcnMarked{q}"
                dut_marked = marked.loc[rx_label, col] if rx_label in marked.index else None
                if pd.isna(dut_marked):
                    logger.info(f"[{mode}/{scenario}] DUT EcnMarked for {rx_label} Q{q} is N/A "
                                f"(wredqueue poll unsupported on this SKU) - relying on tester "
                                f"ecn_ce_rx presence check")
                    continue
                dut_marked = int(dut_marked)
                tester_ce = int(merged_df[(merged_df["port_rx"] == rx_label) &
                                          (merged_df["ip_dscp"] == priority_to_dscp[q])]
                                ["ecn_ce_rx"].sum())
                logger.info(f"[{mode}/{scenario}] Q{q} DUT EcnMarked={dut_marked} "
                            f"vs tester ecn_ce_rx={tester_ce} on {rx_label}")
                pytest_assert(dut_marked > 0,
                              f"DUT EcnMarked did not increment on {rx_label} Q{q} under congestion "
                              f"(expected > 0 with wredqueue poll enabled)")
                pytest_assert(tester_ce <= dut_marked * (1 + COUNTER_TOLERANCE_PCT / 100.0) + 1,
                              f"tester ecn_ce_rx ({tester_ce}) exceeds DUT EcnMarked "
                              f"({dut_marked}) on {rx_label} Q{q} beyond tolerance")

        cnp_q_col = f"UC{CNP_QUEUE} totalpacket"
        ack_q_col = f"UC{ACK_QUEUE} totalpacket"

        # CNP rides Q5 toward the senders; sum cnp_rx per port_tx and match UC5.
        cnp_agg_df = merged_df.groupby("port_tx", as_index=False)["cnp_rx"].sum()
        cnp_agg_df[cnp_q_col] = cnp_agg_df["port_tx"].map(dut_queue_df.set_index("snappi_port")[cnp_q_col])
        cnp_agg_df["pct_err"] = ((cnp_agg_df["cnp_rx"] - cnp_agg_df[cnp_q_col]).abs()
                                 / cnp_agg_df[cnp_q_col].replace(0, pd.NA) * 100)
        # Guard a false pass: DUT Q-counter missing/<=0 while tester got packets -> pct_err
        # is NaN (NaN > tol is False in query), so flag it explicitly as a failure.
        cnp_agg_df["dut_counter_bad"] = (
            (cnp_agg_df[cnp_q_col].isna() | (cnp_agg_df[cnp_q_col] <= 0)) & (cnp_agg_df["cnp_rx"] > 0))
        logger.info(f"CNP vs DUT Q{CNP_QUEUE}:\n{tabulate(cnp_agg_df, headers='keys', tablefmt='psql')}")

        # ACK rides Q6 toward the senders; sum ack_rx per port_tx and match UC6.
        ack_agg_df = merged_df.groupby("port_tx", as_index=False)["ack_rx"].sum()
        ack_agg_df[ack_q_col] = ack_agg_df["port_tx"].map(dut_queue_df.set_index("snappi_port")[ack_q_col])
        ack_agg_df["pct_err"] = ((ack_agg_df["ack_rx"] - ack_agg_df[ack_q_col]).abs()
                                 / ack_agg_df[ack_q_col].replace(0, pd.NA) * 100)
        ack_agg_df["dut_counter_bad"] = (
            (ack_agg_df[ack_q_col].isna() | (ack_agg_df[ack_q_col] <= 0)) & (ack_agg_df["ack_rx"] > 0))
        logger.info(f"ACK vs DUT Q{ACK_QUEUE}:\n{tabulate(ack_agg_df, headers='keys', tablefmt='psql')}")

        # PFC from the authoritative DUT Tx counter (snappi Rx-pause stat unreliable).
        # Delta-safe: run_rocev2_step clears pfc/queue counters before traffic.
        pfc_df = pfc_counters(snappi_dut_port_map, direction="Tx")
        logger.info(f"DUT Tx PFC counters:\n{tabulate(pfc_df, headers='keys', tablefmt='psql')}")
        pfc_cols = [f"PFC{q}" for q in used_lossless if f"PFC{q}" in pfc_df.columns]
        pytest_assert(len(pfc_cols) == len(used_lossless),
                      f"Missing DUT PFC counter column(s) for lossless priorities {used_lossless}; "
                      f"have {list(pfc_df.columns)}")
        # Per-RANK PFC: the DUT generates Tx PFC back toward each sender whose lossless
        # priority is backing up, on THAT sender's interface. Map each lossless sender
        # (port_tx) to its priority and read that interface's own PFC<prio> column, instead
        # of summing across all ports (which would let one rank's PFC mask another's).
        dscp_to_q = {priority_to_dscp[q]: q for q in used_lossless}
        sender_prio = (merged_df[merged_df["ip_dscp"].isin(lossless_dscps)]
                       [["port_tx", "ip_dscp"]].drop_duplicates())
        pfc_by_port = pfc_df.set_index("snappi_port")
        rank_rows = []
        for _, sp in sender_prio.iterrows():
            q, pt = dscp_to_q[sp["ip_dscp"]], sp["port_tx"]
            pcol, in_map = f"PFC{q}", pt in pfc_by_port.index
            rank_rows.append({
                "port_tx": pt,
                "dut_interface": pfc_by_port.loc[pt, "dut_interface"] if in_map else "?",
                "prio": q,
                "in_map": in_map,
                "pfc_frames": (int(pd.to_numeric(pfc_by_port.loc[pt, pcol], errors="coerce"))
                               if in_map and pcol in pfc_df.columns else 0)})
        pfc_rank_df = pd.DataFrame(rank_rows)
        logger.info(f"Per-rank DUT Tx PFC (lossless senders):\n"
                    f"{tabulate(pfc_rank_df, headers='keys', tablefmt='psql')}")

        # Latency must be within the DUT's UNDER-CONGESTION spec (plan requires it). DCQCN/PFC
        # queue build-up raises latency above the no-congestion figure, so the caps are derived
        # from the DUT's own WRED/ECN threshold and port speed (congestion-appropriate), not a
        # static storage profile. Asserted HARD at ep1 in BOTH modes against a mode-appropriate
        # cap: dcqcn uses the ECN marking depth (shallow), pfc the deeper PFC-queue depth (PFC
        # backpressure holds the queue deeper than the DCQCN operating point - see below).
        # Informational only at ep4k scale.
        lat_df = merged_df[merged_df["ip_dscp"].isin(lossless_dscps)][
            ["flow_name", "port_tx", "port_rx", "ip_dscp", "avg_latency", "max_latency"]]
        logger.info(f"Lossless latency:\n{tabulate(lat_df, headers='keys', tablefmt='psql')}")
        # The ECN latency caps are consumed only in dcqcn mode (pfc mode uses the PFC-depth caps
        # below). Deriving them needs the DUT's per-queue WRED profile; on a modular/VOQ chassis
        # the queue key (<lc>|<asic>|EthernetX|3, sometimes |3-4) may carry no resolvable profile,
        # so ecn_queue_latency_caps would assert. Derive only when dcqcn mode will actually assert
        # on the result, so a pfc-mode run on such a chassis doesn't abort on a cap it never uses.
        latency_check = None
        if dcqcn_on:
            lat_caps = ecn_queue_latency_caps(snappi_dut_port_map, used_lossless, required=False)
            pytest_require(lat_caps is not None,
                           "dcqcn mode needs a derivable WRED/ECN latency cap; this chassis "
                           "exposes none (e.g. VOQ QUEUE keyed by system port) - skipping")
            avg_cap = lat_caps["avg_latency_max"]
            max_cap = lat_caps["max_latency_max"]
            latency_check = make_check(
                f"ip_dscp in {lossless_dscps} and (avg_latency > {avg_cap} or max_latency > {max_cap})",
                ["flow_name", "port_tx", "port_rx", "ip_dscp", "avg_latency", "max_latency"],
                f"Lossless: latency within DUT congestion spec {lossless_dscps}",
                f"avg_latency <= {avg_cap}ns and max_latency <= {max_cap}ns required")

        # Bandwidth: under a saturating incast the rx egress should run near line rate (no
        # congestion collapse). Aggregate the steady-state rx of all flows landing on the
        # incast receiver and compare to the rx port's line speed (Gbps from DUT config).
        rx_port = merged_df["port_rx"].mode().iloc[0]
        port_speeds = dut_port_speed_gbps(snappi_dut_port_map)
        line_gbps = port_speeds.get(rx_port, 0.0)
        pytest_assert(line_gbps > 0,
                      f"Could not resolve rx port {rx_port} line speed from DUT config "
                      f"(got {line_gbps} Gbps). Bandwidth and PFC latency caps cannot be "
                      f"validated without it; check the port->speed mapping for this platform.")

        # PFC latency cap in ns = depth / rx speed (auto-scales with port speed). The log line
        # prints the live caps + the recalibration formula (see the PFC_*_DEPTH_BYTES comment).
        _rx_gbps = line_gbps
        pfc_avg_cap = int(PFC_AVG_DEPTH_BYTES * 8 / _rx_gbps)
        pfc_max_cap = int(PFC_MAX_DEPTH_BYTES * 8 / _rx_gbps)
        logger.info(
            f"PFC latency caps: avg {pfc_avg_cap}ns / max {pfc_max_cap}ns @ {_rx_gbps}G "
            f"(from depths {PFC_AVG_DEPTH_BYTES}/{PFC_MAX_DEPTH_BYTES} B). "
            f"Recalibrate: depth_bytes = worst_latency_ns * {_rx_gbps} / 8 * 1.5")
        pfc_latency_check = make_check(
            f"ip_dscp in {lossless_dscps} and (avg_latency > {pfc_avg_cap} or max_latency > {pfc_max_cap})",
            ["flow_name", "port_tx", "port_rx", "ip_dscp", "avg_latency", "max_latency"],
            f"Lossless: PFC latency within deep-queue cap {lossless_dscps}",
            f"PFC mode: avg_latency <= {pfc_avg_cap}ns and max_latency <= {pfc_max_cap}ns required")
        agg_rx_gbps = float(pd.to_numeric(
            merged_df.loc[merged_df["port_rx"] == rx_port, "data_rx_rate_live"],
            errors="coerce").fillna(0).sum())
        bw_df = pd.DataFrame([{
            "port_rx": rx_port, "line_rate_gbps": round(line_gbps, 3),
            "agg_rx_gbps": round(agg_rx_gbps, 3),
            "util_pct": round(agg_rx_gbps / line_gbps * 100, 1) if line_gbps else float("nan"),
            "min_rx_gbps": round(BANDWIDTH_MIN_FRAC * line_gbps, 3)}])
        logger.info(f"Bandwidth (aggregate rx vs line rate):\n{tabulate(bw_df, headers='keys', tablefmt='psql')}")
        bandwidth_check = make_check(
            "agg_rx_gbps < min_rx_gbps",
            ["port_rx", "line_rate_gbps", "agg_rx_gbps", "util_pct", "min_rx_gbps"],
            f"Aggregate rx bandwidth within DUT spec (>= {int(BANDWIDTH_MIN_FRAC * 100)}% line rate)",
            f"aggregate rx at {rx_port} must be >= {BANDWIDTH_MIN_FRAC} x line rate ({line_gbps} Gbps)",
            override_df=bw_df)

        # ---- checks: common to both modes ----
        checks = [
            make_check(f"ip_dscp in {lossless_dscps} and (message_fail != 0 or frame_delta != 0)",
                    ["flow_name", "port_tx", "port_rx", "ip_dscp", "message_tx",
                     "message_complete_rx", "message_fail", "frame_delta"],
                    "Lossless: no loss (all messages complete)",
                    f"message_fail == 0 and frame_delta == 0 required for lossless DSCPs {lossless_dscps}"),
            make_check(f"ip_dscp in {lossless_dscps} and message_tx != message_complete_rx",
                    ["flow_name", "port_tx", "port_rx", "ip_dscp", "message_tx", "message_complete_rx"],
                    f"Lossless: all messages completed (message_tx == message_complete_rx) {lossless_dscps}",
                    f"every lossless message must complete: message_tx == message_complete_rx for DSCPs {lossless_dscps}"),
            make_check(f"ip_dscp in {lossless_dscps} and (nak_tx != 0 or nak_rx != 0 or frame_sequence_error != 0)",
                    ["flow_name", "port_tx", "port_rx", "ip_dscp", "nak_tx", "nak_rx", "frame_sequence_error"],
                    "Lossless: no NAK/sequence errors",
                    f"nak_tx=0 & nak_rx=0 & frame_sequence_error=0 required for lossless DSCPs {lossless_dscps}"),
            make_check(f"ip_dscp in {lossless_dscps} and ack_tx == 0",
                    ["flow_name", "port_tx", "port_rx", "ip_dscp", "ack_tx", "ack_rx"],
                    f"Lossless: ACKs present {lossless_dscps}",
                    f"ack_tx > 0 required for lossless DSCPs {lossless_dscps}"),
            make_check(f"pct_err > {COUNTER_TOLERANCE_PCT} or dut_counter_bad",
                    ["port_tx", "ack_rx", ack_q_col, "pct_err", "dut_counter_bad"],
                    f"ACK matches DUT Q{ACK_QUEUE} counter",
                    f"sum(ack_rx) per port must equal {ack_q_col} within {COUNTER_TOLERANCE_PCT}%",
                    override_df=ack_agg_df),
            # ECN-CE present (tester-side; also cross-checked vs the DUT EcnMarked counter
            # above where the WRED_ECN_QUEUE poll is supported - see NOTE).
            make_check(f"ip_dscp in {lossless_dscps} and ecn_ce_rx == 0",
                    ["flow_name", "port_tx", "port_rx", "ip_dscp", "ecn_ce_rx"],
                    f"Lossless: ECN-CE observed {lossless_dscps}",
                    f"ecn_ce_rx > 0 required for lossless DSCPs {lossless_dscps}"),
            make_check(f"ip_dscp in {lossless_dscps} and (cnp_tx == 0 or cnp_rx == 0)",
                    ["flow_name", "port_tx", "port_rx", "ip_dscp", "cnp_tx", "cnp_rx"],
                    f"Lossless: CNP observed {lossless_dscps}",
                    f"cnp_tx > 0 and cnp_rx > 0 required for lossless DSCPs {lossless_dscps}"),
            make_check(f"pct_err > {COUNTER_TOLERANCE_PCT} or dut_counter_bad",
                    ["port_tx", "cnp_rx", cnp_q_col, "pct_err", "dut_counter_bad"],
                    f"CNP matches DUT Q{CNP_QUEUE} counter",
                    f"sum(cnp_rx) per port must equal {cnp_q_col} within {COUNTER_TOLERANCE_PCT}%",
                    override_df=cnp_agg_df),
        ]

        # ---- mode-specific PFC + metric checks ----
        if dcqcn_on:
            pfc_check = make_check(f"pfc_frames > {PFC_TOLERANCE_FRAMES} or not in_map",
                    ["port_tx", "dut_interface", "prio", "in_map", "pfc_frames"],
                    f"Few/no PFC per lossless sender interface (DCQCN)",
                    f"each lossless sender must be in the PFC map and its DUT Tx PFC<prio> "
                    f"must be <= {PFC_TOLERANCE_FRAMES} under DCQCN",
                    override_df=pfc_rank_df)
        else:
            pfc_check = make_check("pfc_frames == 0 or not in_map",
                    ["port_tx", "dut_interface", "prio", "in_map", "pfc_frames"],
                    f"PFC present per lossless sender interface (PFC mode)",
                    f"each lossless sender must be in the PFC map and its DUT Tx PFC<prio> "
                    f"must be > 0 with DCQCN off",
                    override_df=pfc_rank_df)

        # Bandwidth is HARD in both modes: measured ~99.5% line-rate utilization under both PFC
        # and DCQCN. Latency is HARD in both modes at ep1 against a MODE-appropriate cap: DCQCN
        # holds the queue at the ECN marking depth (shallow cap); PFC runs it deep, so it gets
        # its own deeper cap. At 4K all three go informational (they swing too much to assert).
        mode_latency_check = latency_check if dcqcn_on else pfc_latency_check
        if at_scale:
            # At ~4K incast PFC/latency/bandwidth all behave differently -> all informational;
            # loss/NAK/ACK/CNP/ECN stay strict.
            informational = [("pfc", pfc_check), ("bandwidth", bandwidth_check),
                             ("latency", mode_latency_check)]
        else:
            checks.append(pfc_check)            # hard per-rank PFC
            checks.append(bandwidth_check)      # hard in both modes (~line-rate util measured)
            checks.append(mode_latency_check)   # latency hard in BOTH modes at ep1
            informational = []

        assert_queries(merged_df, checks)

        for label, chk in informational:
            try:
                assert_queries(merged_df, [chk])
            except AssertionError as exc:
                tag = "scale" if at_scale else f"{mode} mode"
                # High lossless latency usually means deep queues; point at the DUT buffer.
                hint = ("\n  hint: high latency on lossless queues often comes from deep buffering - "
                        "check the DUT lossless buffer size / dynamic_th (alpha=2**dynamic_th)"
                        if label == "latency" else "")
                logger.warning(f"[{tag}] INFORMATIONAL ({label}): {chk['desc']}{hint}\n{exc}")
        logger.info(f"*** TC4 storage congestion [{mode}/{scenario}/{endpoints}] PASSED ***")
    finally:
        restore_ecn_marked_counterpoll(ecn_poll_saved)
        sys.setrecursionlimit(orig_recursion_limit)
        start_stop(snappi_api, operation="stop", op_type="traffic")
        start_stop(snappi_api, operation="stop", op_type="protocols")
