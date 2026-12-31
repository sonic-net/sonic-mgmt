# flake8: noqa: F403, F401, F405
"""
Test Case 6 - QP / rank fairness with DCQCN - v2 style.

Objective:
    Validate fair bandwidth distribution between QPs/ranks under DCQCN congestion
    control. Multiple Tx ranks send to a single Rx (N:1 incast) at 100% line rate
    with DCQCN enabled; the per-rank achieved rate must be fair.

Topology:
    Test Topology 1 (single DUT). Unidirectional N:1 incast: the lossless ranks
    (>=2 per queue) are under test, and the LAST Tx is a lossy rank (one QP per
    lossy queue) so the lossless ranks contend with lossy traffic. DCQCN enabled,
    ECT data, CNP -> queue 5.

Scenarios (parametrized):
    single_q3  - every rank on Q3 (shared queue -> QP fairness within a queue).
    dual_q3q4  - ranks split across Q3/Q4 (per-queue, cross-rank fairness).
ECN-CE bit (parametrized): ect_0 / ect_1.

Expected results (per the test plan) -> encoded as checks:
    * Lossless: no loss, all messages complete, strict no NAK / sequence errors.
    * ACK present and matching the DUT Q6 counter (lossless senders).
    * Few or no PFC (DCQCN, not PFC, controls).
    * ECN-CE and CNP observed on the lossless queue(s); CNP matches DUT Q5.
    * Rank Tx rate is FAIR: within-queue (equal) and DWRR-weighted cross-queue,
      deviation <= 30%.
"""
import pytest
import logging

from snappi_tests.rocev2.files.helper import *   # lib + re-exported fixtures

logger = logging.getLogger(__name__)

pytestmark = [pytest.mark.topology('multidut-tgen', 'tgen')]

TRAFFIC_DURATION = 180     # seconds (plan: run traffic for 3 minutes)
CNP_QUEUE = 5              # CNP control queue; its DSCP comes from the DUT DSCP->TC map
ACK_QUEUE = 6             # ACK/NAK control queue (plan: ACK/NAK on Q6)
LINE_RATE_PCT = 100
COUNTER_TOLERANCE_PCT = 2
PFC_TOLERANCE_FRAMES = 100
FAIRNESS_DEVIATION_PCT = 30   # spec: rank rates fair within 30%
RATE_SAMPLE_START = 12        # sample after DCQCN converges

# 1MB messages (AI/QP-fairness workload). One (queue, size_mb) per rank, cycled.
FAIRNESS_SCENARIOS = {
    "single_q3": [(3, 1)],
    "dual_q3q4": [(3, 1), (4, 1)],
}
LOSSY_QUEUES = [0, 1, 2]  # lossy DATA source list (plan rank2 lossy: Q0/Q1/Q2). The active
#                           set is derived per-DUT via select_lossy_queues(): a SKU whose
#                           DSCP_TO_TC_MAP lacks a priority (the validated DUT has no TC2;
#                           the upstream AZURE map does: DSCP 5 -> TC2) drops only that queue
#                           instead of KeyError-ing. Never includes ACK_QUEUE/CNP_QUEUE.


def _conn(q, ecn_value, priority_to_dscp):
    return {
        "choice": "reliable_connection",
        "reliable_connection": {
            "ack": {"ip_dscp": priority_to_dscp[q], "ecn_value": ecn_value},
            "nak": {"ip_dscp": priority_to_dscp[q], "ecn_value": ecn_value},
            "enable_retransmission_timeout": True,
            "retransmission_timeout_value": 40,
        },
    }


@pytest.mark.parametrize("scenario", list(FAIRNESS_SCENARIOS), ids=list(FAIRNESS_SCENARIOS))
@pytest.mark.parametrize("ecn_ce", ["ect_0", "ect_1"])
def test_rocev2_qp_fairness_dcqcn(
                                    request,
                                    snappi_api,
                                    duthosts,
                                    conn_graph_facts,
                                    fanout_graph_facts_multidut,
                                    get_snappi_ports,
                                    ecn_ce,
                                    scenario,
                                ):
    """
    N:1 incast with a lossy last-Tx, DCQCN on. Validate DCQCN keeps the lossless
    queues loss-free (strict: no loss, no NAK/sequence errors) and shares bandwidth
    fairly - DWRR-weighted cross-queue (always) and within-queue when a queue has >=2 ranks
    (deviation <= FAIRNESS_DEVIATION_PCT). On a port-limited box dual_q3q4 runs one rank per
    queue and asserts the cross-queue oracle only.
    """
    snappi_port_list = get_snappi_ports
    pytest_require(len(snappi_port_list) >= 4, "Need minimum of 4 ports")
    # The IxNetwork session is long-lived and survives across pytest runs. Push an EMPTY
    # config first to fully tear down any prior session. snappi_ixnetwork applies config
    # incrementally, so a run resembling the previous one reuses its traffic items and
    # inherits their cumulative RX counts (message_complete_rx > message_tx,
    # data_frames_rx > data_frames_tx -> false "lossless loss" on Checks 1/2). An empty
    # config deletes the traffic items; the real set_config then rebuilds them from zero.
    snappi_api.set_config(snappi_api.config())

    # Guarantee the tester is left idle at the end of THIS test, even if the step or a check
    # raises mid-run. Runs at teardown (before the loganalyzer fixture's post-yield). Best-
    # effort so it never masks the real failure.
    def _stop_tester():
        for _op in ("traffic", "protocols"):
            try:
                start_stop(snappi_api, operation="stop", op_type=_op, wait_convergence=False)
            except Exception as _e:
                logger.warning(f"cleanup stop {_op} failed (ignored): {_e}")
    request.addfinalizer(_stop_tester)

    # TC6 is Test Topology 1: ONE logical DUT - a single box, or a modular chassis (one switch;
    # it may appear as several per-linecard duthosts, so allow it through). For a NON-modular
    # multi-box testbed, scope the incast to ONE box's >=4 tester ports (a cross-box path =
    # Topology 2 / fabric). Must run BEFORE snappi_dut_base_config so config is built on the subset.
    is_modular = bool(duthosts[0].get_facts().get("modular_chassis"))
    if not is_modular:
        by_host = {}
        for p in snappi_port_list:
            by_host.setdefault(getattr(p["duthost"], "hostname", str(p["duthost"])), []).append(p)
        one_box = next((ps for ps in by_host.values() if len(ps) >= 4), None)
        pytest_require(one_box is not None,
                       f"TC6 Topology 1 needs >=4 tester ports on one non-modular box; "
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
    lossless_spec = FAIRNESS_SCENARIOS[scenario]

    # n_lossless_senders = ports - rx - lossy last_tx. Need >=1 rank per lossless queue to run
    # the cross-queue DWRR oracle at all; skip only below that.
    n_lossless_senders = len(port_ids) - 2
    pytest_require(n_lossless_senders >= len(lossless_spec),
                   f"Scenario {scenario} needs >=1 rank per lossless queue "
                   f"(>= {len(lossless_spec) + 2} tester ports); have "
                   f"{n_lossless_senders} lossless senders")
    # Within-queue fairness is only meaningful with >=2 ranks sharing a queue; with 1 rank
    # build_rank_fairness reports deviation 0 and the check passes vacuously. Assert
    # the within-queue checks only when every lossless queue gets >=2 ranks; otherwise validate
    # the cross-queue DWRR oracle alone (on 4 ports dual_q3q4 runs one rank/queue).
    within_queue_valid = n_lossless_senders >= 2 * len(lossless_spec)

    port_cfg = {"transmit_type": "target_line_rate", "target_line_rate": LINE_RATE_PCT}
    cnp_dscp = priority_to_dscp[CNP_QUEUE]
    logger.info(f"CNP on queue {CNP_QUEUE} -> DSCP {cnp_dscp} (from DUT DSCP->TC map)")
    cnp_cfg = {"ip_dscp": cnp_dscp, "ecn_value": ecn_ce}

    def lossless_cfg(q, size_mb):
        return {
            # IxNetwork clamps RoCEv2 ib_mtu to the largest IB MTU that fits UNDER the frame
            # MTU: mtu=5000 -> ibMTU 4096 on the wire (256 pkts / 1MB msg, per plan). Do NOT
            # lower to 4096 (clamps ibMTU to 2048). snappi maps ib_mtu->ibMTU; clamp is server-side.
            "mtu": 5000,
            "qp_configs": [{"message_size_unit": "mb", "message_size": size_mb,
                            "dscp": priority_to_dscp[q], "ecn": ecn_ce}],
            "cnp": cnp_cfg,
            "dcqcn_settings": {"enable_dcqcn": True},
            "connection_type": _conn(ACK_QUEUE, ecn_ce, priority_to_dscp),   # ACK/NAK on Q6
            "rocev2_port_config": port_cfg,
        }

    # Plan: rank2 is a LOSSY sender - one QP per lossy queue (Q0/Q1/Q2), ACK/NAK on Q6. It
    # becomes the LAST Tx; the remaining Tx are the lossless ranks cycling lossless_spec.
    lossy_cfg = {
        "mtu": 5000,   # same ib_mtu clamp: frame mtu=5000 -> ibMTU 4096
        "qp_configs": [{"message_size_unit": "mb", "message_size": 1,
                        "dscp": priority_to_dscp[q], "ecn": ecn_ce} for q in lossy_qs],
        "cnp": cnp_cfg,
        "dcqcn_settings": {"enable_dcqcn": True},
        "connection_type": _conn(ACK_QUEUE, ecn_ce, priority_to_dscp),
        "rocev2_port_config": port_cfg,
    }
    topology, rx, last_tx, used = build_incast_topology(port_ids, lossless_cfg, lossless_spec, lossy_cfg)
    used_lossless = sorted({q for q, _ in used})
    lossless_dscps = [priority_to_dscp[q] for q in used_lossless]
    lossy_dscps = [priority_to_dscp[q] for q in lossy_qs]
    logger.info(f"[{scenario}/{ecn_ce}] fairness incast rx={rx} lossless_qs={used_lossless}\n{topology}")

    # ---- run summary banner (attributes every stats table below to its config) ----
    n_senders = len(port_ids) - 1
    logger.info(
        "\n===== TC6 QP fairness (DCQCN) run summary =====\n"
        f"  mode            : dcqcn  (DCQCN ON)\n"
        f"  scenario        : {scenario}\n"
        f"  incast          : {n_senders}:1  (rx=Port {rx}, last_tx=Port {last_tx} lossy)\n"
        f"  data ECN        : {ecn_ce}\n"
        f"  line rate       : {LINE_RATE_PCT}%   duration: {TRAFFIC_DURATION}s\n"
        f"  lossless queues : {used_lossless} -> DSCPs {lossless_dscps}\n"
        f"  lossy queues    : {lossy_qs} -> DSCPs {lossy_dscps}\n"
        f"  ACK/NAK queue   : {ACK_QUEUE} -> DSCP {priority_to_dscp[ACK_QUEUE]}\n"
        f"  CNP queue       : {CNP_QUEUE} -> DSCP {cnp_dscp}\n"
        f"  fairness spec   : DWRR-weighted cross-queue"
        f"{' + within-queue' if within_queue_valid else ' (within-queue skipped: 1 rank/queue)'}"
        f", dev <= {FAIRNESS_DEVIATION_PCT}%\n"
        "==============================================="
    )

    qids = [f"UC{q}" for q in used_lossless + lossy_qs + [ACK_QUEUE, CNP_QUEUE]]
    merged_df, flow_df, dut_queue_df, sched_df, port_stats_df = collect_flow_queue_stats(
        snappi_api=snappi_api, duthosts=duthosts, plist=plist, tconfig=tconfig,
        snappi_dut_port_map=snappi_dut_port_map, topology=topology,
        prio_dscp_map=one_box_prio_dscp_map, queue_ids=qids, traffic_duration=TRAFFIC_DURATION,
        sample_start=RATE_SAMPLE_START, config_name=request.node.name)

    cnp_q_col = f"UC{CNP_QUEUE} totalpacket"
    ack_q_col = f"UC{ACK_QUEUE} totalpacket"

    # --- Fairness oracle: weight-aware, Tx-rate, lossless-only (yxieca P2; vmittal #2) ----
    # DWRR gives the lossless queues different weights (Q3:Q4 = 20:10 on the validated DUT;
    # the upstream AZURE map shares weight 15), so one
    # flat RAW bound is invalid (a correct 2:1 split would false-fail). Split it:
    #   (1) CROSS-queue - each lossless queue vs its DWRR-weighted, offered-aware share, and
    #   (2) WITHIN-queue - senders on ONE queue flat-fair among themselves (equal entitlement)
    #       on data_tx_rate_live (plan = Tx-rate fairness), with a positive-sample guard.
    # Scoped to lossless_dscps so the lossy rank2 (may legitimately drop) is excluded.
    byq_df = build_rate_fairness_by_queue(merged_df[merged_df["ip_dscp"].isin(lossless_dscps)])
    logger.info(f"Per-queue DWRR-weighted fairness:\n{tabulate(byq_df, headers='keys', tablefmt='psql')}")
    # Cross-queue DWRR assertion. byq_df's water-fill is vacuous as a check:
    # its `offered` is the throttled Tx, which == Rx under lossless, so pct_err is ~0 for any
    # split. Assert the weights directly: in this 100% line-rate incast every queue carrying
    # traffic is backlogged, so each queue's expected share is the egress pipe split by DWRR
    # weight (cap * weight / sum_weights); compare measured rx to that. Ports with <2 backlogged
    # queues are left to the within-queue check.
    ratio_rows = []
    for port, grp in byq_df.groupby("port_rx"):
        live = grp[(pd.to_numeric(grp["rx_rate"], errors="coerce") > 0)
                   & (pd.to_numeric(grp["weight"], errors="coerce") > 0)]
        if len(live) < 2:
            continue
        cap = live["rx_rate"].sum()
        wsum = live["weight"].sum()
        for _, r in live.iterrows():
            exp = cap * r["weight"] / wsum if wsum else float("nan")
            ratio_rows.append({
                "port_rx": port, "tc": int(r["tc"]), "weight": r["weight"],
                "rx_rate": round(r["rx_rate"], 3), "expected_rate": round(exp, 3),
                "pct_err": round(abs(r["rx_rate"] - exp) / exp * 100, 2) if exp else float("nan"),
            })
    ratio_df = pd.DataFrame(ratio_rows)
    logger.info(f"Cross-queue DWRR weight fairness:\n{tabulate(ratio_df, headers='keys', tablefmt='psql')}")
    within_rows = []
    for q in used_lossless:
        summ, per = build_rank_fairness(merged_df, dsps=[priority_to_dscp[q]], by="port_tx",
                                        rate_col="data_tx_rate_live")
        row = summ.iloc[0].to_dict(); row["tc"] = q
        within_rows.append(row)
        logger.info(f"[Q{q}] within-queue per-rank Tx rate:\n{tabulate(per, headers='keys', tablefmt='psql')}")
    within_df = pd.DataFrame(within_rows)

    # CNP vs DUT Q5 (delivered to senders).
    cnp_agg_df = merged_df.groupby("port_tx", as_index=False)["cnp_rx"].sum()
    cnp_agg_df[cnp_q_col] = cnp_agg_df["port_tx"].map(dut_queue_df.set_index("snappi_port")[cnp_q_col])
    cnp_agg_df["pct_err"] = ((cnp_agg_df["cnp_rx"] - cnp_agg_df[cnp_q_col]).abs()
                             / cnp_agg_df[cnp_q_col].replace(0, pd.NA) * 100)
    # Guard a false pass: DUT Q-counter missing/<=0 while the tester received packets -> fail
    # (a NaN pct_err would otherwise slip through). vmittal #3.
    cnp_agg_df["dut_counter_bad"] = (
        (cnp_agg_df[cnp_q_col].isna() | (cnp_agg_df[cnp_q_col] <= 0)) & (cnp_agg_df["cnp_rx"] > 0))

    # ACK rides Q6 toward the senders; sum ack_rx per port_tx and match the DUT UC6 counter.
    # Scoped to the LOSSLESS senders: the lossy rank drops/retransmits, so its ACK/NAK count
    # on Q6 legitimately diverges from the DUT counter (validated: lossless senders match to
    # 0.00%, the lossy sender showed ~19%). vmittal #4 is satisfied on the reliable flows.
    ack_src = merged_df[merged_df["ip_dscp"].isin(lossless_dscps)]
    ack_agg_df = ack_src.groupby("port_tx", as_index=False)["ack_rx"].sum()
    ack_agg_df[ack_q_col] = ack_agg_df["port_tx"].map(dut_queue_df.set_index("snappi_port")[ack_q_col])
    ack_agg_df["pct_err"] = ((ack_agg_df["ack_rx"] - ack_agg_df[ack_q_col]).abs()
                             / ack_agg_df[ack_q_col].replace(0, pd.NA) * 100)
    ack_agg_df["dut_counter_bad"] = (
        (ack_agg_df[ack_q_col].isna() | (ack_agg_df[ack_q_col] <= 0)) & (ack_agg_df["ack_rx"] > 0))
    logger.info(f"ACK vs DUT Q{ACK_QUEUE}:\n{tabulate(ack_agg_df, headers='keys', tablefmt='psql')}")

    # PFC few/no on the lossless priorities - read from the authoritative DUT Tx
    # PFC counter (the snappi Rx-pause port stat is unreliable on IxNetwork).
    pfc_df = pfc_counters(snappi_dut_port_map, direction="Tx")
    logger.info(f"DUT Tx PFC counters:\n{tabulate(pfc_df, headers='keys', tablefmt='psql')}")
    pfc_cols = [f"PFC{q}" for q in used_lossless if f"PFC{q}" in pfc_df.columns]
    pytest_assert(len(pfc_cols) == len(used_lossless),
                  f"Missing DUT PFC counter column(s) for lossless priorities {used_lossless}; "
                  f"have {list(pfc_df.columns)}")
    pfc_totals = {c: int(pd.to_numeric(pfc_df[c], errors="coerce").fillna(0).sum()) for c in pfc_cols}
    pfc_sum_df = pd.DataFrame([pfc_totals])
    pfc_fail_expr = " or ".join(f"{c} > {PFC_TOLERANCE_FRAMES}" for c in pfc_cols)
    # ---- checks ------------------------------------------------------------
    checks = [
        # --- Lossless: strict no-loss / completion / no NAK-seq (vmittal #1) ---
        make_check(f"ip_dscp in {lossless_dscps} and (message_fail != 0 or frame_delta != 0)",
                ["flow_name", "port_tx", "port_rx", "ip_dscp", "message_tx",
                 "message_complete_rx", "message_fail", "frame_delta"],
                "Lossless: all messages complete, no loss",
                f"message_fail == 0 and frame_delta == 0 required for lossless DSCPs {lossless_dscps}"),
        make_check(f"ip_dscp in {lossless_dscps} and (message_tx <= 0 or message_tx != message_complete_rx)",
                ["flow_name", "port_tx", "port_rx", "ip_dscp", "message_tx", "message_complete_rx"],
                "Lossless: positive traffic and all messages completed",
                f"message_tx > 0 and message_tx == message_complete_rx required for {lossless_dscps}"),
        make_check(f"ip_dscp in {lossless_dscps} and (nak_tx != 0 or nak_rx != 0 or frame_sequence_error != 0)",
                ["flow_name", "port_tx", "port_rx", "ip_dscp", "nak_tx", "nak_rx", "frame_sequence_error"],
                "Lossless: no NAK/sequence errors",
                f"nak_tx=0 & nak_rx=0 & frame_sequence_error=0 required for lossless DSCPs {lossless_dscps}"),
        # --- ACK on Q6 + DUT Q6 counter correlation (vmittal #4) ---
        make_check(f"ip_dscp in {lossless_dscps} and ack_tx == 0",
                ["flow_name", "port_tx", "port_rx", "ip_dscp", "ack_tx", "ack_rx"],
                f"Lossless: ACKs present {lossless_dscps}",
                f"ack_tx > 0 required for lossless DSCPs {lossless_dscps}"),
        make_check(f"pct_err > {COUNTER_TOLERANCE_PCT} or dut_counter_bad",
                ["port_tx", "ack_rx", ack_q_col, "pct_err", "dut_counter_bad"],
                f"ACK matches DUT Q{ACK_QUEUE} counter",
                f"sum(ack_rx) per port must equal {ack_q_col} within {COUNTER_TOLERANCE_PCT}% "
                f"and DUT Q{ACK_QUEUE} counter must be > 0 where ACKs were received",
                override_df=ack_agg_df),
        # --- ECN-CE + CNP presence (DCQCN) ---
        make_check(f"ip_dscp in {lossless_dscps} and ecn_ce_rx == 0",
                ["flow_name", "port_tx", "port_rx", "ip_dscp", "ecn_ce_rx"],
                f"Lossless: ECN-CE observed {lossless_dscps}",
                f"ecn_ce_rx > 0 required for lossless DSCPs {lossless_dscps} (DCQCN)"),
        make_check(f"ip_dscp in {lossless_dscps} and (cnp_tx == 0 or cnp_rx == 0)",
                ["flow_name", "port_tx", "port_rx", "ip_dscp", "cnp_tx", "cnp_rx"],
                f"Lossless: CNP observed {lossless_dscps}",
                f"cnp_tx > 0 and cnp_rx > 0 required for lossless DSCPs {lossless_dscps}"),
        make_check(f"pct_err > {COUNTER_TOLERANCE_PCT} or dut_counter_bad",
                ["port_tx", "cnp_rx", cnp_q_col, "pct_err", "dut_counter_bad"],
                f"CNP matches DUT Q{CNP_QUEUE} counter",
                f"sum(cnp_rx) per port must equal {cnp_q_col} within {COUNTER_TOLERANCE_PCT}% "
                f"and DUT Q{CNP_QUEUE} counter must be > 0 where CNPs were received",
                override_df=cnp_agg_df),
        # --- PFC few/no on lossless under DCQCN ---
        make_check(pfc_fail_expr, list(pfc_sum_df.columns),
                f"Few/no PFC on lossless priority {used_lossless} (DCQCN)",
                f"DUT Tx PFC should be <= {PFC_TOLERANCE_FRAMES} on {used_lossless} under DCQCN",
                override_df=pfc_sum_df),
        # --- Fairness: weight-aware cross-queue (direct weight ratio); within-queue below ---
        make_check(f"pct_err > {FAIRNESS_DEVIATION_PCT}",
                ["port_rx", "tc", "weight", "rx_rate", "expected_rate", "pct_err"],
                "Cross-queue DWRR weight fairness (backlogged lossless queues)",
                f"each backlogged lossless queue's rx_rate must be within {FAIRNESS_DEVIATION_PCT}% "
                f"of its DWRR-weighted share of the egress pipe (rx_Q3:rx_Q4 tracks the weights)",
                override_df=ratio_df),
    ]
    # Within-queue fairness needs >=2 ranks per queue; with 1 rank/queue (e.g. dual_q3q4 on a
    # 4-port box) build_rank_fairness is vacuous, so assert only the cross-queue oracle there
    # Where every queue has >=2 ranks, add both within-queue checks.
    if within_queue_valid:
        checks += [
            make_check(f"n_ranks < 2 or deviation_pct > {FAIRNESS_DEVIATION_PCT}",
                    ["tc", "n_ranks", "min_rate", "max_rate", "mean_rate", "deviation_pct"],
                    "Within-queue rank Tx-rate fairness",
                    f"rank Tx-rate deviation within each lossless queue must be <= {FAIRNESS_DEVIATION_PCT}%",
                    override_df=within_df),
            make_check("min_rate <= 0",
                    ["tc", "n_ranks", "min_rate", "max_rate"],
                    "Within-queue positive traffic (every rank)",
                    "every lossless rank must show a positive Tx rate in the sampling window",
                    override_df=within_df),
        ]
    else:
        logger.info(f"[{scenario}] within-queue fairness skipped: {n_lossless_senders} lossless "
                    f"sender(s) => 1 rank/queue; asserting the cross-queue DWRR oracle only")
    assert_queries(merged_df, checks)
    logger.info(f"*** TC6 QP fairness DCQCN [{scenario}/{ecn_ce}] PASSED ***")
