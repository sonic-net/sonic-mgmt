# flake8: noqa: F403, F401, F405
"""
Test cases for RoCEv2 DCQCN congestion control.

Test Case 3 - Congestion Control with DCQCN for AI Traffic
Objective:
    Validate basic congestion control for RoCEv2/RDMA AI traffic using:
        - Priority Flow Control (PFC)
        - ECN marking on the switch
        - CNP/ACK behavior on the endpoints
    Applicable roles: T0, T1, T2.
Topology:
    Test Topology 1 (single DUT), unidirectional N:1 incast across ALL connected
    tester ports - a superset of the plan's 3:1 / four-port case (more senders =>
    more congestion). Every Tx sends to one Rx at 100% line rate. The LAST Tx drives
    the lossy queues (0/1/2, one QP each); the other Tx ports drive the scenario's
    lossless queue(s). DCQCN enabled. DSCPs are taken from the DUT DSCP->TC map
    (a random DSCP is picked per queue when several map to it).

Queues: lossless Q3/Q4, lossy Q0/Q1/Q2, CNP -> Q5, ACK/NAK -> Q6.

Scenarios (parametrized):
    q3_single  - lossless Tx all on Q3, 128KB.            [TC3 Scenario 1]
    q3q4_dual  - lossless Tx split Q3/Q4, 128KB each.     [TC3 Scenario 2]
ECN-CE bit (parametrized): ect_0 / ect_1 (10/01) / ce (11).
4K IB MTU, 128KB message size (32 packets per message burst).
Traffic is duration-based (sustained 100% incast) rather than the plan's fixed 4 GB
per rank pair (see TRAFFIC_DURATION) - 4 GB is exceeded in <1 s at line rate.

Expected results (per the test plan) -> encoded as checks below:
    * All messages complete, no loss on the tester (strict: message_fail == 0
      and frame_delta == 0).
    * No NAK / sequence errors (strict).
    * Few or no PFC on the lossless queue(s) -> DUT Tx PFC <= tolerance (NOTE: meaningful
      only where the tested ports have a lossless PG; on a buffer profile with an empty
      BUFFER_PG no PFC is generated and this check passes vacuously).
    * ACK observed on the lossless queue(s) and matching the DUT Q6 counter.
    * ECN-CE on the lossless queue(s): for ect_0/ect_1 the DUT MARKS under congestion,
      checked as presence (tester ecn_ce_rx > 0); for the ce input the DUT must PRESERVE
      CE on all data packets, checked as ecn_ce_rx >= CE_PRESERVE_FRAC * data_frames_rx.
      Additionally, for ect_0/ect_1 the tester-observed count is cross-checked against the
      DUT's OWN per-queue ECN-CE (EcnMarked) counter on the congested egress port: the test
      enables `counterpoll wredqueue` (the stat reads N/A otherwise) and asserts the DUT
      EcnMarked > 0 and >= the tester CE (within tolerance). Where the SKU/build leaves
      it N/A, that cross-check logs and falls back to the tester-side count.
    * CNP observed on queue 5, matching the tester CNP counter (sum(cnp_rx) == UC5).
    * Avg/Max latency is asserted against the DUT under-congestion spec (caps derived
      from the DUT WRED/ECN threshold + port speed); strict in the functional scenarios
      and informational only at ep4k scale (deeper queues/PFC expected at 4K incast).
    * DWRR rate split is logged for visibility but NOT asserted (under DCQCN the
      senders back off, so egress rate is set by the control loop, not DWRR).
Successful results indicate the DUT forwards RoCEv2 AI traffic and control
signalling as expected and DCQCN congestion control functions correctly.
"""
import pytest
import logging
import sys

from snappi_tests.rocev2.files.helper import *   # lib + re-exported fixtures

logger = logging.getLogger(__name__)

pytestmark = [pytest.mark.topology('multidut-tgen', 'tgen')]

# Traffic is duration-based (sustained 100% incast), NOT the plan's fixed "4 GB per
# rank pair": at line rate 4 GB is sent in <1 s, so a fixed-volume burst would barely
# exercise DCQCN. A fixed window keeps congestion sustained so ECN/CNP/PFC are driven
# for the whole test; 60 s is sufficient (a longer duration adds no coverage).
TRAFFIC_DURATION = 60      # seconds
# Lossy DATA queues (plan: Q0/Q1/Q2). The active set is derived per-DUT at runtime via
# select_lossy_queues(priority_to_dscp, LOSSY_QUEUES): a SKU missing a priority (e.g.
# B-O128 has no TC 2) drops only that queue instead of KeyError-ing. This is the lossy-
# DATA source list ONLY -- ACK (ACK_QUEUE) and CNP (CNP_QUEUE) are separate constants
# and are never derived from this list or from the DSCP map.
LOSSY_QUEUES = [0, 1, 2]
ACK_QUEUE = 6              # common queue carrying ACK/NAK for all (lossless + lossy) flows
CNP_QUEUE = 5              # CNP control queue; its DSCP comes from the DUT DSCP->TC map
LINE_RATE_PCT = 100           # % - each Tx sends at full rate to create the incast
COUNTER_TOLERANCE_PCT = 2  # CNP/ACK vs DUT counter skew allowed (in-flight at stop)
# `ce` scenario: fraction of received data packets that must remain CE-marked. Input
# ECN is 11 on every data packet, so the DUT must preserve CE on all of them (TC3
# step 9); allow a tiny shortfall for frames in flight when counters are read.
CE_PRESERVE_FRAC = 0.99
PFC_TOLERANCE_FRAMES = 100  # "few or no" PFC under DCQCN (not PFC-driven)
# Sample rates only after DCQCN has converged (it throttles senders via CNP), so
# the steady-state split is representative rather than caught mid-convergence.
RATE_SAMPLE_START = 12

# Endpoints (QPs) per lossless rank pair. Functional runs use 1 (plan steps 4/6); the
# T2 scale run (plan step 10) uses 4096 to stress the DUT's QP/flow table. Opt-in via a
# separate param so the heavy case does not bloat every functional run.
ENDPOINTS_PER_PAIR = { "ep1": 1, "ep4k": 4096}
# IxNetwork caps QPs per tester port. In the N:1 incast every sender's QPs terminate on
# the single receiver port, so the rx aggregates (num_lossless_senders * n_qp) + lossy
# QPs; keep that within this limit.
MAX_QP_PER_PORT = 8192   # IxNetwork per-port QP limit (4096 per direction x 2)

# Each scenario = the (lossless_queue, message_size_kb) options assigned
# round-robin to the lossless Tx ports. The last Tx always drives LOSSY_QUEUES.
DCQCN_SCENARIOS = {
    "q3_single": [(3, 128)],
    "q3q4_dual": [(3, 128), (4, 128)],
}


def _conn(ack_nak_q, ecn_value, priority_to_dscp):
    return {
        "choice": "reliable_connection",
        "reliable_connection": {
            "ack": {"ip_dscp": priority_to_dscp[ack_nak_q], "ecn_value": ecn_value},
            "nak": {"ip_dscp": priority_to_dscp[ack_nak_q], "ecn_value": ecn_value},
            "enable_retransmission_timeout": True,
            "retransmission_timeout_value": 5000,
            "retransmission_retry_count": 254
        },
    }


@pytest.mark.parametrize("scenario", list(DCQCN_SCENARIOS), ids=list(DCQCN_SCENARIOS))
@pytest.mark.parametrize("ecn_ce", ["ect_0", "ect_1", "ce"], ids=["ect_0", "ect_1", "ce"])
@pytest.mark.parametrize("endpoints", [
    pytest.param("ep1", id="ep1"),
    pytest.param("ep4k", id="ep4k", marks=pytest.mark.stress_test),  # T2 scale (step 10); runs only with --run-stress-tests
])
def test_rocev2_dcqcn_congestion_ai(
                                    request,
                                    snappi_api,
                                    conn_graph_facts,
                                    fanout_graph_facts_multidut,
                                    get_snappi_ports,
                                    duthosts,
                                    ecn_ce,
                                    endpoints,
                                    scenario,
                                ):
    """
    N:1 incast at 100% line rate with DCQCN enabled. The lossless queues should be
    congestion-controlled by ECN/DCQCN (ECN-CE marked, CNP generated) rather than by
    PFC and complete without loss. The last Tx's lossy queues are unprotected. The
    Rx-egress rate split is logged (DCQCN-governed), not asserted.
    """
    snappi_port_list = get_snappi_ports
    pytest_require(len(snappi_port_list) >= 4, "Need minimum of 4 ports")

    # TC3 is Topology 1 (single DUT). get_snappi_ports can span multiple boxes on a multi-DUT
    # testbed; a cross-box incast would traverse the fabric (not Topology 1), and the ECN
    # latency-cap derivation also cannot key QUEUE on a VOQ/modular chassis (keyed by system
    # port, not front-panel interface). So skip a modular/VOQ chassis for now, and scope the
    # incast to ONE non-modular box's tester ports (the first box with >=4). build_incast_topology
    # then picks 1 Rx and the rest Tx (last Tx = lossy) within that single box.
    by_host = {}
    for p in snappi_port_list:
        by_host.setdefault(getattr(p["duthost"], "hostname", str(p["duthost"])), []).append(p)
    one_box = next((ps for ps in by_host.values() if len(ps) >= 4), None)
    pytest_require(one_box is not None,
                   f"TC3 Topology 1 needs >=4 tester ports on one box; per-box counts: "
                   f"{[(h, len(ps)) for h, ps in by_host.items()]}")
    snappi_port_list = one_box

    # Read the DUT facts the test keys off (modular gate + DSCP->TC map) from the box
    # actually under test (one_box), not duthosts[0] / the prio_dscp_map fixture's
    # randomly-chosen host, which can be a different box on a multi-box mixed-SKU testbed.
    one_box_duthost = one_box[0]["duthost"]
    is_modular = bool(one_box_duthost.get_facts().get("modular_chassis"))
    pytest_require(not is_modular,
                   "TC3 latency-cap derivation does not support a VOQ/modular chassis yet "
                   "(QUEUE keyed by system port); non-modular DUT required")
    one_box_prio_dscp_map = prio_dscp_map_from_dut(one_box_duthost)
    pytest_require(one_box_prio_dscp_map is not None,
                   f"No single DSCP_TO_TC_MAP on {one_box_duthost.hostname}; cannot derive DSCPs")

    tconfig, plist, sports = snappi_dut_base_config(duthosts, snappi_port_list, snappi_api)
    snappi_dut_port_map = snappi_dut_port_mapping(sports)
    port_ids = [pc.id for pc in plist]
    priority_to_dscp = derive_priority_to_dscp(one_box_prio_dscp_map)
    lossy_qs = select_lossy_queues(priority_to_dscp, LOSSY_QUEUES, logger)
    pytest_require(lossy_qs, f"No lossy queues from {LOSSY_QUEUES} are in the DUT DSCP->TC map")
    lossless_spec = DCQCN_SCENARIOS[scenario]

    port_cfg = {"transmit_type": "target_line_rate", "target_line_rate": LINE_RATE_PCT}
    cnp_dscp = priority_to_dscp[CNP_QUEUE]
    logger.info(f"CNP on queue {CNP_QUEUE} -> DSCP {cnp_dscp} (from DUT DSCP->TC map)")
    cnp_cfg = {"ip_dscp": cnp_dscp, "ecn_value": ecn_ce}

    n_qp = ENDPOINTS_PER_PAIR[endpoints]
    # The incast has one rx and (len(port_ids) - 1) tx ports; the last tx drives the lossy
    # queues, the rest are lossless senders whose QPs all land on the rx. Cap n_qp so the
    # rx aggregate stays within the IxNetwork per-port QP limit.
    num_lossless_senders = max(1, len(port_ids) - 2)   # exclude the rx and the lossy sender
    qp_cap = (MAX_QP_PER_PORT - len(lossy_qs)) // num_lossless_senders
    if n_qp > qp_cap:
        logger.info(f"Capping endpoints per lossless pair {n_qp} -> {qp_cap} to stay within the "
                    f"IxNetwork {MAX_QP_PER_PORT} QP/port limit ({num_lossless_senders} lossless "
                    f"senders -> 1 rx, {len(lossy_qs)} lossy QPs)")
        n_qp = qp_cap
    orig_recursion_limit = sys.getrecursionlimit()
    if n_qp > 100:
        # snappi_ixnetwork validates the config object graph recursively (validation.py
        # __check_config_objects); a large QP count (e.g. the 4K stress scenario) exceeds
        # Python's default recursion limit (1000) and raises RecursionError in set_config.
        sys.setrecursionlimit(50000)   # restored in the finally so it doesn't leak to later tests
    logger.info(f"[{scenario}/{ecn_ce}/{endpoints}] endpoints(QPs) per lossless pair = {n_qp}")

    def lossless_cfg(q, size_kb):
        return {
            "mtu": 5000,
            "qp_configs": [{"message_size_unit": "kb", "message_size": size_kb,
                            "dscp": priority_to_dscp[q], "ecn": ecn_ce}
                           for _ in range(n_qp)],   # N endpoints (QPs) on the lossless queue
            "cnp": cnp_cfg,
            "dcqcn_settings": {"enable_dcqcn": True},          # DCQCN ON
            "connection_type": _conn(ACK_QUEUE, ecn_ce, priority_to_dscp),   # ACK/NAK on the common ACK queue
            "rocev2_port_config": port_cfg,
        }

    lossy_cfg = {
        "mtu": 5000,
        "qp_configs": [{"message_size_unit": "kb", "message_size": 128,
                        "dscp": priority_to_dscp[q], "ecn": ecn_ce} for q in lossy_qs],
        "cnp": cnp_cfg,
        "dcqcn_settings": {"enable_dcqcn": True},
        "connection_type": _conn(ACK_QUEUE, ecn_ce, priority_to_dscp),   # ACK/NAK on the common ACK queue
        "rocev2_port_config": port_cfg,
    }

    # One Rx, rest Tx; lossless Tx cycle the scenario spec, last Tx -> lossy.
    topology, rx, last_tx, used = build_incast_topology(port_ids, lossless_cfg, lossless_spec, lossy_cfg)
    used_lossless = sorted({q for q, _ in used})
    logger.info(f"[{scenario}/{ecn_ce}] incast rx={rx} last_tx={last_tx} lossless_qs={used_lossless}\n{topology}")

    # match the tester's ECN-CE against the DUT's OWN per-queue ECN-marked
    # counter ('show queue wredcounters'). Populated only with the 'wredqueue' poll
    # enabled AND only on SKUs that implement the stat. Meaningful only for ect_0/ect_1
    # (DUT is the marker); for the `ce` input the DUT PRESERVES CE rather than marking,
    # so EcnMarked stays ~0 and is not compared.
    # Enable INSIDE the try so a failure here still reaches the finally (which restores
    # the recursion limit raised above for ep4k, plus the poll state); otherwise a raised
    # recursion limit would leak into later tests (the round-1 regression).
    ecn_poll_saved = {}
    try:
        ecn_poll_saved = enable_ecn_marked_counterpoll(snappi_dut_port_map)
        # wred counters keep a separate snapshot; sonic-clear queuecounters (in
        # run_rocev2_step) does NOT clear them, so clear here for a per-run reading.
        clear_ecn_marked_counters(snappi_dut_port_map)
        # ---- run incast + collect DUT-side data (universal collector) ----------
        qids = [f"UC{q}" for q in used_lossless + lossy_qs + [ACK_QUEUE, CNP_QUEUE]]
        merged_df, _, dut_queue_df, _, _ = collect_flow_queue_stats(
            snappi_api=snappi_api, duthosts=duthosts, plist=plist, tconfig=tconfig,
            snappi_dut_port_map=snappi_dut_port_map, topology=topology,
            prio_dscp_map=one_box_prio_dscp_map, queue_ids=qids, traffic_duration=TRAFFIC_DURATION,
            sample_start=RATE_SAMPLE_START, config_name=request.node.name)
        ecn_marked_df = ecn_marked_counters(snappi_dut_port_map, used_lossless)

        # Rate split is logged for visibility but NOT asserted here: under DCQCN the
        # senders back off in response to CNP, so the lossless queues are not kept
        # backlogged and their egress rate is set by the control loop, not by the
        # DWRR weight share. (The weight-proportional assertion belongs in the PFC
        # test, where PFC keeps the lossless queue backlogged.)
        rate_info_df = build_rate_fairness_by_queue(merged_df)
        logger.info(f"Rate split (informational, DCQCN-governed):\n"
                    f"{tabulate(rate_info_df, headers='keys', tablefmt='psql')}")

        lossless_dscps = [priority_to_dscp[q] for q in used_lossless]
        cnp_q_col = f"UC{CNP_QUEUE} totalpacket"
        ack_q_col = f"UC{ACK_QUEUE} totalpacket"

        # CNP must ride queue 5 and match the DUT counter. CNP is delivered to the
        # senders (port_tx), so sum cnp_rx per port_tx and compare to UC5 on that
        # port's interface. Counters are compared within a small tolerance because
        # packets in flight when traffic stops cause a benign snappi/DUT skew.
        cnp_agg_df = merged_df.groupby("port_tx", as_index=False)["cnp_rx"].sum()
        cnp_agg_df[cnp_q_col] = cnp_agg_df["port_tx"].map(
            dut_queue_df.set_index("snappi_port")[cnp_q_col])
        cnp_agg_df["pct_err"] = ((cnp_agg_df["cnp_rx"] - cnp_agg_df[cnp_q_col]).abs()
                                 / cnp_agg_df[cnp_q_col].replace(0, pd.NA) * 100)
        # Guard against a false pass: if the DUT Q-counter is missing/<=0 while the
        # tester did receive packets, pct_err is NaN (NaN > tol is False in query),
        # so flag it explicitly as a failure (DUT didn't count CNP on the expected queue).
        cnp_agg_df["dut_counter_bad"] = (
            (cnp_agg_df[cnp_q_col].isna() | (cnp_agg_df[cnp_q_col] <= 0)) & (cnp_agg_df["cnp_rx"] > 0))
        logger.info(f"CNP vs DUT Q{CNP_QUEUE}:\n{tabulate(cnp_agg_df, headers='keys', tablefmt='psql')}")

        # ACK rides Q6 toward the senders; sum ack_rx per port_tx and match UC6.
        ack_agg_df = merged_df.groupby("port_tx", as_index=False)["ack_rx"].sum()
        ack_agg_df[ack_q_col] = ack_agg_df["port_tx"].map(dut_queue_df.set_index("snappi_port")[ack_q_col])
        ack_agg_df["pct_err"] = ((ack_agg_df["ack_rx"] - ack_agg_df[ack_q_col]).abs()
                                 / ack_agg_df[ack_q_col].replace(0, pd.NA) * 100)
        # Same guard as CNP: a missing/<=0 DUT Q-counter with received ACKs must fail,
        # not slip through as a NaN pct_err.
        ack_agg_df["dut_counter_bad"] = (
            (ack_agg_df[ack_q_col].isna() | (ack_agg_df[ack_q_col] <= 0)) & (ack_agg_df["ack_rx"] > 0))
        logger.info(f"ACK vs DUT Q{ACK_QUEUE}:\n{tabulate(ack_agg_df, headers='keys', tablefmt='psql')}")

        # Few/no PFC expected on the lossless PG(s) under DCQCN. Read the DUT Tx PFC
        # counter (authoritative); the snappi Rx-pause port stat is unreliable, so the
        # plan's "matching tester PFC counter" is taken as both being ~0 (few/no) rather
        # than a direct compare. Delta-safe: run_rocev2_step clears counters pre-traffic.
        pfc_df = pfc_counters(snappi_dut_port_map, direction="Tx")
        logger.info(f"DUT Tx PFC counters:\n{tabulate(pfc_df, headers='keys', tablefmt='psql')}")
        pfc_cols = [f"PFC{q}" for q in used_lossless if f"PFC{q}" in pfc_df.columns]
        pytest_assert(len(pfc_cols) == len(used_lossless),
                      f"Missing DUT PFC counter column(s) for lossless priorities {used_lossless}; "
                      f"have {list(pfc_df.columns)}")
        pfc_totals = {c: int(pd.to_numeric(pfc_df[c], errors="coerce").fillna(0).sum()) for c in pfc_cols}
        pfc_sum_df = pd.DataFrame([pfc_totals])
        pfc_fail_expr = " or ".join(f"{c} > {PFC_TOLERANCE_FRAMES}" for c in pfc_cols)

        # Latency must be within the DUT's UNDER-CONGESTION spec (plan: "Note Avg/Max
        # latency ... within DUT spec", required in every scenario). DCQCN queue build-up
        # raises latency above the no-congestion figure, so the caps are derived from the
        # DUT's own WRED/ECN threshold and port speed (congestion-appropriate), not the
        # no-congestion profile. Asserted as a HARD check below.
        lat_df = merged_df[merged_df["ip_dscp"].isin(lossless_dscps)][
            ["flow_name", "port_tx", "port_rx", "ip_dscp", "avg_latency", "max_latency"]]
        logger.info(f"Lossless latency:\n{tabulate(lat_df, headers='keys', tablefmt='psql')}")
        lat_caps = ecn_queue_latency_caps(snappi_dut_port_map, used_lossless)
        avg_cap = lat_caps["avg_latency_max"]
        max_cap = lat_caps["max_latency_max"]

        # ECN-CE check depends on the input ECN:
        #  - ect_0/ect_1: the DUT MARKS under congestion -> presence (ecn_ce_rx > 0).
        #  - ce: input is already CE(11) on every data packet, so the DUT must PRESERVE
        #    CE on all of them (TC3 step 9) -> ecn_ce_rx ~= data_frames_rx (tight skew).
        if ecn_ce == "ce":
            ecn_ce_check = make_check(
                f"ip_dscp in {lossless_dscps} and "
                f"(data_frames_rx == 0 or ecn_ce_rx < {CE_PRESERVE_FRAC} * data_frames_rx)",
                ["flow_name", "port_tx", "port_rx", "ip_dscp", "ecn_ce_rx", "data_frames_rx"],
                f"Lossless: CE preserved on all data packets {lossless_dscps}",
                f"ce scenario: ecn_ce_rx must be >= {CE_PRESERVE_FRAC:.0%} of data_frames_rx "
                f"(DUT must preserve CE) for lossless DSCPs {lossless_dscps}")
        else:
            ecn_ce_check = make_check(
                f"ip_dscp in {lossless_dscps} and ecn_ce_rx == 0",
                ["flow_name", "port_tx", "port_rx", "ip_dscp", "ecn_ce_rx"],
                f"Lossless: ECN-CE observed {lossless_dscps}",
                f"ecn_ce_rx > 0 required for lossless DSCPs {lossless_dscps} (DCQCN marking)")

        # cross-check the DUT per-queue EcnMarked count against the tester's
        # ecn_ce_rx on the congested egress port (the DUT interface facing the single
        # rx). Only for ect_0/ect_1 (DUT marks); only asserted where the counter is
        # populated - on a SKU/build where it stays N/A we log and rely on the
        # tester-side ecn_ce check above.
        logger.info(f"DUT ECN-marked (wredcounters):\n"
                    f"{tabulate(ecn_marked_df, headers='keys', tablefmt='psql')}")
        rx_label = f"Port {rx}"
        if ecn_ce in ("ect_0", "ect_1") and not ecn_marked_df.empty:
            marked = ecn_marked_df.set_index("snappi_port")
            for q in used_lossless:
                col = f"EcnMarked{q}"
                dut_marked = marked.loc[rx_label, col] if rx_label in marked.index else None
                if pd.isna(dut_marked):
                    logger.info(f"[{scenario}/{ecn_ce}] DUT EcnMarked for {rx_label} Q{q} is N/A "
                                f"(wredqueue poll unsupported on this SKU) - relying on tester "
                                f"ecn_ce_rx check")
                    continue
                dut_marked = int(dut_marked)
                tester_ce = int(merged_df[(merged_df["port_rx"] == rx_label) &
                                          (merged_df["ip_dscp"] == priority_to_dscp[q])]
                                ["ecn_ce_rx"].sum())
                logger.info(f"[{scenario}/{ecn_ce}] Q{q} DUT EcnMarked={dut_marked} "
                            f"vs tester ecn_ce_rx={tester_ce} on {rx_label}")
                pytest_assert(dut_marked > 0,
                              f"DUT EcnMarked did not increment on {rx_label} Q{q} under DCQCN "
                              f"(expected > 0 with wredqueue poll enabled)")
                # Tester CE should not exceed what the DUT marked (plus in-flight skew).
                pytest_assert(tester_ce <= dut_marked * (1 + COUNTER_TOLERANCE_PCT / 100.0) + 1,
                              f"tester ecn_ce_rx ({tester_ce}) exceeds DUT EcnMarked "
                              f"({dut_marked}) on {rx_label} Q{q} beyond tolerance")

        # Latency + PFC are STRICT in functional runs but INFORMATIONAL at large scale
        # (ep4k): at 4K-endpoint incast, deeper queues and PFC engagement are expected -
        # DCQCN and PFC together keep traffic lossless - so only loss/NAK/ACK/CNP/ECN stay
        # strict there (scale handling is applied after the checks list is built).
        latency_check = make_check(
            f"ip_dscp in {lossless_dscps} and (avg_latency > {avg_cap} or max_latency > {max_cap})",
            ["flow_name", "port_tx", "port_rx", "ip_dscp", "avg_latency", "max_latency"],
            f"Lossless: latency within DUT congestion spec {lossless_dscps}",
            f"avg_latency <= {avg_cap}ns and max_latency <= {max_cap}ns required under DCQCN")
        pfc_check = make_check(
            pfc_fail_expr, list(pfc_sum_df.columns),
            f"Few/no PFC on lossless priority {used_lossless}",
            f"DUT Tx PFC should be <= {PFC_TOLERANCE_FRAMES} frames on {used_lossless} under DCQCN",
            override_df=pfc_sum_df)

        # ---- checks ------------------------------------------------------------
        # make_check(expr,...): expr is the FAILURE condition (any matching row fails).
        checks = [
            # No loss (strict, per plan): all messages complete AND no frame delta.
            make_check(f"ip_dscp in {lossless_dscps} and (message_fail != 0 or frame_delta != 0)",
                    ["flow_name", "port_tx", "port_rx", "ip_dscp", "message_tx",
                     "message_complete_rx", "message_fail", "frame_delta"],
                    "Lossless: no loss (all messages complete)",
                    f"message_fail == 0 and frame_delta == 0 required for lossless DSCPs {lossless_dscps}"),
            # No NAK / sequence errors (strict, per plan).
            make_check(f"ip_dscp in {lossless_dscps} and (nak_tx != 0 or nak_rx != 0 or frame_sequence_error != 0)",
                    ["flow_name", "port_tx", "port_rx", "ip_dscp", "nak_tx", "nak_rx", "frame_sequence_error"],
                    "Lossless: no NAK/sequence errors",
                    f"nak_tx=0 & nak_rx=0 & frame_sequence_error=0 required for lossless DSCPs {lossless_dscps}"),
            # ACK observed on the lossless queue(s).
            make_check(f"ip_dscp in {lossless_dscps} and ack_tx == 0",
                    ["flow_name", "port_tx", "port_rx", "ip_dscp", "ack_tx", "ack_rx"],
                    f"Lossless: ACKs present {lossless_dscps}",
                    f"ack_tx > 0 required for lossless DSCPs {lossless_dscps}"),
            # ACK rides Q6 and matches the DUT Q6 counter (per receiving Tx port).
            make_check(f"pct_err > {COUNTER_TOLERANCE_PCT} or dut_counter_bad",
                    ["port_tx", "ack_rx", ack_q_col, "pct_err", "dut_counter_bad"],
                    f"ACK matches DUT Q{ACK_QUEUE} counter",
                    f"sum(ack_rx) per port must equal {ack_q_col} within {COUNTER_TOLERANCE_PCT}% "
                    f"and DUT Q{ACK_QUEUE} counter must be > 0 where ACKs were received",
                    override_df=ack_agg_df),
            # ECN-CE check (built above; presence for ect_0/ect_1, CE-preservation for ce).
            # The plan also asks to match ECN-CE against the DUT's own ECN-marked counter
            # (SAI_QUEUE_STAT_WRED_ECN_MARKED_PACKETS): that is done just above for
            # ect_0/ect_1 after enabling the 'wredqueue' counter poll, scoped to the
            # congested egress (rx) port. Where the SKU/build leaves it N/A that compare
            # logs and falls back to this tester-side check.
            ecn_ce_check,
            # Latency within the DUT's under-congestion spec (strict in functional runs;
            # informational at ep4k scale - see after the list). Built above as latency_check.
            latency_check,
            # CNP observed (generated in response to ECN). EXPECTED > 0 both ways.
            make_check(f"ip_dscp in {lossless_dscps} and (cnp_tx == 0 or cnp_rx == 0)",
                    ["flow_name", "port_tx", "port_rx", "ip_dscp", "cnp_tx", "cnp_rx"],
                    f"Lossless: CNP observed {lossless_dscps}",
                    f"cnp_tx > 0 and cnp_rx > 0 required for lossless DSCPs {lossless_dscps}"),
            # CNP rides Q5 and matches the DUT Q5 counter (per receiving Tx port),
            # within COUNTER_TOLERANCE_PCT for in-flight skew.
            make_check(f"pct_err > {COUNTER_TOLERANCE_PCT} or dut_counter_bad",
                    ["port_tx", "cnp_rx", cnp_q_col, "pct_err", "dut_counter_bad"],
                    f"CNP matches DUT Q{CNP_QUEUE} counter",
                    f"sum(cnp_rx) per port must equal {cnp_q_col} within {COUNTER_TOLERANCE_PCT}% "
                    f"and DUT Q{CNP_QUEUE} counter must be > 0 where CNPs were received",
                    override_df=cnp_agg_df),
            # Few or no PFC on the lossless priority(ies) - DCQCN controls, not PFC (strict
            # in functional runs; informational at ep4k scale). Built above as pfc_check.
            pfc_check,
        ]
        if n_qp > 100:
            # ep4k scale: PFC engagement and deeper latency are EXPECTED (DCQCN + PFC keep
            # traffic lossless together), so latency/PFC are informational here; loss, NAK,
            # ACK, CNP and ECN-CE remain strict.
            checks = [c for c in checks if c is not latency_check and c is not pfc_check]
            for chk in (latency_check, pfc_check):
                try:
                    assert_queries(merged_df, [chk])
                except AssertionError as exc:
                    logger.warning(f"[scale/{endpoints}] INFORMATIONAL (expected at {n_qp}-QP "
                                   f"incast; traffic stayed lossless): {chk['desc']}\n{exc}")
        assert_queries(merged_df, checks)
        logger.info(f"*** TC3 DCQCN [{scenario}/{ecn_ce}] PASSED ***")
    finally:
        restore_ecn_marked_counterpoll(ecn_poll_saved)
        sys.setrecursionlimit(orig_recursion_limit)
        start_stop(snappi_api, operation="stop", op_type="traffic")
        start_stop(snappi_api, operation="stop", op_type="protocols")
