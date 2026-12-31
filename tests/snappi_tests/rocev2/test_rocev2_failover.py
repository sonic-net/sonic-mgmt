# flake8: noqa: F403, F401, F405
"""
Test Case 10 - RoCEv2 failover and recovery (leaf-spine Topology 2).

Objective:
    Validate RoCEv2 traffic continues WITHOUT LOSS when a fabric uplink on the
    sender leaf is taken down mid-traffic (ECMP failover) and when it is restored.

Topology:
    Test Topology 2 (leaf-spine). Roles discovered from conn_graph_facts. Cross-leaf
    traffic (sender leaf -> spine -> receiver leaf) on 3 pairs so flows ride the
    leaf->spine uplink ECMP. Lossless Q3 (DSCP from the DUT map), DCQCN on, ECT,
    4K IB MTU, 1 MB messages.

Phased run (mirrors plan steps 3/4/5):
    baseline  - traffic up, note which uplinks carry it (step 3).
    failover  - admin-DOWN the busiest uplink on the sender leaf; traffic must move
                to the other uplinks with no loss (step 4).
    recovery  - admin-UP the uplink; by default (EXPECT_RESTORED_LINK_REUSE=True) traffic
                must return to the restored uplink (standard ECMP). Staying on the
                alternates (resilient/consistent hashing) is allowed only with
                EXPECT_RESTORED_LINK_REUSE=False (step 5).

Checks (all HARD unless noted):
    * no frame drops across the whole event (frame_delta <= DROP_TOLERANCE_PCT of tx)
      on the lossless fabric;
    * failover actually happened (the downed uplink froze while others picked up the traffic);
    * every flow keeps receiving >= MIN_PHASE_RX_RATIO of its baseline through BOTH the
      failover and recovery steady windows (no stalled flow);
    * all messages complete (message_complete_rx == message_tx, message_fail == 0) and
      sequence errors stay within SEQ_ERR_TOLERANCE_PCT (reorder on ECMP re-hash is expected);
    * on restore the victim uplink comes operationally UP and, by default
      (EXPECT_RESTORED_LINK_REUSE), carries traffic again;
    * latency within the DUT-derived congestion caps on Q3.
    * OBSERVATIONAL (log): per-phase uplink distribution and WHICH uplink flows re-hash to
      on restore - back to the victim (standard ECMP) vs staying on the alternates
      (resilient/consistent hashing). With EXPECT_RESTORED_LINK_REUSE=True (default) the
      restored uplink must carry traffic again; staying entirely on the alternates is
      allowed only with EXPECT_RESTORED_LINK_REUSE=False.

"""
import pytest
import logging
import time

from snappi_tests.rocev2.files.helper import *   # lib + re-exported fixtures

logger = logging.getLogger(__name__)

pytestmark = [pytest.mark.topology('multidut-tgen', 'tgen')]

BASELINE_SEC = 15          # step 3: traffic steady before failover
SETTLE_SEC = 5             # nominal settle shown in the timeline log only
LINK_STATE_TIMEOUT_SEC = 30  # bounded wait for a fabric uplink oper state to change:
LINK_STATE_POLL_SEC = 1      # wait on the real oper state, not a fixed sleep, so a slow
#                              400G/FEC link can't start the measurement window before it carries
#                              traffic (which made the recovery reuse assert flaky).
FAILOVER_SEC = 15          # step 4: steady window with the uplink down
RECOVERY_SEC = 15          # step 5: steady window after restoring the uplink
DATA_QUEUE = 3             # lossless data queue; DSCP from the DUT map
CNP_QUEUE = 5
LINE_RATE_PCT = 100
IB_MTU = 4096
MSG_SIZE_MB = 1
PAIR_COUNT = 3             # cross-leaf pairs (plan: ports 0-4, 1-5, 2-6)
DROP_TOLERANCE_PCT = 0.1   # hard no-drop across failover (small reconvergence blip tolerated)
ACTIVE_UPLINK_THRESH = 1000  # pkts; uplink carrying more than this is "active"
UDP_SRC_BASE = 49152         # per-flow UDP source port base; +i per sender gives the leaf->spine
                             # ECMP L4 entropy. The RoCEv2 emulation otherwise uses a fixed 49152
                             # for every flow, polarizing the 3 flows onto too few uplinks (see TC7).
ECN = "ect_1"
SEQ_ERR_TOLERANCE_PCT = 1.0  # sequence errors above this fail (reorder on ECMP re-hash is expected)
MIN_PHASE_RX_RATIO = 0.20    # every flow must keep receiving >= this fraction of its baseline rate
                             # during the failover AND recovery steady windows (catches a stalled
                             # flow; 0.20 tolerates heavy collision, e.g. 3 flows sharing one
                             # surviving uplink at ~1/3 rate)
EXPECT_RESTORED_LINK_REUSE = True  # plan: traffic resumes on the restored link (standard ECMP).
                                   # Set False on resilient/consistent-hashing testbeds where flows
                                   # may legitimately stay on the alternate uplinks.


def _conn(q, ecn_value, priority_to_dscp):
    return {
        "choice": "reliable_connection",
        "reliable_connection": {
            "ack": {"ip_dscp": priority_to_dscp[q], "ecn_value": ecn_value},
            "nak": {"ip_dscp": priority_to_dscp[q], "ecn_value": ecn_value},
            "enable_retransmission_timeout": True,
            "retransmission_timeout_value": 5000,
            "retransmission_retry_count": 254,
        },
    }


def _egress_delta(after_df, before_df):
    """Per-uplink tx_pkts delta between two leaf_egress_counters snapshots."""
    m = after_df.merge(before_df[["uplink_port", "tx_pkts"]], on="uplink_port",
                       suffixes=("", "_before"))
    m["tx_delta"] = (pd.to_numeric(m["tx_pkts"], errors="coerce")
                     - pd.to_numeric(m["tx_pkts_before"], errors="coerce"))
    return m[["leaf", "uplink_port", "peer", "peer_port", "tx_delta"]]


def _phase_table(delta_df, victim, down_victim):
    """Human-readable per-phase view: the packets carried by each uplink DURING a
    phase (the delta, not the cumulative counter) plus a plain-English role, so the
    reader sees at a glance which uplink is the downed victim, which are carrying,
    and which are idle."""
    df = delta_df.rename(columns={"tx_delta": "pkts_this_phase", "leaf": "dut"}).copy()

    def _role(row):
        if row["uplink_port"] == victim:
            return "VICTIM (link down)" if down_victim else "VICTIM (restored)"
        return "carrying" if row["pkts_this_phase"] > ACTIVE_UPLINK_THRESH else "idle"

    df["role"] = df.apply(_role, axis=1)
    return df[["dut", "uplink_port", "peer", "peer_port", "pkts_this_phase", "role"]]


def _wait_oper(host, port, want, timeout=LINK_STATE_TIMEOUT_SEC, poll=LINK_STATE_POLL_SEC):
    """Read + bounded-wait a DUT port's oper state to reach `want` ('up'/'down'), then
    return the final oper state. Best-effort: logs a warning (never raises) on timeout, so a
    slow 400G/FEC link neither hangs the run nor starts a measurement window before the link
    actually carries traffic. Used for the shutdown, the restore, the recovery
    acceptance read, and the finally cleanup - one place for the whole read+wait+warn pattern."""
    def _is():
        return host.get_interfaces_status().get(port, {}).get("oper", "unknown") == want
    if not wait_until(timeout, poll, 0, _is):
        logger.warning(f"[DUT] {port} still oper="
                       f"{host.get_interfaces_status().get(port, {}).get('oper', 'unknown')} "
                       f"{timeout}s after target '{want}'; proceeding")
    return host.get_interfaces_status().get(port, {}).get("oper", "unknown")


def _flow_tx_rx(api):
    """{flow_name: {port_tx, port_rx, tx, rx}} from LIVE per-QP tester stats (sending flows
    only). Safe mid-run: reads live counters, same path as is_traffic_stopped."""
    df = get_stats(api, stat_name="per_qp", return_type="df")
    df = df[pd.to_numeric(df["data_frames_tx"], errors="coerce") > 0]
    return {r["flow_name"]: {"port_tx": r["port_tx"], "port_rx": r["port_rx"],
                             "tx": float(pd.to_numeric(r["data_frames_tx"], errors="coerce")),
                             "rx": float(pd.to_numeric(r["data_frames_rx"], errors="coerce"))}
            for _, r in df.iterrows()}


def _phase_flow_delta(fx_after, fx_before, seconds):
    """Per-flow tx/rx deltas, ports, and rx rate (fps) between two _flow_tx_rx snapshots.
    (No per-window loss column: a window's tx_delta - rx_delta is in-flight/queue skew, not
    loss - see the delivery validation in the test.)"""
    rows = []
    for fn, a in fx_after.items():
        if fn not in fx_before:
            continue
        b = fx_before[fn]
        txd, rxd = a["tx"] - b["tx"], a["rx"] - b["rx"]
        rows.append({"flow_name": fn, "port_tx": a["port_tx"], "port_rx": a["port_rx"],
                     "tx_delta": txd, "rx_delta": rxd,
                     "rx_rate": rxd / seconds if seconds else 0.0})
    return pd.DataFrame(rows)


def test_rocev2_failover(
                        request,
                        snappi_api,
                        conn_graph_facts,
                        fanout_graph_facts_multidut,
                        get_snappi_ports,
                        duthosts,
                        prio_dscp_map,
                    ):
    """
    Cross-leaf RoCEv2; drop + restore a sender-leaf uplink mid-traffic. HARD: no drops
    across the event, failover observed, every flow keeps receiving through both steady
    windows, all messages complete, and the restored uplink comes oper-up and (by default)
    carries traffic again. WHICH uplink flows re-hash to on restore is observational.
    """
    snappi_port_list = get_snappi_ports
    pytest_require(len(snappi_port_list) >= 2, "Need minimum of 2 ports")

    tconfig, plist, sports = snappi_dut_base_config(duthosts, snappi_port_list, snappi_api)
    priority_to_dscp = derive_priority_to_dscp(prio_dscp_map)
    snappi_dut_port_map = snappi_dut_port_mapping(sports)   # for DUT-derived latency caps

    fabric = build_fabric_map(conn_graph_facts, sports, duthosts)
    leaf_names = sorted(fabric.leaves)
    pytest_require(len(leaf_names) >= 2, "TC10 needs a leaf-spine fabric (>=2 leaves)")
    sender_leaf, rx_leaf = leaf_names[0], leaf_names[1]
    sender_host = fabric.leaves[sender_leaf]["host"]
    sender_ids = fabric.leaves[sender_leaf]["tester_port_ids"]
    rx_ids = fabric.leaves[rx_leaf]["tester_port_ids"]
    uplinks = fabric.leaves[sender_leaf]["uplinks"]
    pytest_require(len(uplinks) >= 2, "Need >=2 uplinks on the sender leaf for failover")

    # Require the full PAIR_COUNT on BOTH leaves; skip otherwise so TC10 cannot silently
    # run with fewer pairs and still report full failover coverage.
    n_pairs = PAIR_COUNT
    pytest_require(
        len(sender_ids) >= n_pairs and len(rx_ids) >= n_pairs,
        f"TC10 needs {n_pairs} tester port(s) on each leaf "
        f"(have sender={len(sender_ids)}, rx={len(rx_ids)}) - skipping")
    pairs = list(zip(sender_ids[:n_pairs], rx_ids[:n_pairs]))

    port_cfg = {"transmit_type": "target_line_rate", "target_line_rate": LINE_RATE_PCT}
    cnp_cfg = {"ip_dscp": priority_to_dscp[CNP_QUEUE], "ecn_value": ECN}
    data_dscp = priority_to_dscp[DATA_QUEUE]

    def tx_cfg(usp=None):
        qp = {"qp_num": 100, "message_size_unit": "mb", "message_size": MSG_SIZE_MB,
              "dscp": data_dscp, "ecn": ECN}
        if usp is not None:
            qp["udp_source_port"] = usp
        return {
            "mtu": IB_MTU,
            "qp_configs": [qp],
            "cnp": cnp_cfg,
            "dcqcn_settings": {"enable_dcqcn": True},
            "connection_type": _conn(DATA_QUEUE, ECN, priority_to_dscp),
            "rocev2_port_config": port_cfg,
        }

    active_senders = {tx for tx, _ in pairs}
    topology = {}
    for lf in leaf_names:
        for pid in fabric.leaves[lf]["tester_port_ids"]:
            if pid not in active_senders:
                topology[pid] = {"peers": [], **tx_cfg()}      # receive-only stack
    for i, (tx, rx) in enumerate(pairs):
        topology[tx] = {"peers": [rx], **tx_cfg(usp=UDP_SRC_BASE + i)}

    logger.info(
        "\n===== TC10 failover/recovery run summary =====\n"
        f"  sender leaf     : {sender_leaf}  (ports {sender_ids[:n_pairs]})\n"
        f"  receiver leaf   : {rx_leaf}  (ports {rx_ids[:n_pairs]})\n"
        f"  spine           : {fabric.spine.get('hostname')}\n"
        f"  cross-leaf pairs: {n_pairs}\n"
        f"  data            : Q{DATA_QUEUE} -> DSCP {data_dscp}, {ECN}, DCQCN on, {LINE_RATE_PCT}% rate\n"
        f"  uplinks (sender): {sorted(uplinks)} on {sender_leaf}\n"
        f"  phases (s)      : baseline {BASELINE_SEC} / failover {FAILOVER_SEC} / recovery {RECOVERY_SEC}\n"
        "=============================================="
    )

    victim = None
    try:
        config = configure_rocev2_topology(tconfig, plist, topology)
        snappi_api.set_config(config)
        start_stop(snappi_api, operation="start", op_type="protocols")
        clear_fabric_counters(fabric)   # leaves + spine, so egress reads per-run deltas
        start_stop(snappi_api, operation="start", op_type="traffic")
        # Baseline as a delta between two _flow_tx_rx snapshots (like the fail/rec windows), so the
        # ~10s start_stop poll can't skew the elapsed time vs the counter window (brb round-2 #5).
        fx_base_start = _flow_tx_rx(snappi_api)
        t_base_start = time.time()

        logger.info(
            "\n===== TC10 verification sources =====\n"
            f"  [DUT]    = read off the leaf switch {sender_host.hostname} (portstat / sonic-db / CLI)\n"
            "  [TESTER] = read off the Ixia/snappi tester (per-flow OTG stats)")

        # ---- baseline (step 3): which uplinks carry traffic, and pick the victim ----
        wait(BASELINE_SEC, "baseline traffic before failover")
        egress_before = leaf_egress_counters(sender_host, uplinks)
        fx_base = _flow_tx_rx(snappi_api)          # per-flow baseline (cumulative since traffic start)
        t_base = time.time()
        base_active = egress_before[pd.to_numeric(egress_before["tx_pkts"], errors="coerce") > ACTIVE_UPLINK_THRESH]
        pytest_assert(not base_active.empty, "No uplink carried traffic at baseline - cannot test failover")
        victim = base_active.sort_values("tx_pkts", ascending=False).iloc[0]["uplink_port"]
        logger.info(f"[DUT] baseline: traffic is on uplinks {base_active['uplink_port'].tolist()}; "
                    f"busiest = {victim} -> chosen as the VICTIM to shut down.\n"
                    f"{tabulate(egress_before, headers='keys', tablefmt='psql')}")
        logger.info(f"[expect] shut {victim}: its flow(s) should fail over (ECMP re-hash) to the other "
                    f"uplinks; lossless (PFC/DCQCN) => no drops. Each phase table below shows packets "
                    f"carried DURING that phase (delta), not the cumulative counter.")

        # ---- failover (step 4): drop the victim; measure the STEADY window
        #      (snapshot AFTER the shutdown propagates, so the victim reads ~0 rather
        #      than the residual that flows before the port actually goes down). ----
        set_link_state(sender_host, victim, up=False)
        _wait_oper(sender_host, victim, "down")   # wait on real oper state, not a fixed sleep
        egress_down_start = leaf_egress_counters(sender_host, uplinks)
        fx_down_start = _flow_tx_rx(snappi_api)
        t_down_start = time.time()
        wait(FAILOVER_SEC, "steady traffic with the uplink DOWN (failover)")
        egress_down = leaf_egress_counters(sender_host, uplinks)
        fx_down = _flow_tx_rx(snappi_api)
        t_down = time.time()
        fail_delta = _egress_delta(egress_down, egress_down_start)
        fail_tbl = _phase_table(fail_delta, victim, down_victim=True)
        moved_to = fail_tbl[fail_tbl["role"] == "carrying"]["uplink_port"].tolist()
        logger.info(f"[DUT] failover: {victim} egress FROZE; traffic re-hashed onto {moved_to} "
                    f"<== fabric failover confirmed ON THE SWITCH. "
                    f"Packets per uplink during the DOWN window:\n"
                    f"{tabulate(fail_tbl, headers='keys', tablefmt='psql')}")

        # ---- recovery (step 5): restore the victim; measure the STEADY window ----
        set_link_state(sender_host, victim, up=True)
        _wait_oper(sender_host, victim, "up")   # wait for oper up before measuring recovery
        egress_up_start = leaf_egress_counters(sender_host, uplinks)
        fx_up_start = _flow_tx_rx(snappi_api)
        t_up_start = time.time()
        wait(RECOVERY_SEC, "steady traffic after restoring the uplink (recovery)")
        egress_up = leaf_egress_counters(sender_host, uplinks)
        fx_up = _flow_tx_rx(snappi_api)
        t_up = time.time()
        rec_delta = _egress_delta(egress_up, egress_up_start)
        rec_tbl = _phase_table(rec_delta, victim, down_victim=False)
        logger.info(f"[DUT] recovery: {victim} restored. Packets per uplink during the RECOVERY window:\n"
                    f"{tabulate(rec_tbl, headers='keys', tablefmt='psql')}")

        start_stop(snappi_api, operation="stop", op_type="traffic")
        flow_df = get_stats(snappi_api, stat_name="per_qp", return_type="df")
        # IxNetwork per-QP stats (transposed, one column per flow) - same view the other TCs log.
        # Filter to the sending flows so the receive-only ranks don't clutter the table.
        tx_flows = flow_df[pd.to_numeric(flow_df["data_frames_tx"], errors="coerce") > 0]
        logger.info(f"[TESTER] IxNetwork per-QP traffic stats (sending flows):\n"
                    f"{tabulate(tx_flows.set_index('flow_name').T, headers='keys', tablefmt='psql')}")

        # ---- failover evidence (deltas computed inline above) ----
        victim_down = float(fail_delta[fail_delta["uplink_port"] == victim]["tx_delta"].iloc[0])
        others_down = float(fail_delta[fail_delta["uplink_port"] != victim]["tx_delta"].sum())
        victim_rec = float(rec_delta[rec_delta["uplink_port"] == victim]["tx_delta"].iloc[0])
        # Report recovery factually (don't claim resilient ECMP): did the victim carry
        # traffic again, and did the uplinks that absorbed it during the DOWN phase keep
        # carrying it? alternates still busy + victim idle => resilient (flows pinned);
        # victim busy + alternates idle => standard ECMP re-hash back to the restored link.
        alt_ports = fail_delta[(fail_delta["uplink_port"] != victim)
                               & (fail_delta["tx_delta"] > ACTIVE_UPLINK_THRESH)]["uplink_port"].tolist()
        alt_still = rec_delta[(rec_delta["uplink_port"].isin(alt_ports))
                              & (rec_delta["tx_delta"] > ACTIVE_UPLINK_THRESH)]["uplink_port"].tolist()
        if victim_rec > ACTIVE_UPLINK_THRESH and not alt_still:
            behavior = "flows re-hashed back to the restored link (standard ECMP)"
        elif victim_rec <= ACTIVE_UPLINK_THRESH and alt_still:
            behavior = "flows stayed on alternate uplinks (resilient ECMP)"
        else:
            behavior = "mixed"
        logger.info(f"[DUT] recovery behavior: victim {victim} carried {victim_rec:.0f} pkts after restore; "
                    f"down-phase alternates still active: {alt_still or 'none'} -> {behavior}")

        # ---- no-loss across the whole event (hard) ----
        flow_df["drop_pct"] = (
            pd.to_numeric(flow_df["frame_delta"], errors="coerce").abs()
            / pd.to_numeric(flow_df["data_frames_tx"], errors="coerce").replace(0, pd.NA) * 100)
        checks = [
            make_check(f"data_frames_tx > 0 and drop_pct > {DROP_TOLERANCE_PCT}",
                    ["flow_name", "port_tx", "port_rx", "data_frames_tx", "frame_delta", "drop_pct"],
                    "No frame drops across failover/recovery",
                    f"frame_delta must be <= {DROP_TOLERANCE_PCT}% of tx frames through the link down/up"),
        ]
        assert_queries(flow_df, checks)

        # ---- latency within the DUT spec (hard; plan: "avg/max latency within DUT spec") ----
        # Cap is derived from the DUT's own WRED/ECN green threshold + port speed (same basis as
        # TC3/TC4), so it is congestion-appropriate: during failover a surviving uplink briefly
        # carries two flows, raising queue depth. Asserted on the lossless data flows (Q3).
        lat_caps = ecn_queue_latency_caps(snappi_dut_port_map, [DATA_QUEUE])
        avg_cap = lat_caps["avg_latency_max"]
        max_cap = lat_caps["max_latency_max"]
        # All sending flows are Q3 data flows (the per-QP stats expose src_qp, not ip_dscp),
        # so scope the latency check by data_frames_tx > 0 rather than by DSCP.
        lat_df = tx_flows[["flow_name", "port_tx", "port_rx", "src_qp", "avg_latency", "max_latency"]]
        logger.info(f"Lossless latency (cap avg<={avg_cap}ns max<={max_cap}ns):\n"
                    f"{tabulate(lat_df, headers='keys', tablefmt='psql')}")
        lat_checks = [make_check(
            f"data_frames_tx > 0 and (avg_latency > {avg_cap} or max_latency > {max_cap})",
            ["flow_name", "port_tx", "port_rx", "src_qp", "avg_latency", "max_latency"],
            f"Latency within DUT spec (Q{DATA_QUEUE})",
            f"avg_latency <= {avg_cap}ns and max_latency <= {max_cap}ns required")]
        assert_queries(flow_df, lat_checks)

        # ===== per-phase, per-flow validation (findings #1/#2/#3) =====
        # Each steady window is measured in isolation so a concentrated failover outage cannot be
        # diluted by clean baseline/recovery traffic (the whole-run average could hide it).
        # Divide by the REAL elapsed time of each window : the counters are cumulative and
        # the snapshots carry portstat/get_stats latency, so the nominal *_SEC constants skew rates.
        base_flow = _phase_flow_delta(fx_base, fx_base_start, t_base - t_base_start)
        base_rate = {r["flow_name"]: r["rx_rate"] for _, r in base_flow.iterrows()}
        fail_flow = _phase_flow_delta(fx_down, fx_down_start, t_down - t_down_start)
        rec_flow = _phase_flow_delta(fx_up, fx_up_start, t_up - t_up_start)
        logger.info(f"[TESTER] failover: per-flow reception during the DOWN window:\n"
                    f"{tabulate(fail_flow, headers='keys', tablefmt='psql')}")
        logger.info(f"[TESTER] recovery: per-flow reception during the RECOVERY window:\n"
                    f"{tabulate(rec_flow, headers='keys', tablefmt='psql')}")

        # ===== consolidated per-flow journey (all phases + message completion) =====
        def _pct(rate, fn):
            b = base_rate.get(fn, 0.0)
            return (rate / b * 100) if b else 0.0
        fail_rate = {r["flow_name"]: r["rx_rate"] for _, r in fail_flow.iterrows()}
        rec_rate = {r["flow_name"]: r["rx_rate"] for _, r in rec_flow.iterrows()}
        msg = {r["flow_name"]: (float(pd.to_numeric(r["message_tx"], errors="coerce")),
                                float(pd.to_numeric(r["message_complete_rx"], errors="coerce")))
               for _, r in tx_flows.iterrows()}
        vrow = egress_before[egress_before["uplink_port"] == victim]
        peer_str = (f"{vrow['peer'].iloc[0]} {vrow['peer_port'].iloc[0]}"
                    if not vrow.empty else "spine")
        journey = []
        for fn, v in fx_base.items():
            frate, rrate = fail_rate.get(fn, 0.0), rec_rate.get(fn, 0.0)
            mt, mc = msg.get(fn, (0.0, 0.0))
            journey.append({
                "flow_name": fn, "port_tx": v["port_tx"], "port_rx": v["port_rx"],
                "baseline": f"{base_rate.get(fn, 0.0):.2e} (100%)",
                "failover(DOWN)": f"{frate:.2e} ({_pct(frate, fn):.1f}%)",
                "recovery(UP)": f"{rrate:.2e} ({_pct(rrate, fn):.1f}%)",
                "messages tx/compl": f"{int(mt):,} / {int(mc):,} {'OK' if mt == mc else 'FAIL'}",
            })
        logger.info(
            f"\n===== TC10 per-flow journey  (victim uplink = {victim} -> {peer_str}) =====\n"
            f"{tabulate(pd.DataFrame(journey), headers='keys', tablefmt='psql')}\n"
            f"  rates = rx fps (% of each flow's baseline). failover floor = {MIN_PHASE_RX_RATIO:.0%}. "
            f"recovery >100% = queue built while the link was down\n"
            f"  draining (not extra traffic). messages tx==compl => every message delivered.")

        # #1 + #2: every flow must keep being received during failover AND recovery (not just
        # that *some* uplink carries traffic). Compared to each flow's own baseline rate so the
        # check is self-calibrating; a stalled flow (incl. the one that was on the victim) fails.
        for phase, pdf in (("failover", fail_flow), ("recovery", rec_flow)):
            for _, r in pdf.iterrows():
                fn = r["flow_name"]
                floor = MIN_PHASE_RX_RATIO * base_rate.get(fn, 0.0)
                pytest_assert(
                    r["rx_rate"] >= floor,
                    f"[{phase}] flow {fn} reception {r['rx_rate']:.0f} fps < {MIN_PHASE_RX_RATIO:.0%} "
                    f"of baseline {base_rate.get(fn, 0.0):.0f} fps (floor {floor:.0f}) - flow stalled "
                    f"during {phase}:\n{tabulate(pdf, headers='keys', tablefmt='psql')}")

        # NOTE on per-phase loss: a window's (tx_delta - rx_delta) does NOT measure loss - it
        # measures the change in in-flight/queued frames across the window boundaries (tx always
        # runs ahead of rx by the in-flight amount). During reconvergence this skew swings widely
        # (e.g. the queue built while the link is down drains after recovery, so rx > tx and the
        # "loss" reads strongly negative). So per-phase DELIVERY is validated two ways that are
        # per-flow and cannot be diluted by clean baseline/recovery traffic: (a) the per-flow
        # reception-rate floor above, and (b) per-flow message completion below. Overall frame loss
        # is bounded by the whole-run DROP_TOLERANCE_PCT check (the reconvergence blip).

        # #3: messages must all complete (RoCEv2 retransmits recover the transition loss) and
        # sequence errors stay bounded (reorder on ECMP re-hash is expected, wholesale loss is not).
        flow_df["seq_err_pct"] = (
            pd.to_numeric(flow_df["frame_sequence_error"], errors="coerce")
            / pd.to_numeric(flow_df["data_frames_tx"], errors="coerce").replace(0, pd.NA) * 100)
        proto_checks = [
            make_check("data_frames_tx > 0 and (message_complete_rx < message_tx or message_fail > 0)",
                       ["flow_name", "port_tx", "port_rx", "message_tx", "message_complete_rx", "message_fail"],
                       "All messages complete (RoCEv2 recovered any failover loss)",
                       "message_complete_rx == message_tx and message_fail == 0 required for every "
                       "sending flow (NAKs/retransmits during failover are expected and allowed)"),
            make_check(f"data_frames_tx > 0 and seq_err_pct > {SEQ_ERR_TOLERANCE_PCT}",
                       ["flow_name", "port_tx", "port_rx", "frame_sequence_error", "seq_err_pct"],
                       "Sequence errors within tolerance",
                       f"seq_err_pct <= {SEQ_ERR_TOLERANCE_PCT}% required"),
        ]
        assert_queries(flow_df, proto_checks)

        # #2: recovery is an acceptance criterion, not just observed. Plan: "traffic shall resume
        # using the restored egress link." Assert the link is operationally up and (by default)
        # carrying traffic again; relax the reuse expectation for resilient-hashing testbeds.
        oper = _wait_oper(sender_host, victim, "up")
        pytest_assert(oper == "up",
                      f"Restored uplink {victim} did not come back operationally up (oper={oper})")
        if EXPECT_RESTORED_LINK_REUSE:
            pytest_assert(victim_rec > ACTIVE_UPLINK_THRESH,
                          f"Restored uplink {victim} carried only {victim_rec:.0f} pkts in recovery "
                          f"(plan expects traffic to resume on it; set EXPECT_RESTORED_LINK_REUSE="
                          f"False for resilient-hashing testbeds):\n"
                          f"{tabulate(rec_tbl, headers='keys', tablefmt='psql')}")

        # ---- failover actually happened (hard) ----
        pytest_assert(victim_down <= ACTIVE_UPLINK_THRESH,
                      f"Victim uplink {victim} still carried {victim_down:.0f} pkts after shutdown "
                      f"(expected ~0):\n{tabulate(fail_delta, headers='keys', tablefmt='psql')}")
        pytest_assert(others_down > ACTIVE_UPLINK_THRESH,
                      f"Traffic did not move to other uplinks after shutdown (others delta {others_down:.0f}):\n"
                      f"{tabulate(fail_delta, headers='keys', tablefmt='psql')}")

        # ===== plain-English timeline of the whole event (t markers are nominal: the real
        #       settle is a bounded wait on the port oper state, usually shorter) =====
        t1, t2 = BASELINE_SEC, BASELINE_SEC + SETTLE_SEC
        t3 = t2 + FAILOVER_SEC
        t4, t5 = t3 + SETTLE_SEC, t3 + SETTLE_SEC + RECOVERY_SEC
        min_fail_pct = min((_pct(fail_rate.get(fn, 0.0), fn) for fn in fx_base), default=0.0)
        all_complete = all(mt == mc for mt, mc in msg.values())
        logger.info(
            "\n===== TC10 failover/recovery timeline =====\n"
            f" t+{0:02d}s  baseline : {len(pairs)} flows up. carrying uplinks: "
            f"{base_active['uplink_port'].tolist()} (of {len(uplinks)}).\n"
            f" t+{t1:02d}s  ACTION   : shut {victim} (busiest uplink -> {peer_str}). "
            f"wait for the port to go oper-down.\n"
            f" t+{t2:02d}s  failover : {victim} now ~0 pkts; traffic re-hashed onto {moved_to}.\n"
            f"                 every flow still receiving (min {min_fail_pct:.1f}% of baseline) -> no stall.\n"
            f" t+{t3:02d}s  ACTION   : restore {victim}. wait for the port to come oper-up.\n"
            f" t+{t4:02d}s  recovery : {victim} oper=up and carrying traffic again ({behavior}).\n"
            f" t+{t5:02d}s  stop     : all flows messages tx==complete: {all_complete}; "
            f"seq_err < {SEQ_ERR_TOLERANCE_PCT}%; frame loss < {DROP_TOLERANCE_PCT}%.\n"
            f" RESULT : PASS - RoCEv2 survived {victim} down+up with no stalled flow and no lost messages.")

        logger.info(
            f"\n===== TC10 evidence summary (verified on BOTH the switch and the tester) =====\n"
            f" Verified on the DUT ({sender_host.hostname}):\n"
            f"   - victim uplink {victim} selected from LIVE egress counters "
            f"(busiest of {len(base_active)} active uplinks)\n"
            f"   - victim FROZE ({victim_down:.0f} tx) while shut; peers {moved_to} absorbed the "
            f"traffic (ECMP re-hash, inferred from egress deltas)\n"
            f"   - restored uplink came back oper={oper} and carried {victim_rec:.0f} pkts again\n"
            f" Verified on the tester (Ixia):\n"
            f"   - no flow stalled (min {min_fail_pct:.1f}% of baseline during failover)\n"
            f"   - every RoCEv2 message completed (tx==complete: {all_complete}); "
            f"seq-err < {SEQ_ERR_TOLERANCE_PCT}%; frame loss < {DROP_TOLERANCE_PCT}%\n"
            f"   - latency within congestion caps (avg<={avg_cap}ns, max<={max_cap}ns)\n"
            f" RESULT: PASS - failover/recovery proven on BOTH the switch and the data plane.")

        logger.info(f"*** TC10 failover/recovery PASSED (victim {victim}: froze on down, "
                    f"{'returned' if victim_rec > ACTIVE_UPLINK_THRESH else 'stayed off'} on restore) ***")
    finally:
        # make sure the victim link is back up even if the test aborted mid-failover
        if victim is not None:
            try:
                set_link_state(sender_host, victim, up=True)
                # wait for oper up so the next test doesn't start mid-reconvergence
                # (_wait_oper logs a warning on timeout; it never raises).
                _wait_oper(sender_host, victim, "up")
            except Exception as e:
                logger.warning(f"Could not restore link {victim}: {e}")
        start_stop(snappi_api, operation="stop", op_type="traffic", wait_convergence=False)
        start_stop(snappi_api, operation="stop", op_type="protocols")
