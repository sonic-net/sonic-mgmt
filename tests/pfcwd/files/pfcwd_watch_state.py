#!/usr/bin/env python3
"""
DUT side of test_pfcwd_asic_timer_readback.py. Prints one JSON line: for every CONFIG_DB PFC_WD port, its
PFC_WD_HW_STATE row and each queue's PFC_WD_DETECTION_TIME in COUNTERS_DB (None without one).
"""
import json

from swsscommon.swsscommon import ConfigDBConnector, SonicV2Connector

PRIORITIES = 8


def main():
    cfg = ConfigDBConnector()
    cfg.connect()
    db = SonicV2Connector(use_unix_socket_path=True)
    for name in ("COUNTERS_DB", "STATE_DB"):
        db.connect(name)
    queue_oids = db.get_all("COUNTERS_DB", "COUNTERS_QUEUE_NAME_MAP") or {}
    ports = {}
    for port in cfg.get_table("PFC_WD"):
        if port == "GLOBAL":
            continue
        queues = {}
        for pri in range(PRIORITIES):
            oid = queue_oids.get("{}:{}".format(port, pri))
            queues[str(pri)] = db.get("COUNTERS_DB", "COUNTERS:" + oid, "PFC_WD_DETECTION_TIME") if oid else None
        ports[port] = {"queues": queues, "hw_state": db.get_all("STATE_DB", "PFC_WD_HW_STATE|" + port) or {}}
    print(json.dumps({"ports": ports}, sort_keys=True))


if __name__ == "__main__":
    main()
