- [Overview](#overview)
   - [Scope](#scope)
   - [Testbed](#testbed)
   - [Setup Configuration](#setup-configuration)
      - [LogAnalyzer policy for QoS checks](#loganalyzer-policy-for-qos-checks)
      - [Interfaces and packet path used in every test case (T0 and T1)](#interfaces-and-packet-path-used-in-every-test-case-t0-and-t1)
      - [Complete default QoS configuration on the packet path](#complete-default-qos-configuration-on-the-packet-path-before-any-test-case)
      - [Setup of DUT switch](#setup-of-dut-switch)
      - [Setup of PTF host](#setup-of-ptf-host)
      - [Note](#note)
- [Test cases](#test-cases)
   - [Test case 1 - Dynamic DSCP to TC remap under traffic](#test-case--1---dynamic-dscp-to-tc-remap-under-traffic)
   - [Test case 2 - Dynamic TC to queue remap under traffic](#test-case--2---dynamic-tc-to-queue-remap-under-traffic)
   - [Test case 3 - Per-Port DSCP-to-TC Mapping Override and Queue Selection](#test-case--3---per-port-dscp-to-tc-mapping-override-and-queue-selection)
   - [Test case 4 - DSCP entry removed from the active DSCP_TO_TC_MAP](#test-case--4---dscp-entry-removed-from-the-active-dscp_to_tc_map)
   - [Test case 5 - Delete a DSCP_TO_TC_MAP that is still bound to a port](#test-case--5---delete-a-dscp_to_tc_map-that-is-still-bound-to-a-port)
   - [Test case 6 - Strict and DWRR scheduler programming on two queues](#test-case--6---strict-and-dwrr-scheduler-programming-on-two-queues)
   - [Test case 7 - Add and remove a queue scheduler binding under traffic](#test-case--7---add-and-remove-a-queue-scheduler-binding-under-traffic)
   - [Test case 8 - Egress shaper (pir) on a queue](#test-case--8---egress-shaper-pir-on-a-queue)
   - [Test case 9 - Shaper above the offered rate and shaper removal](#test-case--9---shaper-above-the-offered-rate-and-shaper-removal)
   - [Test case 10 - Apply and modify a shaper under traffic](#test-case--10---apply-and-modify-a-shaper-under-traffic)
   - [Test case 11 - Shaper rate is metered in bytes and does not depend on the frame size](#test-case--11---shaper-rate-is-metered-in-bytes-and-does-not-depend-on-the-frame-size)
   - [Test case 12 - One shared scheduler profile on two queues shapes each queue separately](#test-case--12---one-shared-scheduler-profile-on-two-queues-shapes-each-queue-separately)
   - [Test case 13 - Scheduler configuration validation through Generic Config Updater and orchagent robustness](#test-case--13---scheduler-configuration-validation-through-generic-config-updater-and-orchagent-robustness)
   - [Test case 14 - DSCP_TO_TC_MAP, TC_TO_QUEUE_MAP and PORT_QOS_MAP validation through Generic Config Updater](#test-case--14---dscp_to_tc_map-tc_to_queue_map-and-port_qos_map-validation-through-generic-config-updater)
   - [Test case 15 - Persistence of runtime QoS configuration across config save, config reload and swss restart](#test-case--15---persistence-of-runtime-qos-configuration-across-config-save-config-reload-and-swss-restart)
   - [Test case 16 - Lossless priority chain audit for DSCP 3 and DSCP 4 (read-only)](#test-case--16---lossless-priority-chain-audit-for-dscp-3-and-dscp-4-read-only)
   - [Test case 17 - Runtime change of TC_TO_PRIORITY_GROUP_MAP and DSCP_TO_FC_MAP is programmed into the ASIC](#test-case--17---runtime-change-of-tc_to_priority_group_map-and-dscp_to_fc_map-is-programmed-into-the-asic)
   - [Test case 18 - PFC pause frame received on the egress port stops only the mapped queue](#test-case--18---pfc-pause-frame-received-on-the-egress-port-stops-only-the-mapped-queue)
   - [Test case 19 - Runtime change of pfc_to_queue_map retargets the pause to another queue](#test-case--19---runtime-change-of-pfc_to_queue_map-retargets-the-pause-to-another-queue)

## Overview
This plan tests QoS that is changed at runtime through CONFIG_DB while traffic is running on a SONiC DUT: the `DSCP_TO_TC_MAP` and `TC_TO_QUEUE_MAP` tables, the `SCHEDULER` object (`STRICT`, `DWRR`, `weight`, `pir`) bound to a queue, and the lossless (PFC) side of the DSCP chain. The same cases run on a T0 and on a T1 testbed; only the ports, PTF interfaces and addresses differ (see "Interfaces and packet path").

## Scope
The test targets a running SONiC DUT with its normal T0 or T1 deployment configuration. Every flow is sent by the scapy script `/tmp/send_flow.py` on the PTF host; no hardware traffic generator is used.

| Cases | Feature |
|---|---|
| 1 to 5 | Maps: runtime change of a `DSCP_TO_TC_MAP` entry and of a `TC_TO_QUEUE_MAP` entry, a different map bound to one ingress port, a DSCP entry removed from the active map, a map deleted while a port still references it |
| 6 to 12 | Scheduler and shaper: strict and DWRR programming, scheduler bind and unbind, `pir` shaper (apply, above the offered rate, removal, modify), byte-based metering, one profile shared by two queues |
| 13, 14 | Generic Config Updater validation of the scheduler and of the map tables |
| 15 | Persistence across `config save`, `config reload` and `swss` restart |
| 16 to 19 | Lossless side: read-only audit of the DSCP 3 and 4 chain, runtime change of `TC_TO_PRIORITY_GROUP_MAP` and `DSCP_TO_FC_MAP`, a PFC pause frame sent by the PTF, runtime change of `pfc_to_queue_map` (cases 16 to 19 are internal to this plan, not part of the community contribution) |

These cases add to `tests/qos`. The existing SAI/PTF suite there checks the static ASIC data path; it does not change a map or a scheduler at runtime, test a queue shaper or validate scheduler configuration. The DWRR share matrix and the DWRR weight change are already covered by `testQosSaiDwrr` and `testQosSaiDwrrWeightChange` and are not repeated.

## Testbed
T0 or T1 topology with one DUT and a PTF host. The ARISTA peers, BGP, VLAN and PortChannel configuration come from the testbed deployment and are not changed by this plan. The only routing change is one static `/32` test route, removed in the last setup step.

Every case needs three DUT ports wired to the PTF: one egress port and two ingress ports (the second one is used by the multi-flow cases). All traffic comes from the PTF, so the 10G egress port is never congested; the shaper cases use a `pir` below the offered rate.

| | T0 | T1 |
|---|---|---|
| DUT role | ToR: servers are untagged members of VLAN 1000 (`192.168.0.1/21`), uplinks are PortChannels to the ARISTA T1 peers | Leaf: routed `/31` links to the ARISTA T2 and T0 peers |
| BGP | DUT AS 65100, four ARISTA T1 peers AS 64600 (`10.0.0.57`, `.59`, `.61`, `.63`) | ARISTA T2 peers AS 65200 (`10.0.0.1` ... `10.0.0.31`), ARISTA T0 peers AS 64001 ... 64010 (`10.0.0.33` ...) |
| Traffic enters on | Two untagged VLAN 1000 member ports | Two routed downlinks |
| Traffic leaves on | One member port of a PortChannel | One routed uplink |

## Setup Configuration

#### LogAnalyzer policy for QoS checks

- Run LogAnalyzer from just before the first config change of a case through its cleanup. An interrupted or missing capture is not a pass.
- Pass only with no new `orchagent`/`syncd` errors, crashes or exceptions. Exceptions allowed per case:
  - Case 13: log lines containing `qos_test_bad`, `qos_test_bad2` or `qos_test_ref`.
  - Case 5: log lines containing `qos_test_gone`.
  - Case 15: the window starts after the reload has completed.
  - All other cases: none.

```text
(?i)(orchagent|syncd).*(error|critical|fatal|exception|assert|crash|segmentation fault|core dump|abnormal exit)
(?i)(error|critical|fatal|exception|assert|crash|segmentation fault|core dump|abnormal exit).*(orchagent|syncd)
```

#### Interfaces and packet path used in every test case (T0 and T1)

All commands in the cases are written with the T0 values. On a T1 testbed replace them with the T1 column; nothing else changes. If your DUT uses other ports, pick them in "Setup of DUT switch" step 1 and replace them the same way.

| Item | T0 (used in the commands) | T1 |
|---|---|---|
| Ingress port 1 (DUT) | `Ethernet8` (untagged VLAN 1000 member) | `Ethernet64` (routed `10.0.0.32/31`) |
| Ingress port 2 (DUT) | `Ethernet16` | `Ethernet68` |
| Egress port (DUT) | `Ethernet0` (member of `PortChannel101`) | `Ethernet0` (routed `10.0.0.0/31`) |
| PTF interface to ingress port 1 | `eth2` | `eth16` |
| PTF interface to ingress port 2 | `eth4` | `eth17` |
| PTF interface to the egress port | `eth0` | `eth0` |
| Source IP of flow 1 / flow 2 | `192.168.0.100` / `192.168.0.101` | `10.0.0.33` / `10.0.0.35` |
| Destination IP of every flow | `198.51.100.10` | `198.51.100.10` |
| Next hop of the test route | `10.0.0.57` (ARISTA01T1) | `10.0.0.1` (ARISTA01T2) |
| Ethernet destination of every flow | `00:11:22:33:44:55` (DUT MAC, read in setup step 1) | same |

```text
T0: PTF eth2 -> DUT Ethernet8 -> Vlan1000 -> route 198.51.100.10/32 via 10.0.0.57 -> PortChannel101 -> DUT Ethernet0 -> ARISTA01T1
T1: PTF eth16 -> DUT Ethernet64 -> route 198.51.100.10/32 via 10.0.0.1 -> DUT Ethernet0 -> ARISTA01T2
```

Flow 2 takes the same path from `eth4` -> `Ethernet16` (T1: `eth17` -> `Ethernet68`).

- Check the PTF interface once: send a few packets on `eth2` and confirm RX_OK of `Ethernet8` increases in `show interfaces counters -i Ethernet8`.
- T0: if `PortChannel101` has more members, the egress port is the member whose `UC` counters increase when the first flow of case 1 is sent; use it everywhere.

#### Complete default QoS configuration on the packet path (before any test case)

Every case starts from this configuration and returns to it. "Setup of DUT switch" steps 4 and 5 read it back; if your image prints other values, use those wherever a case says "default".

```text
packet DSCP --(DSCP_TO_TC_MAP|AZURE)--> TC --(TC_TO_QUEUE_MAP|AZURE)--> queue --(QUEUE|Ethernet0|<queue> scheduler)--> SCHEDULER|<name>
```

`DSCP_TO_TC_MAP` is applied on the port where the packet enters; `TC_TO_QUEUE_MAP` and the scheduler on the port where it leaves. All ports use the map `AZURE`, so one change to `DSCP_TO_TC_MAP|AZURE` affects all of them. The IP TOS byte is DSCP x 4 (DSCP 18 = `0x48`).

| Item | Default | Read with |
|---|---|---|
| `PORT_QOS_MAP\|Ethernet8`, `\|Ethernet16` (T1 `Ethernet64`, `Ethernet68`) | `dscp_to_tc_map` = `AZURE` | `sonic-db-cli CONFIG_DB HGETALL "PORT_QOS_MAP\|Ethernet8"` |
| `PORT_QOS_MAP\|Ethernet0` | `dscp_to_tc_map` = `AZURE`, `tc_to_queue_map` = `AZURE`, `pfc_enable` = `3,4` | `sonic-db-cli CONFIG_DB HGETALL "PORT_QOS_MAP\|Ethernet0"` |
| `DSCP_TO_TC_MAP\|AZURE` (values used by the cases) | DSCP 8 -> TC 0, 18 -> TC 1, 5 -> TC 2, 46 -> TC 5, 48 -> TC 6, 3 -> TC 3, 4 -> TC 4 | `sonic-db-cli CONFIG_DB HGETALL "DSCP_TO_TC_MAP\|AZURE"` |
| `TC_TO_QUEUE_MAP\|AZURE` | TC n -> queue n (0 to 7) | `sonic-db-cli CONFIG_DB HGETALL "TC_TO_QUEUE_MAP\|AZURE"` |
| `QUEUE\|Ethernet0\|<q>` `scheduler` | queues 0, 1, 2, 5, 6 -> `scheduler.0`; queues 3, 4 -> `scheduler.1` (lossless, not changed by cases 1 to 15) | `sonic-db-cli CONFIG_DB KEYS "QUEUE\|Ethernet0\|*"` |
| `SCHEDULER\|scheduler.0` / `scheduler.1` | `type` = `DWRR`, `weight` = 14 / 15, no `pir` (nothing is shaped) | `sonic-db-cli CONFIG_DB HGETALL "SCHEDULER\|scheduler.0"` |

Lossy flows used by the cases: DSCP 8 (queue 0), 18 (queue 1), 5 (queue 2), 46 (queue 5). Cases 1 to 15 treat any increase of `show pfc counters` as unexpected. The lossless chain (DSCP 3 and 4) is used only by cases 16 to 19, which list the tables they need.

#### Setup of DUT switch
Run once, in this order, before the first case. The DUT must be on its default QoS configuration (`sudo config qos reload` if unsure). Steps 1 and 2 only read.

1. Read the topology and confirm that the ports of the interface table exist with the roles shown there.

   ```text
   show vlan brief                                  # T0: VLAN 1000 with untagged members Ethernet8, Ethernet16
   show interfaces portchannel                      # T0: PortChannel101 with member Ethernet0
   show ip interfaces                               # T1: the routed /31 links
   show ip bgp summary                              # peers Established
   show interfaces status                           # chosen ports oper up, speed 10G
   sonic-db-cli CONFIG_DB HGET "DEVICE_METADATA|localhost" mac       # DUT MAC, use it instead of 00:11:22:33:44:55 if different
   ip neigh show 10.0.0.57                          # next hop resolved (REACHABLE or STALE)
   ```

2. Check that the three ports are up. If a port is not up, choose another port of the same role and use it in every command.

   ```text
   show interfaces status Ethernet0
   show interfaces status Ethernet8
   show interfaces status Ethernet16
   ```

3. Add the one static test route that forces every flow out of `Ethernet0` (removed in step 7).

   ```text
   sudo config route add prefix 198.51.100.10/32 nexthop 10.0.0.57
   show ip route 198.51.100.10/32                   # via 10.0.0.57 (T1: 10.0.0.1)
   ip route get 198.51.100.10                       # T0: dev PortChannel101; T1: dev Ethernet0
   ```

4. Confirm the default QoS mapping.

   ```text
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet0" dscp_to_tc_map       # AZURE
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet8" dscp_to_tc_map       # AZURE
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet16" dscp_to_tc_map      # AZURE
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet0" tc_to_queue_map      # AZURE
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet0" pfc_enable           # 3,4
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|AZURE" 8                      # 0
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|AZURE" 18                     # 1
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|AZURE" 5                      # 2
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|AZURE" 46                     # 5
   sonic-db-cli CONFIG_DB HGETALL "TC_TO_QUEUE_MAP|AZURE"                    # TC n -> queue n
   ```

   If the values differ, use the DSCP values that land on lossy queues 0, 1, 2 and 5 on your image and substitute them in the whole plan.

5. Check how the per-queue scheduler is stored. The cases bind a scheduler to one queue with the key `QUEUE|Ethernet0|<queue>`, so each of queues 0, 1, 2 and 5 needs its own key.

   ```text
   sonic-db-cli CONFIG_DB KEYS "QUEUE|Ethernet0|*"
   sonic-db-cli CONFIG_DB HGETALL "QUEUE|Ethernet0|0-2"
   ```

   If a range key such as `QUEUE|Ethernet0|0-2` or `QUEUE|Ethernet0|5-6` is returned, split it into per-queue keys with the same `scheduler` value that `HGETALL` printed (the example splits `0-2`; repeat for every range that contains queue 0, 1, 2 or 5):

   ```text
   sonic-db-cli CONFIG_DB DEL "QUEUE|Ethernet0|0-2"
   sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|0" scheduler scheduler.0
   sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|1" scheduler scheduler.0
   sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|2" scheduler scheduler.0
   ```

6. Enable queue counters and take the backups.

   ```text
   counterpoll show | grep -i QUEUE                 # note the current queue interval, restore it at the end
   sudo counterpoll queue interval 1000
   sudo counterpoll queue enable

   sonic-cfggen -d --var-json DSCP_TO_TC_MAP   > /tmp/bak_dscp_tc.json
   sonic-cfggen -d --var-json TC_TO_QUEUE_MAP  > /tmp/bak_tc_q.json
   sonic-cfggen -d --var-json QUEUE            > /tmp/bak_queue.json
   sonic-cfggen -d --var-json SCHEDULER        > /tmp/bak_sched.json
   ```

7. After the last case (or after a failed run), remove the test route and restore QoS. `config qos reload` rebuilds the default QoS tables only; it does not touch VLAN, PortChannel or BGP.

   ```text
   sudo config route route del prefix 198.51.100.10/32 nexthop 10.0.0.57
   show ip route 198.51.100.10/32                   # no longer present
   sudo config qos reload
   show ip bgp summary                              # peers still Established
   ```

#### Setup of PTF host
Run once on the PTF host (inside the ptf container). No IP address is added to a PTF interface; the flows are raw Ethernet frames built by scapy.

1. Check that the PTF interfaces are present and up.

   ```text
   ip link show eth2
   ip link show eth4
   ip link show eth0
   ```

2. Prepare the traffic sender `/tmp/send_flow.py` (scapy). It sends IPv4/UDP frames (UDP 1234 -> 5678, TTL 64, IP TOS = DSCP x 4) to the DUT MAC at a fixed rate.

   | Argument | Meaning |
   |---|---|
   | `--iface` | PTF interface wired to the ingress port (`eth2` or `eth4`) |
   | `--dst-mac` | DUT MAC (`00:11:22:33:44:55`) |
   | `--src-ip` / `--dst-ip` | `192.168.0.100` or `192.168.0.101` / `198.51.100.10` |
   | `--dscp` | DSCP written into the IP header |
   | `--pps` | Packets per second (default 1000) |
   | `--duration` | Seconds the flow runs (default 10) |
   | `--payload` | UDP payload bytes (default 200); frame size = 42 + payload, so 958 gives a 1000-byte frame |

   Example (DSCP 18 for 10 s at 1000 pps, T0): `python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 18 --pps 1000 --duration 10`. On T1 use `--iface eth16 --src-ip 10.0.0.33`. Add `&` to keep a flow running while the DUT configuration is changed.

3. Prepare the PFC sender `/tmp/send_pfc.py` (cases 18 and 19 only). It sends PFC pause frames for one priority on `eth0`: destination `01:80:c2:00:00:01`, EtherType `0x8808`, opcode `0x0101`, class-enable vector `1 << prio`, quanta 65535 for that priority and 0 for the others.

   | Argument | Meaning |
   |---|---|
   | `--iface` | `eth0` |
   | `--prio` | PFC priority 0 to 7 to pause |
   | `--pps` | Pause frames per second (default 2000, keeps the pause continuous at 10G) |
   | `--duration` | Seconds (default 5) |

   Example: `python3 /tmp/send_pfc.py --iface eth0 --prio 3 --duration 5`. Some bridges drop the reserved MAC; case 18 step 2 proves delivery before any assertion.

#### Note
- Ports, PTF interfaces and addresses are written with their T0 values. On T1 replace them as in the interface table; the egress port `Ethernet0`, `eth0`, `198.51.100.10`, the MAC, the queue numbers, the DSCP values and the names `AZURE` and `qos_test_*` are the same on both.
- Multi-ASIC DUT: add the namespace and use the ASIC that owns `Ethernet0`, for example `sonic-db-cli -n asic0 CONFIG_DB ...` and `show queue counters -n asic0 Ethernet0`.
- Counters: `sonic-clear queuecounters` stores the current totals as a starting line; `show queue counters Ethernet0` then prints only what was counted after it (row `UC<n>` = queue `n`; columns packets, bytes, dropped packets, dropped bytes). Run both as the same Linux user. The counter poll runs every 1 s, so do not read faster than every 2 s.
- Waiting: after a configuration change, repeat the check every 2 s until it prints the expected value, for at most 30 s (60 s for shaper values, 120 s after a reload). The timeout is an upper bound, not a delay; if it expires the case fails.
- Rate (cases 8 to 12): `rate (Mbps) = bytes x 8 / window_s / 1,000,000` from the bytes of the queue row. Wait until ASIC_DB shows the new `SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE`, discard one 10 s window (shaper burst and settling), then require three consecutive 30 s windows within +/-10% of the shaper rate (the PTF flows are software paced). Counted bytes are L2 frame bytes, so a 1000-byte frame at `pps` is `1000 x pps x 8` bit/s. The shaper cases use `--payload 958` at 2000 to 5000 pps (16 to 40 Mbps); if the DUT counts less than the offered rate, scapy is CPU bound: start a second `send_flow.py` and halve `--pps` on both.
- `SCHEDULER|<name>` `pir` is in the unit of `meter_type`. Cases 8 to 12 set `meter_type bytes`, so `pir` is bytes per second (1250000 = 10 Mbps) and ASIC_DB must show `SAI_METER_TYPE_BYTES` and a `SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE` equal to `pir`.
- Queue shaping is platform gated. If the SAI scheduler object has no `SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE`, or the rate is not enforced, skip cases 8 to 12 with the reason "queue shaping unsupported" and record the platform.
- Whether a runtime edit of `DSCP_TO_TC_MAP` or `TC_TO_QUEUE_MAP` takes effect without a port flap or `config qos reload` is platform dependent. Cases 1 and 2 record what the platform needs and mark it gated when a reload is required.
- `config_db.json` snippets in the cases use the layout of `/etc/sonic/config_db.json`: top-level keys are the tables, the entry key is the part after the table name (`QUEUE|Ethernet0|1` is `"Ethernet0|1"`), every value is a string, and `...` means the other entries are unchanged. They are a reading aid; the test runs the `sonic-db-cli` commands. A reference field is written with the plain name (`"scheduler": "qos_test_shape"`); images that store the bracket form `[SCHEDULER|qos_test_shape]` need it in every reference field, so use the form that `sonic-db-cli CONFIG_DB HGET "QUEUE|Ethernet0|1" scheduler` prints.
- ASIC_DB checks used by the cases: `redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_SCHEDULER:*'` and `redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_QOS_MAP:*'`, then `redis-cli -n 1 HGETALL <key>` on one of the keys. Databases: COUNTERS_DB is `-n 2`, ASIC_DB `-n 1`, CONFIG_DB `-n 4`.

## Test cases
### Test case # 1 - Dynamic DSCP to TC remap under traffic

**Topology:** T0 and T1  
**Purpose:** Verify that changing a `DSCP_TO_TC_MAP` entry while traffic is running moves that DSCP to the queue of the new traffic class, other DSCPs stay on their queues, and restoring the entry returns the traffic to the original queue.

#### Prerequisites

- "Setup of DUT switch" and "Setup of PTF host" are done; the DUT is on its default QoS configuration.
- No other test traffic is running (the DSCP map `AZURE` is shared by every port that uses it).

#### Interfaces and datapath of this case

| Item | T0 | T1 |
|---|---|---|
| PTF interface that sends F1 and F2 | `eth2` | `eth16` |
| DUT ingress port | `Ethernet8` (untagged VLAN 1000 member) | `Ethernet64` (routed 10.0.0.32/31) |
| IP source of F1 and F2 | `192.168.0.100` | `10.0.0.33` |
| Ethernet destination | `00:11:22:33:44:55` (DUT MAC) | same |
| IP destination | `198.51.100.10` | `198.51.100.10` |
| Test route (setup step 3) | `198.51.100.10/32` via `10.0.0.57` | `198.51.100.10/32` via `10.0.0.1` |
| DUT egress port | `Ethernet0` (member of `PortChannel101`) | `Ethernet0` (routed 10.0.0.0/31) |
| Peer that receives the packets | ARISTA01T1 `10.0.0.57` | ARISTA01T2 `10.0.0.1` |

```text
T0: PTF eth2 -> DUT Ethernet8 -> Vlan1000 -> route 198.51.100.10/32 via 10.0.0.57 -> PortChannel101 -> DUT Ethernet0 -> ARISTA01T1
T1: PTF eth16 -> DUT Ethernet64 -> route 198.51.100.10/32 via 10.0.0.1 -> DUT Ethernet0 -> ARISTA01T2
```

#### Configuration in force (what is on the DUT when the case starts, and what this case changes)

Only `DSCP_TO_TC_MAP|AZURE` entry `18` is changed. Everything else stays at the default shown in "Complete default QoS configuration on the packet path".

1. Port bindings (not changed):

   ```text
   PORT_QOS_MAP|Ethernet8    dscp_to_tc_map = AZURE        (T1: Ethernet64)   <- classifies F1 and F2 on entry
   PORT_QOS_MAP|Ethernet0    dscp_to_tc_map = AZURE, tc_to_queue_map = AZURE, pfc_enable = 3,4
   ```

2. `DSCP_TO_TC_MAP|AZURE`, all 64 entries (`DSCP:TC`). Left: before. Right: after, only entry `18` differs.

   ```text
   BEFORE (default)                                              AFTER (this case)
   DSCP  0- 7 :  0:1  1:1  2:1  3:3  4:4  5:2  6:1  7:1          same
   DSCP  8-15 :  8:0  9:1 10:1 11:1 12:1 13:1 14:1 15:1          same
   DSCP 16-23 : 16:1 17:1 18:1 19:1 20:1 21:1 22:1 23:1          16:1 17:1 18:2 19:1 20:1 21:1 22:1 23:1   <- 18: 1 -> 2
   DSCP 24-31 : 24:1 25:1 26:1 27:1 28:1 29:1 30:1 31:1          same
   DSCP 32-39 : 32:1 33:1 34:1 35:1 36:1 37:1 38:1 39:1          same
   DSCP 40-47 : 40:1 41:1 42:1 43:1 44:1 45:1 46:5 47:1          same
   DSCP 48-55 : 48:6 49:1 50:1 51:1 52:1 53:1 54:1 55:1          same
   DSCP 56-63 : 56:1 57:1 58:1 59:1 60:1 61:1 62:1 63:1          same
   ```

3. `TC_TO_QUEUE_MAP|AZURE` (not changed): TC 0->queue 0, 1->1, 2->2, 3->3, 4->4, 5->5, 6->6, 7->7.

4. Queue schedulers on `Ethernet0` (not changed): queues 0, 1, 2 -> `scheduler.0` (DWRR weight 14, no `pir`); queues 3, 4 -> `scheduler.1`.

5. Chain of each flow (T0 names shown; the T1 names are in the table at the top of the case):

   | Flow | Enters | DSCP | TC before -> after | Egress | Queue before -> after | Scheduler | Counter row on `Ethernet0` |
   |---|---|---|---|---|---|---|---|
   | F1 | `Ethernet8` | 18 (TOS `0x48`) | 1 -> 2 | `Ethernet0` | 1 -> 2 | `scheduler.0` (unchanged) | `UC1` -> `UC2` |
   | F2 (control) | `Ethernet8` | 8 (TOS `0x20`) | 0 -> 0 | `Ethernet0` | 0 -> 0 | `scheduler.0` | `UC0` -> `UC0` |

6. PG and PFC side of this case (what the change does not touch). The change edits one entry of `DSCP_TO_TC_MAP|AZURE`; it does not edit `DSCP_TO_FC_MAP|AZURE`, `TC_TO_PRIORITY_GROUP_MAP|AZURE`, `pfc_enable` or any `BUFFER_PG` / `BUFFER_QUEUE` entry. The DSCP-to-PFC-priority classification of both flows is therefore unchanged. The ingress PG of F1 follows its TC (TC 1 before, TC 2 after, through `TC_TO_PRIORITY_GROUP_MAP|AZURE`), so F1 moves between two PGs, both outside the enabled PFC priorities `3,4`. Both flows are lossy, there is no congestion (2000 pps), so no PFC pause frame is expected: `show pfc counters` must not increase for any priority during the case. Read `TC_TO_PRIORITY_GROUP_MAP|AZURE` entries 1 and 2 before the case and confirm neither is PG 3 or 4; if the image maps one of them to a PFC-enabled PG, stop and record it.

#### DUT configuration (the command of this case)

```text
sonic-db-cli CONFIG_DB HSET "DSCP_TO_TC_MAP|AZURE" 18 2
# redis-cli equivalent: redis-cli -n 4 HSET "DSCP_TO_TC_MAP|AZURE" 18 2
```

Read back the complete resulting entry (64 fields, `18` is `2`, all others as in the BEFORE column):

```text
sonic-db-cli CONFIG_DB HGETALL "DSCP_TO_TC_MAP|AZURE"
```

The same change as a `config_db.json` snippet (only the DSCP values used by the flows are shown; `...` stands for the other 60 unchanged entries):

```text
BEFORE                                  AFTER (this case)
"DSCP_TO_TC_MAP": {                     "DSCP_TO_TC_MAP": {
    "AZURE": {                              "AZURE": {
        "5": "2",                               "5": "2",
        "8": "0",                               "8": "0",
        "18": "1",                              "18": "2",      <-- changed
        "46": "5",                              "46": "5",
        ...                                     ...
    }                                       }
}                                       }
```

#### PTF traffic

Both flows are sent from the PTF interface of the table above (T0 `eth2`; T1 `eth16` with source `10.0.0.33`).

| Flow | PTF iface | Source IP | Destination IP | DSCP (TOS) | Rate | Duration | Queue before | Queue after |
|---|---|---|---|---|---|---|---|---|
| F1 | `eth2` | `192.168.0.100` | `198.51.100.10` | 18 (`0x48`) | 1000 pps | 120 s (background) | 1 | 2 |
| F2 (control) | `eth2` | `192.168.0.100` | `198.51.100.10` | 8 (`0x20`) | 1000 pps | 120 s (background) | 0 | 0 |

#### Test procedure

1. **Reset the queue counters shown by the DUT (run on the DUT, before any traffic)**

   **Purpose.** `show queue counters` normally prints totals since the DUT booted. `sonic-clear queuecounters` stores the current totals as a starting line, and from then on `show queue counters` prints only what was counted after the clear. So after this step every number you read is "packets since the start of the test".

   ```text
   sonic-clear queuecounters
   show queue counters Ethernet0
   ```

   **Expected result:** `sonic-clear queuecounters` prints `Cleared counters`. The `show` command prints one row per queue of `Ethernet0` (`UC0` to `UC7`, plus multicast rows `MC8` and above on some platforms) with every counter at `0`, or at a few packets if control traffic (ARP, LLDP, BGP keepalives) passed in between:

   ```text
        Port    TxQ    Counter/pkts    Counter/bytes    Drop/pkts    Drop/bytes
   ---------  -----  --------------  ---------------  -----------  ------------
   Ethernet0    UC0               0                0            0             0
   Ethernet0    UC1               0                0            0             0
   Ethernet0    UC2               0                0            0             0
   ...
   ```

   **Notes.**
   - The clear is stored per Linux user. Run `sonic-clear` and `show` as the same user (do not mix `sudo` and non-`sudo`).
   - Counters are refreshed by the flex-counter poll once per second, so a `show` right after traffic can lag by about 1 s.
   - Run this step before step 2. A clear done after the PTF started would hide the first packets.
   - If the `show` command prints `No counters` or no `UC` rows, queue counters are not enabled: `sudo counterpoll queue enable`, then repeat the step (Setup of DUT switch, step 6).

   **Which rows are read in this case** (egress port `Ethernet0`, same name on T0 and T1):

   | Row | Queue | Why it is read |
   |---|---|---|
   | `UC0` | 0 | F2 (DSCP 8 -> TC 0 -> queue 0). Control flow: must stay on queue 0 the whole case. |
   | `UC1` | 1 | F1 (DSCP 18 -> TC 1 -> queue 1) before the map change. After the change F1 must leave this queue. |
   | `UC2` | 2 | F1 (DSCP 18 -> TC 2 -> queue 2) after the map change. Must be empty before the change. |

2. **Start the two flows (run on the PTF, both in the background)**

   **Purpose.** Send two continuous packet streams into the DUT that differ only in the DSCP value, so that the DUT classifies them into two different queues. F1 (DSCP 18) is the flow under test; F2 (DSCP 8) is the control flow that must not be affected by the map change.

   **Packet path of both flows (T0):** PTF `eth2` -> DUT `Ethernet8` (classified here with `DSCP_TO_TC_MAP|AZURE`) -> routed by `198.51.100.10/32` via `10.0.0.57` -> `PortChannel101` -> DUT `Ethernet0` (queue chosen here with `TC_TO_QUEUE_MAP|AZURE`) -> ARISTA01T1.

   **Commands:**

   ```text
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 18 --pps 1000 --duration 120 &
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 8  --pps 1000 --duration 120 &
   ```

   **Meaning of every argument (`/tmp/send_flow.py` is the scapy sender created in "Setup of PTF host"):**

   | Argument | F1 value | F2 value | Meaning |
   |---|---|---|---|
   | `--iface` | `eth2` | `eth2` | PTF port the packets leave from. It is cabled to DUT `Ethernet8` (T1: `eth16` -> `Ethernet64`). |
   | `--dst-mac` | `00:11:22:33:44:55` | `00:11:22:33:44:55` | Ethernet destination = DUT router MAC, so the DUT routes the packet instead of dropping it as "not for me". |
   | `--src-ip` | `192.168.0.100` | `192.168.0.100` | IP source, an address of the VLAN 1000 subnet (T1: `10.0.0.33`). |
   | `--dst-ip` | `198.51.100.10` | `198.51.100.10` | IP destination. It matches the test route from setup step 3, which forces the packets out of `Ethernet0`. |
   | `--dscp` | `18` | `8` | DSCP value written into the IP header. The sender sets the IP TOS byte to `DSCP x 4`: 18 -> `0x48`, 8 -> `0x20`. This value alone decides TC and queue. |
   | `--pps` | `1000` | `1000` | Packets per second. Two flows give 2000 packets per second on `eth2`. |
   | `--duration` | `120` | `120` | Seconds the flow runs. It is long enough for steps 3 to 5; step 6 stops it earlier. |
   | `&` | | | Run in the background, so the same PTF shell can start the second flow. |

   **Expected result:** the shell prints two job lines (for example `[1] 4121` and `[2] 4122`) and returns immediately; the senders stay active. Check on the PTF:

   ```text
   pgrep -fa send_flow.py       # two lines, one with --dscp 18 and one with --dscp 8
   ```

   After `t` seconds each flow has sent about `1000 x t` packets (120000 over the full 120 s).

   **If it fails:** `ModuleNotFoundError: scapy` or `Permission denied` on the interface means the PTF setup is incomplete (run as root and install scapy as in "Setup of PTF host"). Only one `send_flow.py` process in `pgrep` means the other command was not started; start it again.

3. **Verify the baseline mapping, before the change (run on the DUT)**

   **Purpose.** Prove that the starting state is what the test assumes: F1 on queue 1, F2 on queue 0, nothing on queue 2. Without this proof, a later move of F1 to queue 2 could not be attributed to the map change.

   **Commands:**

   ```text
   # wait 10 s (measurement window: about 10 s of traffic)
   show queue counters Ethernet0 | grep -E "Port|UC(0|1|2) "
   ```

   The 10 s wait is the measurement window: about 10 s of traffic at 1000 packets per second per flow. The `grep` keeps only the header and the rows `UC0`, `UC1`, `UC2` (the trailing space avoids matching `UC10` or similar).

   **Expected output** (about 10 s after the flows started; the numbers are close to 10000, not exact):

   ```text
        Port    TxQ    Counter/pkts    Counter/bytes    Drop/pkts    Drop/bytes
   Ethernet0    UC0          10002          640128            0             0
   Ethernet0    UC1           9998          639872            0             0
   Ethernet0    UC2              2             128            0             0
   ```

   **Pass criteria (read `Counter/pkts`):**

   | Row | Must be | Meaning |
   |---|---|---|
   | `UC0` | above 3000 | F2 is counted on queue 0 (DSCP 8 -> TC 0 -> queue 0). |
   | `UC1` | above 3000 | F1 is counted on queue 1 (DSCP 18 -> TC 1 -> queue 1). |
   | `UC2` | 50 or less | Nothing is on queue 2 yet. 50 allows stray control packets; a flow would add about 10000. |

   Why 3000: about 3 s of one flow at 1000 packets per second, so it proves the flow is counted without depending on the exact packet count.

   **If a criterion fails, stop the case:**

   | Observation | Likely cause |
   |---|---|
   | `UC1` is about 0 | F1 is not arriving or DSCP 18 is not mapped to TC 1. Check `sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP\|AZURE" 18` (must print `1`), `pgrep -fa send_flow.py` on the PTF, and the route of setup step 3. |
   | `UC0` is about 0 | F2 is not arriving or DSCP 8 is not mapped to TC 0. |
   | `UC2` is about 10000 | The starting map is not the default, or another test traffic is running. Read `sonic-db-cli CONFIG_DB HGETALL "DSCP_TO_TC_MAP\|AZURE"`. |
   | All rows 0 | The counters are not refreshed or not enabled (`sudo counterpoll queue enable`), or the clear and the `show` were run as different users. |

   **Result of step 3:** the starting chain `DSCP 18 -> TC 1 -> queue 1` for F1 and `DSCP 8 -> TC 0 -> queue 0` for F2 is proven. Only then continue with step 4.

4. **Change the map at runtime (run on the DUT)**

   ```text
   sonic-db-cli CONFIG_DB HSET "DSCP_TO_TC_MAP|AZURE" 18 2
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|AZURE" 18       # must print 2
   redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_QOS_MAP:*'  # map object still present
   ```

   **Why the old chain `DSCP 18 -> TC 1 -> queue 1` is not deleted in this step:**

   | Link of the old chain | What the step does to it | Why |
   |---|---|---|
   | `DSCP 18 -> TC 1` | Overwritten by `HSET ... 18 2`. | Entry `18` is one hash field and holds one value, so writing `2` replaces `1`; nothing is left to delete. An `HDEL` would leave DSCP 18 with no entry, and what the DUT then does with it (default TC, rejected update) is not defined by this test. |
   | `TC 1 -> queue 1` | Not touched. | It is entry `1` of `TC_TO_QUEUE_MAP\|AZURE`, shared by almost every DSCP (0, 1, 2, 6, 7, 9 to 17, 19 and others all map to TC 1). Removing it would break all of those flows, not only F1. |

   **Expected result:** `HSET` prints `0` (the field already existed and was updated), `HGET` prints `2`, and `KEYS` lists at least one `ASIC_STATE:SAI_OBJECT_TYPE_QOS_MAP:oid:0x...` entry. The flows keep running; do not stop them.

   **What each of the three commands does:**

   | Command | What it does | What it proves |
   |---|---|---|
   | `sonic-db-cli CONFIG_DB HSET "DSCP_TO_TC_MAP\|AZURE" 18 2` | Writes one field of the map `AZURE` in CONFIG_DB: "DSCP 18 -> TC 2" (it was `18 -> 1`). It is the only change of the whole case. Nothing is written for the port, the queue or the scheduler. | This is the configuration change. |
   | `sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP\|AZURE" 18` | Reads the field back from CONFIG_DB. | The new value `2` is stored in the configuration. It does not yet prove that the ASIC uses it; step 5 proves that with traffic. |
   | `redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_QOS_MAP:*'` | Lists the QoS map objects that orchagent created in ASIC_DB (database 1). | The map object still exists, so the map was edited in place and not deleted and re-created. |

   **Why packets leave queue 1 and are counted on queue 2 (the packets are not lost).**

   "Packets leave queue 1" does not mean they are dropped. The same packets of F1 are still sent out of `Ethernet0` towards ARISTA01T1; only the queue that carries and counts them changes. `Drop/pkts` stays `0` on every row, and PTF `eth0` still receives everything that was sent. The reason is the order in which the DUT decides the queue for each packet. **Only lookup 2 is changed by the `HSET` of this step; lookup 4 is not changed at all.** The packet reaches queue 2 because lookup 4 receives a different TC, not because lookup 4 was edited:

   ```text
   1. A packet of F1 (DSCP 18) enters the DUT on Ethernet8.
   2. Ingress classification  <-- CHANGED BY THIS STEP (the HSET on DSCP_TO_TC_MAP|AZURE entry 18)
      The DUT looks up the DSCP of the packet in the map bound to the ingress port
      (PORT_QOS_MAP|Ethernet8 dscp_to_tc_map = AZURE) and attaches a traffic class (TC) to the packet.
          before the change:  DSCP 18 -> TC 1
          after  the change:  DSCP 18 -> TC 2
   3. The packet is routed to the egress port Ethernet0.
   4. Egress queue selection  <-- NOT CHANGED (TC_TO_QUEUE_MAP|AZURE keeps TC 1 -> queue 1 and TC 2 -> queue 2)
      The DUT looks up the TC in the map bound to the egress port
      (PORT_QOS_MAP|Ethernet0 tc_to_queue_map = AZURE) and puts the packet into that queue.
      The table is the same before and after; only the TC that arrives at this lookup is different.
          before the change:  TC 1 (from lookup 2) -> queue 1   (counted on row UC1)
          after  the change:  TC 2 (from lookup 2) -> queue 2   (counted on row UC2)
   5. The scheduler of that queue (scheduler.0, DWRR weight 14, same for queues 1 and 2) sends the packet out of Ethernet0.
   ```

   The table that changes the queue mapping is `TC_TO_QUEUE_MAP|AZURE`; it is changed only in test case 2 (`HSET "TC_TO_QUEUE_MAP|AZURE" 2 6`).

   So queue 1 stops receiving F1 for one reason: the packet is given TC 2 instead of TC 1 at step 2, and the unchanged TC-to-queue map then sends TC 2 to queue 2. The queue, the port and the scheduler configuration are not touched; the packet is simply placed into a different queue. F2 (DSCP 8) has no entry changed (`8 -> TC 0 -> queue 0`), so it stays on queue 0; that is why F2 is the control flow.

   **How the single `HSET` reaches the ASIC (why no port or queue is reconfigured):**

   ```text
   CONFIG_DB  DSCP_TO_TC_MAP|AZURE  field 18: 1 -> 2       (the HSET of this step)
        |  orchagent (QosOrch) is subscribed to this table and sees the changed field
        v
   ASIC_DB    ASIC_STATE:SAI_OBJECT_TYPE_QOS_MAP:oid:0x...  attribute SAI_QOS_MAP_ATTR_MAP_TO_VALUE_LIST: the entry "dscp 18" now has "tc 2"
        |  syncd applies the attribute to the same QoS map object in the ASIC
        v
   ASIC       every port whose SAI_PORT_ATTR_QOS_DSCP_TO_TC_MAP points to this object (Ethernet8, Ethernet16, ... all bound to AZURE) now maps DSCP 18 to TC 2
   ```

   The ports are bound to the map object, not to its content, so editing the content applies at once to all ports that use `AZURE`. The consequence for the test: the change affects every ingress port bound to `AZURE`, not only `Ethernet8`; this is why the case must run alone, without other DSCP 18 traffic on the DUT.

   **Optional deep check that the ASIC database holds the new value** (T0 and T1; run on the DUT after the `HSET`):

   ```text
   # 1. object id of the QoS map that Ethernet8 uses for DSCP -> TC (T1: Ethernet64)
   redis-cli -n 2 HGET COUNTERS_PORT_NAME_MAP Ethernet8                                   # prints the port oid, for example oid:0x1000000000009
   redis-cli -n 1 HGET "ASIC_STATE:SAI_OBJECT_TYPE_PORT:oid:0x1000000000009" SAI_PORT_ATTR_QOS_DSCP_TO_TC_MAP   # prints the map oid, for example oid:0x14000000000d2a

   # 2. content of that map; the entry with dscp 18 must now show tc 2
   redis-cli -n 1 HGET "ASIC_STATE:SAI_OBJECT_TYPE_QOS_MAP:oid:0x14000000000d2a" SAI_QOS_MAP_ATTR_MAP_TO_VALUE_LIST
   ```

   The oids in the examples are illustrative; use the values printed on your DUT. The second command prints one JSON list of 64 pairs. The pair whose `key` has `"dscp":"18"` has a `value` with `"tc":"2"` (before the change: `"tc":"1"`).

   **If the ASIC does not apply the change:** when `CONFIG_DB` shows `2` but step 5 still counts F1 on queue 1, the platform does not apply a runtime edit of the map. This is a platform behaviour, not a test error; see step 5 for the reload check and the "gated" record.

5. **Verify F1 moved to queue 2 and F2 stayed on queue 0 (run on the DUT)**

   Clear the counters again so that the numbers start at 0 for the new mapping, wait for the measurement window, and read them:

   ```text
   sonic-clear queuecounters
   # wait 10 s (measurement window: about 10 s of traffic)
   show queue counters Ethernet0 | grep -E "Port|UC(0|1|2) "
   ```

   **Expected output** (illustrative):

   ```text
        Port    TxQ    Counter/pkts    Counter/bytes    Drop/pkts    Drop/bytes
   Ethernet0    UC0          10001          640064            0             0
   Ethernet0    UC1              1              64            0             0
   Ethernet0    UC2           9999          639936            0             0
   ```

   **Pass criteria:**

   | Row | Must be | Meaning |
   |---|---|---|
   | `UC2` | above 3000 | F1 is now counted on queue 2 (DSCP 18 -> TC 2 -> queue 2). |
   | `UC1` | 50 or less | F1 no longer uses queue 1. |
   | `UC0` | above 3000 | F2 is unaffected and still on queue 0. |

   If `UC1` is still about 10000 and `UC2` about 0, the runtime edit was not applied by the ASIC. Check whether `sudo config qos reload` or a port flap is needed for the change to apply; if so, record the platform as gated and stop.

6. **Stop the flows (on the PTF) and restore the entry (on the DUT)**

   ```text
   pkill -f send_flow.py                                        # PTF

   sonic-db-cli CONFIG_DB HSET "DSCP_TO_TC_MAP|AZURE" 18 1     # DUT
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|AZURE" 18       # must print 1
   ```

7. **Verify the restore: send F1 for 10 seconds (PTF), then read the counters (DUT)**

   ```text
   sonic-clear queuecounters                                    # DUT
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 18 --pps 1000 --duration 10     # PTF, runs 10 s in the foreground
   # DUT: wait 3 s so the 1 s counter poll catches up
   show queue counters Ethernet0 | grep -E "Port|UC(0|1|2) "    # DUT
   ```

   **Expected output** (illustrative):

   ```text
        Port    TxQ    Counter/pkts    Counter/bytes    Drop/pkts    Drop/bytes
   Ethernet0    UC0              3             192            0             0
   Ethernet0    UC1          10000          640000            0             0
   Ethernet0    UC2              0               0            0             0
   ```

   **Pass criteria:** `UC1` is 9900 or more (F1 is back on queue 1; it sent 10 s x 1000 packets per second), and `UC0` and `UC2` are 50 or less.

**Expected result:**

| Step | Queue 0 | Queue 1 | Queue 2 |
|---|---|---|---|
| 3 (before change) | F2 counted | F1 counted | no traffic |
| 5 (after change) | F2 counted | no traffic | F1 counted |
| 7 (after restore) | no traffic | F1 counted (about 10000 packets) | no traffic |

Packets received on PTF `eth0` equal the packets sent, except for the short window around step 4.

**Cleanup:**

```text
sonic-db-cli CONFIG_DB HSET "DSCP_TO_TC_MAP|AZURE" 18 1
sudo counterpoll queue interval 10000          # the value noted in "Setup of DUT switch" step 6
```

If `sonic-db-cli CONFIG_DB HGETALL "DSCP_TO_TC_MAP|AZURE"` differs from the default values in "Configuration in force", run `sudo config qos reload`.

### Test case # 2 - Dynamic TC to queue remap under traffic

**Topology:** T0 and T1  
**Purpose:** Verify that changing a `TC_TO_QUEUE_MAP` entry while traffic is running moves only the traffic of that TC to the new queue, and restoring the entry moves it back.

#### Prerequisites

- "Setup of DUT switch" and "Setup of PTF host" are done; the DUT is on its default QoS configuration; no other test traffic is running.

#### Interfaces and datapath of this case

| Item | T0 | T1 |
|---|---|---|
| PTF interface that sends F1 and F2 | `eth2` | `eth16` |
| DUT ingress port | `Ethernet8` (untagged VLAN 1000 member) | `Ethernet64` (routed 10.0.0.32/31) |
| IP source of F1 and F2 | `192.168.0.100` | `10.0.0.33` |
| Ethernet destination | `00:11:22:33:44:55` (DUT MAC) | same |
| IP destination | `198.51.100.10` | `198.51.100.10` |
| Test route (setup step 3) | `198.51.100.10/32` via `10.0.0.57` | `198.51.100.10/32` via `10.0.0.1` |
| DUT egress port | `Ethernet0` (member of `PortChannel101`) | `Ethernet0` (routed 10.0.0.0/31) |
| Peer that receives the packets | ARISTA01T1 `10.0.0.57` | ARISTA01T2 `10.0.0.1` |

```text
T0: PTF eth2 -> DUT Ethernet8 -> Vlan1000 -> route 198.51.100.10/32 via 10.0.0.57 -> PortChannel101 -> DUT Ethernet0 -> ARISTA01T1
T1: PTF eth16 -> DUT Ethernet64 -> route 198.51.100.10/32 via 10.0.0.1 -> DUT Ethernet0 -> ARISTA01T2
```

#### Configuration in force (what is on the DUT when the case starts, and what this case changes)

Only `TC_TO_QUEUE_MAP|AZURE` entry `2` is changed (the map is applied on the egress port `Ethernet0`).

1. Port bindings (not changed):

   ```text
   PORT_QOS_MAP|Ethernet8    dscp_to_tc_map = AZURE        (T1: Ethernet64)   <- classifies F1 and F2 on entry
   PORT_QOS_MAP|Ethernet0    dscp_to_tc_map = AZURE, tc_to_queue_map = AZURE, pfc_enable = 3,4   <- queue selection
   ```

2. `DSCP_TO_TC_MAP|AZURE` (not changed, entries used here): DSCP 5 -> TC 2, DSCP 8 -> TC 0. The other 62 entries are as in "Complete default QoS configuration on the packet path".

3. `TC_TO_QUEUE_MAP|AZURE`, all 8 entries:

   ```text
   BEFORE (default)                         AFTER (this case)
   TC 0 -> queue 0                          TC 0 -> queue 0
   TC 1 -> queue 1                          TC 1 -> queue 1
   TC 2 -> queue 2                          TC 2 -> queue 6     <- 2: 2 -> 6
   TC 3 -> queue 3                          TC 3 -> queue 3
   TC 4 -> queue 4                          TC 4 -> queue 4
   TC 5 -> queue 5                          TC 5 -> queue 5
   TC 6 -> queue 6                          TC 6 -> queue 6
   TC 7 -> queue 7                          TC 7 -> queue 7
   ```

4. Queue schedulers on `Ethernet0` (not changed): queues 0, 1, 2, 5, 6 -> `scheduler.0` (DWRR weight 14, no `pir`); queues 3, 4 -> `scheduler.1`. Queue 6 is already bound to `scheduler.0`, so F1 is served by the same kind of scheduler before and after.

5. Chain of each flow (T0 names shown; the T1 names are in the table at the top of the case):

   | Flow | Enters | DSCP | TC | Egress | Queue before -> after | Scheduler | Counter row on `Ethernet0` |
   |---|---|---|---|---|---|---|---|
   | F1 | `Ethernet8` | 5 (TOS `0x14`) | 2 | `Ethernet0` | 2 -> 6 | `scheduler.0` | `UC2` -> `UC6` |
   | F2 (control) | `Ethernet8` | 8 (TOS `0x20`) | 0 | `Ethernet0` | 0 -> 0 | `scheduler.0` | `UC0` -> `UC0` |

6. PG and PFC side of this case (not changed): `TC_TO_QUEUE_MAP` only selects the egress queue. The ingress priority group and the PFC priority come from other maps (`TC_TO_PRIORITY_GROUP_MAP`, `DSCP_TO_FC_MAP`, `pfc_enable = 3,4`), which this case does not touch. F1 (TC 2) and F2 (TC 0) are lossy, so no pause frames are expected before or after the change, and `show pfc counters` must not increase.

#### DUT configuration (the command of this case)

```text
sonic-db-cli CONFIG_DB HSET "TC_TO_QUEUE_MAP|AZURE" 2 6
# redis-cli equivalent: redis-cli -n 4 HSET "TC_TO_QUEUE_MAP|AZURE" 2 6
```

Read back the complete resulting entry (8 fields, `2` is `6`):

```text
sonic-db-cli CONFIG_DB HGETALL "TC_TO_QUEUE_MAP|AZURE"
```

The same change as a `config_db.json` snippet (the complete map, 8 entries):

```text
BEFORE                                  AFTER (this case)
"TC_TO_QUEUE_MAP": {                    "TC_TO_QUEUE_MAP": {
    "AZURE": {                              "AZURE": {
        "0": "0",                               "0": "0",
        "1": "1",                               "1": "1",
        "2": "2",                               "2": "6",       <-- changed
        "3": "3",                               "3": "3",
        "4": "4",                               "4": "4",
        "5": "5",                               "5": "5",
        "6": "6",                               "6": "6",
        "7": "7"                                "7": "7"
    }                                       }
}                                       }
```

Queue 6 now receives both TC 2 (moved) and TC 6 traffic; only TC 2 traffic is sent in this case, so queue 6 counts F1 alone.

#### PTF traffic

Both flows are sent from the PTF interface of the table above (T0 `eth2`; T1 `eth16` with source `10.0.0.33`).

| Flow | PTF iface | Source IP | Destination IP | DSCP (TOS) | Rate | Duration | Queue before | Queue after |
|---|---|---|---|---|---|---|---|---|
| F1 | `eth2` | `192.168.0.100` | `198.51.100.10` | 5 (`0x14`, TC 2) | 1000 pps | 120 s (background) | 2 | 6 |
| F2 (control) | `eth2` | `192.168.0.100` | `198.51.100.10` | 8 (`0x20`, TC 0) | 1000 pps | 120 s (background) | 0 | 0 |

#### Test procedure

1. **Reset the queue counters shown by the DUT (run on the DUT, before any traffic)**

   **Purpose.** `sonic-clear queuecounters` stores the current totals as a starting line; from then on `show queue counters` prints only what was counted after the clear. After this step every number you read is "packets since the start of the test".

   ```text
   sonic-clear queuecounters
   show queue counters Ethernet0
   ```

   **Expected result:** `sonic-clear queuecounters` prints `Cleared counters`. The `show` command prints one row per queue of `Ethernet0` (`UC0` to `UC7`) with every counter at `0`, or at a few packets if control traffic (ARP, LLDP, BGP keepalives) passed in between:

   ```text
        Port    TxQ    Counter/pkts    Counter/bytes    Drop/pkts    Drop/bytes
   ---------  -----  --------------  ---------------  -----------  ------------
   Ethernet0    UC0               0                0            0             0
   Ethernet0    UC1               0                0            0             0
   Ethernet0    UC2               0                0            0             0
   ...
   Ethernet0    UC6               0                0            0             0
   ```

   **Notes.**
   - Run `sonic-clear` and `show` as the same Linux user (do not mix `sudo` and non-`sudo`).
   - Counters are refreshed once per second by the flex-counter poll, so a `show` right after traffic can lag by about 1 s.
   - If the `show` command prints `No counters` or no `UC` rows, run `sudo counterpoll queue enable` and repeat (Setup of DUT switch, step 6).

   **Which rows are read in this case** (egress port `Ethernet0`, same name on T0 and T1):

   | Row | Queue | Why it is read |
   |---|---|---|
   | `UC0` | 0 | F2 (DSCP 8 -> TC 0 -> queue 0). Control flow: must stay on queue 0 the whole case. |
   | `UC2` | 2 | F1 (DSCP 5 -> TC 2 -> queue 2) before the map change. After the change F1 must leave this queue. |
   | `UC6` | 6 | F1 (DSCP 5 -> TC 2 -> queue 6) after the map change. Must be (almost) empty before the change. |

2. **Start the two flows (run on the PTF, both in the background)**

   **Purpose.** Send two continuous streams that differ only in the DSCP value, so they use two different TCs and two different queues. F1 (DSCP 5, TC 2) is the flow under test; F2 (DSCP 8, TC 0) is the control flow that must not be affected by the change of the TC 2 entry.

   **Packet path of both flows (T0):** PTF `eth2` -> DUT `Ethernet8` (DSCP to TC with `DSCP_TO_TC_MAP|AZURE`, **not changed in this case**) -> routed by `198.51.100.10/32` via `10.0.0.57` -> `PortChannel101` -> DUT `Ethernet0` (queue chosen with `TC_TO_QUEUE_MAP|AZURE`, **changed in this case**) -> ARISTA01T1. T1: `eth16` -> `Ethernet64` -> via `10.0.0.1` -> `Ethernet0` -> ARISTA01T2.

   **Commands:**

   ```text
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 5 --pps 1000 --duration 120 &
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 8 --pps 1000 --duration 120 &
   ```

   **Meaning of the arguments** (`/tmp/send_flow.py` is the scapy sender created in "Setup of PTF host"):

   | Argument | F1 value | F2 value | Meaning |
   |---|---|---|---|
   | `--iface` | `eth2` | `eth2` | PTF port the packets leave from, cabled to DUT `Ethernet8` (T1: `eth16` -> `Ethernet64`). |
   | `--dst-mac` | `00:11:22:33:44:55` | `00:11:22:33:44:55` | DUT router MAC, so the DUT routes the packet. |
   | `--src-ip` | `192.168.0.100` | `192.168.0.100` | IP source in the VLAN 1000 subnet (T1: `10.0.0.33`). |
   | `--dst-ip` | `198.51.100.10` | `198.51.100.10` | Matches the test route of setup step 3, which forces the packets out of `Ethernet0`. |
   | `--dscp` | `5` | `8` | DSCP written into the IP header; the TOS byte is `DSCP x 4`: 5 -> `0x14`, 8 -> `0x20`. DSCP 5 maps to TC 2 and DSCP 8 maps to TC 0. |
   | `--pps` | `1000` | `1000` | Packets per second per flow. |
   | `--duration` | `120` | `120` | Seconds the flow runs; step 6 stops it earlier. |
   | `&` | | | Run in the background so the same shell can start the second flow. |

   **Expected result:** the shell prints two job lines and returns at once. Check on the PTF:

   ```text
   pgrep -fa send_flow.py       # two lines, one with --dscp 5 and one with --dscp 8
   ```

   After `t` seconds each flow has sent about `1000 x t` packets.

3. **Verify the baseline mapping, before the change (run on the DUT)**

   **Purpose.** Prove the starting state: F1 on queue 2, F2 on queue 0, nothing on queue 6. Without it, a later move to queue 6 could not be attributed to the map change.

   ```text
    # wait 10 s (measurement window: about 10 s of traffic)
   show queue counters Ethernet0 | grep -E "Port|UC(0|2|6) "
   ```

   **Expected output** (about 10 s after the flows started; the numbers are close to 10000, not exact):

   ```text
        Port    TxQ    Counter/pkts    Counter/bytes    Drop/pkts    Drop/bytes
   Ethernet0    UC0          10001          640064            0             0
   Ethernet0    UC2           9999          639936            0             0
   Ethernet0    UC6              2             128            0             0
   ```

   **Pass criteria (read `Counter/pkts`):**

   | Row | Must be | Meaning |
   |---|---|---|
   | `UC0` | above 3000 | F2 is counted on queue 0 (DSCP 8 -> TC 0 -> queue 0). |
   | `UC2` | above 3000 | F1 is counted on queue 2 (DSCP 5 -> TC 2 -> queue 2). |
   | `UC6` | 50 or less | Nothing of the flows is on queue 6 yet. 50 allows stray control packets; a flow would add about 10000. |

   **If a criterion fails, stop the case:**

   | Observation | Likely cause |
   |---|---|
   | `UC2` is about 0 | F1 is not arriving, DSCP 5 is not mapped to TC 2, or TC 2 is not mapped to queue 2. Check `sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP\|AZURE" 5` (must print `2`), `sonic-db-cli CONFIG_DB HGET "TC_TO_QUEUE_MAP\|AZURE" 2` (must print `2`), `pgrep -fa send_flow.py` on the PTF and the route of setup step 3. |
   | `UC0` is about 0 | F2 is not arriving or DSCP 8 is not mapped to TC 0. |
   | `UC6` is about 10000 | The starting map is not the default, or other test traffic is running. Read `sonic-db-cli CONFIG_DB HGETALL "TC_TO_QUEUE_MAP\|AZURE"`. |
   | All rows 0 | Counters not enabled (`sudo counterpoll queue enable`), or clear and `show` run as different users. |

   **Result of step 3:** the starting chain `DSCP 5 -> TC 2 -> queue 2` for F1 and `DSCP 8 -> TC 0 -> queue 0` for F2 is proven. Only then continue with step 4.

4. **Change the TC to queue map at runtime (run on the DUT)**

   ```text
   sonic-db-cli CONFIG_DB HSET "TC_TO_QUEUE_MAP|AZURE" 2 6
   sonic-db-cli CONFIG_DB HGET "TC_TO_QUEUE_MAP|AZURE" 2       # must print 6
   redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_QOS_MAP:*'  # map object still present
   ```

   **Expected result:** `HSET` prints `0` (the field already existed and was updated), `HGET` prints `6`, and `KEYS` lists at least one `ASIC_STATE:SAI_OBJECT_TYPE_QOS_MAP:oid:0x...` entry. The flows keep running; do not stop them.

   **What each of the three commands does:**

   | Command | What it does | What it proves |
   |---|---|---|
   | `sonic-db-cli CONFIG_DB HSET "TC_TO_QUEUE_MAP\|AZURE" 2 6` | Writes one field of the map `AZURE` in CONFIG_DB: "TC 2 -> queue 6" (it was `2 -> 2`). It is the only change of the case. | This is the configuration change. |
   | `sonic-db-cli CONFIG_DB HGET "TC_TO_QUEUE_MAP\|AZURE" 2` | Reads the field back from CONFIG_DB. | The new value `6` is stored in the configuration. Step 5 proves with traffic that the ASIC uses it. |
   | `redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_QOS_MAP:*'` | Lists the QoS map objects that orchagent created in ASIC_DB (database 1). | The map object still exists, so the map was edited in place. |

   **Why F1 leaves queue 2 and is counted on queue 6 (the packets are not lost).** The DUT decides the queue in two lookups. **Only lookup 4 is changed by this step; lookup 2 is not changed at all.**

   ```text
   1. A packet of F1 (DSCP 5) enters the DUT on Ethernet8.
   2. Ingress classification  <-- NOT CHANGED (DSCP_TO_TC_MAP|AZURE keeps DSCP 5 -> TC 2)
          before and after the change:  DSCP 5 -> TC 2
   3. The packet is routed to the egress port Ethernet0.
   4. Egress queue selection  <-- CHANGED BY THIS STEP (the HSET on TC_TO_QUEUE_MAP|AZURE entry 2)
      The DUT looks up the TC in the map bound to the egress port
      (PORT_QOS_MAP|Ethernet0 tc_to_queue_map = AZURE) and puts the packet into that queue.
          before the change:  TC 2 -> queue 2   (counted on row UC2)
          after  the change:  TC 2 -> queue 6   (counted on row UC6)
   5. The scheduler of that queue (scheduler.0, DWRR weight 14, same for queues 2 and 6) sends the packet out of Ethernet0.
   ```

   F2 (DSCP 8) arrives at lookup 4 with TC 0; entry `0` is not changed, so F2 stays on queue 0. That is why F2 is the control flow. `Drop/pkts` stays `0` on every row.

   **Why the old chain `TC 2 -> queue 2` is not deleted in this step:**

   | Link of the old chain | What the step does to it | Why |
   |---|---|---|
   | `TC 2 -> queue 2` | Overwritten by `HSET ... 2 6`. | Entry `2` is one hash field and holds one value, so writing `6` replaces `2`. An `HDEL` would leave TC 2 with no queue entry, and what the DUT does then is not defined by this test. |
   | `DSCP 5 -> TC 2` | Not touched. | It is entry `5` of `DSCP_TO_TC_MAP|AZURE`, a different table. Changing it is test case 1. |

   **Side effect to keep in mind:** the map is bound to the egress port, and TC 6 (DSCP 48, which includes some control traffic) already uses queue 6. After the change queue 6 carries TC 2 and TC 6 together. This does not affect the pass criteria (F1 only adds about 10000 packets to `UC6`), but `UC6` after the change is not purely F1 if other DSCP 48 traffic is present.

   **How the single `HSET` reaches the ASIC:** CONFIG_DB `TC_TO_QUEUE_MAP|AZURE` field `2` changes, orchagent (QosOrch) sees it and updates the QoS map object in ASIC_DB, and syncd applies it to the ASIC. The port is bound to the map object, so editing its content applies at once to every port bound to `AZURE`.

   **Optional deep check that ASIC_DB holds the new value** (run on the DUT after the `HSET`; the oids in the examples are illustrative, use what your DUT prints):

   ```text
   redis-cli -n 2 HGET COUNTERS_PORT_NAME_MAP Ethernet0                                                   # port oid, for example oid:0x1000000000002
   redis-cli -n 1 HGET "ASIC_STATE:SAI_OBJECT_TYPE_PORT:oid:0x1000000000002" SAI_PORT_ATTR_QOS_TC_TO_QUEUE_MAP   # map oid, for example oid:0x14000000000d2b
   redis-cli -n 1 HGET "ASIC_STATE:SAI_OBJECT_TYPE_QOS_MAP:oid:0x14000000000d2b" SAI_QOS_MAP_ATTR_MAP_TO_VALUE_LIST
   ```

   The last command prints a JSON list of 8 pairs. The pair whose `key` has `"tc":"2"` must now have a `value` with `"queue":"6"` (before the change: `"queue":"2"`).

   **If the ASIC does not apply the change:** when `CONFIG_DB` shows `6` but step 5 still counts F1 on queue 2, the platform does not apply a runtime edit of the map. This is a platform behaviour, not a test error; see step 5.

5. **Verify F1 moved to queue 6 and F2 stayed on queue 0 (run on the DUT)**

   Clear the counters again so the numbers start at 0 for the new mapping, wait for the measurement window, and read them:

   ```text
   sonic-clear queuecounters
    # wait 10 s (measurement window: about 10 s of traffic)
   show queue counters Ethernet0 | grep -E "Port|UC(0|2|6) "
   ```

   **Expected output** (illustrative):

   ```text
        Port    TxQ    Counter/pkts    Counter/bytes    Drop/pkts    Drop/bytes
   Ethernet0    UC0          10002          640128            0             0
   Ethernet0    UC2              1              64            0             0
   Ethernet0    UC6           9998          639872            0             0
   ```

   **Pass criteria (read `Counter/pkts`):**

   | Row | Must be | Meaning |
   |---|---|---|
   | `UC6` | above 3000 | F1 is now counted on queue 6 (DSCP 5 -> TC 2 -> queue 6). |
   | `UC2` | 50 or less | F1 no longer uses queue 2. |
   | `UC0` | above 3000 | F2 is unaffected and still on queue 0. |

   Every `Drop/pkts` must stay `0` (F1 was moved, not dropped), and `show pfc counters` must not increase (both flows are lossy, queue 6 is not a PFC queue).

   If `UC2` is still about 10000 and `UC6` about 0, the runtime edit was not applied by the ASIC. Check whether `sudo config qos reload` or a port flap is needed; if so, record the platform as gated and stop.

6. **Stop the flows (on the PTF) and restore the entry (on the DUT)**

   ```text
   pkill -f send_flow.py                                        # PTF

   sonic-db-cli CONFIG_DB HSET "TC_TO_QUEUE_MAP|AZURE" 2 2     # DUT
   sonic-db-cli CONFIG_DB HGET "TC_TO_QUEUE_MAP|AZURE" 2       # must print 2
   ```

7. **Verify the restore: send F1 for 10 seconds (PTF), then read the counters (DUT)**

   ```text
   sonic-clear queuecounters                                    # DUT
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 5 --pps 1000 --duration 10     # PTF, runs 10 s in the foreground
    # DUT: wait 3 s so the 1 s counter poll catches up
   show queue counters Ethernet0 | grep -E "Port|UC(0|2|6) "    # DUT
   ```

   **Expected output** (illustrative):

   ```text
        Port    TxQ    Counter/pkts    Counter/bytes    Drop/pkts    Drop/bytes
   Ethernet0    UC0              3             192            0             0
   Ethernet0    UC2          10000          640000            0             0
   Ethernet0    UC6              1              64            0             0
   ```

   **Pass criteria:** `UC2` is 9900 or more (F1 is back on queue 2; it sent 10 s x 1000 packets per second), and `UC0` and `UC6` are 50 or less.

**Expected result:**

| Step | Queue 0 (`UC0`) | Queue 2 (`UC2`) | Queue 6 (`UC6`) |
|---|---|---|---|
| 3 (before change) | F2 counted (above 3000) | F1 counted (above 3000) | 50 or less |
| 5 (after change) | F2 counted (above 3000) | 50 or less | F1 counted (above 3000) |
| 7 (after restore, F1 only) | 50 or less | F1 counted (9900 or more) | 50 or less |

If the platform needs `config qos reload` or a port flap for the change to apply, record it and mark the case platform gated.

**Cleanup:**

```text
sonic-db-cli CONFIG_DB HSET "TC_TO_QUEUE_MAP|AZURE" 2 2
sudo counterpoll queue interval 10000          # the value noted in "Setup of DUT switch" step 6
```

If `sonic-cfggen -d --var-json TC_TO_QUEUE_MAP` differs from `/tmp/bak_tc_q.json`, run `sudo config qos reload`.

### Test case # 3 - Per-Port DSCP-to-TC Mapping Override and Queue Selection

**Topology:** T0 and T1  
**Purpose:** Verify that rebinding `PORT_QOS_MAP|<port> dscp_to_tc_map` of one ingress port to another map changes the queue only for the traffic that enters that port, that the same DSCP entering a different port keeps using the old map, and that rebinding the original map restores the queue. Case 1 edits an entry inside a map; this case changes which map a port uses.

#### Prerequisites

- "Setup of DUT switch" and "Setup of PTF host" are done; the DUT is on its default QoS configuration; no other test traffic is running.
- The PTF sends 1000 packets per second per flow, so no line-rate traffic is needed; every check reads packet counters.

#### Interfaces and datapath of this case

| Item | T0 | T1 |
|---|---|---|
| PTF interface that sends F1 | `eth2` -> DUT `Ethernet8` (untagged VLAN 1000 member) | `eth16` -> DUT `Ethernet64` (routed 10.0.0.32/31) |
| IP source of F1 | `192.168.0.100` | `10.0.0.33` |
| PTF interface that sends F2 (control) | `eth4` -> DUT `Ethernet16` (untagged VLAN 1000 member) | `eth17` -> DUT `Ethernet68` (routed 10.0.0.34/31) |
| IP source of F2 | `192.168.0.101` | `10.0.0.35` |
| Ethernet destination | `00:11:22:33:44:55` (DUT MAC) | same |
| IP destination | `198.51.100.10` | `198.51.100.10` |
| Test route (setup step 3) | `198.51.100.10/32` via `10.0.0.57` | `198.51.100.10/32` via `10.0.0.1` |
| DUT egress port | `Ethernet0` (member of `PortChannel101`) | `Ethernet0` (routed 10.0.0.0/31) |
| Peer that receives the packets | ARISTA01T1 `10.0.0.57` | ARISTA01T2 `10.0.0.1` |

```text
T0: PTF eth2 -> DUT Ethernet8  -> Vlan1000 -> route 198.51.100.10/32 via 10.0.0.57 -> PortChannel101 -> DUT Ethernet0 -> ARISTA01T1
T0: PTF eth4 -> DUT Ethernet16 -> Vlan1000 -> same route and egress as above
T1: PTF eth16 -> DUT Ethernet64 -> route 198.51.100.10/32 via 10.0.0.1 -> DUT Ethernet0 -> ARISTA01T2
T1: PTF eth17 -> DUT Ethernet68 -> same route and egress as above
```

#### Configuration in force (what is on the DUT when the case starts, and what this case changes)

1. Port bindings:

   ```text
   BEFORE (default)                                          AFTER (this case)
   PORT_QOS_MAP|Ethernet8   dscp_to_tc_map = AZURE           PORT_QOS_MAP|Ethernet8   dscp_to_tc_map = qos_test_map   <- changed (T1: Ethernet64)
   PORT_QOS_MAP|Ethernet16  dscp_to_tc_map = AZURE           PORT_QOS_MAP|Ethernet16  dscp_to_tc_map = AZURE          (unchanged control, T1: Ethernet68)
   PORT_QOS_MAP|Ethernet0   dscp_to_tc_map = AZURE, tc_to_queue_map = AZURE, pfc_enable = 3,4   (unchanged, queue selection)
   ```

   Plain names are written. Images that store the bracket form need `[DSCP_TO_TC_MAP|name]` in the `dscp_to_tc_map` field (see the note in "Setup of DUT switch").

2. New map `DSCP_TO_TC_MAP|qos_test_map` with the entries of the flows: DSCP 8 -> TC 0 and DSCP 18 -> TC 5 (AZURE has DSCP 18 -> TC 1). Only DSCP 18 is sent; the other DSCP values of the map are not used by this case.

3. `TC_TO_QUEUE_MAP|AZURE` (not changed): TC 1 -> queue 1, TC 5 -> queue 5. Queues 1 and 5 of `Ethernet0` use `scheduler.0` (DWRR weight 14, no `pir`), and TC 1 and TC 5 both use priority group 0 (lossy), so no pause frames are expected.

4. Chain of each flow (T0 names shown; the T1 names are in the table at the top of the case). Both flows carry the same DSCP 18, so only the map bound to the ingress port can make them differ:

   | Flow | Enters | Map of that port | DSCP | TC before -> after | Queue on `Ethernet0` before -> after | Counter row on `Ethernet0` |
   |---|---|---|---|---|---|---|
   | F1 | `Ethernet8` | `AZURE` -> `qos_test_map` | 18 (TOS `0x48`) | 1 -> 5 | 1 -> 5 | `UC1` -> `UC5` |
   | F2 (control) | `Ethernet16` | `AZURE` (never changed) | 18 (TOS `0x48`) | 1 -> 1 | 1 -> 1 | `UC1` -> `UC1` |

#### DUT configuration (the commands of this case)

```text
# record the original binding of the port that is changed
sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet8" dscp_to_tc_map

# create qos_test_map with the entries of the flows
sonic-db-cli CONFIG_DB HSET "DSCP_TO_TC_MAP|qos_test_map" 8 0 18 5

# bind it to the ingress port of F1 only (step 4 of the procedure)
sonic-db-cli CONFIG_DB HSET "PORT_QOS_MAP|Ethernet8" dscp_to_tc_map qos_test_map
```

The same configuration as a `config_db.json` snippet. `qos_test_map` is a new map with the entries of the flows (DSCP 8 -> TC 0, DSCP 18 -> TC 5); `Ethernet8` is bound to it, `Ethernet16` stays on `AZURE` (T1: `Ethernet64` and `Ethernet68`):

```json
"DSCP_TO_TC_MAP": {
    "AZURE": {
        "8": "0",
        "18": "1",
        "...": "unchanged"
    },
    "qos_test_map": {
        "8": "0",
        "18": "5"
    }
},
"PORT_QOS_MAP": {
    "Ethernet8": {
        "dscp_to_tc_map": "qos_test_map"
    },
    "Ethernet16": {
        "dscp_to_tc_map": "AZURE"
    }
}
```

Only the `dscp_to_tc_map` field of `PORT_QOS_MAP|Ethernet8` is written by this case; its other fields (`tc_to_queue_map`, `pfc_enable`, ...) keep their values. `"..."` lines are reading aids and are not written to the DB.

#### PTF traffic

Both flows are sent with `/tmp/send_flow.py` created in "Setup of PTF host".

| Flow | PTF iface | Source IP | Destination IP | DSCP (TOS) | Rate | Duration | Queue before | Queue after |
|---|---|---|---|---|---|---|---|---|
| F1 | `eth2` | `192.168.0.100` | `198.51.100.10` | 18 (`0x48`) | 1000 pps | 120 s (background) | 1 | 5 |
| F2 (control) | `eth4` | `192.168.0.101` | `198.51.100.10` | 18 (`0x48`) | 1000 pps | 120 s (background) | 1 | 1 |

#### Test procedure

1. **Reset the queue counters (run on the DUT, before any traffic)**

   ```text
   sonic-clear queuecounters
   show queue counters Ethernet0
   ```

   **Expected result:** `Cleared counters`, and every `UC` row of `Ethernet0` at `0` (or a few control packets). Rows read in this case: `UC1` (queue 1) and `UC5` (queue 5). Run `sonic-clear` and `show` as the same Linux user; if no `UC` rows are printed, run `sudo counterpoll queue enable` (Setup of DUT switch, step 6).

2. **Start the two flows (run on the PTF, both in the background)**

   ```text
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 18 --pps 1000 --duration 120 &
   python3 /tmp/send_flow.py --iface eth4 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.101 --dst-ip 198.51.100.10 --dscp 18 --pps 1000 --duration 120 &
   pgrep -fa send_flow.py       # two lines, one with --iface eth2 and one with --iface eth4
   ```

   The two flows differ only in the PTF port they enter (T1: `eth16` with `--src-ip 10.0.0.33` and `eth17` with `--src-ip 10.0.0.35`).

3. **Verify the baseline, before the change (run on the DUT)**

   ```text
   # wait 10 s (measurement window: about 10 s of traffic)
   show queue counters Ethernet0 | grep -E "Port|UC(1|5) "
   ```

   **Expected output** (about 10 s after the start; both flows are on queue 1):

   ```text
        Port    TxQ    Counter/pkts    Counter/bytes    Drop/pkts    Drop/bytes
   Ethernet0    UC1          20003         1280192            0             0
   Ethernet0    UC5              2             128            0             0
   ```

   **Pass criteria (read `Counter/pkts`):** `UC1` above 6000 (F1 and F2 together, about 20000), `UC5` 50 or less. If `UC1` is about 0, check the route of setup step 3, `pgrep -fa send_flow.py` on the PTF and `sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|AZURE" 18` (must print `1`). If `UC5` is about 20000, the starting configuration is not the default; stop the case.

4. **Create the custom map and rebind the port of F1 (run on the DUT)**

   Run the commands of "DUT configuration" and read them back:

   ```text
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|qos_test_map" 18      # must print 5
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|qos_test_map" 8       # must print the same value as AZURE (0)
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet8" dscp_to_tc_map     # must print qos_test_map
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet16" dscp_to_tc_map    # must print AZURE (unchanged)
   redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_QOS_MAP:*'              # one more map object than before
   ```

   **Why the queue changes for F1 only.** The DUT classifies a packet with the DSCP map bound to the port it enters. F1 enters `Ethernet8`, now bound to `qos_test_map`, so DSCP 18 -> TC 5, and the egress map `TC_TO_QUEUE_MAP|AZURE` of `Ethernet0` puts TC 5 in queue 5. F2 enters `Ethernet16`, still bound to `AZURE`, so DSCP 18 -> TC 1 -> queue 1. Nothing of `AZURE` is edited, so no other port changes.

5. **Verify F1 moved to queue 5 and F2 stayed on queue 1 (run on the DUT)**

   ```text
   sonic-clear queuecounters
   # wait 10 s (measurement window: about 10 s of traffic)
   show queue counters Ethernet0 | grep -E "Port|UC(1|5) "
   show pfc counters
   ```

   **Expected output** (illustrative):

   ```text
        Port    TxQ    Counter/pkts    Counter/bytes    Drop/pkts    Drop/bytes
   Ethernet0    UC1           9999          639936            0             0
   Ethernet0    UC5          10001          640064            0             0
   ```

   **Pass criteria:** `UC5` above 3000 (F1, about 10000), `UC1` above 3000 (F2, about 10000), every `Drop/pkts` is `0`, and `show pfc counters` does not increase (both TCs are lossy). If `UC1` is still about 20000 and `UC5` about 0, the platform did not apply the runtime port rebinding; record the platform as gated, run the cleanup and stop.

6. **Rebind the original map to the port (run on the DUT)**

   ```text
   sonic-db-cli CONFIG_DB HSET "PORT_QOS_MAP|Ethernet8" dscp_to_tc_map AZURE      # the value recorded in the configuration step
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet8" dscp_to_tc_map            # must print AZURE
   sonic-clear queuecounters
   # wait 10 s (measurement window: about 10 s of traffic)
   show queue counters Ethernet0 | grep -E "Port|UC(1|5) "
   ```

   **Pass criteria:** `UC1` above 6000 (F1 and F2 are both back on queue 1, about 20000), `UC5` 50 or less, `Drop/pkts` stays `0`.

7. **Stop the flows (PTF) and remove the custom map (DUT)**

   ```text
   pkill -f send_flow.py                                          # PTF

   sonic-db-cli CONFIG_DB DEL "DSCP_TO_TC_MAP|qos_test_map"       # DUT, the port is no longer bound to it
   sonic-db-cli CONFIG_DB EXISTS "DSCP_TO_TC_MAP|qos_test_map"    # must print 0
   redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_QOS_MAP:*'     # back to the number of objects of step 4 before the map was created
   sudo grep -E "ERR|WARN|exception" /var/log/syslog | grep -E "orchagent|syncd" | grep qos_test_map     # must print nothing
   ```

**Expected result:**

| Step | `UC1` (queue 1) | `UC5` (queue 5) |
|---|---|---|
| 3 (baseline, F1 and F2 on `AZURE`) | above 6000 | 50 or less |
| 5 (`Ethernet8` bound to `qos_test_map`) | F2 only, above 3000 | F1 only, above 3000 |
| 6 (`Ethernet8` back on `AZURE`) | above 6000 | 50 or less |

No drops, no pause frames, no new `orchagent`/`syncd` errors, and the custom map is gone from CONFIG_DB and ASIC_DB at the end.

**Cleanup:**

```text
sonic-db-cli CONFIG_DB HSET "PORT_QOS_MAP|Ethernet8" dscp_to_tc_map AZURE      # the value recorded in the configuration step
sonic-db-cli CONFIG_DB DEL "DSCP_TO_TC_MAP|qos_test_map"
sudo counterpoll queue interval 10000          # the value noted in "Setup of DUT switch" step 6
```

If `sonic-cfggen -d --var-json PORT_QOS_MAP` differs from the backup taken in "Setup of DUT switch", run `sudo config qos reload`.

### Test case # 4 - DSCP entry removed from the active DSCP_TO_TC_MAP

**Topology:** T0 and T1  
**Purpose:** Verify that deleting one DSCP entry from the `DSCP_TO_TC_MAP` that classifies the ingress port does not crash `orchagent` or stop forwarding: the packets of that DSCP are still forwarded out of `Ethernet0` (on whichever queue the platform uses for an unmapped DSCP, which is recorded), and writing the entry back returns the DSCP to its original queue. Case 1 changes an entry to another value; none of the community tests deletes one.

#### Prerequisites

- "Setup of DUT switch" and "Setup of PTF host" are done; the DUT is on its default QoS configuration; no other test traffic is running.
- The queue the platform uses for an unmapped DSCP is not specified by SONiC (most SAI implementations use traffic class 0), so the pass criteria only require that the packets are forwarded and that the queue is read and recorded.

#### Interfaces and datapath of this case

| Item | T0 | T1 |
|---|---|---|
| PTF interface / ingress port of F1 | `eth2` -> DUT `Ethernet8` (untagged VLAN 1000 member) | `eth16` -> DUT `Ethernet64` (routed 10.0.0.32/31) |
| IP source of F1 | `192.168.0.100` | `10.0.0.33` |
| IP destination / Ethernet destination | `198.51.100.10` / `00:11:22:33:44:55` | same |
| Test route (setup step 3) | `198.51.100.10/32` via `10.0.0.57` | `198.51.100.10/32` via `10.0.0.1` |
| DUT egress port / peer | `Ethernet0` (`PortChannel101`) / ARISTA01T1 | `Ethernet0` / ARISTA01T2 |

```text
T0: PTF eth2 -> DUT Ethernet8 -> Vlan1000 -> route 198.51.100.10/32 via 10.0.0.57 -> PortChannel101 -> DUT Ethernet0 -> ARISTA01T1
T1: PTF eth16 -> DUT Ethernet64 -> route 198.51.100.10/32 via 10.0.0.1 -> DUT Ethernet0 -> ARISTA01T2
```

#### Configuration in force (what is on the DUT when the case starts, and what this case changes)

```text
BEFORE (default)                                  step 3                                 step 5
PORT_QOS_MAP|Ethernet8 dscp_to_tc_map = AZURE     unchanged                              unchanged
DSCP_TO_TC_MAP|AZURE   18 = 1                     field 18 deleted (HDEL)                field 18 = 1 written back
TC_TO_QUEUE_MAP|AZURE  1 = 1                      unchanged                              unchanged
```

| Flow | Enters | DSCP | TC before -> step 3 | Egress | Queue before -> step 3 | Offered |
|---|---|---|---|---|---|---|
| F1 | `Ethernet8` | 18 (TOS `0x48`) | 1 -> unmapped | `Ethernet0` | 1 -> recorded (platform default, expected 0) | 10000 packets (1000 pps for 10 s) |

#### DUT configuration

| Step | Change |
|---|---|
| 3 | `sonic-db-cli CONFIG_DB HDEL "DSCP_TO_TC_MAP\|AZURE" 18` |
| 5 | `sonic-db-cli CONFIG_DB HSET "DSCP_TO_TC_MAP\|AZURE" 18 1` |

#### PTF traffic (10 seconds per round)

| Flow | PTF iface | Source IP | Destination IP | DSCP (TOS) | Frame size | Rate | Duration | Expected |
|---|---|---|---|---|---|---|---|---|
| F1 | `eth2` | `192.168.0.100` | `198.51.100.10` | 18 (`0x48`) | 1000 bytes | 1000 pps | 10 s | 10000 packets counted on one queue of `Ethernet0` |

```text
python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 18 --pps 1000 --payload 958 --duration 10     
```

#### Test procedure

1. **Verify the mapping and note the entry (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet8" dscp_to_tc_map            # expected AZURE (note it)
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|AZURE" 18                          # expected 1 (note it)
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet0" tc_to_queue_map           # expected AZURE
   sonic-db-cli CONFIG_DB HGET "TC_TO_QUEUE_MAP|AZURE" 1                          # expected 1
   ```

   If a value differs, stop and record the real values.

2. **Baseline: DSCP 18 on its queue (DUT, PTF)**

   ```text
   sonic-clear queuecounters                                                      # DUT
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 18 --pps 1000 --payload 958 --duration 10      # PTF
   show queue counters Ethernet0                                                  # DUT, after the PTF finished: rows UC0 to UC7
   ```

   If UC1 is below 9900, repeat `show queue counters Ethernet0` every 2 s, at most 30 s, until it reaches 9900.

   **Pass criteria:** UC1 shows about 10000 packets; the other queues show only stray packets.

3. **Delete the entry (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HDEL "DSCP_TO_TC_MAP|AZURE" 18
   sonic-db-cli CONFIG_DB HEXISTS "DSCP_TO_TC_MAP|AZURE" 18                       # expected 0
   docker exec swss supervisorctl status orchagent                                # after 10 s settling time of orchagent and the ASIC (not a pass condition); expected RUNNING
   ```

4. **Send DSCP 18 again and record where it goes (DUT, PTF)**

   ```text
   sonic-clear queuecounters                                                      # DUT
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 18 --pps 1000 --payload 958 --duration 10      # PTF
   show queue counters Ethernet0                                                  # DUT, 3 s after the PTF finished: record the row (UC0 to UC7) that shows about 10000
   ```

   **Pass criteria:** exactly one queue of `Ethernet0` gained at least 9900 packets (the packets are forwarded, not dropped), `orchagent` is `RUNNING`, and there are no new `orchagent`/`syncd` errors. The queue number is recorded as the platform behaviour for an unmapped DSCP (expected 0); it is only pinned as the expectation after it has been confirmed on the platform.

5. **Write the entry back (DUT, PTF)**

   ```text
   sonic-db-cli CONFIG_DB HSET "DSCP_TO_TC_MAP|AZURE" 18 1                        # the value noted in step 1
   sonic-clear queuecounters                                                      # DUT, after 10 s settling time
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 18 --pps 1000 --payload 958 --duration 10      # PTF
   show queue counters Ethernet0                                                  # DUT, after the PTF finished: row UC1
   ```

   If UC1 is below 9900, repeat `show queue counters Ethernet0` every 2 s, at most 30 s, until it reaches 9900.

   **Pass criteria:** queue 1 gained at least 9900 packets again.

**Expected result:**

| Step | Where DSCP 18 is counted on `Ethernet0` |
|---|---|
| 2 (original map) | queue 1, about 10000 packets |
| 4 (entry deleted) | one queue with at least 9900 packets, queue number recorded (expected 0); `orchagent` `RUNNING` |
| 5 (entry written back) | queue 1, about 10000 packets |

**Cleanup:**

```text
sonic-db-cli CONFIG_DB HSET "DSCP_TO_TC_MAP|AZURE" 18 1                        # the value noted in step 1
sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|AZURE" 18                          # same as noted in step 1
sonic-cfggen -d --var-json DSCP_TO_TC_MAP                                      # compare with /tmp/bak_dscp_tc.json; run sudo config qos reload if different
```

### Test case # 5 - Delete a DSCP_TO_TC_MAP that is still bound to a port

**Topology:** T0 and T1  
**Purpose:** Verify that deleting a `DSCP_TO_TC_MAP` while `PORT_QOS_MAP|<port>` still refers to it does not crash `orchagent`, does not stop forwarding, and that binding the original map again restores the classification of that port. Case 13 does the same for a scheduler that a queue still references; no existing test does it for a map.

#### Prerequisites

- "Setup of DUT switch" and "Setup of PTF host" are done; the DUT is on its default QoS configuration; no other test traffic is running.
- The map is bound to ingress port 2, so flow F2 (sent from ingress port 2) shows what the port does with a deleted map. Flow F2 uses DSCP 18 (default TC 1, queue 1).
- The exact reaction of `orchagent` (error log and keep the old map, or remove the SAI map object) is not specified by SONiC. Record it first and pin it as the expectation only after it has been confirmed on the platform.

#### Interfaces and datapath of this case

| Item | T0 | T1 |
|---|---|---|
| PTF interface / ingress port of flow F2 | `eth4` -> DUT `Ethernet16` (untagged VLAN 1000 member) | `eth17` -> DUT `Ethernet68` (routed 10.0.0.34/31) |
| IP source of F2 | `192.168.0.101` | `10.0.0.35` |
| IP destination / Ethernet destination | `198.51.100.10` / `00:11:22:33:44:55` | same |
| Test route (setup step 3) | `198.51.100.10/32` via `10.0.0.57` | `198.51.100.10/32` via `10.0.0.1` |
| DUT egress port / peer | `Ethernet0` (`PortChannel101`) / ARISTA01T1 | `Ethernet0` / ARISTA01T2 |

```text
T0: PTF eth4 -> DUT Ethernet16 -> Vlan1000 -> route 198.51.100.10/32 via 10.0.0.57 -> PortChannel101 -> DUT Ethernet0 -> ARISTA01T1
T1: PTF eth17 -> DUT Ethernet68 -> route 198.51.100.10/32 via 10.0.0.1 -> DUT Ethernet0 -> ARISTA01T2
```

#### Configuration in force (what is on the DUT when the case starts, and what this case changes)

```text
BEFORE (default)                                          step 2                                 step 3                       step 5
PORT_QOS_MAP|Ethernet16 dscp_to_tc_map = AZURE            = qos_test_gone                        = qos_test_gone              = AZURE (original)
                                                          DSCP_TO_TC_MAP|qos_test_gone           DSCP_TO_TC_MAP|qos_test_gone  (deleted again if still present)
                                                          = DSCP 18 -> TC 1              deleted while still bound
```

| Flow | Enters | DSCP | TC | Egress | Queue | Offered | Counter row on `Ethernet0` |
|---|---|---|---|---|---|---|---|
| F2 | `Ethernet16` | 18 (TOS `0x48`) | 1 (same as the original map) | `Ethernet0` | 1 | 10000 packets (1000 pps for 10 s) | `UC1` |

The new map holds the entry of the flow (DSCP 18 -> TC 1, the same as `AZURE`), so F2 is counted on queue 1 before the deletion; the case judges forwarding and the restore, not a different queue.

#### DUT configuration

| Step | Change |
|---|---|
| 2 | create `DSCP_TO_TC_MAP\|qos_test_gone` (DSCP 18 -> TC 1) and bind it to `Ethernet16` |
| 3 | `sonic-db-cli CONFIG_DB DEL "DSCP_TO_TC_MAP\|qos_test_gone"` while the port still refers to it |
| 5 | bind the original map to `Ethernet16` again and delete `qos_test_gone` |

#### PTF traffic (10 seconds per round)

| Flow | PTF iface | Source IP | Destination IP | DSCP (TOS) | Frame size | Rate | Duration | Expected |
|---|---|---|---|---|---|---|---|---|
| F2 | `eth4` | `192.168.0.101` | `198.51.100.10` | 18 (`0x48`) | 1000 bytes | 1000 pps | 10 s | about 10000 packets counted on queue 1 |

```text
python3 /tmp/send_flow.py --iface eth4 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.101 --dst-ip 198.51.100.10 --dscp 18 --pps 1000 --payload 958 --duration 10     
```

#### Test procedure

1. **Verify the original mapping (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet16" dscp_to_tc_map           # expected AZURE (note it)
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|AZURE" 18                          # expected 1
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet0" tc_to_queue_map           # expected AZURE
   sonic-db-cli CONFIG_DB HGET "TC_TO_QUEUE_MAP|AZURE" 1                          # expected 1
   ```

   If a value differs, stop and record the real values.

2. **Create the map and bind it to ingress port 2 (DUT, PTF)**

   ```text
   sonic-db-cli CONFIG_DB HSET "DSCP_TO_TC_MAP|qos_test_gone" 18 1
   sonic-db-cli CONFIG_DB HSET "PORT_QOS_MAP|Ethernet16" dscp_to_tc_map qos_test_gone
   sonic-clear queuecounters                                                      # DUT, after 5 s settling time of orchagent (not a pass condition)
   python3 /tmp/send_flow.py --iface eth4 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.101 --dst-ip 198.51.100.10 --dscp 18 --pps 1000 --payload 958 --duration 10      # PTF
   show queue counters Ethernet0                                                  # DUT, after the PTF finished: row UC1
   ```

   If UC1 is below 9900, repeat `show queue counters Ethernet0` every 2 s, at most 30 s, until it reaches 9900.

   **Pass criteria:** F2 is counted on queue 1 (row `UC1`), at least 9900 packets.

3. **Delete the map while the port still refers to it (DUT)**

   ```text
   sonic-db-cli CONFIG_DB DEL "DSCP_TO_TC_MAP|qos_test_gone"
   grep qos_test_gone /var/log/syslog                                             # repeat every 2 s, at most 30 s, until a line appears: orchagent processed (and logged) the delete
   docker exec swss supervisorctl status orchagent                                # expected RUNNING
   grep -i orchagent /var/log/syslog | grep qos_test_gone | tail -10              # record: error log, ignored, or SAI error
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet16" dscp_to_tc_map           # record: still qos_test_gone
   ```

4. **Data path with the deleted map (DUT, PTF)**

   ```text
   sonic-clear queuecounters                                                      # DUT
   python3 /tmp/send_flow.py --iface eth4 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.101 --dst-ip 198.51.100.10 --dscp 18 --pps 1000 --payload 958 --duration 10      # PTF
   show queue counters Ethernet0                                                  # DUT, 3 s after the PTF finished: record the row (UC0 to UC7) that gained the 10000 packets
   ```

   **Pass criteria:** `orchagent` is `RUNNING`, one queue gained at least 9900 packets (F2 is still forwarded; it stays on queue 1 when `orchagent` keeps the old map), and there are no new `orchagent`/`syncd` errors except the lines that contain `qos_test_gone`. The queue number is recorded.

5. **Bind the original map again (DUT, PTF)**

   ```text
   sonic-db-cli CONFIG_DB HSET "PORT_QOS_MAP|Ethernet16" dscp_to_tc_map AZURE
   sonic-db-cli CONFIG_DB DEL "DSCP_TO_TC_MAP|qos_test_gone"
   sonic-clear queuecounters                                                      # DUT, after 5 s settling time
   python3 /tmp/send_flow.py --iface eth4 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.101 --dst-ip 198.51.100.10 --dscp 18 --pps 1000 --payload 958 --duration 10      # PTF
   show queue counters Ethernet0                                                  # DUT, after the PTF finished: row UC1
   docker exec swss supervisorctl status orchagent                                # expected RUNNING
   ```

   If UC1 is below 9900, repeat `show queue counters Ethernet0` every 2 s, at most 30 s, until it reaches 9900.

   **Pass criteria:** F2 is counted on queue 1 again (at least 9900 packets) and `orchagent` is `RUNNING`.

**Expected result:**

| Step | Expected |
|---|---|
| 2 | F2 on queue 1 (DSCP 18 -> TC 1 in the new map), at least 9900 packets |
| 3 | `orchagent` stays `RUNNING`; the log lines that name `qos_test_gone` are recorded; the binding value is recorded |
| 4 | one queue with at least 9900 packets (F2 not dropped), queue recorded; no errors other than lines with `qos_test_gone` |
| 5 | F2 on queue 1 with the original map, at least 9900 packets; `orchagent` `RUNNING` |

**LogAnalyzer exceptions for this case:** the only allowed `orchagent` error lines are those that contain `qos_test_gone`. Any other `orchagent`/`syncd` error, crash or exception fails the case.

**Cleanup:**

```text
sonic-db-cli CONFIG_DB HSET "PORT_QOS_MAP|Ethernet16" dscp_to_tc_map AZURE     # the value noted in step 1
sonic-db-cli CONFIG_DB DEL "DSCP_TO_TC_MAP|qos_test_gone"
sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet16" dscp_to_tc_map           # same as noted in step 1
```

Compare `sonic-cfggen -d --var-json DSCP_TO_TC_MAP` with `/tmp/bak_dscp_tc.json`; run `sudo config qos reload` if they differ.

### Test case # 6 - Strict and DWRR scheduler programming on two queues

**Topology:** T0 and T1  
**Purpose:** Verify that a `STRICT` scheduler bound to queue 2 and a `DWRR` scheduler bound to queue 0 are programmed into the ASIC (ASIC_DB `SAI_SCHEDULER_ATTR_SCHEDULING_TYPE` and `SAI_SCHEDULER_ATTR_SCHEDULING_WEIGHT`), and that traffic of both queues is still forwarded completely with no drop. The PTF cannot oversubscribe a 10G port, so who is served first under congestion is **not** measured here (see the limit below).

**Limit of a PTF-only case.** Strict-priority and DWRR arbitration only show when the egress port is congested, which needs more than the port rate. A scapy sender on the PTF reaches tens of Mbps, and the plan does not slow the egress port (changing the port speed would break the link to the ARISTA peer). The queue-level check is therefore: the scheduler types and weights are programmed, and the two queues forward their full packet count. Congestion arbitration needs a rate-capable generator and is outside this plan.

#### Prerequisites

- "Setup of DUT switch" and "Setup of PTF host" are done; queues 0 and 2 have their own `QUEUE|Ethernet0|0` and `QUEUE|Ethernet0|2` keys.
- The PTF sends 1000 packets per second per flow; every check reads packet counters.

#### Interfaces and datapath of this case

| Item | T0 | T1 |
|---|---|---|
| PTF interface / ingress port of flow HIGH | `eth2` -> DUT `Ethernet8` (untagged VLAN 1000 member) | `eth16` -> DUT `Ethernet64` (routed 10.0.0.32/31) |
| IP source of flow HIGH | `192.168.0.100` | `10.0.0.33` |
| PTF interface / ingress port of flow LOW | `eth4` -> DUT `Ethernet16` (untagged VLAN 1000 member) | `eth17` -> DUT `Ethernet68` (routed 10.0.0.34/31) |
| IP source of flow LOW | `192.168.0.101` | `10.0.0.35` |
| Ethernet destination | `00:11:22:33:44:55` (DUT MAC) | same |
| IP destination | `198.51.100.10` | `198.51.100.10` |
| Test route (setup step 3) | `198.51.100.10/32` via `10.0.0.57` | `198.51.100.10/32` via `10.0.0.1` |
| DUT egress port | `Ethernet0` (member of `PortChannel101`) | `Ethernet0` (routed 10.0.0.0/31) |
| Peer that receives the packets | ARISTA01T1 `10.0.0.57` | ARISTA01T2 `10.0.0.1` |

```text
T0: PTF eth2 -> DUT Ethernet8 -> Vlan1000 -> route 198.51.100.10/32 via 10.0.0.57 -> PortChannel101 -> DUT Ethernet0 -> ARISTA01T1
T1: PTF eth16 -> DUT Ethernet64 -> route 198.51.100.10/32 via 10.0.0.1 -> DUT Ethernet0 -> ARISTA01T2
(flow LOW: T0 PTF eth4 -> DUT Ethernet16 ; T1 PTF eth17 -> DUT Ethernet68 ; then the same path to Ethernet0)
```

#### Configuration in force (what is on the DUT when the case starts, and what this case changes)

**Port bindings (not changed in this case):**

```text
PORT_QOS_MAP|Ethernet8    dscp_to_tc_map = AZURE      (T1: Ethernet64; flow HIGH is classified here)
PORT_QOS_MAP|Ethernet16   dscp_to_tc_map = AZURE      (T1: Ethernet68; flow LOW is classified here)
PORT_QOS_MAP|Ethernet0    dscp_to_tc_map = AZURE, tc_to_queue_map = AZURE, pfc_enable = 3,4
```

`DSCP_TO_TC_MAP|AZURE` and `TC_TO_QUEUE_MAP|AZURE` keep their defaults (all 64 DSCP entries and all 8 TC entries as listed in "Complete default QoS configuration on the packet path"); the entries used here are in the chain table below.

**Scheduler configuration of `Ethernet0`:**

```text
BEFORE (default)                              AFTER (this case)
QUEUE|Ethernet0|2  scheduler = scheduler.0    QUEUE|Ethernet0|2  scheduler = qos_test_strict   (type STRICT)
QUEUE|Ethernet0|0  scheduler = scheduler.0    QUEUE|Ethernet0|0  scheduler = qos_test_dwrr     (type DWRR, weight 10)
SCHEDULER|scheduler.0  DWRR weight 14
```

**Chain of each flow (T0 names shown; the T1 names are in the table at the top of the case):**

| Flow | Enters | DSCP | TC | Egress | Queue | Scheduler | Counter row on `Ethernet0` |
|---|---|---|---|---|---|---|---|
| HIGH | `Ethernet8` | 5 (TOS `0x14`) | 2 | `Ethernet0` | 2 | `qos_test_strict` | `UC2` |
| LOW | `Ethernet16` | 8 (TOS `0x20`) | 0 | `Ethernet0` | 0 | `qos_test_dwrr` | `UC0` |

#### DUT configuration

Queue 2 (DSCP 5) gets a `STRICT` scheduler; queue 0 (DSCP 8) gets a `DWRR` scheduler.

```text
sonic-db-cli CONFIG_DB HGETALL "QUEUE|Ethernet0|2"                # record the original scheduler (default scheduler.0)
sonic-db-cli CONFIG_DB HGETALL "QUEUE|Ethernet0|0"

sonic-db-cli CONFIG_DB HSET "SCHEDULER|qos_test_strict" type STRICT
sonic-db-cli CONFIG_DB HSET "SCHEDULER|qos_test_dwrr" type DWRR weight 10
sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|2" scheduler qos_test_strict
sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|0" scheduler qos_test_dwrr
```

Resulting CONFIG_DB entries:

```text
SCHEDULER|qos_test_strict
  "type": "STRICT"
SCHEDULER|qos_test_dwrr
  "type": "DWRR"
  "weight": "10"
QUEUE|Ethernet0|2
  "scheduler": "qos_test_strict"
QUEUE|Ethernet0|0
  "scheduler": "qos_test_dwrr"
```

The same configuration as a `config_db.json` snippet:

```json
"SCHEDULER": {
    "qos_test_strict": {
        "type": "STRICT"
    },
    "qos_test_dwrr": {
        "type": "DWRR",
        "weight": "10"
    }
},
"QUEUE": {
    "Ethernet0|2": {
        "scheduler": "qos_test_strict"
    },
    "Ethernet0|0": {
        "scheduler": "qos_test_dwrr"
    }
}
```

Neither scheduler sets `meter_type` or `pir`, so no shaping is configured; this case checks only the scheduling type and weight.

#### PTF traffic

Both flows are sent with `/tmp/send_flow.py` created in "Setup of PTF host".

| Flow | PTF iface | Source IP | Destination IP | DSCP (TOS) | Rate | Duration | Queue |
|---|---|---|---|---|---|---|---|
| HIGH | `eth2` | `192.168.0.100` | `198.51.100.10` | 5 (`0x14`) | 1000 pps | 20 s | 2 (strict) |
| LOW | `eth4` | `192.168.0.101` | `198.51.100.10` | 8 (`0x20`) | 1000 pps | 20 s | 0 (DWRR) |

#### Test procedure

1. **Apply the DUT configuration** above and read it back (DUT):

   ```text
   sonic-db-cli CONFIG_DB HGETALL "QUEUE|Ethernet0|2"          # scheduler = qos_test_strict
   sonic-db-cli CONFIG_DB HGETALL "QUEUE|Ethernet0|0"          # scheduler = qos_test_dwrr
   ```

2. **Verify the SAI programming (DUT)**

   ```text
   redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_SCHEDULER:*'
   redis-cli -n 1 HGET <key> SAI_SCHEDULER_ATTR_SCHEDULING_TYPE                   # run on each key of the list above
   redis-cli -n 1 HGET <key> SAI_SCHEDULER_ATTR_SCHEDULING_WEIGHT                 # run on each key of the list above
   ```

   Repeat every 2 s, at most 30 s, until one key prints `SAI_SCHEDULING_TYPE_STRICT` for the type and one key prints `10` for the weight.

   **Pass criteria:** both are reached within 30 s: a scheduler object of type `SAI_SCHEDULING_TYPE_STRICT` and one with weight `10` exist in ASIC_DB.

3. **Clear the counters (DUT) and send both flows (PTF)**

   ```text
   sonic-clear queuecounters                                                      # DUT
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 5 --pps 1000 --duration 20 &      # PTF: HIGH
   python3 /tmp/send_flow.py --iface eth4 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.101 --dst-ip 198.51.100.10 --dscp 8 --pps 1000 --duration 20        # PTF: LOW, foreground, waits 20 s
   ```

   On T1 use `eth16` / `10.0.0.33` and `eth17` / `10.0.0.35`.

4. **Read the queue results (DUT, after the PTF finished)**

   ```text
   show queue counters Ethernet0                                                  # rows UC2 (HIGH) and UC0 (LOW)
   ```

   If the packet columns of UC2 or UC0 are still below 19000, repeat the command every 2 s, at most 20 s, until both reach 19000.

   **Pass criteria:** the Total Packets column of UC2 is at least 19000 and at most 20500, the same for UC0, and the Dropped column of both is `0`. Packets of the two flows are counted in their own queue, so the scheduler change did not move or stall either queue.

**Expected result:**

| Queue | Scheduler | SAI | Sent | Counted on the queue | Drops |
|---|---|---|---|---|---|
| 2 | `qos_test_strict` (STRICT) | `SAI_SCHEDULING_TYPE_STRICT` | 20000 | 19000 to 20500 | 0 |
| 0 | `qos_test_dwrr` (DWRR, weight 10) | weight `10` | 20000 | 19000 to 20500 | 0 |

No new `orchagent`/`syncd` errors.

**Cleanup:**

```text
sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|2" scheduler scheduler.0     # the value recorded in the configuration step
sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|0" scheduler scheduler.0
sonic-db-cli CONFIG_DB DEL "SCHEDULER|qos_test_strict" "SCHEDULER|qos_test_dwrr"
```

Compare `sonic-cfggen -d --var-json QUEUE` with `/tmp/bak_queue.json`; run `sudo config qos reload` if they differ.

### Test case # 7 - Add and remove a queue scheduler binding under traffic

**Topology:** T0 and T1  
**Purpose:** Verify that binding a scheduler to a running queue, changing its weight, and removing the binding are each applied to the queue in the ASIC (`SAI_QUEUE_ATTR_SCHEDULER_PROFILE_ID` in ASIC_DB), while the traffic of both queues keeps flowing with no loss and no stop.

**Limit of a PTF-only case.** The effect of a binding on the bandwidth share only shows under congestion, which the PTF cannot create. The binding is therefore verified where it is programmed (the queue object in ASIC_DB points to the scheduler object, which carries the configured weight) and by the continuity of the traffic.

#### Prerequisites

- "Setup of DUT switch" and "Setup of PTF host" are done; queues 0 and 2 have their own `QUEUE|Ethernet0|0` and `QUEUE|Ethernet0|2` keys.
- The PTF sends 1000 packets per second per flow; every check reads packet counters or ASIC_DB.

#### Interfaces and datapath of this case

| Item | T0 | T1 |
|---|---|---|
| PTF interface / ingress port of both flows | `eth2` -> DUT `Ethernet8` (untagged VLAN 1000 member) | `eth16` -> DUT `Ethernet64` (routed 10.0.0.32/31) |
| IP source of the flows | `192.168.0.100` | `10.0.0.33` |
| Ethernet destination | `00:11:22:33:44:55` (DUT MAC) | same |
| IP destination | `198.51.100.10` | `198.51.100.10` |
| Test route (setup step 3) | `198.51.100.10/32` via `10.0.0.57` | `198.51.100.10/32` via `10.0.0.1` |
| DUT egress port | `Ethernet0` (member of `PortChannel101`) | `Ethernet0` (routed 10.0.0.0/31) |
| Peer that receives the packets | ARISTA01T1 `10.0.0.57` | ARISTA01T2 `10.0.0.1` |

```text
T0: PTF eth2 -> DUT Ethernet8 -> Vlan1000 -> route 198.51.100.10/32 via 10.0.0.57 -> PortChannel101 -> DUT Ethernet0 -> ARISTA01T1
T1: PTF eth16 -> DUT Ethernet64 -> route 198.51.100.10/32 via 10.0.0.1 -> DUT Ethernet0 -> ARISTA01T2
```

#### Configuration in force (what is on the DUT when the case starts, and what this case changes)

**Port bindings (not changed in this case):**

```text
PORT_QOS_MAP|Ethernet8    dscp_to_tc_map = AZURE      (T1: Ethernet64; both flows are classified here)
PORT_QOS_MAP|Ethernet0    dscp_to_tc_map = AZURE, tc_to_queue_map = AZURE, pfc_enable = 3,4
```

**Scheduler configuration of `Ethernet0` over the steps of the procedure:**

```text
BEFORE (default)                              step 3 (add)                                     step 4 (modify)                step 5 (remove queue 0)
QUEUE|Ethernet0|0  scheduler = scheduler.0    QUEUE|Ethernet0|0  scheduler = qos_test_a        qos_test_a weight 33 -> 55     QUEUE|Ethernet0|0  no scheduler field
QUEUE|Ethernet0|2  scheduler = scheduler.0    QUEUE|Ethernet0|2  scheduler = qos_test_b        (unchanged)                    QUEUE|Ethernet0|2  scheduler = qos_test_b
SCHEDULER|scheduler.0  DWRR weight 14         SCHEDULER|qos_test_a  DWRR weight 33             SCHEDULER|qos_test_a  weight 55 SCHEDULER|qos_test_a deleted
                                              SCHEDULER|qos_test_b  DWRR weight 44
```

The weights 33, 44 and 55 are used by no default scheduler, so each one identifies its own SAI scheduler object.

The same configuration as `config_db.json` snippets, one per step:

```json
// step 3 (add): both queues get their own scheduler
"SCHEDULER": {
    "qos_test_a": { "type": "DWRR", "weight": "33" },
    "qos_test_b": { "type": "DWRR", "weight": "44" }
},
"QUEUE": {
    "Ethernet0|0": { "scheduler": "qos_test_a" },
    "Ethernet0|2": { "scheduler": "qos_test_b" }
}

// step 4 (modify): only the weight of qos_test_a changes
"SCHEDULER": {
    "qos_test_a": { "type": "DWRR", "weight": "55" },
    "qos_test_b": { "type": "DWRR", "weight": "44" }
}

// step 5 (remove): the scheduler field of queue 0 is deleted, then qos_test_a is deleted
"SCHEDULER": {
    "qos_test_b": { "type": "DWRR", "weight": "44" }
},
"QUEUE": {
    "Ethernet0|0": { },
    "Ethernet0|2": { "scheduler": "qos_test_b" }
}
```

The `//` lines are reading aids; real JSON has no comments. `"Ethernet0|0": { }` means the entry has no `scheduler` field after `HDEL`.

**Chain of each flow (both enter `Ethernet8`; T1 replaces it by `Ethernet64`):**

| Flow | DSCP | TC | Queue | Counter row on `Ethernet0` |
|---|---|---|---|---|
| F0 | 8 (TOS `0x20`) | 0 | 0 | `UC0` |
| F2 | 5 (TOS `0x14`) | 2 | 2 | `UC2` |

#### PTF traffic

Both flows are sent with `/tmp/send_flow.py` from `eth2` and run through all steps.

| Flow | PTF iface | Source IP | Destination IP | DSCP (TOS) | Rate | Duration | Queue |
|---|---|---|---|---|---|---|---|
| F0 | `eth2` | `192.168.0.100` | `198.51.100.10` | 8 (`0x20`) | 1000 pps | 300 s (background) | 0 |
| F2 | `eth2` | `192.168.0.100` | `198.51.100.10` | 5 (`0x14`) | 1000 pps | 300 s (background) | 2 |

#### Test procedure

1. **Note the original state and the queue objects (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HGET "QUEUE|Ethernet0|0" scheduler                      # note it; normally scheduler.0
   sonic-db-cli CONFIG_DB HGET "QUEUE|Ethernet0|2" scheduler                      # note it; normally scheduler.0
   redis-cli -n 2 HGET COUNTERS_QUEUE_NAME_MAP "Ethernet0:0"                      # note it: <queue 0 oid>, oid:0x15...
   redis-cli -n 2 HGET COUNTERS_QUEUE_NAME_MAP "Ethernet0:2"                      # note it: <queue 2 oid>
   redis-cli -n 1 HGET ASIC_STATE:SAI_OBJECT_TYPE_QUEUE:<queue 0 oid> SAI_QUEUE_ATTR_SCHEDULER_PROFILE_ID      # note it: default scheduler object of queue 0
   redis-cli -n 1 HGET ASIC_STATE:SAI_OBJECT_TYPE_QUEUE:<queue 2 oid> SAI_QUEUE_ATTR_SCHEDULER_PROFILE_ID      # note it: default scheduler object of queue 2
   ```

   **Scheduler object of a weight (used in steps 3 to 5):** run `redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_SCHEDULER:*'` and, on each key, `redis-cli -n 1 HGET <key> SAI_SCHEDULER_ATTR_SCHEDULING_WEIGHT`; the key whose value is the wanted weight ends in the object id of that scheduler. A queue is bound to it when `SAI_QUEUE_ATTR_SCHEDULER_PROFILE_ID` of the queue object (command above) prints that object id. Every "repeat every 2 s, at most 30 s" wait below repeats these commands until the stated result is seen.

2. **Start the two flows (PTF) and record the baseline (DUT)**

   ```text
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 8 --pps 1000 --duration 300 &      # PTF: F0
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 5 --pps 1000 --duration 300 &      # PTF: F2
   sonic-clear queuecounters                                                      # DUT
   show queue counters Ethernet0                                                  # DUT: after 10 s, rows UC0 and UC2
   ```

   **Packet check of this case:** after `sonic-clear queuecounters` and 10 s, `show queue counters Ethernet0` shows at least 9000 packets (about 10000) in rows UC0 and UC2 and `0` in the Dropped column of both; every later step repeats exactly these two commands. If a row is about 0, check the route of setup step 3 and `pgrep -fa send_flow.py` on the PTF.

   **Pass criteria:** the packet check is passed.

3. **Add the bindings under traffic (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HSET "SCHEDULER|qos_test_a" type DWRR weight 33
   sonic-db-cli CONFIG_DB HSET "SCHEDULER|qos_test_b" type DWRR weight 44
   sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|0" scheduler qos_test_a
   sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|2" scheduler qos_test_b
   ```

   Repeat every 2 s, at most 30 s, until the queue 0 object (step 1) points to the scheduler object of weight 33 and the queue 2 object points to the scheduler object of weight 44. Then run the packet check of step 2.

   **Pass criteria:** queue 0 uses the scheduler of weight 33, queue 2 the scheduler of weight 44, both object ids differ from the default ones of step 1, and the packet check is passed.

4. **Modify the weight of the bound scheduler under traffic (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HSET "SCHEDULER|qos_test_a" weight 55
   ```

   Repeat every 2 s, at most 30 s, until the queue 0 object points to a scheduler object of weight 55. Then run the packet check of step 2.

   **Pass criteria:** queue 0 uses a scheduler object of weight 55 and no object of weight 33 is left; queue 2 is still bound to the object of weight 44; the packet check is passed.

5. **Remove the binding of queue 0 under traffic (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HDEL "QUEUE|Ethernet0|0" scheduler
   sonic-db-cli CONFIG_DB DEL "SCHEDULER|qos_test_a"
   ```

   Repeat every 2 s, at most 30 s, until no scheduler object of weight 55 is left in ASIC_DB and the queue 0 object no longer points to it (the image prints `oid:0x0` or its own default object). Read the queue 2 object again; it still points to the object of weight 44. Then run the packet check of step 2.

   **Pass criteria:** queue 0 no longer points to the weight 55 scheduler, which is removed from ASIC_DB; the queue 2 binding is intact; the packet check is passed (queue 0 is still forwarded without any scheduler binding).

6. **Stop the flows (PTF) and restore (DUT)**

   ```text
   pkill -f send_flow.py                                                          # PTF
   ```

   Run the cleanup below.

**Expected result:**

| Step | Queue 0 scheduler in ASIC_DB | Queue 2 scheduler in ASIC_DB | Packets gained in 10 s (each queue) | Drops |
|---|---|---|---|---|
| 2 (default) | default object | default object | 9000 or more | 0 |
| 3 (add) | weight 33 | weight 44 | 9000 or more | 0 |
| 4 (modify) | weight 55 | weight 44 | 9000 or more | 0 |
| 5 (remove queue 0) | not weight 55 (`oid:0x0` or default) | weight 44 | 9000 or more | 0 |

Traffic of both queues never stops, and there are no new `orchagent`/`syncd` errors.

**Cleanup:**

```text
sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|0" scheduler scheduler.0          # the value noted in step 1 (use HDEL "QUEUE|Ethernet0|0" scheduler if it was empty)
sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|2" scheduler scheduler.0          # the value noted in step 1 (use HDEL "QUEUE|Ethernet0|2" scheduler if it was empty)
sonic-db-cli CONFIG_DB DEL "SCHEDULER|qos_test_a" "SCHEDULER|qos_test_b"
sonic-db-cli CONFIG_DB HGETALL "QUEUE|Ethernet0|0"                             # same as recorded in step 1
sonic-db-cli CONFIG_DB HGETALL "QUEUE|Ethernet0|2"
```

Compare `sonic-cfggen -d --var-json QUEUE` with `/tmp/bak_queue.json`; run `sudo config qos reload` if they differ.

### Test case # 8 - Egress shaper (pir) on a queue

**Topology:** T0 and T1 (platforms with queue shaping)  
**Purpose:** Verify that a `pir` shaper on a queue limits that queue to the configured rate, that another queue is not affected, that a second shaper with a different `pir` gives a different limit, and that the SAI object carries the configured rate. The unit of `pir` is fixed by setting `meter_type bytes` explicitly, so `pir` is bytes per second.

**PTF-only rates.** The rates are chosen so that the PTF can offer clearly more than the shaper allows: the shapers are 10 Mbps (`pir 1250000`) and 20 Mbps (`pir 2500000`), the PTF offers 40 Mbps per shaped flow (5000 packets per second of 1000-byte frames). No line-rate generator is needed. The shaper is a rate limit of the queue, independent of the port speed.

#### Prerequisites

- "Setup of DUT switch" and "Setup of PTF host" are done; queues 0, 1 and 2 have their own `QUEUE|Ethernet0|<queue>` keys.
- Platform supports queue shaping (see Note).
- `/tmp/send_flow.py` of "Setup of PTF host" with its `--payload` argument; a frame is `42 + payload` bytes, so `--payload 958` gives 1000-byte frames.

#### Interfaces and datapath of this case

| Item | T0 | T1 |
|---|---|---|
| PTF interface / ingress port of all flows | `eth2` -> DUT `Ethernet8` (untagged VLAN 1000 member) | `eth16` -> DUT `Ethernet64` (routed 10.0.0.32/31) |
| IP source of the flows | `192.168.0.100` | `10.0.0.33` |
| Ethernet destination | `00:11:22:33:44:55` (DUT MAC) | same |
| IP destination | `198.51.100.10` | `198.51.100.10` |
| Test route (setup step 3) | `198.51.100.10/32` via `10.0.0.57` | `198.51.100.10/32` via `10.0.0.1` |
| DUT egress port | `Ethernet0` (member of `PortChannel101`) | `Ethernet0` (routed 10.0.0.0/31) |
| Peer that receives the packets | ARISTA01T1 `10.0.0.57` | ARISTA01T2 `10.0.0.1` |

```text
T0: PTF eth2 -> DUT Ethernet8 -> Vlan1000 -> route 198.51.100.10/32 via 10.0.0.57 -> PortChannel101 -> DUT Ethernet0 -> ARISTA01T1
T1: PTF eth16 -> DUT Ethernet64 -> route 198.51.100.10/32 via 10.0.0.1 -> DUT Ethernet0 -> ARISTA01T2
```

#### Configuration in force (what is on the DUT when the case starts, and what this case changes)

**Port bindings (not changed in this case; the mapping is read in step 1, not assumed):**

```text
PORT_QOS_MAP|Ethernet8    dscp_to_tc_map = AZURE      (flows are classified here)
PORT_QOS_MAP|Ethernet0    dscp_to_tc_map = AZURE, tc_to_queue_map = AZURE, pfc_enable = 3,4
```

**Scheduler configuration of `Ethernet0`:**

```text
BEFORE (default)                              step 3                                         step 5
QUEUE|Ethernet0|1  scheduler = <original>     QUEUE|Ethernet0|1  scheduler = qos_test_shape  (unchanged)
QUEUE|Ethernet0|2  scheduler = <original>     (unchanged)                                    QUEUE|Ethernet0|2  scheduler = qos_test_shape2
QUEUE|Ethernet0|0  scheduler = <original>     (never changed, unshaped control)
(normally scheduler.0, saved in step 1)       SCHEDULER|qos_test_shape  DWRR weight 10, meter_type bytes, pir 1250000 (10 Mbps)
                                                                                              SCHEDULER|qos_test_shape2 DWRR weight 10, meter_type bytes, pir 2500000 (20 Mbps)
```

**Chain of each flow (read and confirmed in step 1):**

| Flow | DSCP | TC | Queue | Scheduler | Offered | Counter row on `Ethernet0` |
|---|---|---|---|---|---|---|
| FS | 18 (TOS `0x48`) | 1 | 1 | `qos_test_shape` (shaped from step 3) | 40 Mbps | `UC1` |
| FS2 | 5 (TOS `0x14`) | 2 | 2 | `qos_test_shape2` (shaped from step 5) | 40 Mbps | `UC2` |
| FU (control) | 8 (TOS `0x20`) | 0 | 0 | original (never shaped) | 8 Mbps | `UC0` |

#### DUT configuration

`meter_type bytes` makes `pir` bytes per second. The commands are identical on T0 and T1 (the shaped queues are on `Ethernet0` on both):

```text
# step 3
sonic-db-cli CONFIG_DB HSET "SCHEDULER|qos_test_shape" type DWRR weight 10 meter_type bytes pir 1250000
sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|1" scheduler qos_test_shape

# step 5
sonic-db-cli CONFIG_DB HSET "SCHEDULER|qos_test_shape2" type DWRR weight 10 meter_type bytes pir 2500000
sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|2" scheduler qos_test_shape2
```

| Shaper | `pir` (bytes/sec) | Rate | Accepted range (3 consecutive 30 s windows) |
|---|---|---|---|
| `qos_test_shape` on queue 1 | `1250000` | 10 Mbps | 9 to 11 Mbps |
| `qos_test_shape2` on queue 2 | `2500000` | 20 Mbps | 18 to 22 Mbps |

#### PTF traffic (kept running through steps 2 to 6)

| Flow | PTF iface | Source IP | Destination IP | DSCP (TOS) | Frame size | Rate | Offered | Queue |
|---|---|---|---|---|---|---|---|---|
| FS | `eth2` | `192.168.0.100` | `198.51.100.10` | 18 (`0x48`) | 1000 bytes | 5000 pps | 40 Mbps | 1 |
| FS2 | `eth2` | `192.168.0.100` | `198.51.100.10` | 5 (`0x14`) | 1000 bytes | 5000 pps | 40 Mbps | 2 |
| FU (control) | `eth2` | `192.168.0.100` | `198.51.100.10` | 8 (`0x20`) | 1000 bytes | 1000 pps | 8 Mbps | 0 |


#### Test procedure

1. **Note the original state and verify the mapping (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HGETALL "QUEUE|Ethernet0|1"
   sonic-db-cli CONFIG_DB HGET "QUEUE|Ethernet0|1" scheduler                      # note it; normally scheduler.0
   sonic-db-cli CONFIG_DB HGET "QUEUE|Ethernet0|2" scheduler                      # note it; normally scheduler.0
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet8" dscp_to_tc_map            # expected AZURE
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet0" tc_to_queue_map           # expected AZURE
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|AZURE" 18                          # expected 1
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|AZURE" 5                           # expected 2
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|AZURE" 8                           # expected 0
   sonic-db-cli CONFIG_DB HGET "TC_TO_QUEUE_MAP|AZURE" 1                          # expected 1
   sonic-db-cli CONFIG_DB HGET "TC_TO_QUEUE_MAP|AZURE" 2                          # expected 2
   sonic-db-cli CONFIG_DB HGET "TC_TO_QUEUE_MAP|AZURE" 0                          # expected 0
   show ip route 198.51.100.10                                                    # T0: via 10.0.0.57 on PortChannel101 ; T1: via 10.0.0.1 on Ethernet0
   ```

   The expected chain is DSCP 18 -> TC 1 -> queue 1, DSCP 5 -> TC 2 -> queue 2, DSCP 8 -> TC 0 -> queue 0. If a mapping differs, stop and record the real values.

2. **Start the three unshaped flows (PTF) and record the baseline (DUT)**

   ```text
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 18 --pps 5000 --payload 958 --duration 1500 &      # PTF: FS
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 5  --pps 5000 --payload 958 --duration 1500 &      # PTF: FS2
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 8  --pps 1000 --payload 958 --duration 1500 &      # PTF: FU
   pgrep -fa send_flow.py                                                         # PTF: three lines
   sonic-clear queuecounters                                                      # DUT: settle window, not judged
   show queue counters Ethernet0                                                  # DUT: after 10 s
   sonic-clear queuecounters                                                      # DUT: judged window 1 of 3
   show queue counters Ethernet0                                                  # DUT: after 30 s, rows UC1, UC2, UC0: rate = bytes x 8 / 30 / 1000000
   ```

   Repeat the last two DUT commands for judged windows 2 and 3. **Rate check of this case:** three consecutive 30 s windows after one settle window, all inside the accepted ranges of the step; one `show queue counters Ethernet0` output gives the rows UC0, UC1 and UC2 together, and every later step repeats exactly these commands.

   **Pass criteria:** UC1 (FS) 36 to 44 Mbps, UC2 (FS2) 36 to 44 Mbps, UC0 (FU) 7.2 to 8.8 Mbps. If queue 1 stays at 0 on T0, the flow hashed to the other `PortChannel101` member: change the PTF UDP source port (`sport` in `send_flow.py`) until `Ethernet0` counts it. If a rate is below its range, the PTF cannot send the offered rate: start a second `send_flow.py` for the same DSCP and halve `--pps` on both.

3. **Apply the shaper to queue 1, 10 Mbps (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HSET "SCHEDULER|qos_test_shape" type DWRR weight 10 meter_type bytes pir 1250000
   sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|1" scheduler qos_test_shape
   redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_SCHEDULER:*'                   # repeat every 2 s, at most 60 s, running HGET <key> SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE on each key, until one prints 1250000
   ```

   Run the rate check of step 2.

   **Pass criteria:** the SAI maximum rate `1250000` is seen; UC1 stays in 9 to 11 Mbps in all three windows (offered 40, so about 75% is dropped by the shaper); UC0 stays in 7.2 to 8.8 Mbps and UC2 in 36 to 44 Mbps. The Dropped column of UC1 is recorded; it is expected to grow (a platform that does not count shaper drops in `SAI_QUEUE_STAT_DROPPED_PACKETS` is not failed for this).

4. **Verify the SAI scheduler object (DUT)**

   ```text
   redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_SCHEDULER:*'                   # then, on the key whose SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE is 1250000:
   redis-cli -n 1 HMGET <key> SAI_SCHEDULER_ATTR_METER_TYPE SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE      # expected SAI_METER_TYPE_BYTES and 1250000
   ```

   **Pass criteria:** one object prints `SAI_METER_TYPE_BYTES` and `1250000`.

5. **Apply a second shaper to queue 2, 20 Mbps (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HSET "SCHEDULER|qos_test_shape2" type DWRR weight 10 meter_type bytes pir 2500000
   sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|2" scheduler qos_test_shape2
   redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_SCHEDULER:*'                   # repeat every 2 s, at most 60 s, running HGET <key> SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE on each key, until one prints 2500000
   ```

   Run the rate check of step 2. **Pass criteria:** UC2 stays in 18 to 22 Mbps in all three windows, UC1 stays in 9 to 11 Mbps (its own limit), UC0 in 7.2 to 8.8 Mbps. Two queues with two different `pir` values give two different limits.

6. **Stop the flows (PTF) and restore (DUT)**

   ```text
   pkill -f send_flow.py                                                          # PTF
   ```

   Run the cleanup below.

**Expected result:**

| Step | Queue 1 (DSCP 18) | Queue 2 (DSCP 5) | Queue 0 (DSCP 8, control) | SAI maximum rate |
|---|---|---|---|---|
| 2 (no shaper) | 36 to 44 Mbps | 36 to 44 Mbps | 7.2 to 8.8 Mbps | not applicable |
| 3 (`qos_test_shape`, `pir` 1250000) | 9 to 11 Mbps | 36 to 44 Mbps | 7.2 to 8.8 Mbps | `1250000` |
| 5 (`qos_test_shape2`, `pir` 2500000) | 9 to 11 Mbps | 18 to 22 Mbps | 7.2 to 8.8 Mbps | `1250000` and `2500000` |

The SAI meter type is `SAI_METER_TYPE_BYTES`, the rate of a shaped queue is held in three consecutive 30 s windows, the unshaped queue is not affected, and there are no new `orchagent`/`syncd` errors. The first window after each change is not counted.

**Cleanup:**

```text
sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|1" scheduler scheduler.0          # the value noted in step 1 (use HDEL "QUEUE|Ethernet0|1" scheduler if it was empty)
sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|2" scheduler scheduler.0          # the value noted in step 1 (use HDEL "QUEUE|Ethernet0|2" scheduler if it was empty)
sonic-db-cli CONFIG_DB DEL "SCHEDULER|qos_test_shape" "SCHEDULER|qos_test_shape2"
sonic-db-cli CONFIG_DB HGETALL "QUEUE|Ethernet0|1"                             # same as recorded in step 1
sonic-db-cli CONFIG_DB HGETALL "QUEUE|Ethernet0|2"
```

### Test case # 9 - Shaper above the offered rate and shaper removal

**Topology:** T0 and T1 (platforms with queue shaping)  
**Purpose:** Verify that a `pir` above the offered rate does not limit or drop anything, that lowering `pir` below the offered rate limits the queue, and that removing the shaper (queue binding and scheduler object) restores the full offered rate and removes the object from ASIC_DB.

#### Prerequisites

- "Setup of DUT switch" and "Setup of PTF host" are done; queue 1 has its own `QUEUE|Ethernet0|1` key.
- Platform supports queue shaping (see Note).
- The PTF offers 16 Mbps (2000 packets per second of 1000-byte frames), so a `pir` of 100 Mbps is above it and a `pir` of 8 Mbps is below it.

#### Interfaces and datapath of this case

| Item | T0 | T1 |
|---|---|---|
| PTF interface / ingress port of flow F1 | `eth2` -> DUT `Ethernet8` (untagged VLAN 1000 member) | `eth16` -> DUT `Ethernet64` (routed 10.0.0.32/31) |
| IP source of F1 | `192.168.0.100` | `10.0.0.33` |
| Ethernet destination | `00:11:22:33:44:55` (DUT MAC) | same |
| IP destination | `198.51.100.10` | `198.51.100.10` |
| Test route (setup step 3) | `198.51.100.10/32` via `10.0.0.57` | `198.51.100.10/32` via `10.0.0.1` |
| DUT egress port | `Ethernet0` (member of `PortChannel101`) | `Ethernet0` (routed 10.0.0.0/31) |
| Peer that receives the packets | ARISTA01T1 `10.0.0.57` | ARISTA01T2 `10.0.0.1` |

```text
T0: PTF eth2 -> DUT Ethernet8 -> Vlan1000 -> route 198.51.100.10/32 via 10.0.0.57 -> PortChannel101 -> DUT Ethernet0 -> ARISTA01T1
T1: PTF eth16 -> DUT Ethernet64 -> route 198.51.100.10/32 via 10.0.0.1 -> DUT Ethernet0 -> ARISTA01T2
```

#### Configuration in force (what is on the DUT when the case starts, and what this case changes)

**Port bindings (not changed in this case; the mapping is read in step 1, not assumed):**

```text
PORT_QOS_MAP|Ethernet8    dscp_to_tc_map = AZURE      (flow F1 is classified here)
PORT_QOS_MAP|Ethernet0    dscp_to_tc_map = AZURE, tc_to_queue_map = AZURE, pfc_enable = 3,4
```

**Scheduler configuration of `Ethernet0` queue 1 over the steps (one scheduler, `pir` changed, then removed):**

```text
BEFORE (default)                             step 3                           step 4                           step 5
QUEUE|Ethernet0|1  scheduler = <original>    scheduler = qos_test_shape       scheduler = qos_test_shape       scheduler = <original>
(normally scheduler.0, saved in step 1)      pir 12500000 (100 Mbps)          pir 1000000 (8 Mbps)             SCHEDULER|qos_test_shape deleted
                                             SCHEDULER|qos_test_shape  type DWRR, weight 10, meter_type bytes
```

**Chain of the flow (read and confirmed in step 1):**

| Flow | Enters | DSCP | TC | Egress | Queue | Offered | Counter row on `Ethernet0` |
|---|---|---|---|---|---|---|---|
| F1 | `Ethernet8` | 18 (TOS `0x48`) | 1 | `Ethernet0` | 1 | 16 Mbps | `UC1` |

#### DUT configuration

| Step | `pir` (bytes/sec) | Rate | Compared to the offered 16 Mbps | Accepted range (3 consecutive 30 s windows) | Drops of queue 1 |
|---|---|---|---|---|---|
| 2 (no shaper) | none | none | - | 14.4 to 17.6 Mbps | not asserted |
| 3 | `12500000` | 100 Mbps | above | 14.4 to 17.6 Mbps | `0` new drops |
| 4 | `1000000` | 8 Mbps | below | 7.2 to 8.8 Mbps | recorded |
| 5 (shaper removed) | none | none | - | 14.4 to 17.6 Mbps | `0` new drops |

#### PTF traffic (kept running through steps 2 to 6)

| Flow | PTF iface | Source IP | Destination IP | DSCP (TOS) | Frame size | Rate | Offered | Queue |
|---|---|---|---|---|---|---|---|---|
| F1 | `eth2` | `192.168.0.100` | `198.51.100.10` | 18 (`0x48`) | 1000 bytes | 2000 pps | 16 Mbps | 1 |


#### Test procedure

1. **Note the original state and verify the mapping (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HGETALL "QUEUE|Ethernet0|1"
   sonic-db-cli CONFIG_DB HGET "QUEUE|Ethernet0|1" scheduler                      # note it; normally scheduler.0
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet8" dscp_to_tc_map            # expected AZURE
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet0" tc_to_queue_map           # expected AZURE
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|AZURE" 18                          # expected 1
   sonic-db-cli CONFIG_DB HGET "TC_TO_QUEUE_MAP|AZURE" 1                          # expected 1
   show ip route 198.51.100.10                                                    # T0: via 10.0.0.57 on PortChannel101 ; T1: via 10.0.0.1 on Ethernet0
   ```

   DSCP 18 must give TC 1 and queue 1; otherwise stop and record the real values.

2. **Start the flow (PTF) and record the unshaped rate (DUT)**

   ```text
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 18 --pps 2000 --payload 958 --duration 1200 &      # PTF
   sonic-clear queuecounters                                                      # DUT: settle window, not judged
   show queue counters Ethernet0                                                  # DUT: after 10 s
   sonic-clear queuecounters                                                      # DUT: judged window 1 of 3
   show queue counters Ethernet0                                                  # DUT: after 30 s, row UC1: rate = bytes x 8 / 30 / 1000000, column Dropped = drops of the window
   ```

   Repeat the last two DUT commands for judged windows 2 and 3. **Rate check of this case:** three consecutive 30 s windows after one settle window, all inside the accepted range of the step; every later step repeats exactly these commands. **Pass criteria:** 14.4 to 17.6 Mbps (drops are not asserted here).

   If queue 1 stays at 0 on T0, the flow hashed to the other `PortChannel101` member: change the PTF UDP source port (`sport` in `send_flow.py`) until `Ethernet0` counts it.

3. **Apply a shaper above the offered rate, 100 Mbps (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HSET "SCHEDULER|qos_test_shape" type DWRR weight 10 meter_type bytes pir 12500000
   sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|1" scheduler qos_test_shape
   redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_SCHEDULER:*'                   # repeat every 2 s, at most 60 s, running HGET <key> SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE on each key, until one prints 12500000
   ```

   Run the rate check of step 2. **Pass criteria:** the SAI maximum rate `12500000` is seen, the queue still carries the offered 14.4 to 17.6 Mbps in all three windows, and column Dropped of row UC1 is `0` in every judged window (a `pir` above the offered rate limits nothing).

4. **Lower `pir` below the offered rate, 8 Mbps (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HSET "SCHEDULER|qos_test_shape" pir 1000000
   redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_SCHEDULER:*'                   # repeat every 2 s, at most 60 s, running HGET <key> SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE on each key, until one prints 1000000
   ```

   Run the rate check of step 2. **Pass criteria:** the SAI maximum rate `1000000` is seen and the queue stays in 7.2 to 8.8 Mbps in all three windows. The Dropped column is recorded; it is expected to grow (a platform that does not count shaper drops is not failed for this).

5. **Remove the shaper (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|1" scheduler scheduler.0          # the value noted in step 1 (use HDEL "QUEUE|Ethernet0|1" scheduler if it was empty)
   sonic-db-cli CONFIG_DB DEL "SCHEDULER|qos_test_shape"
   redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_SCHEDULER:*'                   # repeat every 2 s, at most 60 s, running HGET <key> SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE on each key, until none prints 1000000 or 12500000
   ```

   Run the rate check of step 2. **Pass criteria:** no scheduler object with `1000000` or `12500000` is left in ASIC_DB, the queue is back to 14.4 to 17.6 Mbps in all three windows, and column Dropped of row UC1 is `0` in every judged window.

6. **Stop the flow (PTF)**

   ```text
   pkill -f send_flow.py                                                          # PTF
   ```

**Expected result:**

| Step | Queue 1 rate (3 consecutive 30 s windows) | SAI maximum rate | Drops of queue 1 per window |
|---|---|---|---|
| 2 (no shaper) | 14.4 to 17.6 Mbps | not applicable | not asserted |
| 3 (`pir` 12500000, above offered) | 14.4 to 17.6 Mbps | `12500000` | 0 |
| 4 (`pir` 1000000, below offered) | 7.2 to 8.8 Mbps | `1000000` | recorded |
| 5 (shaper removed) | 14.4 to 17.6 Mbps | no object with these rates | 0 |

Traffic never stops, and there are no new `orchagent`/`syncd` errors. The first window after each change is not counted.

**Cleanup:**

```text
sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|1" scheduler scheduler.0          # the value noted in step 1 (use HDEL "QUEUE|Ethernet0|1" scheduler if it was empty)
sonic-db-cli CONFIG_DB DEL "SCHEDULER|qos_test_shape"
sonic-db-cli CONFIG_DB HGETALL "QUEUE|Ethernet0|1"                             # same as recorded in step 1
```

### Test case # 10 - Apply and modify a shaper under traffic

**Topology:** T0 and T1 (platforms with queue shaping)  
**Purpose:** Verify that a shaper applied to a running queue, and then modified twice, is followed by the measured rate each time without stopping traffic, and that the SAI object follows each change. The unit of `pir` is fixed by setting `meter_type bytes` explicitly.

#### Prerequisites

- "Setup of DUT switch" and "Setup of PTF host" are done; queue 1 has its own `QUEUE|Ethernet0|1` key.
- Platform supports queue shaping (see Note).
- The PTF offers 40 Mbps (5000 packets per second of 1000-byte frames), more than every `pir` of this case.

#### Interfaces and datapath of this case

| Item | T0 | T1 |
|---|---|---|
| PTF interface / ingress port of flow F1 | `eth2` -> DUT `Ethernet8` (untagged VLAN 1000 member) | `eth16` -> DUT `Ethernet64` (routed 10.0.0.32/31) |
| IP source of F1 | `192.168.0.100` | `10.0.0.33` |
| Ethernet destination | `00:11:22:33:44:55` (DUT MAC) | same |
| IP destination | `198.51.100.10` | `198.51.100.10` |
| Test route (setup step 3) | `198.51.100.10/32` via `10.0.0.57` | `198.51.100.10/32` via `10.0.0.1` |
| DUT egress port | `Ethernet0` (member of `PortChannel101`) | `Ethernet0` (routed 10.0.0.0/31) |
| Peer that receives the packets | ARISTA01T1 `10.0.0.57` | ARISTA01T2 `10.0.0.1` |

```text
T0: PTF eth2 -> DUT Ethernet8 -> Vlan1000 -> route 198.51.100.10/32 via 10.0.0.57 -> PortChannel101 -> DUT Ethernet0 -> ARISTA01T1
T1: PTF eth16 -> DUT Ethernet64 -> route 198.51.100.10/32 via 10.0.0.1 -> DUT Ethernet0 -> ARISTA01T2
```

#### Configuration in force (what is on the DUT when the case starts, and what this case changes)

**Port bindings (not changed in this case; the mapping is read in step 1, not assumed):**

```text
PORT_QOS_MAP|Ethernet8    dscp_to_tc_map = AZURE      (flow F1 is classified here)
PORT_QOS_MAP|Ethernet0    dscp_to_tc_map = AZURE, tc_to_queue_map = AZURE, pfc_enable = 3,4
```

**Scheduler configuration of `Ethernet0` queue 1 (the only change of this case):**

```text
BEFORE (default)                             DURING the case (one scheduler, `pir` changed three times)
QUEUE|Ethernet0|1  scheduler = <original>    QUEUE|Ethernet0|1  scheduler = qos_test_shape
(normally scheduler.0, saved in step 1)      SCHEDULER|qos_test_shape  type DWRR, weight 10, meter_type bytes, pir 1250000 -> 625000 -> 2500000
                                             (10 Mbps -> 5 Mbps -> 20 Mbps, set in procedure steps 3, 4, 5)
```

**Chain of the flow (read and confirmed in step 1):**

| Flow | Enters | DSCP | TC | Egress | Queue | Scheduler | Counter row on `Ethernet0` |
|---|---|---|---|---|---|---|---|
| F1 | `Ethernet8` | 18 (TOS `0x48`) | 1 | `Ethernet0` | 1 | `qos_test_shape` (shaped) | `UC1` |

#### DUT configuration

One scheduler, changed three times. `meter_type bytes` makes `pir` bytes per second:

| Step | `pir` (bytes/sec) | Rate | Accepted range (3 consecutive 30 s windows) |
|---|---|---|---|
| apply | `1250000` | 10 Mbps | 9 to 11 Mbps |
| modify 1 | `625000` | 5 Mbps | 4.5 to 5.5 Mbps |
| modify 2 | `2500000` | 20 Mbps | 18 to 22 Mbps |

The commands are identical on T0 and T1 (the shaped queue is on `Ethernet0` on both):

```text
sonic-db-cli CONFIG_DB HSET "SCHEDULER|qos_test_shape" type DWRR weight 10 meter_type bytes pir 1250000
sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|1" scheduler qos_test_shape
```

#### PTF traffic (kept running through steps 2 to 6)

| Flow | PTF iface | Source IP | Destination IP | DSCP (TOS) | Frame size | Rate | Offered | Queue |
|---|---|---|---|---|---|---|---|---|
| F1 | `eth2` | `192.168.0.100` | `198.51.100.10` | 18 (`0x48`) | 1000 bytes | 5000 pps | 40 Mbps | 1 |


#### Test procedure

1. **Note the original state and verify the mapping (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HGETALL "QUEUE|Ethernet0|1"
   sonic-db-cli CONFIG_DB HGET "QUEUE|Ethernet0|1" scheduler                      # note it; normally scheduler.0
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet8" dscp_to_tc_map            # expected AZURE
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet0" tc_to_queue_map           # expected AZURE
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|AZURE" 18                          # expected 1
   sonic-db-cli CONFIG_DB HGET "TC_TO_QUEUE_MAP|AZURE" 1                          # expected 1
   show ip route 198.51.100.10                                                    # T0: via 10.0.0.57 on PortChannel101 ; T1: via 10.0.0.1 on Ethernet0
   ```

   DSCP 18 must give TC 1 and queue 1; otherwise stop and record the real values.

2. **Start the unshaped flow (PTF) and record the rate (DUT)**

   ```text
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 18 --pps 5000 --payload 958 --duration 1500 &      # PTF
   sonic-clear queuecounters                                                      # DUT: settle window, not judged
   show queue counters Ethernet0                                                  # DUT: after 10 s
   sonic-clear queuecounters                                                      # DUT: judged window 1 of 3
   show queue counters Ethernet0                                                  # DUT: after 30 s, row UC1: rate = bytes x 8 / 30 / 1000000
   ```

   Repeat the last two DUT commands for judged windows 2 and 3. **Rate check of this case:** three consecutive 30 s windows after one settle window, all inside the accepted range of the step; every later step repeats exactly these commands. **Pass criteria:** 36 to 44 Mbps (unshaped, about 40).

   If queue 1 stays at 0 on T0, the flow hashed to the other `PortChannel101` member: change the PTF UDP source port (`sport` in `send_flow.py`) until `Ethernet0` counts it.

3. **Apply the shaper, 10 Mbps (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HSET "SCHEDULER|qos_test_shape" type DWRR weight 10 meter_type bytes pir 1250000
   sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|1" scheduler qos_test_shape
   redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_SCHEDULER:*'                   # repeat every 2 s, at most 60 s, running HGET <key> SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE on each key, until one prints 1250000
   ```

   Run the rate check of step 2. **Pass criteria:** SAI maximum rate `1250000` is seen and the queue stays in 9 to 11 Mbps in all three windows.

4. **Modify the shaper to 5 Mbps (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HSET "SCHEDULER|qos_test_shape" pir 625000
   redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_SCHEDULER:*'                   # repeat every 2 s, at most 60 s, running HGET <key> SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE on each key, until one prints 625000
   ```

   Run the rate check of step 2. **Pass criteria:** SAI maximum rate `625000` is seen and the queue stays in 4.5 to 5.5 Mbps in all three windows.

5. **Modify the shaper to 20 Mbps (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HSET "SCHEDULER|qos_test_shape" pir 2500000
   redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_SCHEDULER:*'                   # repeat every 2 s, at most 60 s, running HGET <key> SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE on each key, until one prints 2500000
   ```

   Run the rate check of step 2. **Pass criteria:** SAI maximum rate `2500000` is seen and the queue stays in 18 to 22 Mbps in all three windows.

6. **Verify the SAI meter type and that the flow never stopped (DUT, PTF)**

   ```text
   redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_SCHEDULER:*'                   # then, on the key whose SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE is 2500000:
   redis-cli -n 1 HMGET <key> SAI_SCHEDULER_ATTR_METER_TYPE SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE      # expected SAI_METER_TYPE_BYTES and 2500000
   pgrep -fa send_flow.py                                                         # PTF: the flow is still running
   pkill -f send_flow.py                                                          # PTF: stop it
   ```

**Expected result:**

| Step | Queue 1 rate (3 consecutive 30 s windows) | SAI maximum rate |
|---|---|---|
| 2 (no shaper) | 36 to 44 Mbps (about 40) | not applicable |
| 3 (`pir` 1250000) | 9 to 11 Mbps | `1250000` |
| 4 (`pir` 625000) | 4.5 to 5.5 Mbps | `625000` |
| 5 (`pir` 2500000) | 18 to 22 Mbps | `2500000` |

Traffic never stops, the SAI meter type is `SAI_METER_TYPE_BYTES`, and the ASIC_DB maximum bandwidth value follows each change before the rate is judged. The first window after each change is not counted.

**Cleanup:**

```text
sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|1" scheduler scheduler.0          # the value noted in step 1 (use HDEL "QUEUE|Ethernet0|1" scheduler if it was empty)
sonic-db-cli CONFIG_DB DEL "SCHEDULER|qos_test_shape"
sonic-db-cli CONFIG_DB HGETALL "QUEUE|Ethernet0|1"                             # same as recorded in step 1
```

### Test case # 11 - Shaper rate is metered in bytes and does not depend on the frame size

**Topology:** T0 and T1 (platforms with queue shaping)  
**Purpose:** Verify that a `SCHEDULER` with `meter_type bytes` and a `pir` limits the queue to the same bit rate whatever the frame size is. The same `pir` is applied to a flow of 256-byte frames and to a flow of 1400-byte frames that both offer 8 Mbps (3906 and 714 packets per second); a packet-metered shaper would give very different rates for the two. The other shaper cases (6 to 8) use only 1000-byte frames, so a frame-size dependency would not be seen there.

#### Prerequisites

- "Setup of DUT switch" and "Setup of PTF host" are done; queue 1 has its own `QUEUE|Ethernet0|1` key.
- Platform supports queue shaping (see Note).
- The PTF sends at most 3906 packets per second in this case. If the DUT counts less than the offered rate in step 2, the sender is CPU bound and the case is invalid: lower both flows to 4 Mbps (halve `--pps`) and halve the ranges below.

#### Interfaces and datapath of this case

| Item | T0 | T1 |
|---|---|---|
| PTF interface / ingress port of flow F1 | `eth2` -> DUT `Ethernet8` (untagged VLAN 1000 member) | `eth16` -> DUT `Ethernet64` (routed 10.0.0.32/31) |
| IP source of F1 | `192.168.0.100` | `10.0.0.33` |
| IP destination / Ethernet destination | `198.51.100.10` / `00:11:22:33:44:55` | same |
| Test route (setup step 3) | `198.51.100.10/32` via `10.0.0.57` | `198.51.100.10/32` via `10.0.0.1` |
| DUT egress port / peer | `Ethernet0` (`PortChannel101`) / ARISTA01T1 | `Ethernet0` / ARISTA01T2 |

```text
T0: PTF eth2 -> DUT Ethernet8 -> Vlan1000 -> route 198.51.100.10/32 via 10.0.0.57 -> PortChannel101 -> DUT Ethernet0 -> ARISTA01T1
T1: PTF eth16 -> DUT Ethernet64 -> route 198.51.100.10/32 via 10.0.0.1 -> DUT Ethernet0 -> ARISTA01T2
```

#### Configuration in force (what is on the DUT when the case starts, and what this case changes)

```text
BEFORE (default)                             step 3 (this case)
QUEUE|Ethernet0|1  scheduler = <original>    scheduler = qos_test_shape
(normally scheduler.0, saved in step 1)       SCHEDULER|qos_test_shape  type DWRR, weight 10, meter_type bytes, pir 625000 (5 Mbps)
```

| Flow | Enters | DSCP | TC | Egress | Queue | Frame size | Rate | Offered | Counter row |
|---|---|---|---|---|---|---|---|---|---|
| F1-small | `Ethernet8` (T1 `Ethernet64`) | 18 (TOS `0x48`) | 1 (confirmed in step 1) | `Ethernet0` | 1 (confirmed in step 1) | 256 bytes (payload 214) | 3906 pps | 8.0 Mbps | `UC1` |
| F1-large | `Ethernet8` (T1 `Ethernet64`) | 18 (TOS `0x48`) | 1 | `Ethernet0` | 1 | 1400 bytes (payload 1358) | 714 pps | 8.0 Mbps | `UC1` |

The two flows are sent one after the other, never together.

#### DUT configuration

| Step | `pir` (bytes/sec) | Rate | F1-small accepted range | F1-large accepted range |
|---|---|---|---|---|
| 2 (no shaper) | none | none | 7.2 to 8.8 Mbps | 7.2 to 8.8 Mbps |
| 3 | `625000` | 5 Mbps | 4.5 to 5.5 Mbps | 4.5 to 5.5 Mbps |
| 4 (shaper removed) | none | none | 7.2 to 8.8 Mbps | 7.2 to 8.8 Mbps |

The 5 Mbps window of 4.5 to 5.5 also holds when a platform adds the 20 bytes of preamble and inter-frame gap to every metered packet (the 256-byte flow would then read about 4.64 Mbps in frame bytes, the 1400-byte flow about 4.93 Mbps).

#### PTF traffic

| Flow | Command |
|---|---|
| F1-small (256-byte frames, 3906 pps = 8.0 Mbps) | `python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 18 --pps 3906 --payload 214 --duration 1200 &` |
| F1-large (1400-byte frames, 714 pps = 8.0 Mbps) | `python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 18 --pps 714 --payload 1358 --duration 1200 &` |

#### Test procedure

1. **Note the original state and verify the mapping (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HGET "QUEUE|Ethernet0|1" scheduler                      # note it; normally scheduler.0
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet8" dscp_to_tc_map            # expected AZURE
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet0" tc_to_queue_map           # expected AZURE
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|AZURE" 18                          # expected 1
   sonic-db-cli CONFIG_DB HGET "TC_TO_QUEUE_MAP|AZURE" 1                          # expected 1
   ```

   DSCP 18 must give TC 1 and queue 1; otherwise stop and record the real values.

2. **Unshaped rate of each frame size (PTF, DUT)**

   ```text
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 18 --pps 3906 --payload 214 --duration 1200 &      # PTF: F1-small
   sonic-clear queuecounters                                                      # DUT: settle window, not judged
   show queue counters Ethernet0                                                  # DUT: after 10 s
   sonic-clear queuecounters                                                      # DUT: judged window 1 of 3
   show queue counters Ethernet0                                                  # DUT: after 30 s, row UC1: rate = bytes x 8 / 30 / 1000000
   pkill -f send_flow.py                                                          # PTF: stop F1-small after judged window 3
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 18 --pps 714 --payload 1358 --duration 1200 &      # PTF: F1-large, then repeat the five DUT commands above
   pkill -f send_flow.py                                                          # PTF: stop F1-large
   ```

   Repeat the last two DUT commands for judged windows 2 and 3 of each flow. **Rate check of this case:** three consecutive 30 s windows after one settle window, all inside the accepted range of the step; every later step repeats exactly these commands for the flow it names.

   **Pass criteria:** both frame sizes reach 7.2 to 8.8 Mbps without a shaper; this proves the sender delivers the offered rate for each size.

3. **Apply the shaper and measure both frame sizes (DUT, PTF)**

   ```text
   sonic-db-cli CONFIG_DB HSET "SCHEDULER|qos_test_shape" type DWRR weight 10 meter_type bytes pir 625000
   sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|1" scheduler qos_test_shape
   redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_SCHEDULER:*'                   # repeat every 2 s, at most 60 s, running HGET <key> SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE on each key, until one prints 625000
   ```

   Start F1-small (PTF command of step 2), run the rate check of step 2, stop it, then do the same for F1-large. **Pass criteria:** the SAI maximum rate `625000` is seen and the queue stays in 4.5 to 5.5 Mbps in all three windows for **both** frame sizes. A queue that is limited to a different rate for 256-byte frames than for 1400-byte frames fails the case and is recorded as packet-based metering on that platform.

4. **Remove the shaper and confirm (DUT, PTF)**

   ```text
   sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|1" scheduler scheduler.0          # the value noted in step 1 (use HDEL "QUEUE|Ethernet0|1" scheduler if it was empty)
   sonic-db-cli CONFIG_DB DEL "SCHEDULER|qos_test_shape"
   redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_SCHEDULER:*'                   # repeat every 2 s, at most 60 s, running HGET <key> SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE on each key, until none prints 625000
   ```

   Start F1-large (PTF command of step 2), run the rate check of step 2, then `pkill -f send_flow.py`. **Pass criteria:** no scheduler object with `625000` is left in ASIC_DB and the queue is back to 7.2 to 8.8 Mbps in all three windows.

**Expected result:**

| Step | F1-small (256 B) rate | F1-large (1400 B) rate | SAI maximum rate |
|---|---|---|---|
| 2 (no shaper) | 7.2 to 8.8 Mbps | 7.2 to 8.8 Mbps | not applicable |
| 3 (`pir` 625000) | 4.5 to 5.5 Mbps | 4.5 to 5.5 Mbps | `625000` |
| 4 (shaper removed) | not measured | 7.2 to 8.8 Mbps | no object with this rate |

Each rate is judged over three consecutive 30 s windows after the first settled 10 s window. There are no new `orchagent`/`syncd` errors.

A shaper in packets per second (`meter_type packets`) is not covered: it is platform specific and not supported on all SAI implementations, so it is only tried by hand where the platform documents it.

**Cleanup:**

```text
pkill -f send_flow.py                                                          # PTF
sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|1" scheduler scheduler.0          # DUT: the value noted in step 1
sonic-db-cli CONFIG_DB DEL "SCHEDULER|qos_test_shape"
sonic-db-cli CONFIG_DB HGETALL "QUEUE|Ethernet0|1"                             # same as noted in step 1
```

### Test case # 12 - One shared scheduler profile on two queues shapes each queue separately

**Topology:** T0 and T1 (platforms with queue shaping)  
**Purpose:** Verify that a single `SCHEDULER` object bound to two queues of one port limits every queue to its own `pir` (not the two together), that changing the shared `pir` changes both queues, and that unbinding one queue leaves the other one shaped. Case 8 uses a separate scheduler per queue; none of the community tests binds one profile to several queues.

#### Prerequisites

- "Setup of DUT switch" and "Setup of PTF host" are done; queues 1 and 2 have their own keys `QUEUE|Ethernet0|1` and `QUEUE|Ethernet0|2`.
- Platform supports queue shaping (see Note).
- The PTF offers 20 Mbps on each of two DSCPs (2500 packets per second of 1000-byte frames each, 40 Mbps together, which scapy sends reliably). With a shared `pir` of 10 Mbps each queue must read about 10 Mbps. If the profile were aggregated over both queues each queue would read about 5 Mbps; the two outcomes are far apart.

#### Interfaces and datapath of this case

| Item | T0 | T1 |
|---|---|---|
| PTF interface / ingress port of F1 and F2 | `eth2` -> DUT `Ethernet8` (untagged VLAN 1000 member) | `eth16` -> DUT `Ethernet64` (routed 10.0.0.32/31) |
| IP source of F1 and F2 | `192.168.0.100` | `10.0.0.33` |
| IP destination / Ethernet destination | `198.51.100.10` / `00:11:22:33:44:55` | same |
| Test route (setup step 3) | `198.51.100.10/32` via `10.0.0.57` | `198.51.100.10/32` via `10.0.0.1` |
| DUT egress port / peer | `Ethernet0` (`PortChannel101`) / ARISTA01T1 | `Ethernet0` / ARISTA01T2 |

```text
T0: PTF eth2 -> DUT Ethernet8 -> Vlan1000 -> route 198.51.100.10/32 via 10.0.0.57 -> PortChannel101 -> DUT Ethernet0 -> ARISTA01T1
T1: PTF eth16 -> DUT Ethernet64 -> route 198.51.100.10/32 via 10.0.0.1 -> DUT Ethernet0 -> ARISTA01T2
```

#### Configuration in force (what is on the DUT when the case starts, and what this case changes)

```text
BEFORE (default)                              step 3                         step 4                       step 5
QUEUE|Ethernet0|1 scheduler = <orig 1>        scheduler = qos_test_shared    qos_test_shared              qos_test_shared
QUEUE|Ethernet0|2 scheduler = <orig 2>        scheduler = qos_test_shared    qos_test_shared              scheduler = <orig 2>
(normally scheduler.0, saved in step 1)       SCHEDULER|qos_test_shared  type DWRR, weight 10, meter_type bytes
                                              pir 1250000 (10 Mbps)          pir 625000 (5 Mbps)          pir 625000 (5 Mbps)
```

| Flow | Enters | DSCP | TC | Egress | Queue | Offered | Counter row on `Ethernet0` |
|---|---|---|---|---|---|---|---|
| F1 | `Ethernet8` (T1 `Ethernet64`) | 18 (TOS `0x48`) | 1 (confirmed in step 1) | `Ethernet0` | 1 (confirmed in step 1) | 20 Mbps | `UC1` |
| F2 | `Ethernet8` (T1 `Ethernet64`) | 5 (TOS `0x14`) | 2 (confirmed in step 1) | `Ethernet0` | 2 (confirmed in step 1) | 20 Mbps | `UC2` |

#### DUT configuration

| Step | Shared `pir` (bytes/sec) | Queue 1 (F1) accepted range | Queue 2 (F2) accepted range |
|---|---|---|---|
| 2 (no shaper) | none | 18.0 to 22.0 Mbps | 18.0 to 22.0 Mbps |
| 3 | `1250000` (10 Mbps) | 9.0 to 11.0 Mbps | 9.0 to 11.0 Mbps |
| 4 | `625000` (5 Mbps) | 4.5 to 5.5 Mbps | 4.5 to 5.5 Mbps |
| 5 (queue 2 unbound) | `625000` on queue 1 only | 4.5 to 5.5 Mbps | 18.0 to 22.0 Mbps |
| 6 (all removed) | none | 18.0 to 22.0 Mbps | 18.0 to 22.0 Mbps |

#### PTF traffic (kept running through steps 2 to 6)

| Flow | PTF iface | Source IP | Destination IP | DSCP (TOS) | Frame size | Rate | Offered | Queue |
|---|---|---|---|---|---|---|---|---|
| F1 | `eth2` | `192.168.0.100` | `198.51.100.10` | 18 (`0x48`) | 1000 bytes | 2500 pps | 20 Mbps | 1 |
| F2 | `eth2` | `192.168.0.100` | `198.51.100.10` | 5 (`0x14`) | 1000 bytes | 2500 pps | 20 Mbps | 2 |


#### Test procedure

1. **Note the original state and verify the mapping (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HGET "QUEUE|Ethernet0|1" scheduler                      # note it; normally scheduler.0
   sonic-db-cli CONFIG_DB HGET "QUEUE|Ethernet0|2" scheduler                      # note it; normally scheduler.0
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet8" dscp_to_tc_map            # expected AZURE
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet0" tc_to_queue_map           # expected AZURE
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|AZURE" 18                          # expected 1
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|AZURE" 5                           # expected 2
   sonic-db-cli CONFIG_DB HGET "TC_TO_QUEUE_MAP|AZURE" 1                          # expected 1
   sonic-db-cli CONFIG_DB HGET "TC_TO_QUEUE_MAP|AZURE" 2                          # expected 2
   ```

   DSCP 18 must give queue 1 and DSCP 5 queue 2; otherwise stop and record the real values.

2. **Start both flows and record the unshaped rates (PTF, DUT)**

   ```text
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 18 --pps 2500 --payload 958 --duration 1800 &      # PTF
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 5 --pps 2500 --payload 958 --duration 1800 &       # PTF
   sonic-clear queuecounters                                                      # DUT: settle window, not judged
   show queue counters Ethernet0                                                  # DUT: after 10 s
   sonic-clear queuecounters                                                      # DUT: judged window 1 of 3
   show queue counters Ethernet0                                                  # DUT: after 30 s, rows UC1 and UC2: rate = bytes x 8 / 30 / 1000000
   ```

   Repeat the last two commands for judged windows 2 and 3. **Rate check of this case:** the three rates of each queue are inside the accepted range of the step. Every later step repeats exactly these four DUT commands.

   Expected here: both queues 18.0 to 22.0 Mbps.

   If queue 1 or 2 stays at 0 on T0, the flows hashed to the other `PortChannel101` member: change the PTF UDP source port (`sport` in `send_flow.py`) until `Ethernet0` counts them.

3. **Bind one scheduler to both queues, 10 Mbps (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HSET "SCHEDULER|qos_test_shared" type DWRR weight 10 meter_type bytes pir 1250000
   sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|1" scheduler qos_test_shared
   sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|2" scheduler qos_test_shared
   redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_SCHEDULER:*'                   # repeat every 2 s, at most 60 s, running HGET <key> SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE on each key, until one prints 1250000
   ```

   Run the rate check of step 2. **Pass criteria:** each queue carries 9.0 to 11.0 Mbps in all three windows. About 5 Mbps each would mean the profile is shared as one aggregate and fails the case.

4. **Change the shared `pir`, 5 Mbps (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HSET "SCHEDULER|qos_test_shared" pir 625000
   redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_SCHEDULER:*'                   # repeat every 2 s, at most 60 s, running HGET <key> SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE on each key, until one prints 625000
   ```

   Run the rate check of step 2. **Pass criteria:** one edit of the shared scheduler moves both queues to 4.5 to 5.5 Mbps.

5. **Unbind queue 2 only (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|2" scheduler scheduler.0          # the value noted in step 1 (use HDEL "QUEUE|Ethernet0|2" scheduler if it was empty)
   ```

   Run the rate check of step 2. **Pass criteria:** queue 2 returns to 18.0 to 22.0 Mbps while queue 1 stays in 4.5 to 5.5 Mbps (the shared scheduler is still used by queue 1).

6. **Remove everything (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|1" scheduler scheduler.0          # the value noted in step 1
   sonic-db-cli CONFIG_DB DEL "SCHEDULER|qos_test_shared"
   redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_SCHEDULER:*'                   # repeat every 2 s, at most 60 s, running HGET <key> SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE on each key, until none prints 625000 or 1250000
   ```

   Run the rate check of step 2. **Pass criteria:** both queues return to 18.0 to 22.0 Mbps.

7. **Stop the flows (PTF)**

   ```text
   pkill -f send_flow.py
   ```

**Expected result:**

| Step | Queue 1 rate | Queue 2 rate | SAI maximum rate |
|---|---|---|---|
| 2 (no shaper) | 18.0 to 22.0 Mbps | 18.0 to 22.0 Mbps | not applicable |
| 3 (shared, 10 Mbps) | 9.0 to 11.0 Mbps | 9.0 to 11.0 Mbps | `1250000` |
| 4 (shared, 5 Mbps) | 4.5 to 5.5 Mbps | 4.5 to 5.5 Mbps | `625000` |
| 5 (queue 2 unbound) | 4.5 to 5.5 Mbps | 18.0 to 22.0 Mbps | `625000` |
| 6 (all removed) | 18.0 to 22.0 Mbps | 18.0 to 22.0 Mbps | no object with these rates |

Each rate is judged over three consecutive 30 s windows after the first settled 10 s window. Traffic never stops and there are no new `orchagent`/`syncd` errors.

**Cleanup:**

```text
pkill -f send_flow.py                                                          # PTF
sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|1" scheduler scheduler.0          # the values noted in step 1
sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|2" scheduler scheduler.0
sonic-db-cli CONFIG_DB DEL "SCHEDULER|qos_test_shared"
sonic-db-cli CONFIG_DB HGETALL "QUEUE|Ethernet0|1"                             # same as noted in step 1
sonic-db-cli CONFIG_DB HGETALL "QUEUE|Ethernet0|2"                             # same as noted in step 1
```

### Test case # 13 - Scheduler configuration validation through Generic Config Updater and orchagent robustness

**Topology:** T0 and T1  
**Purpose:** Verify that valid scheduler configuration is applied and read back, invalid configuration is rejected by the validated path, a bad direct write does not crash orchagent, and the behaviour when deleting a scheduler that a queue still references is recorded.

#### Prerequisites

- "Setup of DUT switch" and "Setup of PTF host" are done; queue 2 has its own `QUEUE|Ethernet0|2` key.
- Generic Config Updater (`config apply-patch`) is available on the image.
- LogAnalyzer runs with the policy above; the only allowed exceptions are log lines containing `qos_test_bad`, `qos_test_bad2` or `qos_test_ref`.

#### Interfaces and datapath of this case

| Item | T0 | T1 |
|---|---|---|
| PTF interface / ingress port of flow 1 | `eth2` -> DUT `Ethernet8` (untagged VLAN 1000 member) | `eth16` -> DUT `Ethernet64` (routed 10.0.0.32/31) |
| IP source of flow 1 | `192.168.0.100` | `10.0.0.33` |
| Ethernet destination | `00:11:22:33:44:55` (DUT MAC) | same |
| IP destination | `198.51.100.10` | `198.51.100.10` |
| Test route (setup step 3) | `198.51.100.10/32` via `10.0.0.57` | `198.51.100.10/32` via `10.0.0.1` |
| DUT egress port | `Ethernet0` (member of `PortChannel101`) | `Ethernet0` (routed 10.0.0.0/31) |
| Peer that receives the packets | ARISTA01T1 `10.0.0.57` | ARISTA01T2 `10.0.0.1` |

```text
T0: PTF eth2 -> DUT Ethernet8 -> Vlan1000 -> route 198.51.100.10/32 via 10.0.0.57 -> PortChannel101 -> DUT Ethernet0 -> ARISTA01T1
T1: PTF eth16 -> DUT Ethernet64 -> route 198.51.100.10/32 via 10.0.0.1 -> DUT Ethernet0 -> ARISTA01T2
```

#### Configuration in force (what is on the DUT when the case starts, and what this case changes)

**Port bindings (not changed in this case):**

```text
PORT_QOS_MAP|Ethernet8    dscp_to_tc_map = AZURE      (T1: Ethernet64; flow 1 is classified here)
PORT_QOS_MAP|Ethernet16   dscp_to_tc_map = AZURE      (T1: Ethernet68; flow 2 is classified here)
PORT_QOS_MAP|Ethernet0    dscp_to_tc_map = AZURE, tc_to_queue_map = AZURE, pfc_enable = 3,4
```

`DSCP_TO_TC_MAP|AZURE` and `TC_TO_QUEUE_MAP|AZURE` keep their defaults (all 64 DSCP entries and all 8 TC entries as listed in "Complete default QoS configuration on the packet path"); the entries used here are in the chain table below.

**Scheduler configuration of `Ethernet0` queue 2:**

```text
BEFORE (default)                              DURING the parts of the procedure
QUEUE|Ethernet0|2  scheduler = scheduler.0    Part A: SCHEDULER|qos_test_ok (type DWRR, weight 10) is added by the patch and rolled back
SCHEDULER|scheduler.0  DWRR weight 14         Part B: SCHEDULER|qos_test_bad2 (type FOO, weight abc) is written directly and deleted
                                              Part C: QUEUE|Ethernet0|2 is bound to SCHEDULER|qos_test_ref, which is then deleted while referenced
AFTER cleanup: QUEUE|Ethernet0|2 scheduler = scheduler.0, none of the qos_test_* schedulers exists
```

**Chain of the sanity flow (T0 names shown; the T1 names are in the table at the top of the case):**

| Flow | Enters | DSCP | TC | Egress | Queue | Scheduler (after cleanup) | Counter row on `Ethernet0` |
|---|---|---|---|---|---|---|---|
| F1 | `Ethernet8` | 5 (TOS `0x14`) | 2 | `Ethernet0` | 2 | `scheduler.0` | `UC2` |

#### DUT configuration

Each part applies the configuration shown in its step. Valid entry: `SCHEDULER|qos_test_ok` with `type DWRR`, `weight 10`. Invalid entries: `type FOO` with `weight abc`; `weight 0`; `weight 99999999`; `pir` that is not a number (`pir abc` with `meter_type bytes`).

#### PTF traffic (data path sanity, after parts B and C)

| Flow | PTF iface | Source IP | Destination IP | DSCP (TOS) | Rate | Duration | Expected |
|---|---|---|---|---|---|---|---|
| F1 | `eth2` | `192.168.0.100` | `198.51.100.10` | 5 (`0x14`) | 1000 pps | 10 s | 10000 packets counted on queue 2, no drops |

```text
python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 5 --pps 1000 --payload 958 --duration 10
```

1. **Part A - validated path: take a checkpoint and apply a valid patch (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HGETALL "QUEUE|Ethernet0|2"                             # note the original scheduler, normally scheduler.0
   sudo config checkpoint qos_t9

   cat > /tmp/sched_ok.json <<'EOF'
   [{"op":"add","path":"/SCHEDULER/qos_test_ok","value":{"type":"DWRR","weight":"10"}}]
   EOF
   sudo config apply-patch /tmp/sched_ok.json                                     # expected exit code 0
   sonic-db-cli CONFIG_DB HGETALL "SCHEDULER|qos_test_ok"                         # type=DWRR weight=10
   ```

2. **Part A - apply invalid patches (DUT)**

   ```text
   cat > /tmp/sched_bad1.json <<'EOF'
   [{"op":"add","path":"/SCHEDULER/qos_test_bad","value":{"type":"FOO","weight":"abc"}}]
   EOF
   sudo config apply-patch /tmp/sched_bad1.json                                   # expected non-zero exit code
   sonic-db-cli CONFIG_DB EXISTS "SCHEDULER|qos_test_bad"                         # expected 0

   cat > /tmp/sched_bad2.json <<'EOF'
   [{"op":"add","path":"/SCHEDULER/qos_test_bad","value":{"type":"DWRR","weight":"0"}}]
   EOF
   sudo config apply-patch /tmp/sched_bad2.json                                   # expected non-zero exit code
   sonic-db-cli CONFIG_DB EXISTS "SCHEDULER|qos_test_bad"                         # expected 0

   cat > /tmp/sched_bad3.json <<'EOF'
   [{"op":"add","path":"/SCHEDULER/qos_test_bad","value":{"type":"DWRR","weight":"99999999"}}]
   EOF
   sudo config apply-patch /tmp/sched_bad3.json                                   # expected non-zero exit code
   sonic-db-cli CONFIG_DB EXISTS "SCHEDULER|qos_test_bad"                         # expected 0

   cat > /tmp/sched_bad4.json <<'EOF'
   [{"op":"add","path":"/SCHEDULER/qos_test_bad","value":{"type":"DWRR","weight":"10","meter_type":"bytes","pir":"abc"}}]
   EOF
   sudo config apply-patch /tmp/sched_bad4.json                                   # expected non-zero exit code
   sonic-db-cli CONFIG_DB EXISTS "SCHEDULER|qos_test_bad"                         # expected 0
   ```

   Each invalid patch must be rejected (non-zero exit code, entry not created) or, when accepted, read back identical to the patch and be recorded as the platform behaviour.

3. **Part A - roll back (DUT)**

   ```text
   sudo config rollback qos_t9                                                    # expected exit code 0
   sonic-db-cli CONFIG_DB EXISTS "SCHEDULER|qos_test_ok"                          # expected 0 (rolled back)
   sudo config delete-checkpoint qos_t9
   ```

4. **Part B - orchagent robustness with a bad direct write, which bypasses YANG (DUT, PTF)**

   ```text
   sonic-db-cli CONFIG_DB HSET "SCHEDULER|qos_test_bad2" type FOO weight abc
   grep qos_test_bad2 /var/log/syslog                                             # repeat every 2 s, at most 30 s, until orchagent has logged the entry
   docker exec swss supervisorctl status orchagent                                # expected RUNNING
   grep -iE 'orchagent.*(ERR|error)' /var/log/syslog | tail -5                    # only lines for qos_test_bad2
   sonic-db-cli CONFIG_DB DEL "SCHEDULER|qos_test_bad2"
   ```

   Then send F1 from the PTF and verify that the data path is alive:

   ```text
   sonic-clear queuecounters                                                      # DUT
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 5 --pps 1000 --payload 958 --duration 10      # PTF
   show queue counters Ethernet0                                                  # DUT: repeat every 2 s, at most 30 s, until UC2 shows at least 9900 packets
   ```

5. **Part C - delete a scheduler that a queue still references (DUT, PTF)**

   ```text
   sonic-db-cli CONFIG_DB HSET "SCHEDULER|qos_test_ref" type DWRR weight 10
   sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|2" scheduler qos_test_ref
   sonic-db-cli CONFIG_DB DEL "SCHEDULER|qos_test_ref"                           # delete while the queue references it
   grep qos_test_ref /var/log/syslog                                              # repeat every 2 s, at most 30 s, until orchagent has logged the change
   docker exec swss supervisorctl status orchagent                                # expected RUNNING
   grep -i orchagent /var/log/syslog | grep qos_test_ref | tail -10               # record: error log, ignored, or SAI error
   sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|2" scheduler scheduler.0    # restore the original value noted in step 1
   ```

   Then send F1 again with the three commands at the end of part B and check UC2 the same way.

**Expected result:**

| Part | Expected |
|---|---|
| A | valid patch applies (rc 0) and reads back `type=DWRR weight=10`; the invalid patches are rejected (non-zero rc, entry not created); rollback removes `qos_test_ok` |
| B | `orchagent` stays `RUNNING`; any error lines refer only to `qos_test_bad2`; F1 is counted on queue 2 (about 10000 packets) |
| C | `orchagent` stays `RUNNING`; the exact behaviour (error log, silently ignored, or SAI error) is not specified by SONiC, so record it on the platform first and pin it as the expectation only after it has been confirmed; F1 is counted on queue 2 |

**Cleanup:**

```text
sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|2" scheduler scheduler.0          # the form noted in step 1
sonic-db-cli CONFIG_DB DEL "SCHEDULER|qos_test_ok"
sonic-db-cli CONFIG_DB DEL "SCHEDULER|qos_test_bad"
sonic-db-cli CONFIG_DB DEL "SCHEDULER|qos_test_bad2"
sonic-db-cli CONFIG_DB DEL "SCHEDULER|qos_test_ref"
sudo config delete-checkpoint qos_t9
sonic-cfggen -d --var-json SCHEDULER                                           # only the default schedulers are listed; run sudo config qos reload if a qos_test_* entry remains
```

### Test case # 14 - DSCP_TO_TC_MAP, TC_TO_QUEUE_MAP and PORT_QOS_MAP validation through Generic Config Updater

**Topology:** T0 and T1 (any topology; no traffic is needed to judge the patches)  
**Purpose:** Verify that Generic Config Updater (GCU) accepts a valid patch for the QoS map tables and applies it, rejects patches with invalid values or a binding to a map that does not exist, and rolls back to a checkpoint. Case 13 does this for `SCHEDULER`; no existing GCU test covers `DSCP_TO_TC_MAP`, `TC_TO_QUEUE_MAP` or the `dscp_to_tc_map`/`tc_to_queue_map` fields of `PORT_QOS_MAP`.

#### Prerequisites

- "Setup of DUT switch" and "Setup of PTF host" are done; the DUT is on its default QoS configuration.
- The image has GCU (`config checkpoint`, `config apply-patch`, `config rollback`). Whether the YANG models of these three tables accept the patches below is **not confirmed**: if a valid patch is rejected, or an invalid one accepted, record it as the platform behaviour (the invalid-patch checks follow the case 13 rule: rejected, or accepted and then read back identical).
- Ingress port 2 (`Ethernet16`, T1 `Ethernet68`) is used for the binding patch; it carries no traffic here.

#### Interfaces and datapath of this case

| Item | T0 | T1 |
|---|---|---|
| Port whose binding is patched | `Ethernet16` (ingress port 2) | `Ethernet68` |
| PTF interface / ingress port of flow F1 (data path sanity, step 6) | `eth2` -> DUT `Ethernet8` | `eth16` -> DUT `Ethernet64` |
| IP source of F1 | `192.168.0.100` | `10.0.0.33` |
| IP destination / Ethernet destination | `198.51.100.10` / `00:11:22:33:44:55` | same |
| DUT egress port | `Ethernet0` | `Ethernet0` |

```text
T0: PTF eth2 -> DUT Ethernet8 -> Vlan1000 -> route 198.51.100.10/32 via 10.0.0.57 -> PortChannel101 -> DUT Ethernet0 -> ARISTA01T1
T1: PTF eth16 -> DUT Ethernet64 -> route 198.51.100.10/32 via 10.0.0.1 -> DUT Ethernet0 -> ARISTA01T2
```

#### Configuration in force (what is on the DUT when the case starts, and what this case changes)

```text
BEFORE (default)                                          Patches of this case (all rolled back in step 5)
PORT_QOS_MAP|Ethernet16  dscp_to_tc_map = AZURE           replace dscp_to_tc_map -> qos_test_gmap   (valid), -> no_such_map (invalid)
DSCP_TO_TC_MAP|AZURE     (default, unchanged)             add DSCP_TO_TC_MAP|qos_test_gmap = {18: 3, 5: 2}   (valid)
TC_TO_QUEUE_MAP|AZURE    (default, unchanged)             add TC_TO_QUEUE_MAP|qos_test_gq = {1: 1}   (valid)
                                                          invalid values: DSCP 64, TC "abc", queue "x"
```

Use the same reference format as the existing binding: `sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet16" dscp_to_tc_map` prints `AZURE` (or `[DSCP_TO_TC_MAP|AZURE]` on images that store the bracket form); write `qos_test_gmap` in the same form.

#### DUT configuration

| Step | Patch | Expected |
|---|---|---|
| 2 | add `DSCP_TO_TC_MAP\|qos_test_gmap` `{18:3, 5:2}`; add `TC_TO_QUEUE_MAP\|qos_test_gq` `{1:1}` | rc 0, entries read back |
| 3 | replace one entry (DSCP 18 -> `4`); replace the binding of `Ethernet16` to `qos_test_gmap` | rc 0, read back |
| 4 | invalid: DSCP key `64`; TC value `abc`; queue value `x`; binding to `no_such_map` | rc non-zero, nothing created or changed |
| 5 | `config rollback` | all test entries gone, binding back to the original |

#### PTF traffic (data path sanity after the rollback)

| Flow | PTF iface | Source IP | Destination IP | DSCP (TOS) | Rate | Duration | Expected |
|---|---|---|---|---|---|---|---|
| F1 | `eth2` | `192.168.0.100` | `198.51.100.10` | 18 (`0x48`) | 1000 pps | 10 s | 10000 packets counted on queue 1 |

#### Test procedure

1. **Checkpoint and originals (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet16" dscp_to_tc_map           # note it: AZURE (or [DSCP_TO_TC_MAP|AZURE]); T1 Ethernet68
   sonic-cfggen -d --var-json DSCP_TO_TC_MAP > /tmp/t14_dscp_before.json
   sonic-cfggen -d --var-json TC_TO_QUEUE_MAP > /tmp/t14_tcq_before.json
   sonic-cfggen -d --var-json PORT_QOS_MAP > /tmp/t14_port_before.json
   sudo config checkpoint qos_t14
   ```

2. **Valid patch: add two maps (DUT)**

   ```text
   cat > /tmp/gmap_add.json <<'EOF'
   [{"op":"add","path":"/DSCP_TO_TC_MAP/qos_test_gmap","value":{"18":"3","5":"2"}},
    {"op":"add","path":"/TC_TO_QUEUE_MAP/qos_test_gq","value":{"1":"1"}}]
   EOF
   sudo config apply-patch /tmp/gmap_add.json                                     # expected exit code 0
   sonic-db-cli CONFIG_DB HGETALL "DSCP_TO_TC_MAP|qos_test_gmap"                   # 18=3 and 5=2
   sonic-db-cli CONFIG_DB HGETALL "TC_TO_QUEUE_MAP|qos_test_gq"                    # 1=1
   ```

3. **Valid patch: replace an entry and rebind the port (DUT)**

   ```text
   cat > /tmp/gmap_replace.json <<'EOF'
   [{"op":"replace","path":"/DSCP_TO_TC_MAP/qos_test_gmap/18","value":"4"},
    {"op":"replace","path":"/PORT_QOS_MAP/Ethernet16/dscp_to_tc_map","value":"qos_test_gmap"}]
   EOF
   sudo config apply-patch /tmp/gmap_replace.json                                 # expected exit code 0
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|qos_test_gmap" 18                   # 4
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet16" dscp_to_tc_map            # qos_test_gmap
   ```

If the original value noted in step 1 has the bracket form (`[DSCP_TO_TC_MAP|AZURE]`), write `[DSCP_TO_TC_MAP|qos_test_gmap]` as the binding value instead of `qos_test_gmap`.

4. **Invalid patches (DUT)**

   ```text
   cat > /tmp/gmap_bad1.json <<'EOF'
   [{"op":"add","path":"/DSCP_TO_TC_MAP/qos_test_gmap/64","value":"1"}]
   EOF
   sudo config apply-patch /tmp/gmap_bad1.json                                    # expected non-zero exit code (DSCP above 63)
   sonic-db-cli CONFIG_DB HEXISTS "DSCP_TO_TC_MAP|qos_test_gmap" 64                # expected 0

   cat > /tmp/gmap_bad2.json <<'EOF'
   [{"op":"add","path":"/DSCP_TO_TC_MAP/qos_test_gmap/20","value":"abc"}]
   EOF
   sudo config apply-patch /tmp/gmap_bad2.json                                    # expected non-zero exit code (TC is not a number)
   sonic-db-cli CONFIG_DB HEXISTS "DSCP_TO_TC_MAP|qos_test_gmap" 20                # expected 0

   cat > /tmp/gmap_bad3.json <<'EOF'
   [{"op":"add","path":"/TC_TO_QUEUE_MAP/qos_test_gq/2","value":"x"}]
   EOF
   sudo config apply-patch /tmp/gmap_bad3.json                                    # expected non-zero exit code (queue is not a number)
   sonic-db-cli CONFIG_DB HEXISTS "TC_TO_QUEUE_MAP|qos_test_gq" 2                  # expected 0

   cat > /tmp/gmap_bad4.json <<'EOF'
   [{"op":"replace","path":"/PORT_QOS_MAP/Ethernet16/dscp_to_tc_map","value":"no_such_map"}]
   EOF
   sudo config apply-patch /tmp/gmap_bad4.json                                    # expected non-zero exit code (map does not exist)
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet16" dscp_to_tc_map            # still qos_test_gmap
   ```

   Each invalid patch must be rejected (non-zero exit code, nothing written) or, when accepted, read back identical to the patch and be recorded as the platform behaviour. Use the same reference form as in step 3 for the binding patch.

5. **Roll back (DUT)**

   ```text
   sudo config rollback qos_t14                                                   # expected exit code 0
   sonic-db-cli CONFIG_DB EXISTS "DSCP_TO_TC_MAP|qos_test_gmap"                    # expected 0
   sonic-db-cli CONFIG_DB EXISTS "TC_TO_QUEUE_MAP|qos_test_gq"                     # expected 0
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet16" dscp_to_tc_map            # back to the original noted in step 1
   sudo config delete-checkpoint qos_t14
   ```

6. **Data path sanity (DUT, PTF)**

   ```text
   sonic-clear queuecounters                                                      # DUT
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 18 --pps 1000 --payload 958 --duration 10      # PTF
   show queue counters Ethernet0                                                  # DUT: repeat every 2 s, at most 30 s, until UC1 shows at least 9900 packets
   ```

**Expected result:**

| Step | Expected |
|---|---|
| 2, 3 | patches apply (rc 0) and read back exactly; `Ethernet16` is bound to `qos_test_gmap` after step 3 |
| 4 | the four invalid patches are rejected (non-zero rc, nothing written); the binding of step 3 is unchanged |
| 5 | rollback removes both test maps and restores the original binding |
| 6 | F1 is counted on queue 1 (about 10000 packets); no new `orchagent`/`syncd` errors |

LogAnalyzer for this case: no exceptions. The invalid patches are rejected by the YANG validation before they reach CONFIG_DB, so any `orchagent` error is a failure.

**Cleanup:**

```text
sudo config rollback qos_t14
sudo config delete-checkpoint qos_t14
sonic-db-cli CONFIG_DB DEL "DSCP_TO_TC_MAP|qos_test_gmap"
sonic-db-cli CONFIG_DB DEL "TC_TO_QUEUE_MAP|qos_test_gq"
sonic-cfggen -d --var-json DSCP_TO_TC_MAP                                      # same content as /tmp/t14_dscp_before.json; run sudo config qos reload if it differs
```

### Test case # 15 - Persistence of runtime QoS configuration across config save, config reload and swss restart

**Topology:** T0 and T1 (platforms with queue shaping)  
**Purpose:** Verify that a shaper (`SCHEDULER` with `pir` bound to a queue), a custom `DSCP_TO_TC_MAP` and its per-port binding, once written to CONFIG_DB, survive `config save` + `config reload` and an `swss` restart: the CONFIG_DB content is identical afterwards, ASIC_DB is programmed again, and the queue is still limited to the `pir`. The existing `tests/qos` tests only read the default map after a reload; none of them checks that an edited map or a shaper is re-applied.

#### Prerequisites

- "Setup of DUT switch" and "Setup of PTF host" are done; queue 1 has its own `QUEUE|Ethernet0|1` key.
- The DUT may be reloaded: `config reload` and the `swss` restart interrupt the BGP sessions for several minutes. Run this case last in a session, or on a testbed where that is accepted. The saved `/etc/sonic/config_db.json` is backed up in step 1 and put back in the cleanup.
- The test route of setup step 3 was added with `sudo config route add` (STATIC_ROUTE in CONFIG_DB), so it is saved and re-applied by the reload together with the QoS objects.
- The PTF offers 16 Mbps (2000 packets per second of 1000-byte frames) on DSCP 18; the shaper is 8 Mbps (`pir 1000000`).

#### Interfaces and datapath of this case

| Item | T0 | T1 |
|---|---|---|
| PTF interface / ingress port of flow F1 | `eth2` -> DUT `Ethernet8` | `eth16` -> DUT `Ethernet64` |
| IP source of F1 | `192.168.0.100` | `10.0.0.33` |
| Ingress port 2 (gets the custom map, carries no traffic) | `Ethernet16` | `Ethernet68` |
| IP destination / Ethernet destination | `198.51.100.10` / `00:11:22:33:44:55` | same |
| DUT egress port / peer | `Ethernet0` (`PortChannel101`) / ARISTA01T1 `10.0.0.57` | `Ethernet0` / ARISTA01T2 `10.0.0.1` |

```text
T0: PTF eth2 -> DUT Ethernet8 -> Vlan1000 -> route 198.51.100.10/32 via 10.0.0.57 -> PortChannel101 -> DUT Ethernet0 -> ARISTA01T1
T1: PTF eth16 -> DUT Ethernet64 -> route 198.51.100.10/32 via 10.0.0.1 -> DUT Ethernet0 -> ARISTA01T2
```

#### Configuration in force (what is on the DUT when the case starts, and what this case changes)

```text
BEFORE (default)                                          AFTER step 2 (this case; must survive step 5 and step 6)
QUEUE|Ethernet0|1       scheduler = <original>            scheduler = qos_test_shape
                        (normally scheduler.0)            SCHEDULER|qos_test_shape  type DWRR, weight 10, meter_type bytes, pir 1000000 (8 Mbps)
PORT_QOS_MAP|Ethernet16 dscp_to_tc_map = AZURE            dscp_to_tc_map = qos_test_pmap   (T1: Ethernet68)
                                                          DSCP_TO_TC_MAP|qos_test_pmap = minimal map: DSCP 3, 4, 8 as in AZURE, DSCP 18 -> TC 5
```

Flow F1 enters ingress port 1, which keeps its original map, so it is DSCP 18 -> TC 1 -> queue 1 (confirmed in step 1) and is shaped to 8 Mbps. The custom map sits on ingress port 2 only to prove that it is persisted; no traffic uses it.

#### DUT configuration

| Step | Configuration |
|---|---|
| 2 | `SCHEDULER\|qos_test_shape` (`pir 1000000`) bound to `QUEUE\|Ethernet0\|1`; `DSCP_TO_TC_MAP\|qos_test_pmap` bound to ingress port 2 |
| 4 | `sudo config save -y` |
| 5 | `sudo config reload -y` |
| 6 | `sudo systemctl restart swss` |

#### PTF traffic (started in step 3, stopped before every reload or restart, started again after it)

| Flow | PTF iface | Source IP | Destination IP | DSCP (TOS) | Frame size | Rate | Offered | Queue |
|---|---|---|---|---|---|---|---|---|
| F1 | `eth2` | `192.168.0.100` | `198.51.100.10` | 18 (`0x48`) | 1000 bytes | 2000 pps | 16 Mbps | 1 |


#### Test procedure

1. **Back up and verify the mapping (DUT)**

   ```text
   sudo cp /etc/sonic/config_db.json /tmp/config_db_t15_orig.json
   sonic-db-cli CONFIG_DB HGET "QUEUE|Ethernet0|1" scheduler                      # note it; normally scheduler.0
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet16" dscp_to_tc_map           # expected AZURE
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet8" dscp_to_tc_map            # expected AZURE
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|AZURE" 18                          # expected 1
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet0" tc_to_queue_map           # expected AZURE
   sonic-db-cli CONFIG_DB HGET "TC_TO_QUEUE_MAP|AZURE" 1                          # expected 1
   ```

   DSCP 18 must give TC 1 and queue 1; otherwise stop and record the real values.

2. **Apply the shaper, the custom map and its binding, and record a snapshot (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HSET "SCHEDULER|qos_test_shape" type DWRR weight 10 meter_type bytes pir 1000000
   sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|1" scheduler qos_test_shape
   sonic-db-cli CONFIG_DB HSET "DSCP_TO_TC_MAP|qos_test_pmap" 3 3 4 4 8 0 18 5       # the DSCP values of this plan, DSCP 18 -> TC 5
   sonic-db-cli CONFIG_DB HSET "PORT_QOS_MAP|Ethernet16" dscp_to_tc_map qos_test_pmap
   redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_SCHEDULER:*'                   # repeat every 2 s, at most 60 s, running HGET <key> SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE on each key, until one prints 1000000
   sonic-cfggen -d --var-json SCHEDULER | sort > /tmp/t15_before_scheduler.txt
   sonic-cfggen -d --var-json QUEUE | sort > /tmp/t15_before_queue.txt
   sonic-cfggen -d --var-json DSCP_TO_TC_MAP | sort > /tmp/t15_before_dscp_tc.txt
   sonic-cfggen -d --var-json PORT_QOS_MAP | sort > /tmp/t15_before_port_qos.txt
   ```

3. **Start the flow and record the shaped rate before the save (PTF, DUT)**

   ```text
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 18 --pps 2000 --payload 958 --duration 1200 &      # PTF
   sonic-clear queuecounters                                                      # DUT: settle window, not judged
   show queue counters Ethernet0                                                  # DUT: after 10 s
   sonic-clear queuecounters                                                      # DUT: judged window 1 of 3
   show queue counters Ethernet0                                                  # DUT: after 30 s, row UC1: rate = bytes x 8 / 30 / 1000000
   ```

   Repeat the last two commands for judged windows 2 and 3. **Rate check of this case:** the three rates are each between 7.2 and 8.8 Mbps. Steps 5 and 6 repeat exactly this rate check (start the flow, one settle window, three judged windows).

4. **Save the running configuration (DUT)**

   ```text
   sudo config save -y
   sonic-cfggen -j /etc/sonic/config_db.json --var-json SCHEDULER                 # contains qos_test_shape
   sonic-cfggen -j /etc/sonic/config_db.json --var-json DSCP_TO_TC_MAP            # contains qos_test_pmap
   ```

5. **Part A - `config reload` (PTF, DUT)**

   ```text
   pkill -f send_flow.py                                                          # PTF: stop the flow before the reload
   sudo config reload -y                                                          # DUT
   ping -c 1 -W 1 10.0.0.57                                                       # DUT: repeat every 10 s, at most 10 min, until the peer answers (link and ARP are back)
   redis-cli -n 2 HGET COUNTERS_QUEUE_NAME_MAP Ethernet0:1                        # repeat every 5 s, at most 5 min, until it prints an oid
   sudo counterpoll queue interval 1000
   sudo counterpoll queue enable
   sonic-cfggen -d --var-json SCHEDULER | sort > /tmp/t15_reload_scheduler.txt
   sonic-cfggen -d --var-json QUEUE | sort > /tmp/t15_reload_queue.txt
   sonic-cfggen -d --var-json DSCP_TO_TC_MAP | sort > /tmp/t15_reload_dscp_tc.txt
   sonic-cfggen -d --var-json PORT_QOS_MAP | sort > /tmp/t15_reload_port_qos.txt
   diff /tmp/t15_before_scheduler.txt /tmp/t15_reload_scheduler.txt               # expected: no difference
   diff /tmp/t15_before_queue.txt /tmp/t15_reload_queue.txt                       # expected: no difference
   diff /tmp/t15_before_dscp_tc.txt /tmp/t15_reload_dscp_tc.txt                   # expected: no difference
   diff /tmp/t15_before_port_qos.txt /tmp/t15_reload_port_qos.txt                 # expected: no difference
   redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_SCHEDULER:*'                   # repeat every 2 s, at most 120 s, running HGET <key> SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE on each key, until one prints 1000000
   ```

   Then start the flow again (the command of step 3) and run the rate check of step 3.

   **Pass criteria:** the four diffs are empty, the SAI maximum rate `1000000` is programmed again, and queue 1 is in 7.2 to 8.8 Mbps in all three windows (the shaper is active after the reload, not only stored).

6. **Part B - `swss` restart (PTF, DUT)**

   ```text
   pkill -f send_flow.py                                                          # PTF
   sudo systemctl restart swss                                                    # DUT
   docker exec swss supervisorctl status orchagent                                # repeat every 10 s, at most 10 min, until it prints RUNNING
   ping -c 1 -W 1 10.0.0.57                                                       # repeat every 10 s, at most 10 min, until the peer answers
   redis-cli -n 2 HGET COUNTERS_QUEUE_NAME_MAP Ethernet0:1                        # repeat every 5 s, at most 5 min, until it prints an oid
   sonic-cfggen -d --var-json SCHEDULER | sort > /tmp/t15_swss_scheduler.txt
   sonic-cfggen -d --var-json QUEUE | sort > /tmp/t15_swss_queue.txt
   sonic-cfggen -d --var-json DSCP_TO_TC_MAP | sort > /tmp/t15_swss_dscp_tc.txt
   sonic-cfggen -d --var-json PORT_QOS_MAP | sort > /tmp/t15_swss_port_qos.txt
   diff /tmp/t15_before_scheduler.txt /tmp/t15_swss_scheduler.txt                 # expected: no difference
   diff /tmp/t15_before_queue.txt /tmp/t15_swss_queue.txt                         # expected: no difference
   diff /tmp/t15_before_dscp_tc.txt /tmp/t15_swss_dscp_tc.txt                     # expected: no difference
   diff /tmp/t15_before_port_qos.txt /tmp/t15_swss_port_qos.txt                   # expected: no difference
   redis-cli -n 1 KEYS 'ASIC_STATE:SAI_OBJECT_TYPE_SCHEDULER:*'                   # repeat every 2 s, at most 120 s, running HGET <key> SAI_SCHEDULER_ATTR_MAX_BANDWIDTH_RATE on each key, until one prints 1000000
   ```

   Then start the flow again (the command of step 3) and run the rate check of step 3.

   **Pass criteria:** same as part A.

7. **Stop the flow (PTF)**

   ```text
   pkill -f send_flow.py
   ```

**Expected result:**

| Step | CONFIG_DB snapshot | SAI maximum rate | Queue 1 rate (3 consecutive 30 s windows) |
|---|---|---|---|
| 3 (before the save) | recorded in `/tmp/t15_before_*.txt` | `1000000` | 7.2 to 8.8 Mbps |
| 5 (after `config reload`) | identical to the recorded snapshot | `1000000` | 7.2 to 8.8 Mbps |
| 6 (after `swss` restart) | identical to the recorded snapshot | `1000000` | 7.2 to 8.8 Mbps |

**LogAnalyzer for this case:** `config reload` and the `swss` restart write normal start-up errors (services stopping, SAI objects being removed and created). The LogAnalyzer window therefore starts after each readiness wait (the step that waits for `COUNTERS_QUEUE_NAME_MAP`) and ends at the cleanup. No exceptions are allowed inside that window.

**Cleanup:**

```text
pkill -f send_flow.py                                                          # PTF
sonic-db-cli CONFIG_DB HSET "QUEUE|Ethernet0|1" scheduler scheduler.0            # DUT: the value noted in step 1 (use HDEL "QUEUE|Ethernet0|1" scheduler if it was empty)
sonic-db-cli CONFIG_DB HSET "PORT_QOS_MAP|Ethernet16" dscp_to_tc_map AZURE
sonic-db-cli CONFIG_DB DEL "SCHEDULER|qos_test_shape"
sonic-db-cli CONFIG_DB DEL "DSCP_TO_TC_MAP|qos_test_pmap"
sudo cp /tmp/config_db_t15_orig.json /etc/sonic/config_db.json
sonic-cfggen -d --var-json SCHEDULER                                           # no qos_test_shape in the output
sonic-cfggen -d --var-json DSCP_TO_TC_MAP                                      # no qos_test_pmap in the output
```

### Test case # 16 - Lossless priority chain audit for DSCP 3 and DSCP 4 (read-only)

**Topology:** T0 and T1  
**Purpose:** Verify, port by port, that the DSCP -> TC -> PG chain, the DSCP -> PFC priority map, `pfc_enable`, the PFC priority -> queue map and the lossless buffer profiles agree with each other for the lossless DSCPs 3 and 4 on the exact ingress and egress ports of this plan. A map that is correct in `AZURE` but not bound to a port, or a lossless profile present on `Ethernet0` but not on the ingress port, is only found by reading the port itself. Cases 18 and 19 rely on this chain, so run this case first. It changes nothing and sends no traffic.

#### Prerequisites

- "Setup of DUT switch" is done; the DUT is on its default QoS configuration. No PTF step is used.
- Table names are the CONFIG_DB names of the release (`DSCP_TO_FC_MAP`, `TC_TO_PRIORITY_GROUP_MAP`, `MAP_PFC_PRIORITY_TO_QUEUE`). If a field or table is absent, record it; it is reported, not guessed.
Lossless chain of DSCP 3 and 4 (each step is a separate table; do not assume one follows from another):

| Step | Table | Bound on |
|---|---|---|
| DSCP -> TC | `DSCP_TO_TC_MAP` | ingress port |
| TC -> priority group | `TC_TO_PRIORITY_GROUP_MAP` | ingress port |
| DSCP -> PFC priority | `DSCP_TO_FC_MAP` (a separate map, not derived from the TC) | ingress port |
| PFC enabled priorities | `pfc_enable` = `3,4` | `PORT_QOS_MAP\|<port>` |
| PFC priority -> queue | `MAP_PFC_PRIORITY_TO_QUEUE` | egress port |
| TC -> queue | `TC_TO_QUEUE_MAP` | egress port |

PG 3 and queue 3 are equal only because the default maps are identity maps.

#### Interfaces and datapath of this case

| Item | T0 | T1 |
|---|---|---|
| Ingress port read | `Ethernet8` | `Ethernet64` |
| Egress port read | `Ethernet0` | `Ethernet0` |

No packet is sent, so there is no flow table and no PTF command.

#### Configuration in force (read only)

```text
PORT_QOS_MAP|Ethernet8   dscp_to_tc_map, tc_to_pg_map, dscp_to_fc_map, pfc_enable      (ingress side of the chain)
PORT_QOS_MAP|Ethernet0  tc_to_queue_map, pfc_to_queue_map, pfc_enable                 (egress side of the chain)
BUFFER_PG|Ethernet8|3-4  profile                                                       (ingress PG profile, lossless)
BUFFER_QUEUE|Ethernet0|3-4 profile                                                    (egress queue profile, lossless)
```

#### Test procedure

1. **Read the chain of DSCP 3, 4 and 8 (DUT)**

   Each command prints one value of the chain; the expected output is in the comment. If a binding prints a map name other than `AZURE`, use that name in the following commands.

   ```text
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet8" dscp_to_tc_map           # [DSCP_TO_TC_MAP|AZURE]
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|AZURE" 3                          # 3
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|AZURE" 4                          # 4
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_TC_MAP|AZURE" 8                          # 0 (lossy control)
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet8" tc_to_pg_map             # [TC_TO_PRIORITY_GROUP_MAP|AZURE]
   sonic-db-cli CONFIG_DB HGET "TC_TO_PRIORITY_GROUP_MAP|AZURE" 3                # 3
   sonic-db-cli CONFIG_DB HGET "TC_TO_PRIORITY_GROUP_MAP|AZURE" 4                # 4
   sonic-db-cli CONFIG_DB HGET "TC_TO_PRIORITY_GROUP_MAP|AZURE" 0                # 0
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet8" dscp_to_fc_map           # [DSCP_TO_FC_MAP|AZURE]
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_FC_MAP|AZURE" 3                          # 3 (the PFC priority; the value on your image may differ)
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_FC_MAP|AZURE" 4                          # 4 (same rule)
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_FC_MAP|AZURE" 8                          # not 3 and not 4
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet0" tc_to_queue_map          # [TC_TO_QUEUE_MAP|AZURE]
   sonic-db-cli CONFIG_DB HGET "TC_TO_QUEUE_MAP|AZURE" 3                         # 3
   sonic-db-cli CONFIG_DB HGET "TC_TO_QUEUE_MAP|AZURE" 4                         # 4
   sonic-db-cli CONFIG_DB HGET "TC_TO_QUEUE_MAP|AZURE" 0                         # 0
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet0" pfc_to_queue_map         # [MAP_PFC_PRIORITY_TO_QUEUE|AZURE]
   sonic-db-cli CONFIG_DB HGET "MAP_PFC_PRIORITY_TO_QUEUE|AZURE" 3               # 3 (the queue paused by PFC priority 3)
   sonic-db-cli CONFIG_DB HGET "MAP_PFC_PRIORITY_TO_QUEUE|AZURE" 4               # 4
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet8" pfc_enable              # 3,4
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet0" pfc_enable              # 3,4
   ```

   Expected chain on the supplied configuration:

   ```text
   DSCP 3: TC=3 PG=3 PFC_prio=3 egress_queue=3 queue_paused_by_PFC_prio=3 pfc_enable(in)=3,4 pfc_enable(eg)=3,4
   DSCP 4: TC=4 PG=4 PFC_prio=4 egress_queue=4 queue_paused_by_PFC_prio=4 pfc_enable(in)=3,4 pfc_enable(eg)=3,4
   DSCP 8: TC=0 PG=0 PFC_prio=<not 3 or 4> egress_queue=0 pfc_enable(in)=3,4 pfc_enable(eg)=3,4
   ```

2. **Read the buffer profiles of the exact ports and the queue scheduler (DUT)**

   ```text
   sonic-db-cli CONFIG_DB KEYS "BUFFER_PG|Ethernet8|*"
   sonic-db-cli CONFIG_DB HGET "BUFFER_PG|Ethernet8|3-4" profile                          # ingress PG 3-4 profile, for example [BUFFER_PROFILE|pg_lossless_100000_5m_profile]
   sonic-db-cli CONFIG_DB HGET "BUFFER_PROFILE|pg_lossless_100000_5m_profile" xoff        # write the profile name printed above; lossless profile: non-empty and above 0
   sonic-db-cli CONFIG_DB KEYS "BUFFER_QUEUE|Ethernet0|*"
   sonic-db-cli CONFIG_DB HGET "BUFFER_QUEUE|Ethernet0|3-4" profile                       # egress queue 3-4 profile, for example [BUFFER_PROFILE|egress_lossless_profile]
   sonic-db-cli CONFIG_DB HGET "QUEUE|Ethernet0|3" scheduler                              # record: empty = default scheduler of the port
   sonic-db-cli CONFIG_DB HGETALL "TC_TO_DSCP_MAP|AZURE"                                  # record: present or empty (no TC 3 remarking expected)
   ```

3. **Check that the ASIC holds the same port bindings (DUT)**

   ```text
   redis-cli -n 2 HGET COUNTERS_PORT_NAME_MAP Ethernet8                           # port oid, for example oid:0x1000000000007
   redis-cli -n 1 HGET "ASIC_STATE:SAI_OBJECT_TYPE_PORT:oid:0x1000000000007" SAI_PORT_ATTR_QOS_TC_TO_PRIORITY_GROUP_MAP     # a map oid
   redis-cli -n 1 HGET "ASIC_STATE:SAI_OBJECT_TYPE_PORT:oid:0x1000000000007" SAI_PORT_ATTR_PRIORITY_FLOW_CONTROL            # bitmask of the enabled priorities, 24 for 3,4
   redis-cli -n 2 HGET COUNTERS_PORT_NAME_MAP Ethernet0                           # port oid, for example oid:0x1000000000002
   redis-cli -n 1 HGET "ASIC_STATE:SAI_OBJECT_TYPE_PORT:oid:0x1000000000002" SAI_PORT_ATTR_QOS_PFC_PRIORITY_TO_QUEUE_MAP   # a map oid
   show pfc counters                                                              # record; nothing is sent, nothing changes
   ```

   The commands use the example port oids shown in the comments: write the oids printed by the `COUNTERS_PORT_NAME_MAP` commands instead. An attribute that the platform does not program prints empty; record it (it is not a failure of this case).

**Pass criteria:**

| Check | Must be |
|---|---|
| DSCP 3 | TC 3, PG 3, egress queue 3 (the identity mapping of the supplied configuration; if the image prints other values, record them and use them in cases 18 and 19) |
| DSCP 4 | TC 4, PG 4, egress queue 4 (same rule) |
| PFC priority of DSCP 3 and DSCP 4 | defined, and contained in `pfc_enable` of the ingress port and of `Ethernet0` |
| Queue paused by that PFC priority | equals the egress queue of the same DSCP (`queue_paused_by_PFC_prio` = `egress_queue`) |
| DSCP 8 | PFC priority not in `pfc_enable` (lossy) |
| `BUFFER_PG\|Ethernet8\|3-4` | exists, profile has `xoff` above 0 (lossless). A missing key is reported as a configuration finding of the ingress port. |
| `BUFFER_QUEUE\|Ethernet0\|3-4` | exists (lossless egress profile) |
| LogAnalyzer, `show pfc counters` | no new errors; no counter changes (no traffic) |

**Cleanup:** none (nothing was changed).

### Test case # 17 - Runtime change of TC_TO_PRIORITY_GROUP_MAP and DSCP_TO_FC_MAP is programmed into the ASIC

**Topology:** T0 and T1  
**Purpose:** Verify that a new `TC_TO_PRIORITY_GROUP_MAP` and a new `DSCP_TO_FC_MAP`, bound at runtime to ingress port 2 (which carries no lossless traffic), are programmed into the ASIC (`SAI_PORT_ATTR_QOS_TC_TO_PRIORITY_GROUP_MAP`, `SAI_PORT_ATTR_QOS_DSCP_TO_FORWARDING_CLASS_MAP`), that a lossy flow through that port is still forwarded on the same queue without drops or PFC, and that restoring the original bindings restores the original ASIC maps. The PTF cannot observe the PG or PFC priority of a packet on the wire, so the verdict is the ASIC programming plus the absence of a side effect on the data path. No community test changes either map at runtime.

#### Prerequisites

- "Setup of DUT switch" and "Setup of PTF host" are done; the DUT is on its default QoS configuration; no other test traffic is running.
- The platform programs these two port attributes. If a port attribute prints empty before the change (step 1), skip that half and record "not programmed on this platform".
- Only ingress port 2 is rebound; the shared `AZURE` maps and every other port are not touched.

#### Interfaces and datapath of this case

| Item | T0 | T1 |
|---|---|---|
| Port whose maps are rebound | `Ethernet16` | `Ethernet68` |
| PTF interface / ingress port of flow F2 | `eth4` -> DUT `Ethernet16` | `eth17` -> DUT `Ethernet68` |
| IP source of F2 | `192.168.0.101` | `10.0.0.35` |
| DUT egress port | `Ethernet0` | `Ethernet0` |

```text
T0: PTF eth4 -> DUT Ethernet16 -> Vlan1000 -> route 198.51.100.10/32 via 10.0.0.57 -> PortChannel101 -> DUT Ethernet0 -> ARISTA01T1
T1: PTF eth17 -> DUT Ethernet68 -> route 198.51.100.10/32 via 10.0.0.1 -> DUT Ethernet0 -> ARISTA01T2
```

#### Configuration in force (what is on the DUT when the case starts, and what this case changes)

```text
BEFORE (default)                                      steps 2-3 (this case)
PORT_QOS_MAP|Ethernet16 tc_to_pg_map   = AZURE         = qos_test_pgmap   (copy of AZURE, TC 1 -> a different PG)
PORT_QOS_MAP|Ethernet16 dscp_to_fc_map = AZURE         = qos_test_fcmap   (copy of AZURE, DSCP 18 -> a different PFC priority)
```

| Flow | Enters | DSCP | TC | Egress | Queue | Offered | Counter row on `Ethernet0` |
|---|---|---|---|---|---|---|---|
| F2 | `Ethernet16` | 18 (TOS `0x48`) | 1 | `Ethernet0` | 1 | 10000 packets (1000 pps for 10 s) | `UC1` |

#### DUT configuration

| Step | Change |
|---|---|
| 2 | create `TC_TO_PRIORITY_GROUP_MAP\|qos_test_pgmap`, bind it to `Ethernet16` |
| 3 | create `DSCP_TO_FC_MAP\|qos_test_fcmap`, bind it to `Ethernet16` |
| 5 | rebind the original maps, delete the two test maps |

#### PTF traffic (10 seconds)

| Flow | PTF iface | Source IP | Destination IP | DSCP (TOS) | Frame size | Rate | Duration | Expected |
|---|---|---|---|---|---|---|---|---|
| F2 | `eth4` | `192.168.0.101` | `198.51.100.10` | 18 (`0x48`) | 1000 bytes | 1000 pps | 10 s | about 10000 packets on queue 1 |

```text
python3 /tmp/send_flow.py --iface eth4 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.101 --dst-ip 198.51.100.10 --dscp 18 --pps 1000 --payload 958 --duration 10
```

#### Test procedure

1. **Record the original bindings and the ASIC objects (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet16" tc_to_pg_map             # expected [TC_TO_PRIORITY_GROUP_MAP|AZURE]
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet16" dscp_to_fc_map           # expected [DSCP_TO_FC_MAP|AZURE]
   sonic-db-cli CONFIG_DB HGETALL "TC_TO_PRIORITY_GROUP_MAP|AZURE"                # note the pairs; default 0->0, 1->0, 2->0, 3->3, 4->4, 5->0, 6->0, 7->7
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_FC_MAP|AZURE" 18                          # note the PFC priority of DSCP 18
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_FC_MAP|AZURE" 3                           # note, default 3
   sonic-db-cli CONFIG_DB HGET "DSCP_TO_FC_MAP|AZURE" 4                           # note, default 4
   redis-cli -n 2 HGET COUNTERS_PORT_NAME_MAP Ethernet16                          # port oid, for example oid:0x1000000000009
   redis-cli -n 1 HGET "ASIC_STATE:SAI_OBJECT_TYPE_PORT:oid:0x1000000000009" SAI_PORT_ATTR_QOS_TC_TO_PRIORITY_GROUP_MAP           # note the pg map oid, for example oid:0x1b000000000d10
   redis-cli -n 1 HGET "ASIC_STATE:SAI_OBJECT_TYPE_PORT:oid:0x1000000000009" SAI_PORT_ATTR_QOS_DSCP_TO_FORWARDING_CLASS_MAP      # note the fc map oid, for example oid:0x1b000000000d11
   ```

   The commands below use the example port oid `oid:0x1000000000009`: write the port oid printed above instead. The new values chosen for this case are PG 1 for TC 1 (use 2 if the noted PG of TC 1 is already 1) and PFC priority 2 for DSCP 18 (use 1 if the noted value is already 2); the commands below use 1 and 2. If a map attribute prints empty, skip that half and record "not programmed on this platform".

2. **Bind a modified TC to PG map to ingress port 2 and check the ASIC (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HSET "TC_TO_PRIORITY_GROUP_MAP|qos_test_pgmap" 0 0 1 1 2 0 3 3 4 4 5 0 6 0 7 7       # copy of the noted AZURE pairs, with TC 1 -> PG 1
   sonic-db-cli CONFIG_DB HSET "PORT_QOS_MAP|Ethernet16" tc_to_pg_map "[TC_TO_PRIORITY_GROUP_MAP|qos_test_pgmap]"
   redis-cli -n 1 HGET "ASIC_STATE:SAI_OBJECT_TYPE_PORT:oid:0x1000000000009" SAI_PORT_ATTR_QOS_TC_TO_PRIORITY_GROUP_MAP           # repeat every 2 s, at most 30 s, until the oid differs from the one noted in step 1; note the new oid
   redis-cli -n 1 HGET "ASIC_STATE:SAI_OBJECT_TYPE_QOS_MAP:oid:0x1b000000000d20" SAI_QOS_MAP_ATTR_MAP_TO_VALUE_LIST             # the new map oid; expected: TC 1 -> PG 1 and TC 3 -> PG 3
   ```

   **Pass criteria:** the port attribute changes to a new map oid; in that map TC 1 has PG 1 and TC 3 keeps PG 3 (the lossless entry is copied unchanged).

3. **Bind a modified DSCP to FC map to ingress port 2 and check the ASIC (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HSET "DSCP_TO_FC_MAP|qos_test_fcmap" 3 3 4 4 18 2                                  # the lossless DSCP 3 and 4 copied from AZURE, DSCP 18 -> PFC priority 2
   sonic-db-cli CONFIG_DB HSET "PORT_QOS_MAP|Ethernet16" dscp_to_fc_map "[DSCP_TO_FC_MAP|qos_test_fcmap]"
   redis-cli -n 1 HGET "ASIC_STATE:SAI_OBJECT_TYPE_PORT:oid:0x1000000000009" SAI_PORT_ATTR_QOS_DSCP_TO_FORWARDING_CLASS_MAP      # repeat every 2 s, at most 30 s, until the oid differs from the one noted in step 1; note the new oid
   redis-cli -n 1 HGET "ASIC_STATE:SAI_OBJECT_TYPE_QOS_MAP:oid:0x1b000000000d21" SAI_QOS_MAP_ATTR_MAP_TO_VALUE_LIST             # the new map oid; expected: DSCP 18 -> forwarding class 2
   ```

   Only DSCP 3, 4 and 18 are in the new map: Ethernet16 carries no other DSCP in this case.

   **Pass criteria:** the port attribute changes to a new map oid; in that map DSCP 18 has forwarding class 2 (the PFC priority).

4. **Data path through the port with the new maps (DUT, PTF)**

   ```text
   sonic-clear queuecounters                                                      # DUT
   show pfc counters                                                              # DUT: note the whole table
   python3 /tmp/send_flow.py --iface eth4 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.101 --dst-ip 198.51.100.10 --dscp 18 --pps 1000 --payload 958 --duration 10      # PTF
   show queue counters Ethernet0                                                  # DUT: repeat every 2 s, at most 30 s, until UC1 is at least 9900
   show pfc counters                                                              # DUT: compare with the table noted before the traffic
   ```

   **Pass criteria:** F2 is counted on queue 1 (UC1 at least 9900 packets), the drop column of UC1 stays 0, and `show pfc counters` is the same as before the traffic: remapping the PG and the PFC priority of a lossy TC and DSCP must not move the packet to another queue and must not cause a pause.

5. **Restore the original bindings and check the ASIC (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HSET "PORT_QOS_MAP|Ethernet16" tc_to_pg_map "[TC_TO_PRIORITY_GROUP_MAP|AZURE]"
   sonic-db-cli CONFIG_DB HSET "PORT_QOS_MAP|Ethernet16" dscp_to_fc_map "[DSCP_TO_FC_MAP|AZURE]"
   sonic-db-cli CONFIG_DB DEL "TC_TO_PRIORITY_GROUP_MAP|qos_test_pgmap"
   sonic-db-cli CONFIG_DB DEL "DSCP_TO_FC_MAP|qos_test_fcmap"
   redis-cli -n 1 HGET "ASIC_STATE:SAI_OBJECT_TYPE_PORT:oid:0x1000000000009" SAI_PORT_ATTR_QOS_TC_TO_PRIORITY_GROUP_MAP           # repeat every 2 s, at most 30 s, until it prints the oid noted in step 1
   redis-cli -n 1 HGET "ASIC_STATE:SAI_OBJECT_TYPE_PORT:oid:0x1000000000009" SAI_PORT_ATTR_QOS_DSCP_TO_FORWARDING_CLASS_MAP      # same check
   ```

   **Pass criteria:** both port attributes read the original map oids again.

**Expected result:**

| Step | Expected |
|---|---|
| 2 | port attribute changes to a new map oid; TC 1 -> new PG, TC 3 -> PG 3 in the ASIC map |
| 3 | port attribute changes to a new map oid; DSCP 18 -> new PFC priority in the ASIC map (half skipped and recorded when the attribute is not programmed) |
| 4 | F2 on queue 1 (at least 9900 packets), queue 1 drops and `show pfc counters` unchanged |
| 5 | both port attributes read the original oids |

**LogAnalyzer exceptions for this case:** none.

**Cleanup:**

```text
sonic-db-cli CONFIG_DB HSET "PORT_QOS_MAP|Ethernet16" tc_to_pg_map "[TC_TO_PRIORITY_GROUP_MAP|AZURE]"
sonic-db-cli CONFIG_DB HSET "PORT_QOS_MAP|Ethernet16" dscp_to_fc_map "[DSCP_TO_FC_MAP|AZURE]"
sonic-db-cli CONFIG_DB DEL "TC_TO_PRIORITY_GROUP_MAP|qos_test_pgmap"
sonic-db-cli CONFIG_DB DEL "DSCP_TO_FC_MAP|qos_test_fcmap"
sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet16" tc_to_pg_map                        # [TC_TO_PRIORITY_GROUP_MAP|AZURE]
sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet16" dscp_to_fc_map                      # [DSCP_TO_FC_MAP|AZURE]
```

Run `sudo config qos reload` if the bindings differ from the saved ones.

### Test case # 18 - PFC pause frame received on the egress port stops only the mapped queue

**Topology:** T0 and T1  
**Purpose:** Verify that a PFC pause frame for priority 3 received on the egress port `Ethernet0` stops the queue that `pfc_to_queue_map` assigns to priority 3 (queue 3), while a flow on another queue (queue 0) keeps being served, that the received pause is counted in `show pfc counters`, that the queue resumes when the pause ends, and that a pause for a priority that is not enabled (6) does not stop queue 3. The existing `tests/qos` SAI tests generate PFC from the DUT (XOFF thresholds, headroom); `tests/pfcwd` pauses a queue with a storm to test the watchdog. Neither checks the received-pause to queue mapping itself.

#### Prerequisites

- "Setup of DUT switch" and "Setup of PTF host" are done (including the PFC sender `/tmp/send_pfc.py` of "Setup of PTF host" step 3); the DUT is on its default QoS configuration; case 16 was run and DSCP 3 is on queue 3.
- The PTF-to-DUT path must deliver PFC (MAC control) frames: some bridges drop the reserved destination `01:80:c2:00:00:01`. Step 2 proves delivery; if it fails, skip cases 18 and 19 and record "PFC frames from the PTF do not reach the DUT".
- The PFC watchdog would see the queue as stuck (detection time is usually 200 ms) and act, so it is switched off on `Ethernet0` for this case only and restored in the cleanup.
- Traffic is small on purpose (100 packets per second, 60-byte frames) so the queue held by the pause stays far below the ingress XOFF threshold: the PTF does not honour a PFC pause sent by the DUT.

#### Interfaces and datapath of this case

| Item | T0 | T1 |
|---|---|---|
| PTF interface / ingress port of F3 and F0 | `eth2` -> DUT `Ethernet8` | `eth16` -> DUT `Ethernet64` |
| IP source of F3 and F0 | `192.168.0.100` | `10.0.0.33` |
| PTF interface that sends the PFC frames | `eth0` -> DUT `Ethernet0` | `eth0` -> DUT `Ethernet0` |
| Test route (setup step 3) | `198.51.100.10/32` via `10.0.0.57` | `198.51.100.10/32` via `10.0.0.1` |

```text
data:  PTF eth2 -> DUT Ethernet8 -> route 198.51.100.10/32 via 10.0.0.57 -> DUT Ethernet0 (queue 3 for F3, queue 0 for F0)
pause: PTF eth0 -> DUT Ethernet0 (PFC frame, priority 3)  ->  queue paused = MAP_PFC_PRIORITY_TO_QUEUE|AZURE[3] = queue 3
```

#### Configuration in force (what is on the DUT when the case starts, and what this case changes)

```text
PORT_QOS_MAP|Ethernet0  pfc_enable = 3,4, pfc_to_queue_map = AZURE (priority 3 -> queue 3)     (not changed)
PFC_WD|Ethernet0        recorded, deleted for the case, restored in the cleanup
```

| Flow | Enters | DSCP | TC | Egress | Queue | Offered | Counter row on `Ethernet0` |
|---|---|---|---|---|---|---|---|
| F3 | `Ethernet8` | 3 (TOS `0x0c`) | 3 | `Ethernet0` | 3 (lossless) | 1200 packets (100 pps for 12 s) | `UC3` |
| F0 | `Ethernet8` | 8 (TOS `0x20`) | 0 | `Ethernet0` | 0 | 1200 packets (100 pps for 12 s) | `UC0` |

#### PTF traffic

| Flow | PTF iface | Source IP | Destination IP | DSCP (TOS) | Frame size | Rate | Duration |
|---|---|---|---|---|---|---|---|
| F3 | `eth2` | `192.168.0.100` | `198.51.100.10` | 3 (`0x0c`) | 60 bytes (payload 18) | 100 pps | 12 s |
| F0 | `eth2` | `192.168.0.100` | `198.51.100.10` | 8 (`0x20`) | 60 bytes (payload 18) | 100 pps | 12 s |
| PFC pause | `eth0` | - | - | - | 60 bytes | 2000 frames/s, quanta 65535 | 5 s |

```text
python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 3 --pps 100 --payload 18 --duration 12 &
python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 8 --pps 100 --payload 18 --duration 12 &
python3 /tmp/send_pfc.py --iface eth0 --prio 3 --duration 5
```

#### Test procedure

1. **Record the watchdog state and confirm that priority 3 pauses queue 3 (DUT)**

   ```text
   redis-cli -n 4 HGETALL "PFC_WD|Ethernet0"                                      # note every field and value; empty output = watchdog not enabled on this port
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet0" pfc_to_queue_map          # expected [MAP_PFC_PRIORITY_TO_QUEUE|AZURE]
   redis-cli -n 4 HGET "MAP_PFC_PRIORITY_TO_QUEUE|AZURE" 3                        # expected 3
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet0" pfc_enable                # expected 3,4
   ```

   **Pass criteria:** priority 3 maps to queue 3 and is in `pfc_enable`; otherwise stop and record the real mapping.

2. **Switch the watchdog off on `Ethernet0` and prove that the DUT receives PTF pause frames (DUT, PTF)**

   ```text
   redis-cli -n 4 DEL "PFC_WD|Ethernet0"                                         # DUT
   show pfc counters                                                              # DUT: note the Rx value of Ethernet0, column PFC3
   python3 /tmp/send_pfc.py --iface eth0 --prio 3 --duration 2                    # PTF
   show pfc counters                                                              # DUT: repeat every 2 s, at most 20 s, until the value changes
   ```

   **Pass criteria:** the Rx pause counter of `Ethernet0` PFC3 rises by at least 100. If not, the frames do not reach the DUT: skip cases 18 and 19 (gated).

3. **Pause the lossless queue while two flows run (DUT, PTF)**

   ```text
   sonic-clear queuecounters                                                      # DUT
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 3 --pps 100 --payload 18 --duration 12 &     # PTF
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 8 --pps 100 --payload 18 --duration 12 &     # PTF
   show queue counters Ethernet0                                                  # DUT: repeat every 2 s until UC3 and UC0 are both at least 100 (at most 20 s)
   show pfc counters                                                              # DUT: note the Rx value of Ethernet0, column PFC3
   python3 /tmp/send_pfc.py --iface eth0 --prio 3 --duration 5 &                  # PTF
   show pfc counters                                                              # DUT: repeat every 1 s until the Rx value is at least 100 higher (the pause is active)
   show queue counters Ethernet0                                                  # DUT: note UC3 and UC0 (value A)
   # wait 2 s
   show queue counters Ethernet0                                                  # DUT: note UC3 and UC0 (value B)
   ```

   **Pass criteria:** UC3 gained at most 10 packets between A and B (held by the pause) and UC0 gained at least 150 (F0 at 100 pps for 2 s is about 200, the pause does not touch it).

4. **The queue resumes after the pause (DUT)**

   ```text
   show queue counters Ethernet0                                                  # DUT: repeat every 2 s, at most 30 s, until UC3 is at least 1140 (95% of the 1200 packets of F3)
   show pfc counters
   ```

   **Pass criteria:** UC3 reaches at least 1140 packets after the pause ended and its drop column stays 0 (the packets held by the pause were sent, nothing was lost). If UC3 stays lower, check `show pfc counters` for PFC sent by the DUT on the ingress port: the PTF does not honour it, so a shortfall is then recorded as the platform XOFF behaviour, not as a failure of the received-pause mapping.

5. **Negative control: a pause for a priority that is not enabled does not stop queue 3 (DUT, PTF)**

   ```text
   sonic-clear queuecounters                                                      # DUT
   python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 3 --pps 100 --payload 18 --duration 12 &     # PTF
   python3 /tmp/send_pfc.py --iface eth0 --prio 6 --duration 5 &                  # PTF
   show queue counters Ethernet0                                                  # DUT: repeat every 2 s until UC3 is at least 100, note UC3 (value A)
   # wait 2 s
   show queue counters Ethernet0                                                  # DUT: note UC3 (value B)
   ```

   **Pass criteria:** UC3 gained at least 150 between A and B (the pause of priority 6 does not touch queue 3).

**Expected result:**

| Step | Expected |
|---|---|
| 1 | priority 3 -> queue 3, `pfc_enable` is `3,4` |
| 2 | Rx pause counter of PFC3 up by at least 100 |
| 3 | queue 3 held (at most 10 in 2 s), queue 0 served (at least 150), Rx counter of PFC3 rising |
| 4 | queue 3 resumes and reaches at least 1140 packets, queue 3 drops unchanged |
| 5 | pause of priority 6: queue 3 keeps counting (at least 150 in 2 s) |

**LogAnalyzer exceptions for this case:** none. A PFC watchdog line for `Ethernet0` during the pause means the watchdog was not switched off in step 2 and fails the case.

**Cleanup:**

```text
pkill -f send_flow.py ; pkill -f send_pfc.py                                       # PTF
redis-cli -n 4 HSET "PFC_WD|Ethernet0" <field> <value>                             # DUT: one command per field noted in step 1; skip if the watchdog was not enabled
redis-cli -n 4 HGETALL "PFC_WD|Ethernet0"                                          # same as noted in step 1
```

### Test case # 19 - Runtime change of pfc_to_queue_map retargets the pause to another queue

**Topology:** T0 and T1  
**Purpose:** Verify that rebinding `PORT_QOS_MAP|Ethernet0` `pfc_to_queue_map` at runtime to a new `MAP_PFC_PRIORITY_TO_QUEUE` (priority 3 -> queue 2 instead of queue 3) is programmed into the ASIC (`SAI_PORT_ATTR_QOS_PFC_PRIORITY_TO_QUEUE_MAP`) and moves the pause: after the change a PFC pause for priority 3 stops queue 2 and leaves queue 3 running; after restoring the original map it stops queue 3 again. Case 18 is the baseline (priority 3 stops queue 3); this case proves the mapping, not a fixed queue number.

#### Prerequisites

- Case 18 passed in the same session: PFC frames from the PTF reach the DUT, and priority 3 pauses queue 3.
- "Setup of DUT switch" and "Setup of PTF host" (with the PFC sender) are done; the DUT is on its default QoS configuration.
- The platform applies a runtime rebinding of `pfc_to_queue_map`. If the ASIC port attribute of step 3 does not change, record the platform as gated and stop (run the cleanup).
- The PFC watchdog is switched off on `Ethernet0` for this case exactly as in case 18 steps 1 and 2 and restored in the cleanup.

#### Interfaces and datapath of this case

| Item | T0 | T1 |
|---|---|---|
| PTF interface / ingress port of F3 and F2 | `eth2` -> DUT `Ethernet8` | `eth16` -> DUT `Ethernet64` |
| IP source of F3 and F2 | `192.168.0.100` | `10.0.0.33` |
| PTF interface that sends the PFC frames | `eth0` -> DUT `Ethernet0` | `eth0` -> DUT `Ethernet0` |
| Test route (setup step 3) | `198.51.100.10/32` via `10.0.0.57` | `198.51.100.10/32` via `10.0.0.1` |

```text
data:  PTF eth2 -> DUT Ethernet8 -> route 198.51.100.10/32 via 10.0.0.57 -> DUT Ethernet0 (queue 3 for F3, queue 2 for F2)
pause: PTF eth0 -> DUT Ethernet0 (PFC frame, priority 3)
```

#### Configuration in force (what is on the DUT when the case starts, and what this case changes)

```text
BEFORE (default)                                          step 3 (this case)
PORT_QOS_MAP|Ethernet0 pfc_to_queue_map = AZURE           = qos_test_pfcq
  (priority 3 -> queue 3)                                   MAP_PFC_PRIORITY_TO_QUEUE|qos_test_pfcq = copy of AZURE with priority 3 -> queue 2
```

| Flow | Enters | DSCP | TC | Egress | Queue | Offered | Counter row on `Ethernet0` |
|---|---|---|---|---|---|---|---|
| F3 | `Ethernet8` | 3 (TOS `0x0c`) | 3 | `Ethernet0` | 3 | 100 pps for 12 s | `UC3` |
| F2 | `Ethernet8` | 5 (TOS `0x14`) | 2 | `Ethernet0` | 2 | 100 pps for 12 s | `UC2` |

#### PTF traffic

| Flow | PTF iface | Source IP | Destination IP | DSCP (TOS) | Frame size | Rate | Duration |
|---|---|---|---|---|---|---|---|
| F3 | `eth2` | `192.168.0.100` | `198.51.100.10` | 3 (`0x0c`) | 60 bytes | 100 pps | 12 s |
| F2 | `eth2` | `192.168.0.100` | `198.51.100.10` | 5 (`0x14`) | 60 bytes | 100 pps | 12 s |
| PFC pause | `eth0` | - | - | - | 60 bytes | 2000 frames/s | 5 s |

```text
python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 3 --pps 100 --payload 18 --duration 12 &
python3 /tmp/send_flow.py --iface eth2 --dst-mac 00:11:22:33:44:55 --src-ip 192.168.0.100 --dst-ip 198.51.100.10 --dscp 5 --pps 100 --payload 18 --duration 12 &
python3 /tmp/send_pfc.py --iface eth0 --prio 3 --duration 5
```

#### Test procedure

1. **Save the state, switch the watchdog off, create the new map (DUT)**

   ```text
   redis-cli -n 4 HGETALL "PFC_WD|Ethernet0"                                      # note every field and value; empty output = watchdog not enabled
   redis-cli -n 4 DEL "PFC_WD|Ethernet0"
   sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet0" pfc_to_queue_map          # expected [MAP_PFC_PRIORITY_TO_QUEUE|AZURE]
   redis-cli -n 4 HGETALL "MAP_PFC_PRIORITY_TO_QUEUE|AZURE"                       # expected 0->0, 1->1, 2->2, 3->3, 4->4, 5->5, 6->6, 7->7
   redis-cli -n 4 HSET "MAP_PFC_PRIORITY_TO_QUEUE|qos_test_pfcq" 0 0
   redis-cli -n 4 HSET "MAP_PFC_PRIORITY_TO_QUEUE|qos_test_pfcq" 1 1
   redis-cli -n 4 HSET "MAP_PFC_PRIORITY_TO_QUEUE|qos_test_pfcq" 2 2
   redis-cli -n 4 HSET "MAP_PFC_PRIORITY_TO_QUEUE|qos_test_pfcq" 3 2
   redis-cli -n 4 HSET "MAP_PFC_PRIORITY_TO_QUEUE|qos_test_pfcq" 4 4
   redis-cli -n 4 HSET "MAP_PFC_PRIORITY_TO_QUEUE|qos_test_pfcq" 5 5
   redis-cli -n 4 HSET "MAP_PFC_PRIORITY_TO_QUEUE|qos_test_pfcq" 6 6
   redis-cli -n 4 HSET "MAP_PFC_PRIORITY_TO_QUEUE|qos_test_pfcq" 7 7
   redis-cli -n 2 HGET COUNTERS_PORT_NAME_MAP Ethernet0                           # port oid, for example oid:0x1000000000002
   redis-cli -n 1 HGET "ASIC_STATE:SAI_OBJECT_TYPE_PORT:oid:0x1000000000002" SAI_PORT_ATTR_QOS_PFC_PRIORITY_TO_QUEUE_MAP     # note the map oid before the change, for example oid:0x14000000000d30
   ```

   Use the port oid printed by the first `redis-cli -n 2` command in the following commands in place of the example `oid:0x1000000000002`.

2. **Baseline: the pause stops queue 3 (DUT, PTF)**

   Run case 18 step 3 with F3 (DSCP 3) and F2 (DSCP 5): UC3 gains at most 10 packets in the 2 s window while paused, UC2 gains at least 150.

3. **Rebind the map and check the ASIC (DUT)**

   ```text
   sonic-db-cli CONFIG_DB HSET "PORT_QOS_MAP|Ethernet0" pfc_to_queue_map "[MAP_PFC_PRIORITY_TO_QUEUE|qos_test_pfcq]"
   redis-cli -n 1 HGET "ASIC_STATE:SAI_OBJECT_TYPE_PORT:oid:0x1000000000002" SAI_PORT_ATTR_QOS_PFC_PRIORITY_TO_QUEUE_MAP     # repeat every 2 s, at most 30 s, until the oid differs from the one noted in step 1; note the new oid
   redis-cli -n 1 HGETALL "ASIC_STATE:SAI_OBJECT_TYPE_QOS_MAP:oid:0x14000000000d31"                                         # the new map oid; expected priority 3 -> queue 2
   ```

   **Pass criteria:** the ASIC port attribute changes to a new oid and the new map has priority 3 -> queue 2.

4. **The pause now stops queue 2 and not queue 3 (DUT, PTF)**

   Repeat case 18 step 3 (start F3 and F2, wait until both are counted, send the pause for priority 3 for 5 s, sample 2 s while the PFC3 Rx counter rises) with UC2 in place of UC0.

   **Pass criteria:** UC2 gained at most 10 packets in the 2 s window (held), UC3 gained at least 150 (not paused), and after the pause UC2 reaches at least 1140 packets with no drops.

5. **Restore the original map and repeat the pause (DUT, PTF)**

   ```text
   sonic-db-cli CONFIG_DB HSET "PORT_QOS_MAP|Ethernet0" pfc_to_queue_map "[MAP_PFC_PRIORITY_TO_QUEUE|AZURE]"
   redis-cli -n 4 DEL "MAP_PFC_PRIORITY_TO_QUEUE|qos_test_pfcq"
   redis-cli -n 1 HGET "ASIC_STATE:SAI_OBJECT_TYPE_PORT:oid:0x1000000000002" SAI_PORT_ATTR_QOS_PFC_PRIORITY_TO_QUEUE_MAP     # repeat every 2 s, at most 30 s, until it prints the oid noted in step 1
   ```

   Repeat case 18 step 3 once more. **Pass criteria:** the ASIC attribute reads the original oid, queue 3 is held again (at most 10 in 2 s) and queue 2 runs (at least 150).

**Expected result:**

| Step | Expected |
|---|---|
| 2 | pause of priority 3 holds queue 3, queue 2 runs |
| 3 | ASIC port attribute changes oid; the map has priority 3 -> queue 2 |
| 4 | pause of priority 3 holds queue 2, queue 3 runs; queue 2 resumes after the pause |
| 5 | original oid back; pause holds queue 3 again, queue 2 runs |

**LogAnalyzer exceptions for this case:** none.

**Cleanup:**

```text
pkill -f send_flow.py ; pkill -f send_pfc.py                                       # PTF
sonic-db-cli CONFIG_DB HSET "PORT_QOS_MAP|Ethernet0" pfc_to_queue_map "[MAP_PFC_PRIORITY_TO_QUEUE|AZURE]"     # DUT
redis-cli -n 4 DEL "MAP_PFC_PRIORITY_TO_QUEUE|qos_test_pfcq"
redis-cli -n 4 HSET "PFC_WD|Ethernet0" <field> <value>                             # one command per field noted in step 1; skip if the watchdog was not enabled
sonic-db-cli CONFIG_DB HGET "PORT_QOS_MAP|Ethernet0" pfc_to_queue_map              # [MAP_PFC_PRIORITY_TO_QUEUE|AZURE]
```

Run `sudo config qos reload` if the binding or the watchdog state differs from the saved one.

