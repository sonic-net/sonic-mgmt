# RSTP (IEEE 802.1w) Test Plan

## Objective
Verify dedicated RSTP (IEEE 802.1w) functional behaviour on a SONiC DUT: global and
per-port enable, single spanning-tree for all VLANs, root election and port roles
(including Backup via a self-loop), equal-cost tie-break, bridge priority, path
cost/port priority, timers, edge port, link type, root/BPDU guard, IEEE BPDU format,
classic STP protocol migration, topology-change handling, VLAN member churn, L2
forwarding/blocking, container restart, and config reload.

## Scope
- Dedicated RSTP only (`config spanning-tree enable rstp`). Global enable writes
  `STP|GLOBAL` then `STP_PORT` for every existing VLAN member (Ethernet or
  PortChannel). Ethernet LAG members that are not themselves VLAN members are
  not added. There is no per-VLAN RSTP enable CLI.
- Single spanning tree (instance 0) for all member VLANs; VLAN member add/delete.
  First later `config vlan member add` on a port with no remaining VLANs writes
  the same RSTP `STP_PORT` defaults. Last VLAN member delete removes `STP_PORT`.
- Root / designated / alternate / backup roles. Root election uses the IEEE
  priority vector (most significant first): **bridge priority**, root path cost,
  designated bridge, then port priority / port id. Equal path cost: root-port
  selection is deterministic (designated port ID, then receiving port ID). On the
  non-root, the lower port id is Root forwarding and the higher port id is
  Alternate discarding. Backup is produced by a self-loop (the DUT receives its
  own BPDU on a second port).
- Timers (hello, max-age, forward-delay), edge port, link type (`point-to-point`,
  `auto`), root guard, and BPDU guard (with and without shutdown).
- IEEE 802.1w BPDU format on the wire (dest `01:80:C2:00:00:00`, LLC 0x42/0x42/0x03,
  version 2, type 0x02). No MSTP (version 3) or PVST-format frames originated in RSTP
  mode.
- Interoperability with a PTF RSTP peer and with legacy 802.1D (v0 Config / TCN)
  via protocol migration.
- `stp` container restart and `config reload` (reload is the only TC that may
  `config save`). Warm boot is not supported.

## Supported Topology
`t0` and `m0` (`pytest.mark.topology("t0", "m0")`). The suite needs two PTF-facing
Ethernets in a common production VLAN (typically Vlan1000 downlinks). On `m0`, pick
`host_interfaces` only — do not use M1/T1 RIF PortChannel uplinks as the RSTP loop.

## Test Setup
- Two DUT front-panel ports (for example `Ethernet16` / `Ethernet24`) in a common VLAN,
  each connected to PTF. PTF is the peer bridge and the L2 checker, the same way MSTP
  pytest uses it: it is **not** a transparent switch and does **not** flood
  `01:80:c2:00:00:00` between the two ports. Each TC invokes a named PTF scenario:
  - `send_bpdu` — PTF originates RSTP (or STP) BPDUs on the listed ports.
  - `validate_bpdu` — PTF captures DUT TX.
  - `validate_l2_packet` — PTF sends an L2 frame on one port and counts it on the
    other (this is the “loop”; BPDUs are not copied).
  - Backup (2.6) — capture a DUT BPDU on one port and replay it on the other
    (same as PVST `validate_backup_port`).
- A function-scoped autouse fixture (`enable_rstp_baseline`) programs the baseline
  and reverts on teardown, so each test runs from an identical state and can be run
  **alone or in any order**. Mutations (priority, cost, timers, edge, guards, extra
  VLANs, disable) are reverted in the test or by the fixture `finally`; no TC depends
  on another TC having run. `config vlan add` / `config vlan member add` are used
  as-is. VLAN 100 members are added on the two loop ports first, then
  `config spanning-tree enable rstp`. A second `interface enable` is not required
  for those members. Preexisting production VLAN members (for example Vlan1000)
  also receive `STP_PORT`; tests must not fail because of those extra enabled
  ports. Teardown disables RSTP and removes test VLAN members; it does not
  `config save`. Do not touch production L3 BGP ports (Ethernet47 / Ethernet48).
- Baseline: `STP|GLOBAL` `mode=rstp`; default timers (hello=2, fwd-delay=15, max-age=20);
  default bridge priority 32768; VLAN 100 on both loop ports; equal interface path
  cost on both ports.
- **Convergence budget: `RSTP_CONV_MAX = 15 s`** (RSTP rapid-transition via
  proposal/agreement on point-to-point links; used as the poll timeout wherever
  convergence is asserted).

## Test cases

## 1. Enable, programming, and VLAN mapping

---

### 1.1 test_rstp_global_enable_vlan_members_only
**Objective**: `config spanning-tree enable rstp` writes `mode=rstp` and default
  timers/priority, and creates `STP_PORT` only for VLAN-member Ethernet/PortChannel
  interfaces. Non-members must not get `STP_PORT`. No `interface enable` is used.

**Steps**:
1. Put both loop ports in VLAN 100. Identify a front-panel Ethernet with no
   `VLAN_MEMBER` (not Ethernet47/Ethernet48).
2. `config spanning-tree disable rstp` if needed, then
   `config spanning-tree enable rstp` with no `interface enable`.
3. Read CONFIG_DB `STP|GLOBAL` for `mode`, `hello_time`, `max_age`, `forward_delay`,
   `priority`.
4. Confirm `STP_PORT` for both loop ports with RSTP defaults (`enabled=true`,
   `edge_port=false`, `link_type=auto`, guards false, `priority=128` or
   omitted). CONFIG `path_cost` is absent (auto). Numeric cost is APPL
   `STP_RSTP_PORT_TABLE.path_cost` and `show spanning-tree rstp` Cost.
   Confirm no `STP_PORT` for the non-member. Extra production VLAN
   members (Vlan1000) may also have `STP_PORT` — do not fail on those.
5. Confirm CONFIG_DB has no `STP_VLAN`, `STP_VLAN_PORT`, `STP_MST`, `STP_MST_INST`,
   or `STP_MST_PORT` tables.
6. Confirm `show spanning-tree` / `show spanning-tree rstp` report mode RSTP and
   list the two loop ports. `config spanning-tree enable --help` includes rstp.

**Expected**:
- CONFIG_DB `mode=rstp` with hello=2, forward_delay=15, max_age=20, priority=32768.
- `STP_PORT` on VLAN members only, RSTP field set, no portfast/uplink_fast.
- Fail if a VLAN-member loop port has no `STP_PORT`, or a non-member has `STP_PORT`.

---

### 1.2 test_rstp_default_values
**Objective**: After `enable rstp`, CONFIG defaults omit `path_cost` (stpd auto).
  APPL `path_cost` is speed-based. Show timers and statistics match APPL.
  Per-port disable/enable must not write `path_cost`. Explicit cost 42000
  is stored in CONFIG and APPL.

**Steps**:
1. Fixture already enabled RSTP on VLAN-member ports (one DUT). Do not
   `config save`. Do not require MST tables.
2. CONFIG `STP|GLOBAL`: `mode=rstp`. `hello_time`/`forward_delay`/`max_age`/
   `priority` equal 2/15/20/32768 when present (omitted is OK).
   `rootguard_timeout` must be absent.
3. CONFIG `STP_PORT` only for VLAN-member Ethernet/PortChannel:
   `enabled=true`, guards and `edge_port` false, `link_type=auto`,
   `priority=128` or absent, **`path_cost` absent** (fail if 1 or 200).
   No portfast/uplink_fast. Non-members have no `STP_PORT`.
4. Wait APPL `STP_RSTP_PORT_TABLE`. `path_cost` is auto: 1G=20000, 10G=2000,
   100G=200 (never 1). APPL 200 on 1G/10G is fail (YANG default vs auto).
5. First `config vlan member add` of VLAN 100 on a spare Ethernet (not
   Ethernet47/48) while RSTP is on uses the same CONFIG FVS and auto APPL cost.
6. `show spanning-tree rstp` prints
   `Configured Hello Time 2, Forward Delay 15, Max Age 20`.
7. `show spanning-tree statistics` has `RSTP instance 0` and a
   `PortNum / BPDU Tx / BPDU Rx / TCN Tx / TCN Rx` table. `-` is 0.
   Poll until loop-port BPDU Tx/Rx matches APPL `bpdu_sent` /
   `bpdu_received` (0 when absent). Show may lag one hello. Empty
   output is fail.
8. `config spanning-tree interface disable` then `enable` on one loop port.
   CONFIG `path_cost` still absent.
9. `config spanning-tree interface cost <port> 42000`. CONFIG and APPL
   `path_cost` are 42000. Restore cost 0 in teardown. Fixture disables RSTP.

**Expected**:
- Fail if CONFIG writes `path_cost` 1 or 200.
- Fail if APPL `path_cost` is 1, or 200 on 1G/10G.
- Fail if statistics is empty or Tx/Rx do not match APPL.
- Fail if per-port enable writes `path_cost`.
- Fail if explicit 42000 is missing from CONFIG or APPL.

---

### 1.3 test_rstp_vlan_member_before_enable
**Objective**: VLAN members may exist before global RSTP; `enable rstp` programs
  APPL_DB without a second `interface enable`. Per-port disable/enable still
  updates APPL_DB.

**Steps**:
1. Add VLAN 100 and members on both loop ports before `config spanning-tree enable rstp`.
2. Enable RSTP globally with no `interface enable`. Confirm CONFIG_DB `STP_PORT`
   for both ports, then poll `STP_RSTP_PORT_TABLE` and `STP_VLAN_INSTANCE_TABLE`
   for both ports / VLAN 100 in instance 0.
3. `config spanning-tree interface disable` one loop port; that port leaves RSTP
   APPL_DB; the remaining port stays in instance 0; the disabled port VLAN is
   FORWARDING (RSTP bypass). Re-enable; APPL_DB returns.

**Expected**:
- APPL_DB follows global enable without a second interface enable.
- Fail if APPL_DB still requires `interface enable` after global enable.
- Disabled port VLANs are FORWARDING; instance 0 stays consistent.

---

### 1.4 test_rstp_vlans_mapped_matches_appl_db
**Objective**: Show “Vlans mapped” lists only VLANs with at least one STP-enabled L2
  member in `STP_VLAN_INSTANCE_TABLE`.

**Steps**:
1. With the baseline configured, read `show spanning-tree rstp` Vlans mapped.
2. Compare against `STP_VLAN_INSTANCE_TABLE` / instance-0 VLAN list in APPL_DB.
3. Add VLAN 200 on both loop ports; confirm both surfaces grow; remove it.

**Expected**:
- Show and APPL_DB mapped VLAN lists match and include only member VLANs.

---

### 1.5 test_rstp_global_disable_ports_forwarding
**Objective**: `config spanning-tree disable rstp` removes `STP|GLOBAL` and the
  `STP_PORT` table and returns participating ports to FORWARDING. Cleanup does
  not depend on MST tables.

**Steps**:
1. With baseline RSTP enabled and both ports participating, run
   `config spanning-tree disable rstp`.
2. Confirm `STP|GLOBAL` is gone or mode is not rstp, and `STP_PORT` is empty.
3. Confirm RSTP APPL_DB instance/port tables and `STP_PORT_STATE_TABLE` are
   deleted. Show does not report Mode RSTP.
4. Confirm loop ports FORWARDING (L2 through VLAN 100).

**Expected**:
- CONFIG_DB and APPL_DB RSTP state cleared; no `STP_PORT` or
  `STP_PORT_STATE_TABLE` leftovers.
- Loop ports return to FORWARDING.
- Fixture teardown restores the baseline for the next test (or a standalone re-run).

---

### 1.7 test_rstp_vlan_member_add_after_enable
**Objective**: After global enable, adding a VLAN member on a port that had none
  creates `STP_PORT` with RSTP defaults. An extra VLAN on an already-enabled
  port does not duplicate `STP_PORT`.

**Steps**:
1. Enable rstp with the loop ports in VLAN 100.
2. Add VLAN 200 on a loop port that already has `STP_PORT`; confirm a single
   `STP_PORT` row and RSTP field values (not portfast).
3. Add a new L2 port (previously no VLAN) to VLAN 100. Confirm `STP_PORT` with
   RSTP defaults and APPL_DB growth.

**Expected**:
- New member gets RSTP `STP_PORT` FVS (`edge_port`/`link_type`, not portfast).
- Fail if the new member gets PVST-shaped fields or no `STP_PORT`.

---

### 1.8 test_rstp_last_vlan_member_del_removes_stp_port
**Objective**: Last VLAN member delete removes `STP_PORT` for that interface.
  Re-adding the same VLAN restores RSTP `STP_PORT` defaults and APPL_DB.

**Steps**:
1. Add a port that is in one VLAN only. Confirm `VLAN_MEMBER` for that port
   is empty before the add (park any other VLANs; do not use Ethernet47/48).
2. `config vlan member del` that VLAN.
3. Confirm `VLAN_MEMBER` for that port is empty, then confirm the `STP_PORT`
   key is gone, `STP_PORT_STATE_TABLE` is gone, and the port leaves RSTP
   APPL_DB. Sibling members are unchanged.
4. `config vlan member add` the same VLAN on that port. Confirm `STP_PORT`
   returns with RSTP field values (not portfast) and APPL_DB
   `STP_PORT_STATE_TABLE` / `STP_RSTP_PORT_TABLE` follow (SET after DEL).

**Expected**:
- Fail if `VLAN_MEMBER` is not empty after the del (not last-member).
- Fail if `STP_PORT` remains with `enabled=true` and no VLANs.
- Fail if `STP_PORT_STATE_TABLE` remains after last-del or is missing after re-add.
- Fail if re-add of the same VLAN does not recreate RSTP `STP_PORT` / APPL_DB.

---

### 1.9 test_rstp_interface_enable_requires_vlan
**Objective**: Manual `config spanning-tree interface enable` still requires an
  existing VLAN member; disable does not.

**Steps**:
1. Global rstp on. Pick a port with no `VLAN_MEMBER`.
2. `config spanning-tree interface enable <port>` must fail (no VLAN configured).
3. `interface disable` on that port must succeed.

**Expected**:
- Enable without a VLAN fails; disable does not require a VLAN.

---

### 1.10 test_rstp_mode_mutex
**Objective**: Mode mutex and idempotent enable.

**Steps**:
1. `config spanning-tree enable rstp` while already rstp must fail (“RSTP is
   already configured”).
2. Enable rstp while pvst or mst is on must fail and tell the operator to
   disable the current mode first.
3. `disable rstp` while mode is pvst/mst must fail.

**Expected**:
- Cannot enable rstp twice; cannot enable rstp over pvst/mst; cannot disable
  rstp unless the mode is rstp.

---

### 1.11 test_rstp_portchannel_vlan_member
**Objective**: A PortChannel VLAN member gets `STP_PORT`; its Ethernet members
  that are not VLAN members do not. Adding or deleting a PO member after
  `enable rstp` must not create `STP_PORT` on the Ethernet; the LAG keeps
  `STP_PORT` while it remains in the VLAN.

**Steps**:
1. Production L3 PortChannels are not VLAN members and must not be used.
   Build a scratch PortChannel on spare Ethernets (not Ethernet47/48, not the
   RSTP loop ports), add the LAG (not the member Ethernet) to VLAN 100.
2. `config spanning-tree disable rstp` then `enable rstp`. Confirm `STP_PORT`
   for the PortChannel with RSTP defaults, and no `STP_PORT` for the member
   Ethernet.
3. `config portchannel member add` a second Ethernet. Confirm the LAG still
   has `STP_PORT` and neither Ethernet has `STP_PORT`.
4. `config portchannel member del` that Ethernet, then the original member.
   Confirm the LAG still has `STP_PORT` (it is still in VLAN_MEMBER) and the
   freed Ethernets do not.

**Expected**:
- LAG is the L2 member; member Ethernets without `VLAN_MEMBER` are not added.
- PO member add/del after enable does not program `STP_PORT` on the Ethernet.
- Do not skip just because the topology has no production LAG in a VLAN.

---

### 1.12 test_rstp_enable_with_no_vlan_members
**Objective**: `enable rstp` with no removable `VLAN_MEMBER` still writes
  `STP|GLOBAL`. `STP_PORT` is created only for VLAN members that remain.
  Ethernet47/Ethernet48 are not deleted. If no `VLAN_MEMBER` remains,
  `STP_PORT` is empty.

**Steps**:
1. Remove all VLAN members except Ethernet47/Ethernet48 (do not touch those
   ports). Record remaining `VLAN_MEMBER` ifnames.
2. `enable rstp`.
3. Confirm `STP|GLOBAL` `mode=rstp`. Confirm `STP_PORT` ifnames equal the
   remaining `VLAN_MEMBER` ifnames. Restore members.

**Expected**:
- Global mode rstp.
- No `STP_PORT` for ifnames with no `VLAN_MEMBER`.
- Remaining protected VLAN members (if any) have `STP_PORT`.

---

### 1.13 test_rstp_interface_disable_reenable_alternate
**Objective**: `config spanning-tree interface disable` on the Alternate removes
  CONFIG `STP_PORT` and APPL `STP_RSTP_PORT_TABLE` / `STP_PORT_STATE_TABLE`.
  Re-enable must publish a new `STP_PORT_STATE_TABLE` SET (not reuse leftover
  FORWARDING) and the same port must rejoin as Alternate/Discarding. Repeat
  the cycle once; leftover port flags show on the second join. L2 from Root
  to Alternate must drop after each rejoin.

**Steps**:
1. Baseline RSTP with VLAN 100 on both loop ports (not Ethernet47/48). From
   PTF send superior RSTP BPDUs on both ports until one is Root/Forwarding
   and the other is Alternate/Discarding. Keep the sender up for the TC.
2. Confirm APPL `STP_PORT_STATE_TABLE:<alt>:0` is present.
3. `config spanning-tree interface disable` the Alternate only (not global
   disable). Confirm CONFIG `STP_PORT` is not enabled, APPL
   `STP_RSTP_PORT_TABLE` and `STP_PORT_STATE_TABLE` for that port are gone,
   show does not list the port, and the Root sibling stays in the tree.
4. `config spanning-tree interface enable` the same port. Confirm CONFIG
   `STP_PORT` RSTP FVS, then `STP_PORT_STATE_TABLE` present again (SET after
   the DEL), then `STP_RSTP_PORT_TABLE` present. Wait until **that** port is
   Alternate/Discarding and the sibling is Root/Forwarding (not any pair).
5. From PTF send a VLAN 100 L2 frame on the Root-side PTF port; it must not
   be received on the Alternate-side PTF port (`verify_packet=False`).
6. Repeat steps 3–5 once (cycle 2).
7. Re-enable the port in teardown if needed. Do not `config save`.

**Expected**:
- Fail if disable does not DEL `STP_PORT_STATE_TABLE`.
- Fail if re-enable does not recreate `STP_PORT_STATE_TABLE` (no SET after DEL).
- Fail if the same port is not Alternate/Discarding after re-enable.
- Fail if L2 is received on the Alternate after either rejoin.
- Fail if the sibling leaves the tree.

---

### 1.14 test_rstp_interface_disable_reenable_forwarding
**Objective**: `config spanning-tree interface disable` on a port that is already
  Designated/Forwarding (DUT is root) removes `STP_PORT` and APPL state.
  Re-enable must SET `STP_PORT_STATE_TABLE` again and that port must end
  Designated/Forwarding. Repeat once (leftover flags on the second join).
  L2 on VLAN 100 must pass after each rejoin.

**Steps**:
1. Baseline RSTP, no superior peer. Wait until the DUT is root and both loop
   ports are DESIGNATED/FORWARDING (not Ethernet47/48).
2. `config spanning-tree interface disable` one FORWARDING port. Confirm CONFIG
   `STP_PORT` not enabled, APPL `STP_RSTP_PORT_TABLE` and `STP_PORT_STATE_TABLE`
   gone, sibling stays DESIGNATED/FORWARDING.
3. `config spanning-tree interface enable` the same port. Confirm RSTP FVS,
   `STP_PORT_STATE_TABLE` present (SET after DEL), then wait until **that**
   port is DESIGNATED/FORWARDING (fdWhile is allowed first).
4. From PTF send VLAN 100 L2; it must be received (`verify_packet=True`).
5. Repeat steps 2–4 (cycle 2).
6. Re-enable in teardown if needed. Do not `config save`.

**Expected**:
- Fail if re-enable does not recreate `STP_PORT_STATE_TABLE`.
- Fail if the port does not return to DESIGNATED/FORWARDING.
- Fail if L2 does not forward after rejoin.

---

### 1.15 test_rstp_last_po_member_del_reenable
**Objective**: Last PortChannel member delete on scratch `PortChannel996` must
  not break a later `disable rstp` / `enable rstp`. CONFIG `STP_PORT` stays on
  the LAG ifname (LAG still in VLAN). Empty LAG is oper-down, so APPL
  `STP_PORT_STATE_TABLE` may be gone. Never a numeric APPL key. Loop Alternate
  drops VLAN 100 L2.

**Steps**:
1. Scratch LAG on spare Ethernets (not Ethernet47/48, not loop ports). Add the
   LAG to VLAN 100. RSTP is already on. Do not use production L3 PortChannels.
2. `config portchannel member del` every member (LAG stays in VLAN 100).
   Confirm CONFIG `STP_PORT|PortChannel996` remains enabled. Member Ethernets
   have no `STP_PORT`. No `STP_PORT_STATE_TABLE:<digits>:0`.
3. `config spanning-tree disable rstp` then `enable rstp`. Confirm loop ports
   have APPL state after enable and LAG `STP_PORT` is still present. Still no
   numeric APPL keys. Do not require STATE_TABLE on the empty LAG.
4. From PTF send superior RSTP BPDUs on the loop ports. Send tagged VLAN 100
   L2 from Root to Alternate (`verify_packet=False`, 10 frames).

**Expected**:
- Fail if CONFIG LAG `STP_PORT` is removed while the LAG is still in the VLAN.
- Fail if APPL publishes numeric port-state keys.
- Fail if loop ports have no APPL state after re-enable.
- Fail if L2 is received on the Alternate.

---

### 1.16 test_rstp_last_vlan_member_del_on_lag
**Objective**: Last VLAN member delete on scratch `PortChannel996` removes
  `STP_PORT` and APPL LAG keys. Re-add restores RSTP FVS under the LAG ifname.

**Steps**:
1. Scratch LAG with only VLAN 100. Confirm it is last-member of VLAN 100.
2. `config vlan member del 100 PortChannel996`. Confirm `VLAN_MEMBER` empty,
   no `STP_PORT|PortChannel996`, no APPL `STP_RSTP_PORT_TABLE` /
   `STP_PORT_STATE_TABLE` for the LAG, no numeric APPL keys. Loop Ethernets
   keep `STP_PORT`.
3. `config vlan member add 100 PortChannel996`. Confirm LAG `STP_PORT` FVS
   and APPL state under `PortChannel996`.

**Expected**:
- Fail if last-del leaves LAG `STP_PORT` / APPL keys.
- Fail if re-add does not restore FVS and APPL under the LAG ifname.
- Fail if member Ethernets get `STP_PORT`.

---

### 1.17 test_rstp_lag_add_after_enable
**Objective**: Creating a scratch LAG after `enable rstp` still programs
  `STP_PORT` and APPL state under `PortChannel996`, not a numeric ifname.

**Steps**:
1. Fixture already enabled RSTP. Do not disable RSTP.
2. `config portchannel add PortChannel996`, add a spare Ethernet member,
   `config vlan member add 100 PortChannel996`.
3. Confirm `STP_PORT|PortChannel996` RSTP FVS, APPL
   `STP_PORT_STATE_TABLE:PortChannel996:0` and `STP_RSTP_PORT_TABLE` use the
   LAG ifname, no numeric APPL port-state keys, member Ethernets have no
   `STP_PORT`.

**Expected**:
- Fail if `STP_PORT` is missing or not RSTP FVS.
- Fail if APPL uses a numeric key instead of `PortChannel996`.
- Fail if the member Ethernet gets `STP_PORT`.

---


### 1.6 test_rstp_multi_vlan_one_tree
**Objective**: Multiple VLANs share instance 0. RSTP is port-based: each loop
  port has one role and one state for all mapped VLANs.

**Steps**:
1. Extend the baseline so both loop ports are members of VLANs 100/200/300.
2. From PTF send superior RSTP BPDUs on both ports until the DUT yields.
3. Wait until one loop port is role Root and the other is role Alternate
   (or state Discarding/Blocking). Root is the role; Discarding is the
   Alternate's state.
4. Confirm VLANs 100, 200, and 300 appear in APPL_DB mapped VLANs or
   `show spanning-tree rstp`.
5. Confirm the two ports' states are at most two distinct values (no
   per-VLAN state split). There is no per-VLAN row in `STP_RSTP_PORT_TABLE`.
6. Remove the extra VLANs to restore the baseline.

**Expected**:
- 100/200/300 are on the same instance-0 tree.
- One Root + one Alternate; no per-VLAN spanning-tree instance.
- No L2 dataplane check.

## 2. Root election and port roles

---

### 2.1 test_rstp_dut_as_root
**Objective**: With no superior peer, the DUT is root and both loop ports are
  Designated/Forwarding.

**Steps**:
1. With the baseline configured (DUT default or lowered priority), wait until
   `STP_RSTP_INST_TABLE:0` `bridge_address` equals `root_address`.
2. Verify both loop ports are DESIGNATED and FORWARDING in `STP_RSTP_PORT_TABLE`.
3. On PTF capture BPDUs and confirm dest MAC `01:80:c2:00:00:00`, version 2,
   type 0x02, and root ID matching the DUT.
4. From PTF send an L2 frame on VLAN 100 from `Ethernet16` and confirm it is
   received on `Ethernet24`.

**Expected**:
- DUT is root, both ports forward, captured BPDU is IEEE 802.1w with DUT as root,
  and the VLAN 100 frame loops back.

---

### 2.2 test_rstp_designated_bridge
**Objective**: A superior PTF peer becomes root and the DUT elects one Root port
  and one Alternate/Discarding port.

**Steps**:
1. From PTF send RSTP BPDUs with a better bridge priority than the DUT on both ports.
2. Verify `STP_RSTP_INST_TABLE:0` `root_address` equals the PTF-advertised root.
3. Verify the Root port is forwarding and the other loop port is Alternate/discarding
   in `STP_RSTP_PORT_TABLE`.
4. From PTF send an L2 frame on VLAN 100 from the Root-side PTF port and confirm it
   is NOT received on the Alternate-side PTF port.
5. Confirm the source MAC is learnt on the Root DUT port for VLAN 100.
6. Send from the Alternate-side PTF port and confirm it is NOT received on the other
   side and the source MAC is NOT learnt on the Alternate DUT port.

**Expected**:
- PTF is root, DUT Root port forwards while the other blocks, frames are dropped on
  the blocked port, and MAC learning follows the port state.

---

### 2.3 test_rstp_root_election_bridge_priority
**Objective**: Root follows the better **bridge priority**; the DUT reclaims root when
  its configured priority beats the PTF BPDU.

**Steps**:
1. With the DUT as root (default bridge priority 32768), from PTF send RSTP BPDUs
   with a better bridge priority than the DUT on both ports.
2. Verify `STP_RSTP_INST_TABLE:0` `root_address` becomes the PTF bridge and the loop
   ports become Root/Alternate.
3. Lower the DUT bridge priority (`config spanning-tree priority <value>`) so it
   beats the PTF BPDU.
4. Verify the DUT reclaims root (`bridge_address` equals `root_address`) and both
   ports are Designated/Forwarding.
5. On PTF capture and confirm the advertised root ID is the DUT (configured
   priority + DUT MAC).

**Expected**:
- Root follows the better bridge priority (most significant field of the RSTP
  priority vector).
- DUT reclaims root after the CLI priority change; captured BPDU root ID matches
  the DUT.

---

### 2.4 test_rstp_equal_cost_root_port_tie_break
**Objective**: With equal path cost, the non-root DUT selects Root vs Alternate by
  port id (lower id Root forwarding, higher id Alternate discarding).

**Steps**:
1. Set the same path cost on both loop ports.
2. From PTF send identical-cost superior RSTP BPDUs on both ports.
3. Read `STP_RSTP_PORT_TABLE` roles; compare DUT port numbers.

**Expected**:
- Lower port id is ROOT/FORWARDING; higher port id is ALTERNATE/DISCARDING.
- Selection is deterministic, not random.

---

### 2.5 test_rstp_root_port_shutdown_failover
**Objective**: The Alternate port takes over when the Root port is shut down.

**Steps**:
1. From PTF send superior RSTP BPDUs on both ports.
2. Verify one port forwarding (Root) and the other discarding (Alternate).
3. Shut down the Root port and verify the Alternate moves to forwarding.
4. Start up the original Root port and verify it returns to forwarding while the
   other returns to discarding.

**Expected**:
- Failover to the backup path on shutdown and restoration on startup, both within
  `RSTP_CONV_MAX`.

---

### 2.6 test_rstp_backup_port
**Objective**: A self-loop (the DUT receives its own BPDU on a second port) elects
  Backup, not Alternate.

**Steps**:
1. With the DUT as root, capture the RSTP BPDU the DUT sends on `Ethernet16`.
2. From PTF send that same BPDU into `Ethernet24` (self-loop on the same switch).
3. Verify `STP_RSTP_PORT_TABLE` for `Ethernet24` is BACKUP / DISCARDING.
4. Stop injecting the reflected BPDU and verify `Ethernet24` returns to
   Designated/Forwarding.

**Expected**:
- `Ethernet24` is BACKUP/DISCARDING while it receives the DUT's own BPDU.
- After the self-loop stops, `Ethernet24` returns to Designated/Forwarding.

---

### 2.7 test_rstp_alternate_shutdown_restore
**Objective**: `config interface shutdown` on the Alternate leaves the Root
  forwarding. `startup` returns that same port to Alternate/Discarding.

**Steps**:
1. From PTF send superior RSTP BPDUs on both loop ports until Root + Alternate.
2. `config interface shutdown` the Alternate. Confirm it is admin/oper down and
   the Root stays ROOT/FORWARDING.
3. `config interface startup` the same port. Wait until **that** port is
   Alternate/Discarding and the sibling is Root/Forwarding (not any pair).
4. Startup in teardown if needed. Do not `config save`. Do not use Ethernet47/48.

**Expected**:
- Fail if Root leaves ROOT/FORWARDING while Alternate is shut.
- Fail if the same port is not Alternate/Discarding after startup.

---

### 2.8 test_rstp_designated_shutdown_restore
**Objective**: With the DUT as root (no superior peer), `shutdown` of one
  Designated port does not take the sibling off Designated/Forwarding.
  `startup` restores Designated/Forwarding on the bounced port.

**Steps**:
1. Wait until the DUT is root and both loop ports are DESIGNATED/FORWARDING.
2. `config interface shutdown` one loop port. Confirm it is down and the sibling
   stays DESIGNATED/FORWARDING with the DUT still root.
3. `config interface startup` that port. Wait until both ports are
   DESIGNATED/FORWARDING.
4. Startup in teardown if needed.

**Expected**:
- Fail if the sibling leaves Designated/Forwarding or the DUT loses root.
- Fail if the bounced port does not return to DESIGNATED/FORWARDING.

## 3. Path cost and port priority

---

### 3.1 test_rstp_path_cost_moves_root_port
**Objective**: Raising path cost on the current Root port forces migration to the
  lower-cost port.

**Steps**:
1. From PTF establish a superior peer on both ports so the DUT has one Root port
   and one Alternate.
2. Set a path cost on the Root port **greater than both loop ports' current
   APPL auto cost** (`config spanning-tree interface cost <port> <value>`).
   Do not use a fixed 20000: 1G auto is already 20000 (m0 host downlinks).
3. Verify `STP_RSTP_PORT_TABLE` Root and Alternate swap.
4. Restore original cost and re-verify the original Root port.

**Expected**:
- Root port migrates after the cost raise.
- Exactly one Root port throughout.
- Convergence within `RSTP_CONV_MAX`.

---

### 3.2 test_rstp_port_priority
**Objective**: A better port priority advertised toward one DUT port moves the Root
  port (designated port ID tie-break).

**Steps**:
1. From PTF send superior BPDUs on both ports (same root, same path cost).
2. Verify the Root port is selected and the other loop port is Alternate/discarding.
3. From PTF send a BPDU with a better port priority toward the current Alternate.
4. Verify that port becomes Root/forwarding and the former Root becomes Alternate.

**Expected**:
- Root port switches after the advertised port-priority change.
- Cost and root bridge ID are unchanged.

---

### 3.3 test_rstp_port_cost_on_wire
**Objective**: Configured port cost is reflected in the root path cost advertised
  on the DUT's Designated port.

**Steps**:
1. From PTF send a superior BPDU on the `Ethernet16` side only; verify `Ethernet16`
   is Root and `Ethernet24` is Designated/Forwarding (no superior neighbor, DUT is
   Designated bridge on that segment).
2. Capture the BPDU the DUT sends out `Ethernet24`; confirm root path cost equals
   the default cost of `Ethernet16`.
3. Configure a new port cost on `Ethernet16`; confirm the `Ethernet24` BPDU reflects
   the updated cost.
4. Confirm APPL_DB `desig_cost` on `Ethernet24` equals instance `root_path_cost`.

**Expected**:
- `Ethernet24` Designated/Forwarding (not Discarding).
- Root path cost in the `Ethernet24` BPDU matches the configured `Ethernet16` cost.
- `desig_cost` equals instance RPC.

## 4. Timers, edge port, link type, and guards

---

### 4.1 test_rstp_timer_configs
**Objective**: Global timer changes are advertised in the BPDU.

**Steps**:
1. Change hello to 3s and confirm on PTF the captured BPDU carries hello=3
   (1/256 second units).
2. Change forward-delay to 20s and confirm.
3. Change max-age to 25s and confirm.

**Expected**:
- Each timer change is reflected in CONFIG_DB, show, and the captured BPDU.

---

### 4.2 test_rstp_edge_port
**Objective**: An edge port skips the learning delay and clears operEdge on
  receiving a BPDU.

**Steps**:
1. Enable `edge_port` on a DUT loop port with no BPDU peer (`Ethernet24`).
2. Verify it jumps straight to forwarding and reports operEdge set.
3. From PTF send an RSTP BPDU into that port.
4. Verify operEdge clears (edge -> non-edge) and no loop forms.

**Expected**:
- Edge port forwards immediately and reverts to non-edge on receiving a BPDU.

---

### 4.3 test_rstp_link_type
**Objective**: Validate `link_type` config storage and `operPt2PtMac` for
  `point-to-point` and `auto`. `shared` is not supported and is not tested.

**Steps**:
1. Set `point-to-point` → assert `STP_PORT|<port>.link_type=point-to-point` in
   CONFIG_DB and `operPt2PtMac=1` via `docker exec stp stpctl port 0 <port>`.
2. Set `auto` → assert CONFIG_DB stores `auto` and `operPt2PtMac` remains `1`.
3. Restore `auto`.

**Expected**:
- `point-to-point` and `auto` are operationally P2P (`operPt2PtMac=1`).

---

### 4.4 test_rstp_root_guard
**Objective**: Root guard places the port in ROOT-INC / discarding when a superior
  BPDU is received; the inconsistency clears when the superior BPDU stops (no CLI
  change).

**Steps**:
1. Enable root_guard on one loop port.
2. From PTF send a superior RSTP BPDU into that port.
3. Verify show and `STP_RSTP_PORT_TABLE` `port_state=ROOT-INC` (discarding).
4. Stop sending the superior BPDU from PTF (leave root_guard enabled).
5. Verify the port leaves ROOT-INC and reconverges to a valid RSTP role within
   max-age + `RSTP_CONV_MAX`.

**Expected**:
- Superior BPDU with root_guard → ROOT-INC discarding.
- Stopping the superior BPDU restores a valid RSTP role without disabling
  root_guard.

---

### 4.5 test_rstp_bpdu_guard_shutdown
**Objective**: BPDU guard with shutdown admin-downs the port and logs a violation.

**Steps**:
1. Enable `edge_port` and BPDU guard (shutdown) on a DUT loop port (`Ethernet24`).
2. From PTF send an RSTP BPDU into that port.
3. Verify the port is admin-down and syslog records the guard violation.
4. Recover the port (`config interface startup` / clear as supported).

**Expected**:
- Port admin-down and syslog violation after the BPDU.

---

### 4.6 test_rstp_bpdu_guard_no_shutdown
**Objective**: BPDU guard without shutdown drops the BPDU, logs a one-time warning,
  and does not process it into RSTP.

**Steps**:
1. Enable BPDU guard without shutdown on a participating port.
2. Snapshot root/roles; from PTF send a superior RSTP BPDU.
3. Verify roles/root unchanged and a one-time warning in syslog.

**Expected**:
- Tree unchanged; BPDU not processed; warning logged.

## 5. BPDU format and topology change

---

### 5.1 test_rstp_bpdu_format
**Objective**: The DUT emits a well-formed IEEE 802.1w RSTP BPDU.

**Steps**:
1. With the DUT acting as root, capture a BPDU on PTF from a forwarding port.
2. Verify dest MAC `01:80:c2:00:00:00`, LLC DSAP/SSAP 0x42, Control 0x03.
3. Verify protocol version 2, BPDU type 0x02, Version 1 Length 0, 36 octets after LLC.
4. Verify flags (role designated, learning, forwarding as applicable), root/bridge
   identifier, port identifier endian/value vs DUT MAC / port id, and timers in
   1/256 second units.
5. Confirm the capture has no MSTP (version 3) decode.

**Expected**:
- Captured frame matches IEEE 802.1w; independent of `show spanning-tree`.

---

### 5.2 test_rstp_bpdu_counters
**Objective**: TX BPDU counters increment in APPL_DB and
  `show spanning-tree statistics`.

**Steps**:
1. Snapshot APPL `bpdu_sent` and statistics `BPDU Tx` on a loop port.
2. Wait at least one hello; snapshot again.
3. APPL `bpdu_sent` increased. Statistics `BPDU Tx` increased and equals
   APPL. `-` on `BPDU Rx` is 0 when `bpdu_received` is absent.

**Expected**:
- APPL and statistics Tx increase; show matches APPL.

---

### 5.3 test_rstp_nonroot_designated_tx
**Objective**: A non-root Designated port advertises nonzero root path cost and
  Message Age on the wire.

**Steps**:
1. From PTF send a superior BPDU on one loop port only (Root on that port,
   Designated on the other).
2. Capture DUT TX on the Designated port; decode RPC and Message Age.

**Expected**:
- Wire RPC ≠ 0 and Message Age ≠ 0.
- APPL_DB `desig_cost` equals instance `root_path_cost`.

---

### 5.4 test_rstp_base_mac
**Objective**: Bridge ID and BPDU source MAC match `DEVICE_METADATA` mac.

**Steps**:
1. Read CONFIG_DB `DEVICE_METADATA|localhost` mac and APPL_DB `bridge_address`.
2. Capture BPDU Ethernet source on PTF.

**Expected**:
- Bridge ID embeds the device base MAC.
- BPDU source MAC matches the DUT MAC (or documented bridge MAC).

---

### 5.5 test_rstp_no_mstp_or_pvst_originated
**Objective**: In RSTP mode the DUT does not originate MSTP (v3) or PVST-format
  frames.

**Steps**:
1. Capture STP-class frames for several hellos while the DUT is root.
2. Assert no protocol version 3 and no dest `01:00:0c:cc:cc:cd`.

**Expected**:
- Only IEEE group MAC `01:80:c2:00:00:00`; version 2 (or version 0 after PPM in
  interoperability tests).

---

### 5.6 test_rstp_mac_flush
**Objective**: A TC-flagged RSTP BPDU triggers MAC flush on the DUT for the
  affected VLANs.

**Steps**:
1. Verify DUT is root in APPL_DB.
2. From PTF send known-source frames on VLAN 100 via both loop ports; confirm both
   MACs are learned in `ASIC_DB` FDB entries.
3. Record `bpdu_received` for one loop port in `STP_RSTP_PORT_TABLE`.
4. From PTF send a TC-flagged RSTP BPDU on that port.
5. Verify `bpdu_received` increments; verify the previously learned FDB entries for
   VLAN 100 are removed from `ASIC_DB` and from the kernel bridge FDB
   (`bridge fdb show` on the DUT).

**Expected**:
- `bpdu_received` increments confirming TC BPDU received.
- FDB entries for the affected VLAN(s) are flushed from both `ASIC_DB` and the
  kernel bridge FDB.

## 6. Persistence

---

### 6.1 test_rstp_container_restart
**Objective**: RSTP state is rebuilt from CONFIG_DB after `stp` container restart.

**Steps**:
1. Establish the baseline (DUT is root, both ports forwarding).
2. Run `sudo systemctl restart stp`.
3. Wait for `stpmgrd` and `stpd` supervisor state to return to `RUNNING`.
4. Re-read `STP|GLOBAL` and `STP_RSTP_INST_TABLE:0` and confirm mode / timers /
   mapped VLANs match the pre-restart baseline.
5. Re-verify DUT is root and both ports are forwarding within `RSTP_CONV_MAX`.

**Expected**:
- Container restart is transparent to RSTP config.
- Roles converge via RSTP rapid-transition within `RSTP_CONV_MAX`.

---

### 6.2 test_rstp_config_reload
**Objective**: Non-default RSTP config survives `config reload` and reconverges.

**Steps**:
1. With baseline configured and DUT acting as root, set non-default values:
   hello=3, max-age=25, forward-delay=20, bridge priority 4096, and a non-default
   interface cost on one loop port.
2. Run `config save -y`.
3. Run `config reload -y`.
4. Wait for `stpmgrd` and `stpd` to reach `RUNNING` state.
5. Verify `STP|GLOBAL` in CONFIG_DB matches the saved mode / non-default
   timers / priority.
6. Verify `STP_PORT` interface cost matches the saved non-default value.
7. Verify `STP_RSTP_INST_TABLE` / `STP_RSTP_PORT_TABLE` reconverge and DUT is
   root with both ports forwarding within `RSTP_CONV_MAX`.

**Expected**:
- Non-default timers, priority, and interface cost are restored from CONFIG_DB.
- Roles converge within `RSTP_CONV_MAX`.
- DUT cleaned and re-saved on teardown.

## 7. Interoperability with legacy STP

---

### 7.1 test_rstp_malformed_bpdu_dropped
**Objective**: Short or malformed frames are dropped; `stpd` does not crash; tree
  state stays sane.

**Steps**:
1. Inject truncated LLC, wrong DSAP, and short payload into a loop port.
2. Confirm `stpd` / `stpmgrd` remain `RUNNING` and port roles unchanged.

**Expected**:
- No crash; spanning-tree state unchanged.

---

### 7.2 test_rstp_interop_legacy_stp
**Objective**: On receiving only 802.1D Config BPDUs, the DUT migrates TX to STP
  format and still processes Config/TCN RX.

**Steps**:
1. From PTF send legacy STP Config BPDUs (protocol version 0, type 0x00) on one
   loop port for longer than migrateTime.
2. Capture DUT TX on that port; verify version 0, type 0x00 on a Designated port.
3. Verify `bpdu_received` still increments for Config RX.

**Expected**:
- DUT designated TX is STP-format after migration.
- Config/TCN RX is accepted.

---

### 7.3 test_rstp_ppm_return_to_rstp
**Objective**: After STP-format migration, RSTP BPDUs from the peer restore
  version-2 TX.

**Steps**:
1. From PTF send legacy STP Config BPDUs (protocol version 0, type 0x00) on one
   loop port for longer than migrateTime.
2. Capture DUT TX and confirm version 0, type 0x00 on that Designated port.
3. From PTF send RSTP BPDUs (version 2, type 0x02) on the same port.
4. Capture DUT TX and verify version 2 / type 0x02.

**Expected**:
- DUT TX is STP-format after the Config-only peer.
- RSTP TX restored within migrate/hello budget after RSTP BPDUs.

---

### 7.4 test_rstp_stp_peer_tcn
**Objective**: A TCN from an STP peer triggers topology-change handling on the DUT.

**Steps**:
1. Learn a MAC via PTF L2 on VLAN 100 on a forwarding port.
2. From PTF inject TCN (type 0x80) or Config with TC flag.
3. Confirm FDB flush and/or TC handling in APPL_DB/show.

**Expected**:
- Topology change processed; no crash.

## 8. VLAN churn and flood containment

---

### 8.1 test_rstp_vlan_member_churn
**Objective**: Deleting extra VLAN members (port still in VLAN 100) does not unbind
  the port from instance 0; `config spanning-tree interface disable` does. Last
  VLAN member delete is covered by 1.8 (it removes `STP_PORT`).

**Steps**:
1. Extend the baseline with VLANs 100/110/120 on both loop ports.
2. With PTF providing a superior peer, confirm both ports participate in instance 0.
3. Remove extra VLANs 110/120 from the Alternate port; keep VLAN 100.
4. Verify the port stays in `STP_RSTP_PORT_TABLE` and the tree stays loop-free.
5. `config spanning-tree interface disable` the Alternate port. Verify
   `STP_PORT.enabled` is not true and the port leaves `STP_RSTP_PORT_TABLE`.
6. Re-enable the port and re-add extra VLANs; poll for a valid role.
7. Remove extra VLANs to restore baseline.

**Expected**:
- Extra VLAN member delete does not unbind RSTP while the port still has a VLAN.
- Interface disable clears `STP_PORT.enabled` and drops the port from instance 0.
- Tree stays loop-free; port rejoins after re-enable within `RSTP_CONV_MAX`.

---

### 8.2 test_rstp_vlan_member_del_on_discarding
**Objective**: Deleting a VLAN member on a Discarding port does not crash `stpd`
  and does not create a loop.

**Steps**:
1. From PTF establish Root + Alternate.
2. `config vlan member del 100 <alternate-port>`.
3. Confirm `stpd` / `stpmgrd` still `RUNNING` and the remaining tree is loop-free.
4. Re-add the member.

**Expected**:
- No process crash.
- Loop-free throughout; re-add reconverges within `RSTP_CONV_MAX`.

---

### 8.5 test_rstp_extra_vlan_del_on_root
**Objective**: Deleting extra VLAN members on the Root (port still in VLAN 100)
  does not unbind RSTP or move Root.

**Steps**:
1. Extend the baseline with VLANs 100/110/120 on both loop ports.
2. From PTF send superior BPDUs until Root + Alternate.
3. `config vlan member del` 110 and 120 on the **Root** only; keep VLAN 100.
4. Confirm `STP_PORT` remains, VLAN 100 remains, and **that** port stays
   ROOT/FORWARDING with the sibling Alternate/Discarding.

**Expected**:
- Fail if extra VLAN del on Root removes `STP_PORT` or changes the Root port.

---

### 8.6 test_rstp_last_vlan_member_del_on_alternate
**Objective**: Last VLAN member delete on the Alternate removes `STP_PORT` and
  `STP_PORT_STATE_TABLE`. The Root stays Root. Re-add of VLAN 100 restores
  RSTP FVS and the same port as Alternate/Discarding.

**Steps**:
1. From PTF establish Root + Alternate. Park every VLAN except 100 on the
   Alternate (restore in teardown; do not use Ethernet47/48).
2. Confirm the Alternate is last-member of VLAN 100, then
   `config vlan member del 100`.
3. Confirm `VLAN_MEMBER` empty, `STP_PORT` gone, `STP_PORT_STATE_TABLE` gone,
   and the sibling stays ROOT/FORWARDING.
4. `config vlan member add 100` on that port. Confirm CONFIG FVS, then
   `STP_PORT_STATE_TABLE` present, then **that** port Alternate/Discarding.

**Expected**:
- Fail if last-del leaves `STP_PORT` / `STP_PORT_STATE_TABLE` on the Alternate.
- Fail if Root moves. Fail if re-add does not SET-after-DEL and return Alternate.

---

### 8.7 test_rstp_last_vlan_member_del_on_root
**Objective**: Last VLAN member delete on the Root removes `STP_PORT` and
  `STP_PORT_STATE_TABLE`. The former Alternate becomes Root. Re-add of VLAN 100
  restores RSTP FVS and the original port as Root.

**Steps**:
1. From PTF establish Root + Alternate. Park every VLAN except 100 on the Root
   (restore in teardown).
2. Last-member `config vlan member del 100` on the Root.
3. Confirm `STP_PORT` / `STP_PORT_STATE_TABLE` gone on that port and the sibling
   is ROOT/FORWARDING.
4. Re-add VLAN 100. Confirm SET-after-DEL, then **that** port ROOT/FORWARDING
   and the sibling Alternate/Discarding (not any pair).

**Expected**:
- Fail if last-del leaves RSTP programmed on the old Root.
- Fail if the sibling does not take Root. Fail if re-add does not restore the
  original Root/Alt pair.

---

### 8.3 test_rstp_native_untagged_vlan
**Objective**: A native (untagged) VLAN on the loop ports participates in instance 0.
  RSTP BPDUs remain untagged IEEE frames.

**Steps**:
1. Add an untagged VLAN member on both loop ports and enable RSTP on those ports.
2. Verify the native VLAN is in Vlans mapped / `STP_VLAN_INSTANCE_TABLE`.
3. Capture BPDUs on PTF; confirm dest `01:80:c2:00:00:00` with no VLAN tag on the
   BPDU Ethernet frame.

**Expected**:
- Native VLAN in the mapped set; BPDUs stay untagged IEEE RSTP.

---

### 8.4 test_rstp_broadcast_bounded_on_alternate
**Objective**: Broadcast/unknown flood is bounded on the Alternate (no storm).
  The discarding port must not forward the burst to the Alternate-side PTF port.

**Steps**:
1. From PTF establish Root + Alternate (continuous superior BPDUs on both loop ports).
2. Snapshot TX counters on the Alternate DUT port.
3. From PTF inject a VLAN 100 L2 burst toward the Root-side PTF port.
4. Verify 0 matching frames on the Alternate-side PTF port (`verify_packet=False`).
5. Assert Alternate DUT TX delta is bounded (discarding port does not flood).

**Expected**:
- 0 packets received on the Alternate-side PTF port.
- Alternate TX delta bounded; no L2 storm through the discarding port.


## Test Data
- **Config CLIs:** `config spanning-tree enable/disable rstp`,
  `config spanning-tree interface enable/disable`,
  `config spanning-tree hello/max_age/forward_delay/priority`,
  `config spanning-tree interface cost/priority/edge_port/link_type`,
  `config spanning-tree interface root_guard/bpdu_guard enable|disable`.
- **CONFIG_DB:** `STP|GLOBAL` (`mode=rstp`, timers, priority);
  `STP_PORT|<port>` (`enabled`, `cost`, `priority`, `edge_port`, `link_type`,
  `root_guard`, `bpdu_guard`).
- **APPL_DB:** `STP_RSTP_INST_TABLE:0` (bridge / root address, root port, RPC,
  timers); `STP_RSTP_PORT_TABLE:<port>` (role, state, `desig_cost`, `bpdu_sent`,
  `bpdu_received`); `STP_VLAN_INSTANCE_TABLE`; `STP_PORT_STATE_TABLE`.
- **PTF:** generates and validates IEEE 802.1w RSTP BPDUs and 802.1D Config/TCN;
  superior peers streamed continuously; L2 loopback and FDB checks reuse the PVST/MSTP
  pattern. Implementation: `tests/rstp/` and
  `ansible/roles/test/files/ptftests/py3/rstp_bpdu_test.py`.
- **operPt2PtMac:** `docker exec stp stpctl port 0 <port>` (not published to any DB).
- **On-wire:** dest `01:80:c2:00:00:00`; LLC 0x42/0x42/0x03; RSTP version 2 type 0x02;
  STP Config version 0 type 0x00; TCN type 0x80; timers in 1/256 s; no version 3.
- **Baseline:** `mode=rstp`; hello=2, fwd-delay=15, max-age=20; VLAN 100 on both
  loop ports; equal path cost.
