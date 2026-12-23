# LACP Configuration and Behaviour Test Plan

## Objective
Verify LACP configuration applied via `config portchannel` is programmed into CONFIG_DB,
reconciled by teamd, reflected in STATE_DB `LAG_TABLE`, and persists across config
reload. Covers active-mode advertisement, fast-rate
timing, the configurable `fallback_timeout`, and timing-driven fallback behaviours
(partner-silence EXPIRED, fallback election rules, `fallback_timeout` waiting in
DEFAULTED before election).

## Scope
- Actor Activity bit on emitted LACPDUs; STATE_DB `runner.active=true`; LAG formation and
  member churn on an active LAG.
- `fast_rate`: DUT-side LACPDU tx interval ≈ 1 s (fast) vs 30 s (slow);
  CONFIG_DB / STATE_DB consistency.
- `fallback` / `fallback_timeout` CLI: default 90 s, absent when disabled, `IntRange(1,300)`
  validation, three-way datastore consistency, recreate required to change value.
- Timing-driven behaviour observed via teamd `runner.state` and STATE_DB `LAG_TABLE`:
  fast-rate partner-silence → EXPIRED; fallback election (single elected member with
  carrier up, overrules `min_ports`, port-id tie-break); election NULL while any member is
  CURRENT or EXPIRED; fallback release on partner return; IEEE receive machine
  CURRENT → EXPIRED → DEFAULTED (short timeout ~3 s); `fallback_timeout` starts
  when a member is DEFAULTED; election waits `fallback_timeout` from each
  member's DEFAULTED entry (not from all-defaulted); LACPDU during that wait
  cancels fallback.
- Data-plane carrier on the fallback-elected PortChannel (`/sys/class/net/<PC>/carrier`,
  `operstate`).
- Persistence of non-default config across `config reload`.

## Supported Topology
`t0` and `m0`. Each case needs a DUT with at least one PortChannel bound to a VM LACP
neighbor (discovered via `lag_facts`); the module skips otherwise. On `m0` the M1
uplinks (48–51) are 1-member LAGs; PTF `host_interfaces` (0–45) are not LAG members.
Cases that require ≥2 members skip on `m0`. Portable to other topologies providing such
a PortChannel.

## Test Setup
- Most tests use the first existing production LACP PortChannel on the DUT. Tests in
  sections 2, 4, and 5 recreate that PortChannel with the requested LACP options via
  `_recreate_pc_in_place`, preserving IP addresses and restoring the pre-test CONFIG_DB
  snapshot on exit. Section 3.1-3.6 use memberless scratch PortChannels; 3.7 uses two
  scratch PortChannels for per-PC isolation.
- Timing cases (§4) silence the vEOS neighbor via `EosHost.rm_member_from_channel_grp(intf, grp)`
  to stop LACPDUs while keeping the link up; `EosHost.add_member_to_channel_grp(intf, grp)`
  restores it. LACP rate set via `EosHost.set_interface_lacp_rate_mode(intf, mode)`.
  `admin shutdown` is not used — it drops the link.
- Cases that verify egress traffic through the fallback-elected member (4.2, 4.4, 4.8-4.10)
  additionally remove that one neighbor interface from its channel-group and assign it the
  channel's own L3 address directly (after clearing that address from the neighbor's own
  Port-Channel), modeling a booting host with a single plain NIC. This is undone, and the
  interface restored to its channel-group, once the traffic check completes.
- Function-scoped autouse fixture restores neighbor channel-group membership, production
  members, and LAG convergence between tests. The recreate helper restores the original
  production PortChannel IP addresses and default LACP options on context exit.
- Timing budgets: `FAST_EXPIRED_MAX=5 s`, `SLOW_EXPIRED_MAX=95 s`, `TIMER_TOL=5 s`,
  `DB_SYNC_BUDGET=10 s`.
- Member state and selection read via `duthost.get_port_channel_status(PC)` (`SonicHost`
  method wrapping `teamdctl state dump`): `ports[intf]['runner']['state']` and
  `['runner']['selected']`. LAG oper status via
  `duthost.lag_facts()['lags'][PC]['po_intf_stat']`.
- Traffic checks for recreated PortChannels validate both directions and restrict the
  expected egress ports to currently selected members (PTF send/recv on member
  `minigraph_ptf_indices`, same as `tests/ipfwd` / `test_po_update`).
- Each test is independent and idempotent.

## Test Cases

### 1. Active mode advertisement

#### 1.1 `test_lacp_actor_active_default`
- **Objective:** DUT advertises Activity in every LACPDU regardless of partner.
- **Steps:** read STATE_DB `LAG_TABLE|<PC>.runner.active` and teamd `runner.active`;
  capture DUT-emitted LACPDUs on a member interface and verify the actor Activity bit
  (`0x01`) on every captured PDU.
- **Expected:** STATE_DB and teamd report `runner.active=true`; every captured LACPDU has
  the Activity bit set.

#### 1.2 `test_lacp_lag_forms_with_active_partner`
- **Objective:** LAG negotiates to CURRENT with an active partner and forwards traffic.
- **Steps:** poll `duthost.get_port_channel_status(PC)` `runner.state` on every member
  for `>= 2 × fallback_timeout`; verify the PortChannel is up; run dataplane packet
  forwarding verification across PortChannels.
- **Expected:** every DUT member remains CURRENT; the PortChannel is up; dataplane
  forwarding succeeds.

#### 1.3 `test_lacp_active_stable_across_member_churn` (parametrized: fast, slow)
- **Objective:** Add/remove of a member does not disrupt survivors; the re-added member
  re-negotiates within the rate-appropriate window. Also validates scale: the production
  PortChannel (up to 52 members) stays stable across churn. Skipped when the production
  PortChannel has fewer than two members (`m0` 1-member M1 LAGs).
- **Steps:** set the selected neighbor member's rate with
  `EosHost.set_interface_lacp_rate_mode`; remove one DUT member; poll
  `duthost.get_port_channel_status(PC)` to confirm surviving members stay
  `runner.selected=true`; re-add the member; poll until it reaches `runner.state=CURRENT`
  within `FAST_EXPIRED_MAX` (fast, 5 s) or `SLOW_EXPIRED_MAX` (slow, 95 s).
- **Expected:** all surviving members stay SELECTED; re-added member reaches CURRENT
  within the rate-appropriate convergence budget; `runner.active` stays `true`.

### 2. Fast timers

#### 2.1 `test_lacp_fast_rate_tx_interval` (parametrized: fast, slow)  *— skipped on KVM/vsonic*
- **Objective:** Advertised LACPDU tx interval matches configured rate.
- **Steps:** recreate the production PortChannel with `--fast-rate true/false`, set the
  matching neighbor rate, capture DUT-emitted LACPDUs (`tcpdump -Q out`) and compute
  median inter-arrival.
- **Expected:** fast median in [0.5, 1.5] s; slow median in [28, 32] s.

#### 2.2 `test_lacp_fast_rate_config_consistency` (parametrized: true, false)
- **Objective:** `fast_rate` consistent across CONFIG_DB and STATE_DB.
- **Steps:** recreate the production PortChannel with `--fast-rate true/false` and read
  CONFIG_DB `PORTCHANNEL|<PC>.fast_rate` and STATE_DB `LAG_TABLE|<PC>.runner.fast_rate`.
- **Expected:** both agree.

### 3. Fallback and configurable timeout (config)

#### 3.1 `test_lacp_fallback_default_timeout_90`
- **Objective:** With `--fallback true` and no `--fallback-timeout`, default is 90 s.
- **Steps:** create a scratch PortChannel with `--fallback true`; read
  STATE_DB `LAG_TABLE|<PC>.runner.fallback_timeout`.
- **Expected:** STATE_DB `runner.fallback_timeout=90`.

#### 3.2 `test_lacp_fallback_disabled_timeout_absent`
- **Objective:** With `--fallback false`, timeout is absent in CONFIG_DB and zero in
  STATE_DB / teamd.
- **Steps:** create with `--fallback false`; read CONFIG_DB and STATE_DB;
  read `get_port_channel_status(PC).runner.fallback_timeout`.
- **Expected:** CONFIG_DB `fallback_timeout` absent; STATE_DB and teamd report `0`.

#### 3.3 `test_lacp_fallback_timeout_range_validation` (parametrized: 1 accept, 300 accept, 0 reject, 301 reject, `abc` reject)
- **Objective:** `IntRange(1,300)` enforced on `--fallback-timeout`.
- **Steps:** `config portchannel add ... --fallback-timeout <V>` per value; on accept,
  read back CONFIG_DB; on reject, assert non-zero exit and no CONFIG_DB write.
- **Expected:** 1 and 300 accepted; 0, 301, `abc` rejected.

#### 3.4 `test_lacp_fallback_timeout_datastore_consistency` (parametrized: 5, 45, 300)
- **Objective:** CONFIG_DB = STATE_DB = `get_port_channel_status(PC)` runner JSON for a set timeout.
- **Steps:** create with `--fallback-timeout <V>`; read all three.
- **Expected:** all three equal `V`.

#### 3.5 `test_lacp_fallback_timeout_recreate_required`
- **Objective:** No runtime path to change `fallback_timeout`.
- **Steps:** on a PortChannel with `fallback_timeout=V1`, write `V2` directly to CONFIG_DB;
  poll teamd/STATE_DB; then delete + re-add with `--fallback-timeout V2`.
- **Expected:** in-place write does not propagate; after recreate, all three show `V2`.

#### 3.6 `test_lacp_recreate_without_fallback_timeout_zero`
- **Objective:** Recreating a PortChannel without `--fallback` clears `fallback_timeout`
  to 0 and removes it from CONFIG_DB.
- **Steps:** create a scratch PortChannel with `--fallback true --fallback-timeout 45`;
  confirm STATE_DB `runner.fallback_timeout=45`; delete and recreate the same PortChannel
  with `--fallback false` (no `--fallback-timeout`).
- **Expected:** CONFIG_DB `fallback_timeout` absent; STATE_DB `runner.fallback_timeout=0`;
  teamd runner JSON has no `fallback_timeout` key.

#### 3.7 `test_lacp_multi_pc_fallback_isolation`
- **Objective:** `fallback_timeout` on one PortChannel does not affect another on the
  same DUT; a PC with fallback disabled stays down while a PC with fallback enabled
  comes up.
- **Steps:** remove two production members from the production PortChannel and attach
  them to PC-A and PC-B; configure PC-A with `--fallback true --fallback-timeout 15
  --fast-rate true` and PC-B with `--fallback false`; silence both neighbor ports;
  wait through the fallback election window; read carrier, selection, and STATE_DB
  values for both scratch PortChannels; restore the production members and neighbors.
- **Expected:** PC-A carrier=1 with one member SELECTED; PC-B carrier=0 with no member
  SELECTED; STATE_DB `runner.fallback_timeout` for each PC matches its configured value
  independently.

#### 3.8 `test_lacp_min_links_unsatisfied_without_fallback`
- **Objective:** With fallback disabled, an unsatisfied `min_links` keeps the LAG carrier down
  and does not trigger fallback election.
- **Steps:** recreate the production PortChannel with `--fallback false --min-links
  len(members)`; silence all neighbor members; wait for carrier Down.
- **Expected:** PortChannel carrier=0; no fallback-elected member.

### 4. Fallback and timeout behaviour (timing)

#### 4.1 `test_lacp_fast_expired_on_partner_silence`
- **Objective:** With fast rate, silencing the partner drives the member to EXPIRED in ~3 s.
- **Steps:** recreate the production PortChannel with `fast_rate=true`; set the neighbor
  rate to fast; wait for CURRENT; silence the neighbor member and poll until EXPIRED.
- **Expected:** member reaches EXPIRED in ~3 s.

#### 4.2 `test_lacp_fallback_election_overrules_min_ports`
- **Objective:** With no partner and `min_links` set higher than what fallback can satisfy
  (fallback always elects exactly one member), carrier still comes up.
- **Steps:** silence all neighbor members; recreate the production PortChannel with
  `--fallback true --min-links len(members)+1`; wait for exactly one fallback-selected
  member; verify carrier-up status; run dataplane forwarding with the recreated
  PortChannel as ingress, then promote the elected member's neighbor interface to a
  standalone L3 interface and run dataplane forwarding with it as egress.
- **Expected:** exactly one member SELECTED; carrier=1 despite `min_links=len(members)+1`;
  traffic forwards in both directions through the elected member.

#### 4.3 `test_lacp_fallback_election_port_id_tie_break`
- **Objective:** With equal LACP priorities, lowest port id wins fallback election.
- **Steps:** silence all neighbor members; recreate with fallback enabled; wait for
  fallback election and identify the member with `runner.state=DEFAULTED` and
  `runner.selected=true`.
- **Expected:** member with lowest port id has `runner.selected=true`.

#### 4.4 `test_lacp_fallback_never_displaces_current_or_expired`
- **Objective:** No member is fallback-elected while any member is CURRENT or EXPIRED.
  After a member enters DEFAULTED it is not eligible until `fallback_timeout` expires
  on **that** member (`t_defaulted_first + T`). The wait does not restart when every
  member is defaulted.
- **Steps:** set all neighbors to fast rate; recreate the production PortChannel with
  `--fallback true --fallback-timeout 10 --fast-rate true`; wait for one member CURRENT
  and confirm no fallback election (`defaulted` AND `selected`); silence all neighbor
  members; while any member is CURRENT or EXPIRED, assert no fallback-elected member
  (do not require “no selected at all” in EXPIRED); record `t_defaulted_first` at the
  first `runner.state=defaulted`; after the last CURRENT/EXPIRED is gone, hold until
  `t_defaulted_first + T - TIMER_TOL` with no `defaulted+selected`; then wait for
  election by `t_defaulted_first + T + TIMER_TOL`; verify exactly one fallback-selected
  member, carrier-up, dataplane into that member, then promote its neighbor to standalone
  L3 and verify egress through it.
- **Expected:** no fallback election during CURRENT or EXPIRED; no `defaulted+selected`
  before `t_defaulted_first + T`; exactly one member SELECTED at
  `t_defaulted_first + T` (±`TIMER_TOL`); traffic forwards in both directions through
  the elected member.

#### 4.5 `test_lacp_fallback_releases_on_partner_return`
- **Objective:** When partner returns, fallback yields and normal LACP resumes.
- **Steps:** recreate the production PortChannel with `--fallback true --fast-rate true`;
  set all neighbors to fast rate; silence all neighbor members and wait for fallback;
  restore all neighbor channel-group members; poll until all DUT members are CURRENT and
  no fallback member remains selected; restore defaults through the context manager and
  run dataplane forwarding after production LAG recovery.
- **Expected:** all partnered members SELECTED; fallback yields; dataplane forwarding succeeds across PortChannels.

#### 4.6 `test_lacp_fallback_timeout_gates_expired_defaulted` (parametrized: 10 s, 25 s)
- **Objective:** After partner silence, the member reaches DEFAULTED in IEEE short
  timeout (~3 s). `fallback_timeout` then applies in DEFAULTED: the member stays
  unselected and the LAG stays down until `<V>`, then exactly one member is elected.
- **Steps:** set all neighbors to fast; recreate with `--fallback true
  --fallback-timeout <V> --fast-rate true`; wait for CURRENT; silence all neighbors;
  measure `t_defaulted - t_expired` on one member; while DEFAULTED, confirm no
  fallback election and carrier down; after `<V>` confirm one SELECTED member and
  carrier up.
- **Expected:** `t_defaulted - t_expired` ≈ 3 s; no select during the DEFAULTED wait;
  one SELECTED member and carrier up after `<V>`.

#### 4.7 `test_lacp_fallback_timeout_independent_of_rate` (parametrized: fast, slow)
- **Objective:** CURRENT → EXPIRED → DEFAULTED uses IEEE short timeout (~3 s) at both
  LACP rates. `fallback_timeout` is the subsequent wait in DEFAULTED.
- **Steps:** set the neighbor rate to match; recreate with `--fallback true
  --fallback-timeout 15 --fast-rate <rate>`; silence one neighbor member; measure
  `t_defaulted - t_expired` at both rates.
- **Expected:** delay ≈ 3 s (±`TIMER_TOL`) for both rates.

#### 4.8 `test_lacp_fallback_reelects_on_member_flap`
- **Objective:** In fallback, shutting the elected member re-elects the next-lowest
  port id; restoring the original member re-elects it back.
- **Steps:** silence all neighbor members; recreate the production PortChannel with
  `--fallback true`; wait for fallback and record M1 as the fallback-selected member;
  shut M1; poll until M2 is selected and the PortChannel is UP; run dataplane forwarding
  into M2, then promote M2's neighbor interface to standalone L3 and verify egress
  forwarding through it; start M1; poll until M1 is selected again, verify forwarding
  into M1, then swap the L3 promotion to M1's neighbor interface and verify egress
  forwarding through it.
- **Expected:** on M1 shutdown, M2 is selected and traffic forwards (both directions)
  only through M2; after M1 startup, M1 is re-elected and traffic forwards (both
  directions) only through M1.

#### 4.9 `test_lacp_fallback_single_member_pc`
- **Objective:** Single-member PortChannel with fallback comes up via fallback, goes
  DOWN when the lone member is shut, recovers when restored.
- **Steps:** silence all neighbor members sharing the channel-group, then promote the
  solo member's neighbor interface to a standalone L3 interface; recreate the production
  PortChannel with `--fallback true` and all original members; remove sibling members
  inside the context to create a genuine single-member PC; wait for the solo member to
  be selected and the PortChannel to be UP; run dataplane forwarding in both directions;
  shut and start the solo member, waiting through the expiry plus fallback window after
  startup; run forwarding again in both directions.
- **Expected:** UP via fallback; DOWN on shut; UP on restore; traffic forwards in both
  directions through the solo member once elected.

#### 4.10 `test_lacp_full_partner_loss_converges_to_single_elected`
- **Objective:** Full partner loss walks every member CURRENT → EXPIRED → DEFAULTED and
  the LAG converges onto the single elected fallback member after `fallback_timeout`.
  Tests the no-`min_links` case; the with-`min_links` full-loss case (where fallback
  still overrules) is covered by 4.2.
- **Steps:** recreate the production PortChannel with `--fallback true --fallback-timeout
  10 --fast-rate true`; wait for all members CURRENT; silence every neighbor member and
  poll each DUT member through EXPIRED and DEFAULTED; confirm no election during the
  DEFAULTED wait; then verify exactly one fallback-selected member, carrier-up status,
  and dataplane forwarding into the selected member, then promote its neighbor
  interface to standalone L3 and verify egress forwarding through it.
- **Expected:** every member walks CURRENT → EXPIRED → DEFAULTED in IEEE time; no
  election until `fallback_timeout`; final state is exactly one fallback-selected
  member and traffic forwards in both directions only through it.

#### 4.11 `test_lacp_pdu_during_defaulted_wait_cancels_fallback`
- **Objective:** A LACPDU (partner return) during the DEFAULTED wait cancels fallback;
  members go CURRENT and no member is fallback-elected.
- **Steps:** recreate with `--fallback true --fallback-timeout 15 --fast-rate true`;
  wait for all CURRENT; silence all neighbors; wait EXPIRED then DEFAULTED (~3 s);
  confirm none selected; restore all neighbor channel-group members before
  `fallback_timeout`; poll until all CURRENT.
- **Expected:** members CURRENT; no fallback-elected member.

### 5. Persistence

#### 5.1 `test_lacp_config_persistence_config_reload`
- **Objective:** Non-default config survives `config save` + `config reload` and LAG re-forms.
- **Steps:** recreate with `fallback=true`, `fallback_timeout=45`, `fast_rate=true`;
  verify CONFIG_DB and STATE_DB; `config save -y`; `config reload`; re-read datastores;
  poll until all members CURRENT; run dataplane forwarding.
- **Expected:** config survives; LAG re-forms; dataplane forwarding succeeds.

## Test Data
- **Config CLIs:** `config portchannel add <PC> [--fallback <true|false>]
  [--fallback-timeout <1-300>] [--min-links <N>] [--fast-rate <true|false>]`;
  `config portchannel del <PC>`; `config portchannel member add|del <PC> <intf>`.
- **Verification:** state checks use Redis reads (`CONFIG_DB`, `STATE_DB`),
  `SonicHost.get_port_channel_status(PC)`, and `lag_facts()`.
- **CONFIG_DB:** `PORTCHANNEL|<PC>` — `fallback`, `fallback_timeout`, `fast_rate`,
  `min_links`.
- **STATE_DB:** `LAG_TABLE|<PC>` — `runner.active`, `runner.fast_rate`, `runner.fallback`,
  `runner.fallback_timeout`, `runner.state`.
- **teamd JSON:** `SonicHost.get_port_channel_status(PC)` → `ports[intf]['runner']`.
- **On-wire capture (DUT tx):** `tcpdump -Q out -i <intf> 'ether proto 0x8809'` — 1.1
  verifies actor Activity bit (scapy); 2.1 measures tx interval from `-tt` timestamps.
- **DUT state APIs:** `SonicHost.get_port_channel_status(PC)` (wraps `teamdctl state dump`)
  — `ports[intf]['runner']['state']` / `['runner']['selected']`; `SonicHost.lag_facts()`
  — `lags[PC]['po_intf_stat']` for PortChannel oper status.
- **Neighbor control APIs (EosHost):** `rm_member_from_channel_grp(intf, grp)` /
  `add_member_to_channel_grp(intf, grp)` for LACPDU silence/restore;
  `set_interface_lacp_rate_mode(intf, mode)` for LACP rate; `eos_config()` used directly
  to move the elected member's channel L3 address onto/off its physical interface for
  egress traffic checks (4.2, 4.4, 4.8-4.10).
- **Data-plane carrier:** `SonicHost.lag_facts()['lags'][PC]['po_intf_stat']`.
- **Defaults:** `fallback_timeout=90`, `fast_rate=false`, actor always active.