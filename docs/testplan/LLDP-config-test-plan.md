# Test Plan: LLDP CONFIG_DB / CLI configuration

## Objective
Verify that LLDP global (`LLDP|GLOBAL`) and per-port (`LLDP_PORT`) configuration applied
through the `config lldp` CLIs is programmed into CONFIG_DB, reconciled by
`lldpmgrd`/`lldpd`, advertised on the wire, reverted to defaults on field removal and
whole-key delete, and persisted across restart/reload/reboot according to saved
configuration.

## Scope
- Global and per-port LLDP enable/disable and mode (RECEIVE / TRANSMIT).
- Timers (`hello_time`, `multiplier`) and their reflection in the advertised TTL.
- System identity TLVs (`system_name`, `system_description`).
- Management Address TLV (`mgmt_addr_interface`) from Loopback0, the mgmt port, a
  PortChannel / VLAN SVI / routed Ethernet (each can be IPv4, IPv6, or dual-stack), and
  an interface with no IP.
- TLV suppression toggles (`supp_system_capabilities_tlv`, `supp_mgmt_address_tlv`).
- Field-removal (`HDEL`) and whole-key (`DEL`) revert-to-default semantics.
- Persistence across `docker restart lldp`, `config reload`, and cold reboot.
- Per-port vs global precedence and inheritance.

## Supported Topology
Validated on `t0` and `m0`. The suite needs a DUT with at least two VM-facing Ethernet
ports that have an LLDP neighbor reachable over SNMP (not PTF `host_interfaces`).
Portable to other topologies that provide two such ports.

## Test Setup
- One frontend DUT; `lldp_testports` picks two Ethernet members from `DEVICE_NEIGHBOR`
  that appear in `lldpctl_facts` with chassis matching minigraph (skip PTF and fanout)
  and whose peer SNMP remtable contains the DUT. Two ports are required so a per-port
  change can be shown to leave the other unaffected. EOS LAG peers may index SNMP as
  `Port-Channel1` while advertising `Ethernet1`. The module is skipped otherwise.
- A function-scoped autouse fixture asserts a clean start, captures the baseline, and on
  teardown reverts to it. Each test is independent and idempotent.

## Test Cases

### 1. Enable / disable — per-port and global

#### 1.1 `test_lldp_port_enable_disable`
- **Objective:** Per-port disable ages out only that peer; re-enable brings it back.
- **Steps:** Set fast timers; `config lldp-port add <p1> --enabled false`; confirm
  `show lldp port` reports `false` and the peer ages out while the unrelated port's peer
  remains; `config lldp-port update <p1> --enabled true`.
- **Expected:** Disabled port's peer ages out, unrelated peer stays, re-enable restores.

#### 1.2 `test_lldp_port_field_removal_revert`
- **Objective:** `HDEL enabled` and whole-key `DEL` both revert a port to default.
- **Steps:** Disable a port; `HDEL` only the `enabled` leaf; verify LLDP behavior reverts
  to default enabled state for that port (peer returns). Disable again; whole-key `DEL`
  the `LLDP_PORT` row; verify the same revert behavior.
- **Expected:** Row is empty/gone after removal and the peer returns.

#### 1.3 `test_lldp_global_enable_disable`
- **Objective:** Global disable ages out all peers; re-enable restores them.
- **Steps:** `config lldp global enabled false`, confirm via `show lldp global`; then
  `enabled true`.
- **Expected:** All peers age out on disable and return on enable.

#### 1.4 `test_lldp_global_field_removal_revert`
- **Objective:** `HDEL enabled` and whole-key `DEL` revert global to defaults.
- **Steps:** Set fast timers + `enabled false`; `HDEL` only the `enabled` leaf and verify
  global enabled behavior returns while other configured leaves stay unchanged; disable
  again; whole-key `DEL` `LLDP|GLOBAL`.
- **Expected:** Timers revert to default (30/4) and all peers return.

### 2. Standard TLVs

#### 2.1 `test_lldp_standard_tlvs`
- **Objective:** Standard TLVs the peer receives from the DUT are present and correct.
- **Steps:** Read the peer's SNMP LLDP entry for the DUT; verify sys_name, chassis_id,
  port_id, port_desc, sys_desc are present and sys_name == DUT hostname; verify advertised
  timers (TTL basis). Capability TLV presence/absence is validated separately with
  dataplane packet capture in 8.1.
- **Expected:** All standard TLVs present; sys_name matches; timers correct.

### 3. Management Address TLV

- **Selection behaviour and verification:** with `mgmt_addr_interface` set, at most one IPv4
  and one IPv6 from that interface are advertised. When several addresses exist in the same
  family, exactly one is selected and the others are not advertised. Among IPv6 candidates,
  any non-link-local address is preferred over link-local. An address-less interface yields
  the match-nothing pattern `!*` with no fallback to the system mgmt IP. With the leaf unset,
  the default management address derived from `MGMT_INTERFACE` is advertised. Verify on the
  DUT with `docker exec lldp lldpcli show configuration`
  (`Pattern for management addresses`), which is authoritative for the selection logic, and
  end-to-end with `show lldp neighbors <port>`, which prints one `MgmtIP` line per
  advertised address. Create the interface and its IPs before setting the leaf, and clear
  the leaf before deleting the interface it references.

#### 3.1 `test_lldp_mgmt_addr_interface_loopback`
- **Objective:** `mgmt_addr_interface=Loopback0` advertises Loopback0's management
  address(es) (IPv4 and/or IPv6); removing the leaf reverts to the default management
  address.
- **Steps:** Read Loopback0 address set from CONFIG_DB (IPv4/IPv6 whichever is present);
  set `mgmt-addr-interface Loopback0`; verify the advertised mgmt pattern contains the
  Loopback0 address(es); `HDEL mgmt_addr_interface`.
- **Expected:** Pattern includes the Loopback0 address(es), then reverts to baseline
  pattern.

#### 3.2 `test_lldp_mgmt_addr_interface_mgmt_port`
- **Objective:** Override to the mgmt port (`eth0`) advertises its IP; removing the
  override restores the real mgmt IP (not suppressed).
- **Steps:** Read the `MGMT_INTERFACE|eth0` IP from CONFIG_DB; set `mgmt-addr-interface
  eth0`; verify the advertised pattern contains that IP; `HDEL mgmt_addr_interface`.
- **Expected:** Pattern includes the eth0 IP, then reverts to the baseline mgmt pattern.
  Auto-skips when no `MGMT_INTERFACE` is configured (DHCP-only setups).

#### 3.3 `test_lldp_mgmt_addr_interface_ipv6`
- **Objective:** `mgmt_addr_interface` advertises an interface's IPv6 management address.
- **Steps:** Create a scratch loopback with a documentation-range (RFC 3849) IPv6; set
  `mgmt-addr-interface` at it; verify the advertised pattern contains the IPv6; delete the
  loopback on teardown.
- **Expected:** Advertised mgmt pattern includes the loopback IPv6.

#### 3.4 `test_lldp_mgmt_addr_interface_no_ip`
- **Objective:** Pointing `mgmt_addr_interface` at an interface with no IP suppresses the
  management address.
- **Steps:** Create a bare `Loopback8` (no IP); set `mgmt-addr-interface Loopback8`;
  observe the advertised pattern; delete the loopback on teardown.
- **Expected:** Advertised pattern becomes `!*` ("match none") / empty.

#### 3.5 `test_lldp_mgmt_addr_interface_types` (parametrized: PortChannel / Vlan / routed Ethernet)
- **Objective:** `mgmt_addr_interface` accepts any IP-bearing interface type — a
  PortChannel, a VLAN SVI, or a routed front-panel Ethernet — and advertises that
  interface's IPv4 and IPv6; removing the leaf reverts.
- **Steps:** Create a scratch L3 interface of the requested type with documentation-range
  (RFC 5737 / RFC 3849) IPv4 and IPv6 addresses (the routed-Ethernet case borrows a free
  port); set `mgmt-addr-interface <ifname>`; verify `show lldp global` and that the
  advertised pattern contains both the IPv4 and IPv6; `HDEL mgmt_addr_interface`; delete
  the scratch interface on teardown.
- **Expected:** Advertised pattern includes the interface's IPv4 and IPv6, then reverts to
  the baseline mgmt pattern.

#### 3.6 `test_lldp_mgmt_addr_ipv6_non_link_local_preferred`
- **Objective:** A non-link-local IPv6 outranks link-local; link-local is never selected
  while another IPv6 exists.
- **Steps:** Create scratch `Loopback9` with `fd00:1::1/64` and `fe80::9/64` (both must
  be accepted by `config interface ip add` and visible in CONFIG_DB); set
  `mgmt-addr-interface Loopback9`; read the advertised pattern; clear the leaf and delete
  the loopback on teardown.
- **Expected:** `fd00:1::1` advertised; `fe80::9` absent.

#### 3.7 `test_lldp_mgmt_addr_ipv6_link_local_only`
- **Objective:** Link-local is advertised when it is the only IPv6 on the interface.
- **Steps:** Create `Loopback9` with only `fe80::9/64`; set the override; read the
  advertised pattern; clear the leaf and delete the loopback.
- **Expected:** `fe80::9` advertised.

#### 3.8 `test_lldp_mgmt_addr_one_per_family`
- **Objective:** With several addresses per family on the same interface, exactly one IPv4
  and one IPv6 are advertised; unselected addresses in each family are not advertised.
- **Steps:** Create `Loopback9` with `192.0.2.1/32`, `192.0.2.2/32`, `fd00:1::1/64` and
  `fd00:2::1/64`; set `mgmt-addr-interface Loopback9`; verify the advertised pattern
  contains exactly one address from each configured family set; verify on-wire Management
  Address TLV content for the selected addresses and absence of the unselected ones; clear
  the leaf and delete the loopback.
- **Expected:** Exactly two addresses in the pattern (one IPv4 from the configured pair,
  one IPv6 from the configured pair); the same selection on the wire; unselected addresses
  absent from pattern and wire.

#### 3.9 `test_lldp_mgmt_addr_ipv4_mapped_ipv6_family_split`
- **Objective:** An IPv4-mapped IPv6 (RFC 4291 §2.5.5.2) must occupy the IPv6 slot so the
  real IPv4 is still advertised. Discriminating case: the previous implementation sniffed
  for a dot and filed both as IPv4, advertising one address and no IPv6 at all.
- **Steps:** Create `Loopback9` with `192.0.2.1/32` and `::ffff:10.0.0.1/128`; set the
  override; read the advertised pattern and count peer `MgmtIP` lines; clear the leaf and
  delete the loopback.
- **Expected:** Both advertised, one per family.

#### 3.10 `test_lldp_mgmt_addr_ipv4_mapped_ipv6_alone`
- **Objective:** An IPv4-mapped IPv6 alone is advertised as the IPv6 selection.
- **Steps:** Create `Loopback9` with only `::ffff:10.0.0.1/128`; set the override; read the
  advertised pattern; clear the leaf and delete the loopback.
- **Expected:** `::ffff:10.0.0.1` advertised as the IPv6 selection, with no stale IPv4.

> **Note:** `::ffff:a.b.c.d` is the only address class the SONiC CLI stores in CONFIG_DB
> that still contains dots — other mixed-notation IPv6 addresses are normalized to hex
> (`2001:db8::1.2.3.4` is stored as `2001:db8::102:304`).

### 4. Timers reflected in TTL

#### 4.1 `test_lldp_timers_ttl` (parametrized: 5×3, 8×5)
- **Objective:** Advertised TTL == `hello_time × multiplier`.
- **Steps:** Set `hello-time`/`multiplier`; verify `show lldp global` and the DUT's
  advertised `Transmit delay`/`hold`; capture on-wire TTL; stop TX on one test port
  (RECEIVE) and verify peer age-out at the configured TTL; restore TX.
- **Expected:** TTL on the wire equals `hello_time × multiplier`; peer timeout matches
  that TTL (within tolerance).

#### 4.2 `test_lldp_hello_time_tx_interval` (parametrized: fast 5 s, default 30 s)
- **Objective:** LLDPDU transmit interval tracks `hello_time`.
- **Steps:** Set `hello-time` with default multiplier; capture DUT-emitted LLDPDUs and
  compute median inter-arrival (default case skipped on KVM/vsonic).
- **Expected:** Median interval ≈ `hello_time` (±2 s).

#### 4.3 `test_lldp_fast_timers_peer_convergence`
- **Objective:** Fast timers (`5×4`) bound peer age-out and re-learn time.
- **Steps:** Set fast timers; disable one port and measure peer age-out; re-enable and
  measure peer return.
- **Expected:** Age-out within ~20 s; re-learn within ~2× hello_time.

### 5. Field removal / whole-key revert

#### 5.1 `test_lldp_hello_time_field_revert`
- **Objective:** `HDEL hello_time` reverts hello_time to 30, leaving multiplier untouched.
- **Steps:** Set `hello_time=8`, `multiplier=7` and confirm the advertised timers; `HDEL`
  the `hello_time` leaf from `LLDP|GLOBAL`.
- **Expected:** Advertised timers become `(30, 7)` — only hello_time reverts.

#### 5.2 `test_lldp_multiplier_field_revert`
- **Objective:** `HDEL multiplier` reverts multiplier to 4, leaving hello_time untouched.
- **Steps:** Set `hello_time=6`, `multiplier=7` and confirm the advertised timers; `HDEL`
  the `multiplier` leaf.
- **Expected:** Advertised timers become `(6, 4)` — only multiplier reverts.

#### 5.3 `test_lldp_system_description_field_revert`
- **Objective:** `HDEL system_description` reverts SysDescr to the SONiC platform string.
- **Steps:** Set a custom `system_description`, confirm it on the DUT chassis; `HDEL` the
  `system_description` leaf.
- **Expected:** SysDescr returns to the captured baseline platform string.

#### 5.4 `test_lldp_system_name_field_revert`
- **Objective:** `HDEL system_name` reverts SysName to the device hostname.
- **Steps:** Set a custom `system_name`, confirm the neighbor sees it; `HDEL` the
  `system_name` leaf.
- **Expected:** SysName returns to the device hostname (baseline).

#### 5.5 `test_lldp_global_whole_key_revert`
- **Objective:** Whole-key `DEL` with all fields set reverts timers + SysName/SysDescr.
- **Steps:** Set `hello_time`, `multiplier`, `system_name`, `system_description`; confirm
  the timers; whole-key `DEL` `LLDP|GLOBAL`.
- **Expected:** Timers revert to `(30, 4)` and SysName/SysDescr revert to baseline.

### 6. Persistence

- **Non-default config profile for 6.x:** Use an explicit profile instead of generic
  wording: set `hello_time`, `multiplier`, `system_name`, `system_description`, and one
  per-port override under `LLDP_PORT` (for example `mode` or `enabled`), plus
  `mgmt_addr_interface`. If no suitable pre-existing interface is available in the
  testbed, create a scratch IP-bearing interface for the test and remove it during
  cleanup (same pattern as the mgmt-interface-type test cases).

#### 6.1 `test_lldp_persistence_docker_restart`
- **Objective:** Existing LLDP config in CONFIG_DB is re-applied after
  `docker restart lldp`.
- **Steps:** Apply the non-default profile above; `docker restart lldp`; wait for
  `critical_services_fully_started` (lldp is a critical service); verify all profile
  fields are reconciled back into running LLDP state.
- **Expected:** Running LLDP state after restart matches the pre-restart config profile
  (not defaults).

#### 6.2 `test_lldp_persistence_config_reload`
- **Objective:** Non-default config is re-applied after `config save` + `config reload`.
- **Steps:** Apply the non-default profile above; `config save -y`; `config reload -y`;
  wait for critical services; verify all profile fields are restored from saved config.
- **Expected:** Post-reload running state matches saved non-default config; the DUT is
  cleaned and re-saved on teardown.

#### 6.3 `test_lldp_persistence_cold_reboot`
- **Objective:** Non-default config is re-applied after a cold reboot.
- **Steps:** Apply the non-default profile above; `config save -y`; cold `reboot`; wait
  for `critical_services_fully_started`; verify all profile fields are restored from
  saved config.
- **Expected:** Post-reboot running state matches saved non-default config; cleaned and
  re-saved on teardown.

### 7. Corner cases and additional scenarios

#### 7.1 `test_lldp_port_delete_inherits_global`
- **Objective:** Deleting an `LLDP_PORT` row makes the port inherit the current global
  status (disabled), not the built-in rx-and-tx default. This specifically validates
  delete/inheritance semantics after override removal.
- **Steps:** Set global `enabled=false`; add an `LLDP_PORT` row for a port; whole-key
  `DEL` that row.
- **Expected:** After the delete the port follows global (stays disabled), not rx-and-tx.

#### 7.2 `test_lldp_system_name_survives_hostname_change`
- **Objective:** A `system_name` override survives a hostname change; removing it reverts
  SysName to the new hostname.
- **Steps:** Set a custom `system_name`, confirm on the neighbor; `config hostname` to a
  new name; confirm SysName; `HDEL system_name`.
- **Expected:** SysName stays the override across the hostname change, then reverts to the
  new hostname after removal.

#### 7.3 `test_lldp_global_mode_rx_tx` (parametrized: TRANSMIT→"TX only", RECEIVE→"RX only")
- **Objective:** Global `mode` sets the per-interface admin status; removing the `mode`
  leaf restores "RX and TX".
- **TTL model:** Each learned entry ages on the remote peer's advertised TTL — the EOS
  entry on the DUT ages on EOS's TTL (~120s on default EOS timers); the DUT entry on EOS
  ages on the DUT's TTL (20s with the fast timers used in this test).
- **Steps:** Set fast timers; set global `mode`; check per-interface admin status and the
  directional neighbor views: in TX-only, admin status is "TX only" (RX disabled) and the
  peer still sees the DUT past the DUT TTL window; in RX-only, DUT still sees EOS while
  EOS ages out the DUT on DUT TTL; `HDEL mode`.
- **Expected:** Admin status matches the mode and directional behavior is asymmetric as
  expected (TX-only: admin status "TX only", peer keeps DUT past DUT TTL; RX-only: DUT
  keeps EOS, EOS ages DUT on DUT TTL). TX-only does not assert EOS age-out on the DUT
  (EOS TTL). Removal restores "RX and TX" and both sides relearn.

#### 7.4 `test_lldp_port_mode_rx_tx` (parametrized: TRANSMIT/RECEIVE)
- **Objective:** Per-port `mode` affects only that port; the unrelated port stays
  "RX and TX".
- **TTL model:** Same bidirectional rule as §7.3 (remote advertised TTL per direction).
- **Steps:** Set fast timers; `config lldp-port add <p1> --mode <mode>`; check p1 admin
  status and the unrelated port p0; validate directional neighbor views on p1.
- **Expected:** p1 reflects the mode with asymmetric behavior (TX-only: admin status
  "TX only", peer keeps DUT past DUT TTL; RX-only: DUT keeps EOS, EOS ages DUT on DUT
  TTL); p0 stays "RX and TX". TX-only RX disable is proven by admin status, not EOS
  age-out on the DUT (EOS TTL; see §7.5).

#### 7.5 `test_lldp_port_admin_status_reflects_config`
- **Objective:** `enabled` config is reflected in the DUT's per-interface admin status,
  the deterministic local signal.
- **Steps:** Confirm the port is "RX and TX"; `config lldp-port add <p> --enabled false`;
  `config lldp-port update <p> --enabled true`.
- **Expected:** Admin status transitions RX and TX → disabled → RX and TX.

#### 7.6 `test_lldp_global_perport_precedence`
- **Objective:** Per-port override always wins over global; absent per-port inherits
  global. This validates precedence matrix behavior across opposite global/port
  combinations, not just delete/inheritance.
- **Steps:** global-disabled + per-port-enabled; global-enabled + per-port-disabled;
  then delete the per-port row.
- **Expected:** Override-enabled beats global-disabled (peer up), override-disabled beats
  global-enabled (peer down), delete → inherit global-enabled (peer up).

### 8. TLV suppression toggles

#### 8.1 `test_lldp_supp_system_capabilities_tlv`
- **Objective:** `supp_system_capabilities_tlv` true/false toggles the Capability TLV in
  both config-plane state and on-wire LLDPDU content.
- **Steps:** Set fast timers, confirm the neighbor is present; capture a baseline outbound
  LLDPDU and confirm System Capabilities TLV exists; set the flag `true`, verify
  `show lldp global`, and re-capture to confirm TLV removal (capture must succeed —
  tcpdump rc=0 with LLDP decode — before TLV absence counts); set the flag `false`, verify
  `show lldp global`, and re-capture to confirm TLV return.
- **Expected:** Config state reflects each toggle, link stays up, and dataplane TLV
  behavior is present by default, absent when suppressed, present again when restored.

#### 8.2 `test_lldp_supp_mgmt_address_tlv`
- **Objective:** On the wire, `supp_mgmt_address_tlv=true` removes the Management Address
  TLV from the DUT's outbound LLDPDU; `false` restores it.
- **Steps:** Capture the DUT egress LLDPDU; set the flag `true` then `false`, re-capturing
  after each. Suppression passes only when a valid LLDPDU is captured without the
  Management Address TLV (not on tcpdump timeout or empty output).
- **Expected:** Mgmt-Address TLV present by default, absent when suppressed, present again
  when restored.

## Test Data
- **Config CLIs:** `config lldp global <hello-time|multiplier|system-name|system-description|mgmt-addr-interface|supp-mgmt-address-tlv|supp-system-capabilities-tlv|enabled|mode>`, `config lldp-port add|update|delete <intf> [--enabled ..] [--mode ..]`.
- **Show CLIs:** `show lldp global`, `show lldp port <intf>`, `show lldp table`.
- **CONFIG_DB (feature-under-test removal):** `sonic-db-cli CONFIG_DB HDEL/DEL "LLDP|GLOBAL"` and `"LLDP_PORT|<intf>"`.
- **DUT lldpd:** `docker exec lldp lldpcli show configuration|show chassis|show interfaces summary`.
- **Scratch loopback helper:** `scratch_loopback()` asserts rc=0 for loopback create and
  each `config interface ip add`, then verifies the full requested address set in CONFIG_DB
  before yielding.
- **On-wire capture (DUT tx):** `tcpdump -Q out -i <port> -c 1 -vvv 'ether proto 0x88cc'`;
  helpers require an LLDP decode marker before accepting TLV presence or absence;
  timestamp capture (`-tt -c N`) for 4.2 uses epoch.frac lines that contain `LLDP`.
- **Peer over SNMP:** `localhost.lldp_facts(host=<peer_mgmt_ip>, version='v2c', community=<ro-community>)`.
- **Defaults:** `hello_time=30`, `multiplier=4`; fast timers `hello_time=5`, `multiplier=4`.

## Conclusion
This test plan covers CONFIG_DB/CLI-driven LLDP configuration end to end: programming,
on-wire advertisement, revert-to-default semantics, persistence across restart/reload/
reboot based on saved configuration, and precedence/inheritance. Each test is
independent and self-cleaning, asserting a return to the
captured baseline so the DUT is left pristine.