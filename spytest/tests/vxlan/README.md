# VXLAN Single Homing — Spytest Automation

Spytest automation for **EVPN VXLAN single-homed L2/L3 VNI** on SONiC. The suite validates overlay control-plane state, L2/L3/BUM traffic, static-anycast-gateway (SAG) resilience, and recovery after reload/reboot.

The high-level design and per-test pass/fail criteria are documented in the test plan at
`docs/testplan/vxlan/VxLAN-Single-Homing-Testplan.md`, which maps each test plan ID (TC-01 to TC-18)
to the corresponding test function in this suite.

## Overview

| Item | Details |
|------|---------|
| Test module | `test_vxlan.py` |
| Profile | `profile.py` → `VxlanProfile` |
| Helper | `vxlan_helper.py` |
| Traffic generator | Ixia or Spirent (via Spytest TGen) |
| Overlay | BGP EVPN on leaf loopbacks |
| Underlay | eBGP unnumbered on spine–leaf uplinks |
| Gateway model | Per-VLAN SVI with static-anycast-gateway (SAG) |

Configuration is applied automatically by the module fixture using `VxlanProfile.config()`. Each test function runs a pre-check that remote VTEPs are `oper_up` before proceeding.

---

## Supported Topologies

Select the topology with the Spytest environment variable **`topo`**.

| `topo` | DUTs | Devices | Config YAML |
|--------|------|---------|-------------|
| `4s4l` (default) | 8 | spine0–3, leaf0–3 | `vxlan_input_4S4L.yaml` |
| `2s2l` | 4 | spine0–1, leaf0–1 | `vxlan_input_2S2L.yaml` |
| `2l` | 2 | leaf0, leaf1 | `vxlan_input_2L.yaml` |

Set VTEP IP version with **`vtep`** (`v4` or `v6`; defaults per testbed if unset).

### 2-Leaf (`2l`)

Two leaf switches with TGen host ports on each leaf.

```
  TGen ─── leaf0 ───────── leaf1 ─── TGen
         (T1D5Px)              (T1D6Px)
```

### 2-Spine 2-Leaf (`2s2l`)

Spine-leaf fabric; EVPN overlay runs on leaves only.

```
                    ┌── leaf0 ─── TGen (T1D5Px)
           spine0 ──┤
                    └── leaf1 ─── TGen (T1D6Px)
           spine1 ──┘
```

### 4-Spine 4-Leaf (`4s4l`)

Scaled fabric with **asymmetric VLANs on leaf2** to exercise partial remote-VTEP discovery.

```
  spine0 ──┬── leaf0 ─── TGen (T1D5Px)
  spine1 ──┼── leaf1 ─── TGen (T1D6Px)
  spine2 ──┼── leaf2 ─── TGen (T1D7Px)   ← VLANs 6–9 only
  spine3 ──┴── leaf3 ─── TGen (T1D8Px)
```

Each leaf has **two TGen ports** for host traffic. Underlay links connect each leaf to all spines (eBGP unnumbered).

---

## Addressing Plan

### Loopback / VTEP

| Role | IPv4 | IPv6 |
|------|------|------|
| spine0 … spine3 | 100.0.0.1 – 100.0.0.4 | 1000:1::1 – 1000:1::4 |
| leaf0 … leaf3 (VTEP) | 200.0.0.1 – 200.0.0.4 | 2000:1::1 – 2000:1::4 |

### BGP

| Role | AS numbers | Router-ID |
|------|------------|-----------|
| Spines | 65100, 65101, … | 10.200.200.100+ |
| Leaves | 65200, 65201, … | 10.200.200.200+ |

- **Underlay:** eBGP unnumbered (`TRANSIT` peer-group)
- **Overlay:** eBGP EVPN between leaf loopbacks (`OVERLAY` peer-group, `update-source Loopback0`)

### VNI mapping

**Formula:** `VNI = VLAN_ID + 5000`

#### Default (2L / 2S2L / leaf0, leaf1, leaf3 in 4S4L)

| Type | VLAN range | VNI range |
|------|-----------|-----------|
| L2 VNI | 2–9 | 5002–5009 |
| L3 VNI | 101–104 | 5101–5104 |

#### L3 VRF bindings (auto-generated)

| VRF | Bound L2 VLANs |
|-----|----------------|
| Vrf101 | 2, 3 |
| Vrf102 | 4, 5 |
| Vrf103 | 6, 7 |
| Vrf104 | 8, 9 |

#### 4S4L asymmetric model (leaf2)

| Leaf | L2 VLANs | L3 VRF VLANs |
|------|----------|--------------|
| leaf0, leaf1, leaf3 | 2–9 (8) | 101–104 (4) |
| leaf2 | 6–9 (4) | 103–104 (2) |

Remote VTEPs are derived from **shared VLAN IDs** between leaves. For example, leaf1 and leaf2 do not expect each other as remote VTEPs because they share no L2 VLANs.

### SVI and host addressing

| Purpose | IPv4 | IPv6 |
|---------|------|------|
| L2 SVI gateway | `80.{vlan}.0.1/24` | `8000:{vlan}::1/64` |
| Host IP | `80.{vlan}.0.{host_id}` | Derived from SVI subnet |

---

## Testbed Requirements

| Requirement | Details |
|-------------|---------|
| DUT naming | `leaf0`, `leaf1`, … and `spine0`, `spine1`, … |
| Testbed YAML | Spytest testbed file with DUT and TGen interconnects (see [Spytest intro](../../Doc/intro.md)) |
| TGen | Ixia or Spirent; libraries under `SCID_TGEN_PATH` |
| Env: `topo` | `2l`, `2s2l`, or `4s4l` |
| Env: `vtep` | `v4` or `v6` for loopback/VTEP addressing |
| Templates | `show_vxlan_remotevtep.tmpl`, `show_vxlan_vlanvnimap.tmpl`, `show_vxlan_vrfvnimap.tmpl` in `spytest/templates/` |

---

## How to Run `test_vxlan.py`

### 1. Prepare the environment

From the Spytest root (`sonic-mgmt/spytest/`):

```bash
# Install Python dependencies (once)
./bin/upgrade_requirements.sh

# Review and adjust paths in bin/env (SCID, TGen, Python)
```

Ensure the testbed YAML describes the correct number of DUTs and TGen links for the chosen topology.

### 2. Set topology environment variables

```bash
export topo=2s2l    # or 2l, 4s4l (default)
export vtep=v6      # or v4
```

These can also be passed via Spytest `--env` if supported in your deployment.

### 3. Run the full test module

```bash
cd sonic-mgmt/spytest

./bin/spytest --testbed <path-to-testbed.yaml> \
    tests/vxlan/test_vxlan.py \
    --logs-path /tmp/vxlan-logs
```

### 4. Run a specific test class

```bash
./bin/spytest --testbed <path-to-testbed.yaml> \
    tests/vxlan/test_vxlan.py::TestVxlanBasic \
    --logs-path /tmp/vxlan-logs
```

### 5. Run a single test case

```bash
./bin/spytest --testbed <path-to-testbed.yaml> \
    tests/vxlan/test_vxlan.py::TestVxlanBasic::test_all_traffic \
    --logs-path /tmp/vxlan-logs
```

### 6. Examples by topology

```bash
# 4-spine 4-leaf (default)
export topo=4s4l
export vtep=v6
./bin/spytest --testbed testbed-4s4l.yaml tests/vxlan/test_vxlan.py --logs-path /tmp/vxlan-4s4l

# 2-leaf only
export topo=2l
export vtep=v4
./bin/spytest --testbed testbed-2l.yaml tests/vxlan/test_vxlan.py --logs-path /tmp/vxlan-2l
```
### Execution flow

```
initialize_variables  →  select YAML by topo, create VxlanProfile
copy_spytest_helper   →  deploy spytest-helper.py to DUTs
vxlan_config          →  pf.config() [underlay + overlay + L2/L3 VNI + TGen]
pretest (per test)    →  skip if remote VTEPs are not oper_up
<test case>           →  verify state / traffic / trigger / reload
vxlan_config teardown →  pf.unconfig()
```

Results and logs are written under the path given by `--logs-path`. See [Spytest intro — Test Execution](../../Doc/intro.md#test-execution) for additional options (`--help`, markers, suites).

---

## Test Cases

### TestVxlanBasic — state and traffic

| # | Test | Description |
|---|------|-------------|
| 1 | `test_vtep_state` | Remote VTEPs are `oper_up` on all leaves (`show vxlan remotevtep`) |
| 2 | `test_vlanvnimap_state` | VLAN-to-VNI mappings match YAML expectations |
| 3 | `test_vrfvnimap_state` | VRF-to-VNI mappings match YAML expectations |
| 4 | `test_all_traffic` | L2/L3 IPv4 and IPv6 traffic between leaves |
| 5 | `test_bum_traffic` | Broadcast, unknown unicast, and multicast replication |

### TestVxlanBasicTriggers — interface and control-plane events

| # | Test | Description |
|---|------|-------------|
| 6 | `test_upstream_int_flap` | Traffic recovers after underlay uplink shut/no-shut |
| 7 | `test_host_int_flap` | Traffic recovers after host port shut/no-shut |
| 8 | `test_bgp_clear` | Traffic recovers after `clear bgp *` on all leaves |
| 9 | `test_clear_fdb` | Traffic recovers after MAC/FDB clear on all leaves |

### TestVxlanSagTriggers — SAG and VLAN configuration changes

| # | Test | Description |
|---|------|-------------|
| 10 | `test_del_add_new_sag_mac` | Traffic after SAG MAC delete/add |
| 11 | `test_del_add_sag_configs` | Traffic after full SAG config remove/re-apply |
| 12 | `test_del_add_sag_svi_ip` | Traffic after SVI IPv4/IPv6 remove/re-add |
| 13 | `test_del_local_mac` | Remote MAC removed when leaf0 FDB is cleared |
| 14 | `test_remove_add_vlan_member` | Traffic after VLAN member remove/re-add |
| 15 | `test_remove_add_vlan` | Traffic after full VLAN delete/re-create with SAG |
| 16 | `test_del_add_vlan_vni` | Traffic after VLAN-to-VNI mapping delete/re-add |

### TestVxlanReloadTriggers — persistence and reboot

| # | Test | Description |
|---|------|-------------|
| 28 | `test_config_reload` | VTEPs and traffic after `config reload` on a leaf |
| 29 | `test_reboot` | VTEPs and traffic after save and reboot of a leaf |

---

## Verification Commands

Useful CLI commands during debug:

```bash
show vxlan remotevtep
show vxlan vlanvnimap
show vxlan vrfvnimap
show vxlan remotemac all
vtysh -c "show bgp summary"
vtysh -c "show bgp l2vpn evpn summary"
```

---

## File Reference

| File | Purpose |
|------|---------|
| `test_vxlan.py` | Test module: fixtures, test classes, assertions |
| `profile.py` | `VxlanProfile` — SONiC and TGen setup/teardown |
| `vxlan_helper.py` | Config generation, verification, TGen helpers |
| `vxlan_input_2L.yaml` | 2-leaf VLAN/VRF parameters |
| `vxlan_input_2S2L.yaml` | 2-spine 2-leaf parameters |
| `vxlan_input_4S4L.yaml` | 4-spine 4-leaf parameters (asymmetric leaf2) |
| `../../templates/show_vxlan_*.tmpl` | TextFSM templates for CLI parsing |
