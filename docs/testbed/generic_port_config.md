# High-Level Design (HLD): Generic HWSKU Testbed Deployment and Port Calculation

## 1. Motivation and Scope

Qualifying a new SONiC ASIC, platform, or HWSKU across all supported cage
breakout modes, port speeds, and buffer cable-length profiles traditionally
requires maintaining a separate `port_config.ini` directory per breakout combination in
`sonic-buildimage` and a matching static `topo_*.yml` file in `sonic-mgmt`. That
approach scales poorly across multi-rate platforms (for example, 25G/50G/100G/200G/400G/800G
OSFP/QSFP-DD cages) and slows down vendor bring-up.

The **Generic (`topo: generic`)** deployment workflow synthesizes a mixed-breakout,
multi-speed DUT and peer SONiC fanout configuration directly from the platform's
installed `platform.json`, `hwsku.json`, `pg_profile_lookup.ini`, and the testbed's
existing CSV connection graph (`sonic_*_links.csv`). It deploys through the standard
`testbed-cli.sh` (`add-topo`, `deploy-mg`, `remove-topo`) and `pytest` entry points
without creating synthetic HWSKU directories, writing `port_config.ini`, generating
`topo_generic*.yml` files, or modifying minigraph XML templates.

---

## 2. High-Level Design

### 2.1 System Architecture

```text
+-------------------------------------------------------------------------+
| sonic-mgmt Controller Container                                         |
|  - ansible/files/sonic_<lab>_{links,devices}.csv                        |
|  - /usr/share/sonic/device/<platform>/<fanout_hwsku>/{platform,hwsku}   |
|  - ansible/module_utils/{port_layout.py, generic_config_db.py}          |
|  - tests/common/testbed.py + tests/generic_port_config/                 |
+------------------+--------------------------+---------------------------+
                   |                          |
      1. add-topo  |                          |  2. deploy-mg
  (sparse VLANs &  |                          |  (golden CONFIG_DB +
   ptf_nn_agent)   v                          v   paired fanout sync)
+--------------------------+      +---------------------------------------+
| Server & PTF Container   |      | SONiC DUT (Single-ASIC Fixed Switch)  |
|  - Sparse eth<idx> VLAN  |<====>|  - /host/port_config_generic.json     |
|    subinterfaces         |Root/ |  - golden_config_db.json override     |
|  - ptf_nn_agent (10900)  |VLAN  |  - Vlan1000 + routed upstreams +      |
+--------------------------+Fabric|    0.0.0.0/0 & ::/0 default routes    |
                                  |  - Two-phase STATE_DB lossless PG/PFC |
                                  +-------------------+-------------------+
                                                      |
                                         Exclusive 1-to-1 physical cages
                                                      |
                                                      v
                                  +---------------------------------------+
                                  | SONiC Leaf Fanout Switch(es)          |
                                  |  - Owned cages broken out to match    |
                                  |  - Access VLANs mapped to PTF         |
                                  |  - Reloaded only on cage/QoS mismatch |
                                  +---------------------------------------+
```

### 2.2 Paired Breakout Planner (`ansible/module_utils/port_layout.py`)

1. **Capability Discovery**:
   - On `localhost`, `port_alias(collect_local_fanouts=True)` resolves each connected
     SONiC leaf fanout's `platform.json` and `hwsku.json` from `/usr/share/sonic/device`
     together with its CSV links and VLANs (zero SSH sessions to fanouts during `add-topo`).
   - On the DUT, `port_alias(generate_config=True)` reads the DUT's installed
     `platform.json`, `hwsku.json` (or `port_config.ini`), `pg_profile_lookup.ini`, and
     running `PORT` table, expanding both DUT and fanout breakout candidates with SONiC's
     native `portconfig` (`BreakoutCfg`).
2. **Coverage Requirement & Deterministic Search**:
   - For every advertised `(breakout_mode, speed)` on data cages, the required port count is:
     `max(mode_subport_count, len(pg_profile_lookup[speed]), generic_min_subports)`.
   - Bounded deterministic depth-first search (`select_modes`) selects legal cage modes
     satisfying all `(mode, speed)` targets while preferring choices that maximize PTF-backed
     connected ports.
   - Each DUT data cage must map exclusively to a single peer SONiC fanout cage with
     matching ordered lane counts and speeds. Single-lane auxiliary cages on mixed-width
     platforms retain their running port configuration and QoS bindings.
3. **Persistent Layout Artifact**:
   - `add-topo` writes the planned DUT/fanout layout to `/host/port_config_generic.json`
     on the DUT so it survives SONiC image upgrades (`sonic-installer`) and can be reused
     directly by `deploy-mg` and `restart-ptf` + `deploy-mg`.

### 2.3 Data-Plane Addressing, VLAN, and Default Route Model

Generic constructs a self-contained L2 + L3 data-plane topology in `CONFIG_DB` without
requiring neighbor BGP VMs (`bgp_asn` is omitted):

| Function | Configuration in `CONFIG_DB` | Addressing / Peer Mapping |
| --- | --- | --- |
| **Downlink L2 VLAN** | `VLAN\|Vlan1000`, `VLAN_INTERFACE\|Vlan1000`, `VLAN_MEMBER\|Vlan1000\|<port>` (untagged) | DUT SVI: `192.168.0.1/21` and `fc02:1000::1/64` (includes configured `dhcp_servers` / `dhcpv6_servers`). Includes all PTF-mapped data ports except routed upstreams. |
| **Upstream L3 Interfaces** | `INTERFACE\|<port>` on up to 2 PTF-mapped data ports (requiring at least 1 VLAN port remaining) | Port `i` (`i in {0, 1}`): DUT `198.18.0.{2*i}/31` (PTF peer `198.18.0.{2*i+1}`) and `fc00:0:1::{4*i+1:x}/126` (PTF peer `fc00:0:1::{4*i+2:x}`). |
| **Upstream Default Routes** | `STATIC_ROUTE\|0.0.0.0/0` and `STATIC_ROUTE\|::/0` | ECMP static default routes across all upstream routed ports (`nexthop`: `198.18.0.1[,198.18.0.3]` and `fc00:0:1::2[,fc00:0:1::6]`; `ifname`: `<port0>[,<port1>]`). |
| **Cable Lengths & ACLs** | `CABLE_LENGTH\|AZURE`, `DEVICE_NEIGHBOR`, `ACL_TABLE` | Cycles speeds across all `pg_profile_lookup.ini` cable classes (connected ports first) and binds empty `EVERFLOW` / `EVERFLOWV6` ACL tables to graph-connected ports. |

### 2.4 Golden `CONFIG_DB` Override and Two-Phase Lossless QoS (`generic_config_db.py`)

1. **Phase 1 — Pre-Reload Golden Override**:
   - `generate_golden_config_db` builds `/etc/sonic/golden_config_db.json` from the
     baseline minigraph, overlays the Generic `PORT`, `BREAKOUT_CFG`, `CABLE_LENGTH`,
     `INTERFACE`, `STATIC_ROUTE`, `VLAN*`, and `DEVICE_NEIGHBOR` tables, and renders the
     platform's native buffer/QoS Jinja2 templates (`buffers.json.j2`, `qos.json.j2`).
   - Newly broken-out ports do not yet have per-port ASIC headroom entries in `STATE_DB`,
     so non-shared headroom platforms stage new ports with `pfc_enable: ""` before running
     `config load_minigraph --override_config -y`.
2. **Phase 2 — Post-Reload Native Headroom Finalization**:
   - Once `load_minigraph` initializes the broken-out ports in ASIC/SAI,
     `finalize_generic_lossless` reads `STATE_DB` (`PORT_TABLE|*` and
     `BUFFER_MAX_PARAM_TABLE|*:max_headroom_size`), allocates fitting lossless PG3/PG4
     profiles within pool and per-port headroom budgets (alternating PG3 and PG4 across a
     speed/cable class when a port fits only one lossless PG), writes the delta to
     `CONFIG_DB`, updates `golden_config_db.json`, and starts `pfcwd start_default` when
     `default_pfcwd_status` is `enable`.

### 2.5 SONiC Fanout Synchronization and Stateless CSV Restoration

- During `deploy-mg` (`topo == 'generic'`), `port_alias` runs on each connected SONiC
  leaf fanout under an exclusive file lock (`/var/lock/generic_fanout_config.lock`,
  `throttle: 1`) held across both the startup `CONFIG_DB` update and any required
  `config reload -y -f`. It merges only the DUT-owned cages, `VLAN_MEMBER`,
  `DEVICE_NEIGHBOR`, `CABLE_LENGTH`, and lossy QoS/buffer bindings into
  `/etc/sonic/config_db.json`, adopting the fanout image's canonical
  `alias`/`index`/`subport` labels.
- `fanout_running_matches` compares the fanout's running `CONFIG_DB` against the desired
  owned cages, `BREAKOUT_CFG`, VLANs, neighbors, cable lengths, and QoS bindings,
  executing `config reload -y -f` **only when a mismatch exists** (skipping reloads on
  repeat `deploy-mg` runs).
- When redeploying an ordinary topology (`t0`, `t1`, etc.) on a DUT where
  `/host/port_config_generic.json` exists, `deploy-mg` reconstructs expected fanout cages
  directly from the static CSV connection graph (`build_csv_fanout_layout`), reloads any
  mismatched SONiC fanout, and deletes the marker file after `config save -y`.

### 2.6 Runtime `pytest` Integration (`tests/common/testbed.py`)

- `TestbedInfo` requires no `ansible/vars/topo_generic.yml`. When `pytest` runs against a
  `generic` testbed, `load_runtime_topology` / `apply_generic_config` reads the DUT's
  running `CONFIG_DB` (`sonic-cfggen -d --print-data`) and populates `dut_type`,
  `host_interfaces`, `VLAN` (`one_vlan_a`), and `ptf_map` dynamically.

---

## 3. End-to-End Workflow (Vendor Testbed Deployment Guide)

### 3.1 Inventory and `testbed.yaml` Setup

1. Ensure the DUT and its connected SONiC leaf fanout(s) are defined in your lab
   inventory and CSV files (`ansible/files/sonic_<lab>_devices.csv` and
   `sonic_<lab>_links.csv`), and that the fanout HWSKU's `platform.json` and `hwsku.json`
   exist under `/usr/share/sonic/device/<platform>/<hwsku>/` in `docker-sonic-mgmt`.
2. Add a `generic` testbed entry in `ansible/testbed.yaml` (no neighbor VMs are needed;
   `vm_base` can be omitted):

```yaml
- conf-name: my-sn5640-generic
  group-name: vms-generic-1
  topo: generic
  ptf_image_name: docker-ptf
  ptf: ptf-generic-1
  ptf_ip: 10.250.0.100/24
  ptf_ipv6: 2001:db8::100/64
  server: server_1
  dut:
    - dut-sn5640-1
  inv_name: mylab
  auto_recover: 'False'
  comment: Generic multi-breakout testbed
```

### 3.2 Deployment, Testing, and Teardown Commands

Run from `ansible/` inside `docker-sonic-mgmt`:

```bash
# 1. Plan paired DUT/fanout layout, save /host/port_config_generic.json on DUT,
#    and create sparse VLAN eth<idx> interfaces + ptf_nn_agent in PTF container
#    (-m defaults to veos, which holds server/PTF host definitions):
./testbed-cli.sh -t testbed.yaml add-topo my-sn5640-generic <vault-password-file>

#    Optional: enforce a higher minimum subport count per (mode, speed) during add-topo & deploy-mg:
#    Pass -e generic_min_subports=<N> to both add-topo and deploy-mg.

# 2. Synchronize SONiC leaf fanout(s), deploy DUT golden CONFIG_DB override,
#    finalize lossless PG/PFC headroom, and save startup config:
./testbed-cli.sh -t testbed.yaml deploy-mg my-sn5640-generic <lab-inventory> <vault-password-file>

# 3. Run the Generic demo traffic test (from tests/):
cd ../tests
pytest generic_port_config/test_generic_traffic.py \
  --inventory ../ansible/<lab-inventory>,../ansible/veos \
  --host-pattern all \
  --testbed my-sn5640-generic \
  --testbed_file ../ansible/testbed.yaml \
  --topology generic,any \
  --log-cli-level info

# 4. Tear down PTF container and host VLAN subinterfaces when finished:
cd ../ansible
./testbed-cli.sh -t testbed.yaml remove-topo my-sn5640-generic <vault-password-file>

# 5. (Optional) Restore the physical rack back to its original t0/t1 topology:
#    Deploying the original non-generic testbed automatically restores mismatched
#    SONiC fanout cages from the static CSV graph and removes /host/port_config_generic.json:
./testbed-cli.sh -t testbed.yaml add-topo my-sn5640-t1 <vault-password-file>
./testbed-cli.sh -t testbed.yaml deploy-mg my-sn5640-t1 <lab-inventory> <vault-password-file>
```

> **When to re-run `add-topo`**: Always re-run `add-topo` before `deploy-mg` if physical
> CSV wiring, `generic_min_subports`, `dhcp_servers`/`dhcpv6_servers`, or the installed
> DUT HWSKU changes, so PTF VLAN interfaces and `/host/port_config_generic.json` stay
> aligned. Across SONiC image upgrades (`sonic-installer`) or `restart-ptf` on the same
> HWSKU, `deploy-mg` reuses `/host/port_config_generic.json` directly.

---

## 4. Demo Traffic Verification (`tests/generic_port_config/test_generic_traffic.py`)

`tests/generic_port_config/test_generic_traffic.py` provides an out-of-the-box PTF
dataplane smoke and reference test for vendors and CI:

1. **Setup (`generic_routing_context`)**:
   - Verifies `STATIC_ROUTE|0.0.0.0/0` and `STATIC_ROUTE|::/0` exist in the DUT's
     running `CONFIG_DB` and asserts that every PTF-mapped downlink VLAN and routed
     upstream port is operationally `up`.
   - Assigns the point-to-point peer IPv4 (`/31`) and IPv6 (`/126`) addresses onto the
     corresponding upstream PTF `eth<idx>` interfaces, resolves ARP/NDP from the DUT,
     and confirms both default routes report active FIB nexthops in FRR (`vtysh`).
   - Cleans up the temporary PTF IP addresses automatically during teardown.
2. **Traffic Tests**:
   - `test_generic_vlan_to_upstream_ipv4_traffic`: Sends UDP/IPv4 packets (`TTL=64`)
     destined to external addresses (`203.0.113.x`, matched via `0.0.0.0/0`) from every
     mapped downlink `Vlan1000` PTF port and captures the routed packets on the upstream
     PTF ports (`TTL=63`, `Ether.src == router_mac`, `Ether.dst` matching the receiving
     upstream PTF port's MAC).
   - `test_generic_vlan_to_upstream_ipv6_traffic`: Performs the equivalent end-to-end
     verification across all mapped downlink `Vlan1000` PTF ports for UDP/IPv6 packets
     (`HopLimit 64 -> 63`) via `::/0`.

---

## 5. Known Limitations and Prerequisites

1. **Leaf Fanouts Must Run SONiC with `platform.json` Metadata**:
   - Every physical leaf fanout connected to DUT data cages must run SONiC (`Os == 'sonic'`
     and `'Fanout' in Type` in `sonic_*_devices.csv`), with its HWSKU `platform.json` and
     `hwsku.json` present in `docker-sonic-mgmt` under `/usr/share/sonic/device/` and on
     the fanout switch itself.
   - EOS, NX-OS, Mellanox-Onyx, or legacy `port_config.ini`-only fanouts without
     `platform.json` breakout definitions are not supported.
   - Owned fanout cages must use uniform **lossy** port/buffer policies and must not be
     referenced by unmanaged tables (`PORTCHANNEL_MEMBER`, `INTERFACE`, `ACL_TABLE`,
     `MIRROR_SESSION`).
2. **Original Testbed CSV Should Be Wired at Maximum Breakout for Full PTF Reachability**:
   - Generic **never invents physical links or transport VLAN IDs**. A generated DUT
     port index is bound to a PTF `eth<idx>` interface (`port_vlan_map`) only when the
     corresponding base port index already has a physical link and transport VLAN in the
     baseline CSV (`sonic_*_links.csv`).
   - Consequently, **for maximum PTF packet-injection coverage across broken-out subports,
     the underlying baseline testbed should be defined at maximum breakout** in the lab
     CSV (with transport VLANs assigned per subport/lane).
   - Cages whose baseline CSV has fewer entries than the selected breakout mode still
     break out on both the DUT and the peer SONiC fanout (validating breakout, link-up,
     and QoS/PG programming), while only subports backed by baseline transport VLANs are
     exposed in PTF `host_interfaces`. At least two PTF-mapped data ports (one VLAN
     downlink + one routed upstream) are required overall.
3. **Single-DUT, Single-ASIC Fixed Front-Panel Switch Only**:
   - Multi-DUT topologies (such as `dualtor` with Y-cable/shared fanout cages or multi-node
     `t2` chassis), multi-ASIC switches (`num_asics > 1`), supervisor cards,
     `init_cfg_profile`, and `enable_macsec` are not supported.
4. **Exclusive 1-to-1 Cage Pairing and Whole-Switch Fanout Reload**:
   - Each DUT cage must connect exclusively to a single peer fanout cage (a single
     fanout cage cannot be split across multiple DUTs).
   - A SONiC fanout switch may be shared across multiple testbeds on *different* cages,
     and updates are serialized via `/var/lock/generic_fanout_config.lock`. However, when
     an owned cage's running state differs from the target layout (`reload_needed=True`),
     `config reload -y -f` reloads the entire fanout switch, temporarily interrupting
     other ports on that fanout and discarding unsaved running changes. Reserve shared
     fanouts when switching topologies; repeat `deploy-mg` runs with matching cages skip
     the reload.
5. **First-Fit Coverage Search and Headroom-Constrained Lossless PGs**:
   - The mode selector returns the first legal cage assignment satisfying all `(mode, speed)`
     and cable-class coverage targets within its search budget (`max_nodes=100000`); it
     does not solve for global PTF port-count optimality.
   - If a broken-out port's native `STATE_DB` `max_headroom_size` cannot fit both PG3 and
     PG4 simultaneously, finalization alternates single-PG (`PG3` / `PG4`) assignments
     across ports of that speed/cable class so both priorities remain covered; if neither
     fits, `deploy-mg` fails explicitly rather than silently dropping lossless support.
