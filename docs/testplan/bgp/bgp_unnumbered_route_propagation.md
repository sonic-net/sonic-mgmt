# BGP Unnumbered Nightly Verification

## Objective

Verify interface-based (unnumbered) BGP next to ordinary numbered BGP on the
same SONiC DUT. The links are configured when the testbed is deployed. The
[nightly test](../../../tests/bgp/test_bgp_unnumbered_nightly.py) does not
convert links, reload configuration, or change physical port state.

## Mixed topologies

Set the testbed's `topo` to one of these opt-in variants, then run the normal
`add-topo` (cEOS) and `deploy-mg` (SONiC) steps. The original topologies are
unchanged.

| Testbed `topo` | Unnumbered links | Links that stay numbered |
| --- | --- | --- |
| `m1-128_unnumber` | First 2 MA | Last 2 MA; MB, M0, C0 |
| `lma_unnumber` | First UMA, first M2, first M3 | Second UMA, second M2, second M3 |
| `uma_unnumber` | First 2 LMA (`VM02LMA`, `VM03LMA`) | Last 2 LMA; M1, RWA, MB |
| `ft2-cpo-16_unnumber` | First 8 LT2 | Last 8 LT2 |

Each variant is a copy of its base topology plus a `bgp_unnumbered_peers` list.
The split follows the YAML VM order within each role and rounds down for odd
counts. If a listed peer does not support interface BGP, swap it with a capable
peer of the same role before deployment. Nightly fails if a role lacks a
required link mode instead of substituting another path.

### Requirements

- A single-ASIC DUT, the default VRF, and cEOS neighbors. Deployment rejects
  vEOS, multi-VRF, multi-ASIC, MACsec, and `init_cfg_profile` setups.
- SONiC and EOS images with dual-stack interface BGP, including the
  interface-name forms of `show ip bgp neighbor`, `show ipv6 bgp neighbor`, and
  `config bgp shutdown|startup neighbor`.
- Exclusive use of the testbed while the nightly runs.

### How the links are deployed

- **cEOS:** The normal startup configuration is rendered first. For selected
  peers, the numbered session on the DUT-facing port is then replaced with an
  interface peer in the `SONIC_UNNUMBERED` peer group that keeps the original
  session settings. IPv6 Router Advertisements are enabled on that port only.
- **SONiC:** The minigraph still describes the numbered topology. The golden
  CONFIG_DB overrides the complete `BGP_NEIGHBOR` and `INTERFACE` tables, plus
  the `PORT` table that their references need. Always load the minigraph with
  the override. Where deployment loads the minigraph once before generating the
  golden config, it uses `config load_minigraph -n` for these topologies.

### Routing policy on the cEOS neighbors

| Topology | Neighbor | Additional configuration | Reason |
| --- | --- | --- | --- |
| `lma_unnumber` | Both UMA | Static dual-stack defaults redistributed into BGP; optional Loopback community | LMA needs an upstream default |
| `uma_unnumber` | RWA, MB | Static dual-stack defaults redistributed into BGP | UMA needs an upstream default |
| `ft2-cpo-16_unnumber` | All LT2 | `allowas-in 1` and an inbound AS-path filter that accepts only routes originated by the FT2 or LT2 member AS | All LT2 share one member AS and advertise the same synthetic prefixes |

`announce_routes.py` also announces LMA and UMA defaults through ExaBGP. The
static Null0 routes keep the defaults available without ExaBGP and are
preferred on the cEOS neighbor. Only control-plane reachability of the default
is tested, not forwarding to destinations behind it.

If the DUT image accepts UMA Loopbacks only with a specific BGP community, set
`uma_loopback_community` in the lab's Ansible variables before `add-topo`. Both
UMA peers then tag their Loopbacks with it. By default, no community is added.

Without the FT2 filter, LT2 peers can replace and withdraw their own copies of
the synthetic prefixes, which causes continuous route oscillation on the DUT.

### Limitations for other tests

Use these topologies only for this nightly:

- `bgp_facts` keys unnumbered neighbors by interface name. Tests that parse
  every key as an IP address, such as `test_bgp_establish_combo.py` and the gNMI
  BGP event tests, fail on them.
- `config load_minigraph -y` without the golden override, as used by sanity
  recovery and `config_reload(config_source="minigraph")`, returns the DUT to
  numbered links while cEOS stays unnumbered. The affected sessions stay down
  until `deploy-mg` is run again. Do not enable `--allow_recover`.

## Nightly test

From `tests/`, for cEOS containers:

```bash
./run_tests.sh -n "$TESTBED" -t "$TOPOLOGY" -i "$INVENTORY" -f "$TESTBED_FILE" \
  -a False -u -c bgp/test_bgp_unnumbered_nightly.py \
  -e "--bgp-unnumbered-ceos-docker -n 0"
```

`TOPOLOGY` is the base marker: `m1`, `lma`, `uma`, or `ft2`. With
`--bgp-unnumbered-ceos-docker`, EOS commands run through `docker exec` on the VM
host from the inventory and are limited to `show` and `ping`. Without it, the
test uses EOS SSH credentials.

The test checks, for IPv4 and IPv6:

1. Every topology neighbor has the expected Established sessions and remote AS,
   in the expected link mode.
2. For every unnumbered neighbor, the Loopback best path uses that neighbor's
   actual link-local address on the correct interface, and the interface-name
   neighbor query returns only that neighbor. An unknown interface is rejected.
3. For the representative paths below, routes propagate with the expected next
   hops. After the first reply shows that forwarding is ready, 20 of 20
   source-specific Loopback pings must succeed in each direction.
4. In confederations, the presented AS and exported AS paths are correct.
5. One unnumbered neighbor is shut down by interface name. Its routes are
   withdrawn while the link and all other sessions stay up. After startup, all
   checks above are repeated. Startup is attempted even if a check fails.

| DUT | Path | Link modes |
| --- | --- | --- |
| M1 | MA to M0 | Unnumbered / numbered |
| LMA | UMA to M2 and UMA to M3 | Unnumbered / numbered, numbered / unnumbered, unnumbered / unnumbered |
| UMA | LMA to M1 | Unnumbered / numbered, numbered / numbered |
| FT2 | FT2 to LT2 | Unnumbered; numbered |
| FT2 | LT2 to LT2 | Unnumbered / unnumbered, unnumbered / numbered |

Each path uses the first peer, by name, of the required role and link mode.

At the LMA and UMA confederation boundary, some images apply an outbound policy
that advertises only the default route and the DUT's own Loopback. The test
evaluates the DUT's outbound route-map for each peer. If the policy permits the
Loopback, it must be advertised with the correct AS path. Only if the policy
withholds it may the peer use a default route, which must point to the DUT.

The test does not cover forwarding on every link, physical link failures,
reboot or configuration reload, throughput, or direct ASIC table inspection.

## Hardware validation

All four topologies were deployed with `add-topo` and `deploy-mg`, then passed
the nightly at commit `8201335`. The post-test sanity check reported no BGP
neighbors down on any of them.

| Topology | Nightly | Post-test BGP sanity |
| --- | --- | --- |
| `m1-128_unnumber` | Passed | Passed |
| `lma_unnumber` | Passed | Passed |
| `uma_unnumber` | Passed | Passed |
| `ft2-cpo-16_unnumber` | Passed | Passed |

An earlier LMA run lost one of 20 ping replies after neighbor recovery. The
cause was not confirmed. The test now waits for the first reply before counting.

## Unit tests

The host-independent tests check that each variant matches its base topology,
that both ends render consistently, and that the nightly checks reject bad
routes and output. The `BGP unnumbered unit tests` pipeline job runs them.
