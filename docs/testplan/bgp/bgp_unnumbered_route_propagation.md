# BGP Unnumbered Route Propagation and Loopback Reachability

## Status and objective

Review draft. This plan accompanies four independent test modules:

- [Plain BGP](../../../tests/bgp/test_bgp_unnumbered_route_propagation.py).
- [Confederation internal](../../../tests/bgp/test_bgp_unnumbered_confed_route_propagation.py).
- [Confederation boundary](../../../tests/bgp/test_bgp_unnumbered_confed_boundary.py).
- [Confederation internal, both links unnumbered](../../../tests/bgp/test_bgp_unnumbered_confed_dual_link.py).

The ordinary `m1` module passed two consecutive native runs with all six cases,
post-test sanity and verified numbered restoration, without an interface flap.
Confederation boundary automatic conversion has not yet been qualified in a lab.

Validate a preconfigured interface-based BGP session, IPv4/IPv6 route exchange,
and bidirectional Loopback reachability through a SONiC transit DUT. The separate
confederation module also validates standard AS presentation and exported AS paths.

By default the tests do not change configuration, save configuration, clear
BGP, flap links, or restart services. All four scenarios offer opt-in
numbered-to-unnumbered conversion and full running-config
restoration. This disruptive mode requires exclusive lab use and the safety
flags described below. Normal sonic-mgmt harness health checks still apply.
The shared BGP sanity checker can attempt a BGP service restart after a health
failure independently of this module's configure flags. A default verification
run therefore must not be assumed to make the entire framework read-only.
Resolve health-check failures before repeating full runs on a shared lab.

## Generic topology

```text
  EOS/cEOS peer A             SONiC DUT                EOS/cEOS peer B
  IPv4/IPv6 Loopback0 -------- transit ---------------- IPv4/IPv6 Loopback0
                     unnumbered       numbered v4/v6
                                      or unnumbered (scenario 4)
                    IPv6 link-local
```

Required properties:

- One single-ASIC SONiC DUT and two distinct EOS/cEOS inventory peers.
- A default-VRF, link-local-only unnumbered interconnect to peer A.
- Scenarios 1-3: one numbered IPv4 and one numbered IPv6 BGP session to peer B.
- Scenario 4: a second link-local-only interface BGP session to peer B.
- Both AFs enabled on every unnumbered session.
- Host-route Loopback0 addresses on both peers, declared in their existing
  topology `interfaces/Loopback0/ipv4` and `ipv6` configuration.
- Each peer originates its Loopbacks into BGP. The deployed routing policies
  permit the intended Loopback routes to cross the DUT.
- Both receiving peers select a route back through the DUT, not through an
  auxiliary backplane or management network.
- Independent management connectivity to the DUT and both peers.
- Each unnumbered EOS endpoint has exactly one configured interface BGP peer,
  identifying the expected next-hop interface for this initial test version.

The registered topology must accurately represent the lab. Markers describe the
central SONiC DUT's testbed type, not every endpoint's device role:

| Scenario | Topology marker |
| --- | --- |
| Ordinary BGP | `m1` |
| Confederation internal, mixed links | `lt2` |
| Confederation boundary, mixed links | `lma` |
| Confederation internal, dual unnumbered | `lt2` |

`lt2` is distinct from `t2`. A topology marker alone does not satisfy routing
or three-node prerequisites. Converged/multi-VRF peers and multi-ASIC DUTs are
not covered in this initial version. Additional testbed types require a verified
deployment before extending the marker lists.

## Independent test scenarios

### Scenario 1: ordinary BGP

```text
Peer A -- unnumbered -- SONiC DUT -- numbered -- Peer B
```

Verify A-to-B Loopback forwarding and the reverse direction in both families.
Use topology facts and running CONFIG_DB, not fixed lab device names, device
tier labels, or implementation-specific policy assertions. The ordinary module
rejects a DUT configured with a confederation identifier rather than silently
running its checks on a confederation.

### Scenario 2: internal unnumbered to external numbered

```text
Peer A -- unnumbered -- SONiC DUT -- numbered -- Peer B
|_____ one confederation ______|                external AS
```

Peer A and the DUT share a confederation identifier and use different member-ASes.
Peer B is an ordinary external AS without a confederation identifier and is
not listed in the DUT's confederation peers.

- The DUT presents its member-AS to A and its confederation identifier to B.
- The DUT selects both peers' exact Loopback routes. For each endpoint and
  address family independently, if the DUT advertises the opposite endpoint's
  exact Loopback prefix or the receiver has it in BGP, require the normal
  advertisement, next-hop and AS_PATH checks. Otherwise, the forwarding lookup
  for that Loopback must select a default route whose next hops all point to the
  DUT. On an unnumbered link, verify the DUT's IPv6 link-local next hop and its
  interface even when the route is a default.
- Verify A-to-B and B-to-A Loopback ping for both IPv4 and IPv6.

This is not a full repetition of all confederation boundary tests. It targets
the combination of an internal unnumbered link and an external numbered link.
No device tier or proprietary policy name is needed in the code.

### Scenario 3: all three devices inside a confederation

```text
Peer A -- unnumbered -- SONiC DUT -- numbered -- Peer B
|_______________ one confederation ________________|
```

Verify the same endpoint Loopback reachability and additionally check
confederation-internal behavior. All three devices must share the same
confederation identifier and have distinct member-ASes. The DUT and each peer
must list each other's member-AS as confederation peers.

- Both neighbors see the DUT's member-AS.
- Exported routes carry the DUT member-AS in a confederation segment, never
  as an ordinary AS hop; the confederation identifier is absent internally.
- The unnumbered recipient selects the DUT's link-local IPv6 next hop for
  both route families.
- The numbered recipient selects the DUT's numbered next hop in the route's
  address family.
- Source-specific endpoint ping succeeds in both directions/families.

This tests actual next-hop-self behavior on the received routes, not just
whether a configuration command exists or whether a BGP session establishes.

### Scenario 4: both links unnumbered inside one confederation

```text
Peer A -- unnumbered -- SONiC DUT -- unnumbered -- Peer B
|_______________ one confederation __________________|
```

All three devices share one confederation identifier, use distinct member-ASes,
and list adjacent members reciprocally. Both SONiC interconnects must be
link-local-only and both interface sessions must activate IPv4 and IPv6.

- Verify both unnumbered sessions and both endpoint Loopback best paths.
- IPv4 and IPv6 routes learned on one link propagate onto the other.
- At each endpoint, the received next hop must be the DUT's link-local
  address on that endpoint's link, not the original remote peer's address.
- Verify the endpoint routing-table next-hop interface, not just its IP.
  Link-local addresses can legitimately have the same numeric value on
  different links; do not require addresses to be globally unique.
- On the DUT, each endpoint Loopback route must use the corresponding ingress
  interface-scoped IPv6 next hop.
- Run source-specific IPv4/IPv6 Loopback ping in both directions.
- Verify internal member-AS presentation and confederation AS_PATH segments.

This adds unnumbered-to-unnumbered transit coverage without changing the
existing mixed numbered/unnumbered scenarios.

Before running a confederation module, define and deploy:

| Parameter | Source / requirement |
| --- | --- |
| Confederation identifier | Read from DUT and endpoint running BGP configuration; enforce the selected scenario |
| DUT member AS | Read from `router bgp` on the DUT |
| Confederation peer member ASes | Read from `bgp confederation peers` |
| Peer A/B AS configuration | Actual endpoint router ASNs must agree with DUT CONFIG_DB remote ASes; three ASNs must be distinct |
| Boundary placement | Scenarios 3/4: A/B internal; scenario 2: A internal, B external |
| Route policy | Must permit endpoint reachability. In scenario 2, either endpoint may use a default route via the DUT instead of receiving the opposite endpoint's Loopback prefixes. |

The tests do not invent AS assignments or configure confederations. Each module
rejects the wrong membership layout. Reading the DUT's confederation peer list
alone is insufficient: both endpoint running configurations are also checked.
Same-member iBGP and an external peer that belongs to a different confederation
are outside this initial scope.

Deployment-specific policy templates can be used by a lab image without
including those templates in this test. Exact implementation-specific
community/filter semantics require separate policy tests and are not asserted here.

## Setup checklist

1. Reserve the lab, obtain OOB access, and back up running/startup configuration.
2. Record SONiC/EOS versions, test commit, topology, interfaces, ASNs and VRF.
3. Configure peer A and the DUT for unnumbered BGP using the normal production
   configuration paths.
4. On EOS, enable IPv6 on the routed link, IPv6 routing and addressless IPv4
   forwarding as supported by the version.
5. Activate both BGP AFs and configure IPv4 routes to originate IPv6 next hops:

   ```text
   router bgp <peer-A-AS>
      neighbor UNNUMBERED peer group
      neighbor interface <interface> peer-group UNNUMBERED remote-as <DUT-presented-AS>
      address-family ipv4
         neighbor UNNUMBERED activate
         neighbor UNNUMBERED next-hop address-family ipv6 originate
      address-family ipv6
         neighbor UNNUMBERED activate
   ```

6. On SONiC, configure `BGP_NEIGHBOR|<interface>` with peer A's inventory name,
   actual remote AS, `admin_status=up` and `address_family=both`.
7. Verify neighbor metadata and any role-template prerequisites for the image.
8. For scenarios 1-3 retain the numbered peer B link and verify `local_addr`.
   For scenario 4 configure peer B and its SONiC interface for unnumbered too,
   including EOS IPv4 IPv6-next-hop origination and both AFs.
9. Ensure both peer Loopbacks exist and are originated into BGP.
10. Remove or disable obsolete sessions only under the approved setup procedure.
    Do not remove unrelated backplane or management configuration.
11. Confirm routing policies allow the selected test prefixes. Do not replace
    intended filters with permit-all simply to make a test pass.

The test discovers actual interfaces/ASNs from running SONiC configuration;
the original numbered addresses in a topology file are not used as the current
unnumbered transport addresses.

## Automated cases

All cases are parameterized for IPv4 and IPv6.

| Case | Assertions |
| --- | --- |
| Unnumbered session | Exact selected sessions Established with expected remote AS; every unnumbered peer Loopback best path uses a link-local IPv6 next hop on the selected interface |
| Route exchange | Both peer Loopbacks selected on the DUT through their intended peers; exact prefixes advertised with expected next hops. In scenario 2, each endpoint may use an effective default route via the DUT when the exact prefix is neither advertised nor present in its BGP table. Unnumbered endpoint RIB next hops use the expected local interface. |
| Loopback reachability | Run 20 source-specific pings in each direction on the endpoint peers after verifying forward and return routing; all 20 must be received |
| Confed AS presentation, confed modules only | Internal module: member-AS toward A/B; boundary module: member-AS toward A and confederation identifier toward B |
| Confed path propagation, confed modules only | Configured member ASes do not leak as ordinary AS hops on checked routes, and internal recipients see a member segment. In scenario 2, each endpoint's Loopback AS_PATH check applies to exact BGP routes, not to the default fallback. |

Expected collection: six parameterized cases in the ordinary module and ten
in each of the three confederation modules (36 total).
Run each independently against its corresponding preconfigured deployment,
not all four against one unchanged deployment.

The module validates actual IPv4 routes with IPv6 next hops rather than just a
nonzero prefix count. Route readiness checks use exact host prefixes and active
paths to avoid passing on a withdrawn/empty BGP entry. The confederation
boundary checks allow only the validated default fallback described above.

The initial version does not claim direct ASIC-table inspection, packet
captures, throughput qualification, restart recovery, AF transition, or
withdrawal testing. Successful endpoint ping proves forwarding under the
observed route state, not line-rate performance.

## Preconfigured unnumbered testbeds

Set the testbed's `topo` to one of the following opt-in variants, then run
the normal `add-topo` (cEOS) and `deploy-mg` (SONiC) steps. Use a single-ASIC
DUT and images with dual-stack interface-based BGP support. The original
topologies are unchanged, and unselected links remain numbered.

| Testbed `topo` | Links deployed as unnumbered | Links left unchanged |
| --- | --- | --- |
| `m1-128_unnumber` | First 2 MA | Last 2 MA; MB, M0, C0 |
| `lma_unnumber` | First UMA, first M2, first M3 | Second UMA, second M2, second M3 |
| `uma_unnumber` | First 2 LMA (`VM02LMA`, `VM03LMA`) | Last 2 LMA; M1, RWA, MB |
| `lt2-p32o64_unnumber` | First 4 UT2 and first 12 FT2 | Last 4 UT2 and last 12 FT2; T1 |
| `ft2-64_unnumber` | First 31 LT2 | Last 32 LT2 |
| `ft2-cpo-16_unnumber` | First 8 LT2 | Last 8 LT2 |

The split follows the YAML VM order within each role and rounds down for odd
counts. For LMA, list only interface-BGP-capable M2/M3 peers in
`bgp_unnumbered_peers`. If the first peer of a role is not capable, swap it
with a capable peer of the same role in that list before deployment, leaving
the unsupported peer numbered. If neither supports it, this profile cannot
provide both modes for that role. Nightly fails on a missing mode rather than
silently substituting a different path.

Both ends use interface neighbors for the selected links. SONiC applies
complete `BGP_NEIGHBOR` and `INTERFACE` tables through the golden CONFIG_DB
override, including the complete `PORT` table required to validate interface
references. If the golden config already supplies a `PORT` table, its values
are preserved. The minigraph still describes the original physical topology and
must be loaded with the override. cEOS renders the selected links into its
startup configuration, explicitly enabling IPv6 Router Advertisements on
the selected DUT-facing interface with `no ipv6 nd ra disabled`. Other
interfaces and numbered peers keep their original RA settings. In
`lma_unnumber`, both simulated UMA peers tag their IPv4 and IPv6 Loopbacks
with community `8075:316`, send communities on their LMA-facing BGP sessions,
and advertise IPv4 and IPv6 defaults by redistributing static Null0 routes.
The numbered UMA peer keeps its IP-based sessions. The role-based runtime
conversion below is not required to provision these testbeds.

In `uma_unnumber`, the numbered RWA and MB peers install IPv4 and IPv6 static
defaults to Null0 in the default VRF and advertise them to UMA using
`redistribute static` under BGP AS `65200` and `65400`, respectively.

In the mixed FT2 profiles, every LT2 peer accepts one occurrence of its own AS
with `allowas-in 1`, because all LT2 peers share one member AS and would
otherwise drop each other's routes received through FT2. All LT2 peers also
advertise the same synthetic prefixes, so `route-map FROM_FT2 in` accepts only
routes originated by the FT2 or LT2 member AS, such as their Loopbacks. Without
it, LT2 peers can replace and withdraw their own copies of the synthetic
prefixes, causing continuous route oscillation on the DUT.
Numbered peers set both per neighbor and unnumbered peers set both on the
`SONIC_UNNUMBERED` peer group.

### Hardware validation status

- `m1-128_unnumber`: Mixed-topology nightly passed on hardware (`1 passed`).
- `lma_unnumber`: Mixed-topology nightly passed on hardware (`1 passed`) with
  lab-applied UMA Loopback communities and default advertisements. After
  redeployment from the updated template, the first nightly failed a
  post-recovery IPv4 ping check (19/20 replies) and a later rerun passed. The
  cause of the single lost reply was not identified.
- `uma_unnumber`: Mixed-topology nightly passed on hardware (`1 passed`) with
  lab-applied RWA and MB default advertisements. The run verified dual-stack
  LMA-to-M1 transit through UMA in both LMA link modes. It also passed after
  redeployment with template-generated RWA and MB defaults.
- `ft2-cpo-16_unnumber`: Mixed-topology nightly passed on hardware (`1 passed`),
  including a second pass after the LT2 cEOS peers were redeployed with the
  template-generated `allowas-in` and AS-path filter. The runs verified direct
  FT2-to-LT2 forwarding in both link modes, LT2-to-LT2 transit through FT2 for
  unnumbered/unnumbered and unnumbered/numbered pairs, and BGP neighbor
  recovery.
- `lt2-p32o64_unnumber`: Not yet validated on hardware; waiting for a SONiC image
  for the LT2 testbed.
- `ft2-64_unnumber`: Not run on hardware. It uses the same nightly paths and cEOS
  template as `ft2-cpo-16_unnumber`.

For the LMA redeployment check, verify that both UMA startup configurations
include their own tagged dual-stack Loopbacks and both default routes. Confirm
that LMA learns the Loopbacks and both defaults, and that each address family
has three established interface neighbors and three established IP neighbors.
Then run the nightly below.

### Nightly verification

Schedule `bgp/test_bgp_unnumbered_nightly.py` on each deployed variant.
Use serial execution on an exclusive testbed. From `tests/`, for cEOS Docker:

```bash
./run_tests.sh -n "$TESTBED" -t "$TOPOLOGY" -i "$INVENTORY" -f "$TESTBED_FILE" \
  -a False -u -c bgp/test_bgp_unnumbered_nightly.py \
  -e "--bgp-unnumbered-ceos-docker -n 0"
```

Use the base topology marker (`m1`, `lma`, `uma`, `lt2`, or `ft2`) for `TOPOLOGY`.
No conversion or rollback flags are needed. The test checks each expected
interface session, its actual peer link-local next hop and scope, and the
IPv4/IPv6 neighbor query CLI. It runs bidirectional IPv4/IPv6 Loopback pings
and checks the expected routing path for these representative cases:

| DUT | Path | Link modes |
| --- | --- | --- |
| M1 | MA to M0 | Unnumbered / numbered |
| LMA | UMA to M2 and UMA to M3 | Unnumbered / numbered, numbered / unnumbered, unnumbered / unnumbered |
| UMA | LMA to M1 | Unnumbered / numbered and numbered / numbered; M1 stays numbered |
| LT2 | FT2 to UT2 | Unnumbered / numbered, numbered / unnumbered, unnumbered / unnumbered |
| FT2 | DUT to LT2 | One unnumbered LT2 and one numbered LT2, tested separately |
| FT2 | LT2 to LT2 | Unnumbered / unnumbered and unnumbered / numbered |

FT2 has only LT2 peers, so its transit check uses two different LT2 peers and
depends on `allowas-in 1` at both. Other profiles have no same-role
peer-to-peer pings. M0 remains numbered in this M1 topology. Confed tests preserve
the existing policy checks, including validated default-route forwarding at
the boundary.

The test then shuts down one representative BGP neighbor by interface name,
checks path withdrawal and that the link and other established sessions stay
up, and always attempts neighbor startup in cleanup. It checks session, route
and traffic recovery. It never shuts down a physical interface.

## Role-based execution

[test_bgp_unnumbered_roles.py](../../../tests/bgp/test_bgp_unnumbered_roles.py) is
the single entry point for role-based verification and conversion. It reads
`DEVICE_METADATA.localhost.type` from running CONFIG_DB and selects links as
follows. Confed membership must already be configured; the workflow never
changes it.

| Running DUT type | Conversion candidates in order | Test path |
| --- | --- | --- |
| `MgmtLeafRouter` | MgmtSpineRouter | MgmtSpineRouter to MgmtToRRouter via DUT; ToR stays numbered |
| `LowerMgmtAggregator` | UMA (`UpperMgmtAggregator`) | UMA to external M2 (`MgmtSpineRouter`) via DUT; M2 stays numbered on `lma`. Use the nightly entry above for the full mixed-mode matrix on `lma_unnumber`. |
| `UpperMgmtAggregator` | LMA (`LowerMgmtAggregator`) | DUT to LMA; optionally supply another peer for transit verification |
| `LowerSpineRouter` | FT2 (`FabricSpineRouter`), then UT2 (`UpperSpineRouter`) | FT2 to UT2 via DUT, after each conversion |
| `FabricSpineRouter` | LT2 (`LowerSpineRouter`) | DUT to LT2 only |

For each required role, select one peer at random from topology VMs whose
`DEVICE_NEIGHBOR_METADATA[peer].type` in the DUT's running CONFIG_DB matches
the required role and whose running `BGP_NEIGHBOR` entries have a valid layout.
Inventory is used to resolve the VM and its connection, not to infer its role. Never convert all
matching peers. Selection uses a sorted candidate list and logs the random
seed, selected names and initial modes. To reproduce a run, pass
`--bgp-unnumbered-seed=<seed>` with the same inventory and candidate state,
or pin the exact names with `--bgp-unnumbered-neighbor` and
`--bgp-unnumbered-transit-neighbor`. The latter selects UT2 on LT2 and opts UMA
into transit validation. Missing running role metadata excludes a peer from
sampling and is an error for an explicitly selected peer. Device names and
topology role labels are not used as fallbacks.
A selected peer that fails preflight fails the run; it is not silently replaced.

From `tests/`, run this module alone. Example for cEOS via its VM host:

```bash
python3 -m pytest bgp/test_bgp_unnumbered_roles.py \
  --inventory=<inventory> --host-pattern=<dut> --testbed=<testbed> \
  --testbed_file=<testbed-file> --topology=<m1|lma|uma|lt2|ft2> \
  --bgp-unnumbered-by-role --bgp-unnumbered-no-rollback \
  --bgp-unnumbered-ceos-docker -n 0 -v
```

Use `--neighbor_type=eos` instead of `--bgp-unnumbered-ceos-docker` for EOS SSH.
The default verifies the existing unnumbered target links. To permit conversion
of selected numbered targets, add both `--bgp-unnumbered-configure` and
`--bgp-unnumbered-rollback-on-success`. Already-unnumbered targets are verified
without mutation. No conversion means no backup, conversion lock, or rollback.
Do not combine the role workflow with `--allow_recover` or `--bgp-unnumbered-keep-config`.
Keep the no-rollback flag even for verification: it disables automatic config
restore and BGP restart in the shared health checks, not their diagnostics.

When conversion is necessary, validate the original sessions, exact Loopback
routes and bidirectional IPv4/IPv6 ping before mutation. Back up the DUT and
only the EOS peers to be modified before applying the first change. Reuse the
single-link conversion with two five-second waits. With
`--bgp-unnumbered-configure`, the IPv6 neighbor-sync workaround is enabled by
default. Use `--bgp-unnumbered-no-flap-after-conversion` to test without it.
The workaround disrupts each converted SONiC port once, after creating the interface BGP
neighbor and before the next verification stage. It waits for the port to go
down, attempts startup even if the down check fails, and requires the port to
come back up. It does not flap the EOS or already-unnumbered ports. Record a
passing run that flapped a port as workaround-assisted, not a flap-free conversion.
After each LT2 link change, verify FT2-to-UT2 in both directions before moving
to the next link. Check expected next hops and, for confed, AS presentation and
AS_PATH. Two-node verification requires the DUT's own Loopback0 host routes to
be advertised to the selected peer in both families.

After all stages and teardown pass, restore the original running snapshots in
one rollback, verify the original sessions, routes and pings, then release the
owned lock. A pre-existing unnumbered link remains unnumbered. A failure after
mutation retains the running state, backups and lock. Use an exclusive lab
window and OOB access: even a successful rollback reloads the full DUT config
and can interrupt unrelated sessions. The role workflow still needs lab
qualification.

## Explicit scenario entry points

From `tests`, use the existing testbed runner with the registered topology:

```bash
./run_tests.sh -n <testbed> -d <dut> \
  -c bgp/test_bgp_unnumbered_route_propagation.py \
  -f <testbed-file> -i <inventory> \
  -e "--neighbor_type=eos --bgp-unnumbered-neighbor=<peer-A-inventory-name> --bgp-unnumbered-transit-neighbor=<peer-B-inventory-name>"
```

Select the module for the deployed scenario, keeping the same neighbor options:

| Scenario | Runner `-c` value |
| --- | --- |
| Ordinary BGP | `bgp/test_bgp_unnumbered_route_propagation.py` |
| Confederation internal | `bgp/test_bgp_unnumbered_confed_route_propagation.py` |
| Confederation boundary | `bgp/test_bgp_unnumbered_confed_boundary.py` |
| Confederation internal, dual unnumbered | `bgp/test_bgp_unnumbered_confed_dual_link.py` |

Use `--neighbor_type=eos` for EOS/cEOS CLI access. These modules use a dedicated
`unnumbered_neighbors` fixture that initializes only the two selected `EosHost`
instances and checks their CLI reachability with `show version`. VM names are
resolved using the testbed VM base/offsets and existing multi-server mapping,
without changing shared topology offsets. This avoids initializing every
neighbor in a large topology. The global `nbrhosts` fixture is unchanged;
framework recovery can still request it independently. The option selects the
connection driver, not the VM/container image.
Keep the actual cEOS deployment/testbed definition unchanged.
Both neighbor-selection options are required to opt into this module's
preconfigured topology. If omitted, the module skips with a prerequisite
message; if supplied but incorrect or unhealthy, setup fails.

No IP addresses, credentials or fixed lab hostnames are required in test code.

For preconfigured cEOS endpoints that cannot be reached over SSH, add
`--bgp-unnumbered-ceos-docker`. The selected neighbors are mapped to their
testbed server groups, then to the VM hosts in the supplied inventory.
The fixture executes the EOS CLI via `docker exec` on those hosts, using
container names `ceos_<group-name>_<VM-name>`. The VM hosts must be reachable
through Ansible and the configured host account must be authorized to run
Docker. This transport does not use EOS SSH credentials or fall back to EOS SSH.
For conversion over Docker, use `--bgp-unnumbered-configure` together with
`--bgp-unnumbered-no-rollback`. Only selected conversion endpoints are writable:
peer A in a single-link conversion, both peers in a dual-link conversion.
SSH remains the default transport.

### Authentication

The tests reuse the standard `duthost` and `creds` fixtures from
[tests/conftest.py](../../../tests/conftest.py), with selected-peer initialization
in [bgp_unnumbered_helpers.py](../../../tests/bgp/bgp_unnumbered_helpers.py).
No separate password loader or SSH implementation is added. DUT access uses
the existing Ansible inventory and host/group connection variables.
EOS/cEOS `EosHost` instances use
`creds['eos_login']` and `creds['eos_password']`.

The shared `creds` fixture delegates to
[creds_on_dut](../../../tests/common/helpers/dut_utils.py), which gathers local
Ansible variables according to the DUT's inventory groups, including the
common variable files. Keep the existing lab credential/decryption provisioning
in place; these tests do not introduce a new Vault workflow or request secrets
as command-line parameters. Automatic setup additionally needs DUT sudo and
EOS configuration/backup/restore permissions. Never print or attach resolved
credential dictionaries to test reports or PRs.

## Opt-in automatic numbered-to-unnumbered conversion

Automatic conversion is opt-in for all four scenarios. All confederation
scenarios require an existing confederation and start with numbered links.
[bgp_unnumbered_setup.py](../../../tests/bgp/bgp_unnumbered_setup.py)
prepares peer A's link before the shared verification fixture runs and
registers restoration before any live configuration mutation.

Use the ordinary test module and add both flags to the existing runner's
`-e` argument:

```text
--bgp-unnumbered-configure --bgp-unnumbered-allow-disruptive-restore
```

For example:

```bash
./run_tests.sh -n <testbed> -d <dut> \
  -c bgp/test_bgp_unnumbered_route_propagation.py \
  -f <testbed-file> -i <inventory> \
  -e "--neighbor_type=eos --bgp-unnumbered-neighbor=<peer-A> --bgp-unnumbered-transit-neighbor=<peer-B> --bgp-unnumbered-configure --bgp-unnumbered-allow-disruptive-restore -n 0"
```

Run serially (for example with pytest-xdist `-n 0`). Do not run other tests or
modify either device during this module. The DUT is reserved with an atomic
test-specific lock, but that lock cannot stop unrelated administrators/jobs.

### Required numbered baseline

- Both selected peers initially have one established numbered session per AF.
  An already-unnumbered peer A is rejected, not silently counted as conversion.
- Peer A uses one physical routed Ethernet interface on each device.
  PortChannels, VLANs, subinterfaces, multi-ASIC and multi-VRF are not supported
  by automatic conversion in this first version.
- Both link addresses and DUT `local_addr` values agree with the peer inventory
  and EOS running interface configuration. The DUT interface has only the two
  test link prefixes.
- The two original session entries have compatible attributes so they can be
  merged into one interface neighbor.
- For each converted link, independently read its two numbered sessions
  from that EOS endpoint's running BGP configuration. Generate the candidate
  from the original commands, preserving their parameters and global or
  address-family scope without a command allowlist. Settings tied to the old
  transport, authentication, inheritance or incompatible scopes and conflicts
  within a link are rejected with a combined preflight report.
  Before changing the DUT or the EOS running configuration, stage the same
  commands in a named EOS configuration session, then abort it without
  committing. If staging or abort fails, stop; do not fall back to applying
  the changes directly. The candidate check does not replace operational
  route and forwarding verification.
- The numbered topology already propagates both endpoint Loopbacks through the
  selected DUT peers in both directions, and source-specific Loopback pings
  pass for both address families before any configuration mutation.
- All three devices are ordinary BGP ASes in the `m1` scenario. For the boundary
  scenario, the confederation and its numbered sessions must already be configured.
  Neither mode changes ASNs or creates a confederation.

If a lab was manually converted earlier, restore and verify its original
numbered baseline before using this mode. The script does not reconstruct
missing configuration by guessing from an old topology file.

### Setup and verification

1. Initialize only the selected peers and verify their CLI reachability.
   Acquire the DUT reservation and validate the numbered routing/ping baseline.
2. Save the current running SONiC configuration to a unique protected temporary
   JSON file and EOS running configuration to a unique flash file. Do not
   overwrite startup configurations.
3. Delete only peer A's two numbered CONFIG_DB neighbor entries and wait for
   bgpcfgd to remove them from FRR.
4. Remove the SONiC IPv4 link address, wait five seconds, remove the IPv6 link
   address, then wait another five seconds before enabling link-local-only mode.
   The interface temporarily has no configured global address. This order and
   the waits do not verify ASIC route programming.
5. Remove the selected EOS numbered neighbors and link addresses. Enable
   IPv6/RA and configure a uniquely named interface peer group, dual AF
   activation and IPv4 IPv6-next-hop origination. Leave peer B unchanged.
6. Create the SONiC interface neighbor through CONFIG_DB with both AFs enabled.
   Do not stop bgpcfgd or manually repair its FRR session configuration.
7. Require a link-local-only DUT interface and both selected peers' dual-stack
   sessions to become Established before marking conversion complete.
8. Execute the ordinary session, route, next-hop and source-specific ping tests.

### Restoration, including setup/test failure

- Restore EOS running configuration with `configure replace`.
- Attempt SONiC `config reload` from the saved **running** snapshot even if EOS
  restoration fails. This interrupts unrelated DUT sessions as well.
- Wait for original CONFIG_DB neighbor/interface contents and all originally
  established DUT BGP peers. Verify EOS BGP/interface configuration and the
  numbered forward/return routes and Loopback ping.
- Remove temporary backups and release the owned lock only after successful
  restoration/cleanup. Do not execute a normal `config save` to startup.
- On recovery failure, fail teardown, log backup/lock locations, and retain
  recovery material rather than claiming success. Forced process termination
  can prevent finalizers from running; an operator must inspect/recover before
  removing a stale lock.

Conversion and restoration are opt-in, disruptive operations. Native lab
calibration is required before enabling them in scheduled CI.

### Optional retention for post-test inspection

To inspect the converted running state after verification, add:

```text
--bgp-unnumbered-configure --bgp-unnumbered-allow-disruptive-restore --bgp-unnumbered-keep-config
```

`--bgp-unnumbered-keep-config` requires automatic configuration. It is incompatible
with framework `allow_recover` (CLI or module sanity marker), because generic
recovery could replace the retained configuration. Health checks are not disabled;
the shared BGP sanity checker can still attempt a BGP service restart.

- Once conversion is complete and both selected dual-stack sessions are ready,
  retain the DUT/EOS running configuration even if subsequent verification fails.
- Keep both original running-config backups. Log their locations and the converted
  interfaces, then release the owned test lock. A retained configuration is not
  evidence that the tests passed.
- A partial or unready conversion still follows the full restoration procedure
  above, even when keep-config is selected. The disruption acknowledgment remains
  mandatory because this failure path can interrupt unrelated DUT BGP sessions.
- Without keep-config, restoration on setup/test completion or failure remains
  the default. Peer B and unrelated peer configurations are not intentionally
  changed by conversion.
- Retention does not write either device's startup configuration. Do not reboot
  expecting the retained running state to persist. Preserve the backups until the
  operator has inspected the DUT and EOS endpoint.

For a later verification-only run of the retained state, use
`--bgp-unnumbered-no-rollback` without `--bgp-unnumbered-configure` or
`--bgp-unnumbered-keep-config`. To restore manually in a reserved window, use EOS
`configure replace <logged-flash-backup>` and SONiC
`sudo config reload -y <logged-running-json-backup>`, then verify the numbered
baseline and unrelated configuration before deleting any backup.

### Lab inspection without automatic rollback

In a reserved lab with out-of-band access, use the ordinary M1 test with
`--bgp-unnumbered-configure --bgp-unnumbered-no-rollback -n 0`. Add
`--bgp-unnumbered-ceos-docker` to use the VM host transport. Do not combine
no-rollback with `--bgp-unnumbered-keep-config` or framework `allow_recover`.

The fixture first checks numbered dual-stack routes and bidirectional Loopback
ping. A failed baseline prevents conversion. It snapshots the DUT and peer A
running configuration before changing their link, then runs the six ordinary
cases once the converted sessions are established. Once mutation starts,
success, verification failure, or partial conversion all leave the running
state, backups and reservation lock in place for manual inspection. If no
mutation starts, the lock is released and any snapshots are kept. Sanity still
reports failures, but BGP sanity does not restart the service in this mode.
The framework still checks and reports core dumps and running config differences,
but does not restore the startup CONFIG_DB file or reload the DUT in response.
These protections also apply to verification-only runs with no-rollback:
the test requires the link to already be unnumbered and does not acquire or
release a conversion lock.
Do not rerun a conversion or remove the reservation before inspecting the state.
No startup configuration is saved.

### Confederation link conversion

Run only the test module for the intended scenario, with both numbered links
healthy and the confederation already configured. For the boundary and mixed
internal scenarios, only A is converted; for the dual-link scenario, both
links are converted. Use
`--bgp-unnumbered-configure --bgp-unnumbered-no-rollback
--bgp-unnumbered-rollback-on-success -n 0` together, adding
`--bgp-unnumbered-ceos-docker` when using cEOS through its VM host.

Preflight verifies reciprocal membership and the AS presented on each numbered
link. Conversion uses the DUT member-AS on each converted internal link, not
the confederation identifier, and does not change confederation settings.
Back up the DUT and all endpoints being converted before changing either link.
Run all ten cases: the six session, route and ping
checks plus AS presentation and AS-path checks for both AFs. Any setup, test
or teardown failure retains the state, lock and backups. Only after all ten
cases and teardown pass does the session restore the numbered baseline and
verify it. A failed restore is reported as a test-run failure and retains the
lock and backups. Reserve the lab and have OOB access for the full DUT reload.

## Convergence and reporting

- Session and route readiness timeout: 180 seconds; poll every 10 seconds.
- Ping: 20 probes per direction/family, zero loss after readiness.
- Native command/JSON failures are errors, not an empty-route success.
- Record image versions, test commit, inventory selections, peer membership,
  exact prefixes, selected routes/next hops, ping source/count/loss and skips.
- Confirm actual EOS and FRR JSON schema support on the target versions during
  the initial lab run. Local mocked checks are not a substitute for this run.
- Preserve sanitized diagnostics on failure; never publish credentials or
  private testbed files with an upstream PR.

## Review decisions

- [ ] Confirm the ordinary BGP testbed and both selected peers.
- [ ] Confirm the all-internal confederation testbed and both selected peers.
- [ ] Confirm the confederation boundary testbed: A internal and B external.
- [ ] Confirm the all-internal dual-unnumbered testbed and both interface mappings.
- [ ] Approve confederation identifier, member ASes and boundary placement.
- [ ] Confirm exact Loopback advertisements and policy-approved propagation.
- [ ] Confirm the selected image contains the needed unnumbered role support.
- [ ] Verify EOS/FRR JSON output and ping syntax on actual image versions.
- [ ] Execute the read-only baseline and attach native lab results.
- [ ] Track disruptive/scale/ASIC-observability extensions separately.

## Local implementation validation

All four entry modules passed local simulated execution: 36 scenario cases
plus 30 membership/layout/next-hop/path/ping checks (66 total).
Negative checks include wrong membership/layout,
confederation-ID mismatch, missing reciprocal membership, AS mismatch,
leaked next hops, wrong interface scope despite identical link-local
addresses, member-AS leakage, and ping loss.

Flake8, Python syntax, patch whitespace and document links were checked.
Native sonic-mgmt collection on Windows is blocked by the framework's Linux
`fcntl` dependency. These simulated results do not prove compatibility with the actual EOS/FRR JSON
output. Native automated lab qualification remains incomplete.

The first native ordinary run passed the selected-session setup checks but
failed to recognize a route whose explicit interface is in `paths[].peer.interface`
rather than `paths[].nexthops[].interfaceName`. Native BGP and RIB output showed
a valid best route with an installed, interface-scoped IPv6 link-local next hop.
The parser now accepts either explicit interface location while rejecting
missing or contradictory scope evidence; it does not infer a missing interface.
[unit_test_bgp_unnumbered_routes.py](../../../tests/bgp/unit_tests/unit_test_bgp_unnumbered_routes.py)
contains an anonymized native-shaped regression and negative scope/path cases.
All ten route-parser cases and the existing 24 setup/recovery cases passed
locally (34 total). A native rerun is still required; no passing six-case
native result is claimed.

Separate read-only diagnosis found that the native minigraph Loopback baseline
differs from the running router ID. The shared sanity checker compares the router
ID with the first minigraph Loopback address, not the current running interface.
The lab baseline was corrected separately without loading it into running
configuration. The framework's persistent `mg_facts` cache also held the old
baseline and required targeted invalidation. Native IPv4/IPv6 session cases
subsequently passed with post-test sanity. Neither the shared router-ID check nor
its cache behavior is changed here.

Diagnosis also confirmed that FRR emits interface peers as `BGP neighbor on
<interface>: <link-local>` while the original `bgp_facts` module split only on
`BGP neighbor is`. Interface peers were omitted and their fields could overwrite
the preceding numbered peer. The module now isolates both header forms and keys
interface peers by interface name, retaining IPv6 transport classification even
when both address families are active. Numbered keys remain unchanged. Ten
host-independent regressions in
[unit_test_bgp_facts.py](../../../tests/bgp/unit_tests/unit_test_bgp_facts.py)
cover native-shaped headers, adjacent-neighbor isolation, shared link-local
addresses, confederation membership, shutdown state and numbered compatibility.
All ten facts cases plus the existing route/setup cases passed locally (44 total);
eight facts regressions failed against the original parser. Standalone native
facts collection after the correction includes the previously omitted interface
peer as an established IPv6 transport session, with no idle or administratively
down peers. A dual-address-family interface session appears in both FRR AF
summaries but is counted only once in the transport statistics. This verifies
native facts parsing, not the route/ping suite or automatic conversion/restoration.
Earlier ordinary runs with the two five-second waits and link-local-only
enabled before address removal passed route/forwarding and
automatic conversion twice without a flap, with verified numbered restoration
after each run. The timing result does not establish the root cause of the earlier
transient IPv6 ASIC route-programming failure.

The contributor reports manual verification of the ordinary `m1` scenario:
BGP establishment, bidirectional route exchange, and IPv4/IPv6 endpoint
Loopback ping passed. This is not a recorded execution of the new pytest
module. The other three deployment scenarios have not been validated on
physical/virtual lab devices.

The opt-in setup module has separate host-independent regressions in
[unit_test_bgp_unnumbered_setup.py](../../../tests/bgp/unit_tests/unit_test_bgp_unnumbered_setup.py).
They exercise the source functions through AST loading, following the existing
BGP unit-test pattern, without importing the Linux/Ansible lab harness.
Coverage includes conversion ordering, real numbered preconditions, unsupported
policy rejection, partial setup failure, both-device restoration attempts,
backup/lock retention on failure, restored service/peer readiness, and rejecting
automatic configuration for the unimplemented confederation scenarios.
The inspection workflow has additional focused regressions for retention after
successful conversion, test failure, rollback after partial/unready conversion,
and selected-only initialization from a 128-peer topology. Local validation:
29 setup/recovery cases, 14 selected-peer cases, ten route-parser cases and ten
facts-parser cases passed (63 total). These host-independent results do not
qualify native automatic conversion or prove its startup-time improvement.

An isolated Linux invocation is:

```bash
python3 -m pytest -c /dev/null --noconftest \
  tests/bgp/unit_tests/unit_test_bgp_unnumbered_setup.py -q
```

These are mocked setup/recovery tests, not evidence that conversion or reload
has succeeded on a physical DUT. Native M1 conversion is the next required run.
