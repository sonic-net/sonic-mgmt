# Generic DUT port configuration

Generic is a single-DUT, single-ASIC topology using the real installed HWSKU,
canonical SONiC breakout capabilities, existing connection graph and normal
testbed commands. It does not create an HWSKU, generate `port_config.ini`,
modify minigraph templates or introduce a separate deployment framework.

## Usage

Add a normal testbed entry with `topo: generic`, the actual DUT HWSKU and the
usual inventory, server and PTF resources. Neighbor VMs are not required.

```bash
./testbed-cli.sh add-topo <testbed> <vault-password-file>
./testbed-cli.sh deploy-mg <testbed> <inventory> <vault-password-file>
./testbed-cli.sh remove-topo <testbed> <vault-password-file>
```

`add-topo` reads DUT/fanout capabilities and calculates paired port modes,
cable lengths and PTF bindings. It prepares the normal PTF container and
interfaces; it does not apply the DUT or leaf-fanout layouts. It saves
`ansible/vars/topo_generic_<testbed>.yml` as controller-local generated data.
Keep this workspace for `deploy-mg`, pytest and `remove-topo`. The existing
root-fanout VLAN connection step remains unchanged.

`deploy-mg` revalidates the generated layout against current wiring and native
capabilities. A changed layout/PTF map requires another `add-topo`. The normal
minigraph remains a native baseline. Golden configuration overrides `PORT`,
`BREAKOUT_CFG`, `CABLE_LENGTH`, routed `INTERFACE`, downlink VLAN membership
and neighbor metadata. Empty native Everflow ACL bindings use the generated
graph-connected ports. It then renders the installed native buffer/QoS templates
against the selected ports. The existing
`config load_minigraph --override_config` path loads these overrides.
Images without native golden-override support fail rather than load a
different port layout. No generated INI or Generic XML bridge is used.

Paired fanout configuration is generated from its complete saved native
CONFIG_DB. Matching running configuration is not reloaded, even when startup
needs correction. A running configuration change fails before replacing startup
unless the operator explicitly sets `-e generic_allow_fanout_reload=true`;
only then is the existing `config reload -y -f` command permitted.
Only graph-owned cage rows and their native lossy bindings, VLAN members,
cable annotations and neighbor records are changed in that configuration.
Unrelated saved rows and shared policy definitions are retained.
**Reload affects the whole fanout, including other DUTs: use the normal
maintenance/ownership approval before deploying. Unrelated unsaved running
changes are not preserved across this native reload.**
There is no custom DPB executor, partial-startup transaction or rollback engine.
Unsupported port consumers and nonuniform or lossless fanout breakout policies
fail explicitly.

## Coverage and QoS

For each advertised data-port mode/speed, the required count is the maximum of
its native child count, installed lookup cable-class count and optional
`generic_min_subports` lower bound. Bounded deterministic search selects legal
cage modes without silently lowering coverage. Complete exclusive DUT/fanout
wiring and matching ordered lanes/speeds are required; peer labels need not match.
The first complete layout is not a globally optimal PTF allocation.

PTF uses only existing transport VLANs; no link or VLAN is invented. Up to two
mapped data ports become routed upstreams, with at least one VLAN downlink.
They retain their PTF bindings but are excluded from VLAN membership. No BGP
ASN or neighbor is generated. Runtime facts use the actual Generic CONFIG_DB
ports, interfaces and VLANs rather than the baseline minigraph's data-plane view.
Sparse PTF interfaces use the existing packet-agent template.

Data ports are administratively up. Autonegotiating primary ports advertise
only their selected speed on both endpoints. Single-lane auxiliary cages on
mixed-width platforms retain their running mode and PORT policy, including
advertisements, and keep their native QoS bindings. On entirely single-lane
platforms, all cages participate in data coverage.

Lossless PG3/PG4 and PFC use the installed lookup and native buffer sizing.
Reservations respect pool budgets and actual per-port headroom. New nonshared
ports start with PFC disabled until native headroom limits exist; the golden
module then adds the fitting PGs/maps and enables PFC last, before the normal
save. Constrained ports alternate one fitting PG across their speed/cable class;
uncoverable classes fail. Generic does not run a later `config qos reload` that
would replace the selected cable lengths.

## Lifecycle and verification

`/etc/sonic/port_config_generic.json` records layout inputs before peer changes
and is marked active after successful DUT deployment/save. It contains neither
credentials nor execution authority. Ordinary `deploy-mg` uses current native
capabilities and original wiring to restore the peer baseline, then removes the
record after a successful save. `remove-topo` removes PTF resources, not the DUT
configuration; redeploy the original testbed for its declared baseline.
Use normal operator backups for preexisting custom state.

The existing health checker validates declared Generic PORT fields and checks
expected-up ports, so missing/admin-disabled data ports cannot disappear from
the check. Verify startup, actual link rates, PG/PFC/ASIC bindings and PTF
reachability separately. Configured mode/cable coverage is not full direct PTF
coverage or proof of forwarding, line rate or lossless-pause behavior.
