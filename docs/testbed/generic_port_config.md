# Generic DUT port configuration

Generic is a single-DUT, single-ASIC topology using the installed HWSKU,
canonical SONiC breakout capabilities and the existing connection graph.
This version supports only SONiC fanouts and a physical PTF VLAN transport.
It does not create an HWSKU, write `port_config.ini`, create topology YAML
files or modify minigraph templates.

## Usage

Add a normal testbed entry with `topo: generic`, the actual DUT HWSKU and the
usual inventory, server and PTF resources. Neighbor VMs are not required.

```bash
./testbed-cli.sh add-topo <testbed> <vault-password-file>
./testbed-cli.sh deploy-mg <testbed> <inventory> <vault-password-file>
./testbed-cli.sh remove-topo <testbed> <vault-password-file>
```

`add-topo` reads local SONiC fanout `platform.json`/`hwsku.json` metadata on
the controller together with the DUT capabilities, saves the paired DUT/fanout
layout to `/host/port_config_generic.json` on the DUT, and prepares the
standard PTF container and its sparse VLAN interfaces without SSHing to fanouts
or modifying DUT/fanout `CONFIG_DB`. The existing root-fanout connection step
remains unchanged.

`deploy-mg` loads the layout saved by `add-topo` across `add-topo` +
`deploy-mg`, `upgrade_image` + `deploy-mg`, and `restart-ptf` + `deploy-mg`
without re-querying fanouts. Run `add-topo` first (and again whenever inputs
such as `generic_min_subports` or physical wiring change) so that PTF and DUT
use the same layout. The standard minigraph remains a baseline; Generic's golden CONFIG_DB overrides `PORT`,
`BREAKOUT_CFG`, `CABLE_LENGTH`, routed `INTERFACE`, downlink VLAN membership
and neighbor metadata. Empty native Everflow ACL bindings use the generated
graph-connected ports. It then renders the installed native buffer/QoS templates
against the selected ports. The existing
`config load_minigraph --override_config` path loads these overrides.
Images without native golden-override support fail rather than load a
different port layout. No generated INI or Generic XML bridge is used.

Generate the complete fanout CONFIG_DB from its saved native startup file,
replace the graph-owned port rows and their native bindings, and run
`config reload -y -f` on the SONiC fanout only when the owned running cage
configuration differs. When a reload is required, reserve the entire switch for
the deployment: the reload affects all ports and does not preserve unrelated
unsaved running state. Unsupported port consumers and nonuniform or lossless
fanout breakout policies still fail explicitly.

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

`pytest` derives runtime `tbinfo` (`dut_type`, `host_interfaces`, `VLAN`, and
`ptf_map`) directly from the DUT's running `CONFIG_DB`; no static or generated
topology YAML is required. `/host/port_config_generic.json` retains the planned
layout across image upgrades for `deploy-mg` reuse and acts as the restoration
marker when switching back to an ordinary topology. `remove-topo` discovers the
actual sparse VLAN interfaces in the PTF container and removes PTF resources
without changing DUT or fanout configuration. Redeploying an ordinary topology
recomputes expected fanout cages directly from the static CSV connection graph,
reloads any mismatched SONiC fanout, and removes the marker after saving. Use
ordinary backups for preexisting custom configuration.

The standard health checker is unchanged. Check startup, actual link rates,
PG/PFC/ASIC bindings and PTF reachability separately. Configured mode/cable
coverage is not proof of forwarding, line rate or lossless pause behavior.
