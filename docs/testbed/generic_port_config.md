# Generic DUT port configuration

Generic uses the existing testbed commands and Ansible roles. There is no
separate authentication, health, deployment, recovery or packet-test framework.
The existing fanout role aligns only the paired leaf cages; normal
`fanout_connect.yml` root-VLAN behavior is unchanged. Neither images nor real
HWSKU assets are replaced, and the whole fanout is not reloaded.

## Usage

Add a normal single-DUT, single-ASIC testbed entry with `topo: generic`. Keep the actual base
HWSKU in the DUT inventory and supply the usual PTF, server and inventory fields.
No neighbor VM base, `generic_hwsku` policy section or separate request file is
needed. The group-name and PTF fields identify existing PTF resources, not VMs.

The shared `vm_set` role still provides the PTF container and interfaces.
Generic clears its neighbor VM context and skips neighbor inventory, VM helper
setup, libvirt discovery and VM-specific permissions on physical testbeds.
Libvirt discovery needed by a virtual DUT itself is separate from neighbor VMs.
Generic does not export a PTF image for deployment on a neighbor.

```bash
./testbed-cli.sh add-topo <testbed> <vault-password-file>
./testbed-cli.sh deploy-mg <testbed> <inventory> <vault-password-file>
./testbed-cli.sh remove-topo <testbed> <vault-password-file>
```

`add-topo` calculates the DUT layout using the installed `platform.json`,
SONiC breakout parser, base HWSKU and `pg_profile_lookup.ini`. It also reads each
SONiC fanout's actual native capabilities and the original connection graph.
The paired calculation requires complete, exclusive cage wiring with proven
ordered baseline lane correspondence; missing capabilities, shared cages and
unsupported required DUT coverage fail before configuration changes.
Peer mode labels and interface numbers need not match the DUT.
It maps the selected
ports onto existing lab VLANs, then uses the normal `vm_set` role to create the
PTF container and interfaces. Generated configuration is stored in
`ansible/vars/topo_generic_<testbed>.yml`, outside the Git diff.
This is a controller-local generated artifact, not a topology to commit.
Keep it in the same workspace for `deploy-mg`, `remove-topo` and pytest.
Before PTF binding, the native fanout role applies its generated peer layout.
Root uplinks and other DUT cages stay outside that scope.
Generated topology uses JSON-compatible YAML to preserve native fact values.
After binding and MAC finalization, Generic initializes the PTF packet agent
from the existing pytest template using the actual sparse interface indices.
It updates only the agent's supervisor group when its configuration changes.
Existing VLANs already moved into that PTF namespace are reused by parent/VID;
a matching root VLAN is brought up without deletion or recreation.

`deploy-mg` keeps the real HWSKU in inventory, minigraph and `DEVICE_METADATA`.
It writes the generated map to `/etc/sonic/port_config_generic.ini` without
changing installed HWSKU assets. Golden configuration generation passes this
file explicitly to `sonic-cfggen -p` and retains the complete native minigraph
configuration, including VLANs and interfaces, before applying the calculated
ports, cable lengths and breakout modes. Native autoneg/FEC for the explicitly
generated port map is retained; PHY settings are not borrowed from a different
base cage mode.
For primary ports with autonegotiation enabled, both DUT and paired fanout
advertise only the selected speed through `adv_speeds`. Configuring `speed`
alone does not constrain autonegotiation. AN-off or unspecified ports do not
gain a new advertisement restriction. Auxiliary ports retain their own
advertisement, speed and lane policy.
Standard `deploy-mg` revalidates the paired layout and synchronizes fanouts too.
If the calculated ports or PTF mapping changed, it requires `add-topo` rather
than deploying a layout over stale PTF bindings.

Up to two compatible mapped data ports are routed upstream interfaces, using
198.18.0.0/31 benchmark links and fc00:0:1::/126 subnets. At least one mapped
data port remains a VLAN downlink. Routed ports stay in the PTF mapping but
are excluded from VLAN membership; the interfaces appear in both minigraph
and the complete configuration. No neighbor VM or BGP session is created.
Preparation fails when there are not enough compatible data links for both roles.

Minigraph link metadata and golden link-training overrides use a Generic view
of generated ports with validated paired ordered lanes and speed. Wide ports
can therefore use their actual generated peer rather than the obsolete
single-lane graph row. A compatible physical link retains its native autoneg/FEC/link-training
policy even when it has no PTF VLAN. PTF mapping remains independently constrained
by the existing VLAN map; metadata does not create a PTF connection. The original
connection graph remains unchanged. Ports with incompatible lanes or speeds do
not inherit metadata from an unrelated baseline port.

For Generic only, minigraph rendering uses the native template action's backup and atomic replacement.
A rendering failure leaves the existing file and original backup intact; a successful
change preserves the previous file as `/etc/sonic/minigraph.xml.orig`. An unchanged
Docker proxy template does not restart the daemon or pause for container recovery.
The timestamped backup is removed after `.orig` is preserved. Ordinary topologies
retain their existing backup and Docker-restart behavior.

Native HWSKU QoS/buffer templates render against the selected ports and cable
lengths before loading the complete configuration. A temporary buffer-template
wrapper supplies the calculated cable lookup without changing installed SKU
assets; a template that replaces those lengths fails explicitly. The render input
does not use the physical-neighbor table to limit configured port coverage.
The complete configuration still retains the actual neighbor graph.

Generic data ports require bound lossless PG profiles and matching PFC, even
when the base HWSKU's normal policy is full-lossy. Each selected speed/cable pair
covers PG3 and PG4 using the installed lookup's XON, XOFF and threshold. Traditional
BufferMgr uses `pg_lossless_<speed>_<cable>_profile` and rebinds PGs to those native
names. Generic predefines safe canonical profiles for the actual port/cable
cache, including auxiliary ports with empty PFC, so later native processing does
not recreate unsafe defaults. Unbound cache profiles do not add active
reservations or change auxiliary bindings. A conflicting profile still consumed
by retained native PGs, queues or profile lists fails rather than changing that
policy. Dynamic BufferMgr retains explicit `generic_pg_*` profiles without this
traditional cache. Nonshared pools reserve at least XON+XOFF rather than using a
shared-headroom lookup size. Shared pool sizes are reduced by the additional
bound reservations, so native shared-plus-reserved budgets do not grow; an
insufficient native budget fails explicitly. Queues 3/4 use native lossless
egress sizing, or native egress sizing when the SKU has no lossless profile.
Auxiliary-port QoS/PG bindings remain native, and existing watchdog policy is
not confused with enabling PFC.

Nonshared headroom also obeys each actual port's native `max_headroom_size`;
speed alone cannot determine this breakout-dependent limit. Ports retain both
PG3/4 when they fit, including retained PG reservations. Otherwise one fitting
PG is assigned, alternating PG3 and PG4 across constrained ports of the same
speed/cable class. Inactive priorities map to native lossy PG0 and are removed
from the port's PFC mask. Missing/invalid limits, insufficient space for one PG,
or a single constrained port without a dual-PG peer to cover its class fail
explicitly. A native zero limit means no per-port restriction.

New-port limits do not exist before deployment. The complete configuration
therefore stages nonshared data ports with lossless PGs/PFC disabled. After the
ordinary port reload, the same golden module checks the loaded layout and native
port readiness, reads actual limits, and writes only the required maps, pool,
PG and PFC additions through `sonic-cfggen --write-to-db`, with PFC enabled last.
It updates the complete golden files before the normal save step. This is part
of `deploy-mg`, not a deferred pytest step or a second full reload. Native
shared-headroom policy remains unchanged.

Generic does not run a later `config qos reload`, which would clear the chosen
cable lengths and regenerate platform defaults.
After reload completes, Generic reads the loaded default PFC watchdog policy
and starts the native default watchdog only when enabled.

The complete `/etc/sonic/golden_config_db.json` is loaded directly with standard
`config reload`. Startup configuration changes only at the normal `save` step;
`save=false` leaves it unchanged. IPv6-only management transitions reload
asynchronously and reconnect before checking completion.
Generic does not call `config load_minigraph`,
which would resolve the base port map again without an explicit generated map.
Subsequent native reloads and startup use the saved configuration, not a derived
HWSKU. `port_override_from_links` cannot be combined with the generated layout.
The normal inventory credentials and Ansible errors are used throughout.
When selected by pytest, Generic must have its generated topology and configured
ports; a missing file fails with "run add-topo first". Generic does not reuse a
cached topology after regeneration. Unprepared Generic entries elsewhere in the
inventory do not prevent ordinary testbeds from being selected.

`remove-topo` removes the PTF topology through the normal role. Like an ordinary
testbed removal, it does not restore the DUT configuration. Redeploy the original
testbed to recreate its declared baseline, not to recover preexisting custom state.
This feature does not capture an original snapshot or provide rollback. Preserve
any custom configuration through the operator's normal backup/restore procedure
before deployment.
Ordinary `deploy-mg` detects the native Generic layout metadata and restores
the original peer modes/VLANs from current native capabilities and unchanged
wiring. Original PHY defaults are retained only when their baseline identity
still matches. `/etc/sonic/port_config_generic.json` holds these layout inputs,
not credentials or execution authority. It is recorded before peer changes,
marked active after native DUT reload/save, and removed with the Generic INI
only after successful ordinary restoration/save. A stale unmatched INI alone
does not trigger fanout changes.
Existing peer advertisements are retained for ordinary restoration. If the
original primary port had no explicit restriction, restoration uses `all`;
this restores the unrestricted policy, not byte-identical missing-key state
or independently observed historical SDK advertisements.

Fanout updates use native `ConfigMgmtDPB` for owned port replacement and existing
native VLAN/CONFIG_DB interfaces. This supports a baseline without `BREAKOUT_CFG`
and does not rely on interactive CLI confirmation. Native lossy per-port
fanout bindings are retained across child replacement; routed/portchannel/ACL
dependencies, unmodeled port consumers and nonuniform or lossless policies
fail explicitly. Scoped startup merging preserves unrelated saved values
instead of adopting unrelated unsaved switch state.

The native data-port model keeps all port-related tables and dependency checks,
but excludes `MGMT_INTERFACE` rows belonging exclusively to declared `MGMT_PORT`
interfaces. This avoids validating unrelated management address/gateway policy
during data-port breakout; it does not disable data-port YANG validation or
change management addresses. Undeclared or data-port management rows fail before
mutation. Running and startup management tables remain protected and unchanged.

Native cable-length field deletions use `HDEL` for the validated current ports,
not null values passed to `mod_config`, which would leave invalid `"None"`
lengths between cage replacements. Whole cable-row deletions and other native
diff writes retain their normal semantics. Unrelated cable fields/rows are
rejected before writing; original lengths are restored from native policy,
never guessed, and malformed existing cable data still fails YANG validation.
Cable annotations are remapped by overlapping lanes; a merged port keeps the
longest existing cable annotation. Only graph-proven owned neighbor metadata
is projected to the new children and restored afterward. Foreign or changed
neighbor ownership still fails before mutation.

## Port calculation

`ansible/module_utils/port_layout.py` calculates
port configuration and PTF indices. It does not execute commands or access devices.
Names, aliases, lane ordering, subports and supported speed variants come from the
installed canonical parser rather than interface-number arithmetic.

For each data-port mode/speed, the requested count is the maximum of its canonical
same-speed child count, its lookup cable-length count and an optional
`generic_min_subports` lower bound. Deterministic bounded backtracking selects
legal cage modes from the installed capabilities. Coverage counts generated
ports, not only ports compatible with the old lab wiring. This allows a uniform
base HWSKU to generate mixed breakout modes. Compatible PTF choices are preferred,
but the first complete layout is not a globally optimal allocation.

The unchanged graph supplies physical wiring and available transport VLANs.
Canonical paired endpoint lane partitions/speeds constrain usable PTF ports.
Generated data ports are administratively
up for mode and PG configuration coverage, independently of that compatibility.
A port without a compatible mapping is not added to the PTF topology and may
remain operationally down. No transport VLAN or physical cable is fabricated.
Configured coverage is not evidence of trained links or traffic coverage.

On mixed-width platforms, single-lane auxiliary cages retain their running
mode and PORT fields, including speed, administrative state, autonegotiation
and FEC. The existing alias module reads the running PORT table before generation,
and golden generation preserves these fields through native policy rendering.
They are excluded from data-mode coverage, but their selected speed must still
have a buffer lookup. On entirely single-lane platforms all cages are data cages.
This structural rule does not identify arbitrary multi-lane service ports.
Automatic transceiver capability collection is not part of this calculation.
Keeping an auxiliary port's configuration does not prove that its installed
media supports the configured rate or that its operational-speed check passes.

Effective native minigraph autoneg/FEC settings are retained for data ports without
restoring old port names, speeds or lane assignments. The calculation does not
silently reduce required DUT coverage to the fanout intersection. A layout whose configured coverage
cannot fit the available cages fails the ordinary `add-topo` Ansible task.
Image/platform support and deployment errors remain the responsibility of the
standard SONiC commands; generated configuration is not hardware qualification.

## Read-only configuration and link checks

After `add-topo` and `deploy-mg`, run the dedicated native pytest module:

```bash
cd tests
pytest platform_tests/test_generic_config.py --testbed <generic-testbed> \
    --inventory ../ansible/<inventory>,../ansible/veos --topology generic,any --skip_sanity
```

It checks the real HWSKU, generated ordered lanes/speeds, administrative and PHY
policy, startup/golden/runtime consistency, lookup cable classes, PG3/PG4 and PFC
maps, native per-port/MMU limits, actual ASIC PG identities/profiles/maps/pools,
mapped IPv4/IPv6 PORT upstreams outside the VLAN, and each paired fanout's native
ports, links, transport VLANs and saved startup. It does not reload, save,
reconfigure peers, or send traffic.
Every declared PORT field is checked, including target advertisements, while
native defaults added for fields absent from the golden PORT rows are allowed.
Startup must still match running configuration completely, and an explicitly
declared golden value is never ignored.

The separate link-readiness case requires every data port to be operationally
up at its configured speed. Unsupported fixed-peer combinations fail explicitly;
configuration coverage is not reported as physical qualification. This does not
replace a traffic or lossless-pause stress test.

The existing `.azure-pipelines/testbed_health_check.py` also reads the actual
Generic metadata, independent of the registry topology label. It checks
expected DUT and peer names/lanes/speeds, admin/oper state, AN/FEC, VLANs and
startup, so missing or admin-disabled expected ports cannot disappear from the
check. Container and BGP checks remain enabled. Ordinary testbeds keep their
existing admin-up-only interface policy.
