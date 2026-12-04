# cpoutil basic command coverage

Updated 2026-11-30. The CLI contract includes merged sonic-utilities #4864 and
sonic-utilities #5012 at `9e8675c5a4cbbd8c495ef958d6d6855aabb19fb0`.
There are 15 cases; this is not exhaustive command/argument acceptance.

| Command after cpoutil | Basic test | Output/result checks |
| --- | --- | --- |
| show interface map | test_cpoutil_map | rc=0, headers/connected-port rows, configured OE/ELS pair and OE bank, current PORT lanes; exact laser set when mapped, unresolved placeholder allowed without precise laser mapping |
| show interface presence | test_cpoutil_presence | Every connected CPO interface present; absent means failure |
| show interface dom | test_cpoutil_dom | Detected, no Read errors, OE/ELS sections; public identifier/revision fields, Temperature/Vcc and their eight alarm/warning thresholds in the correct groups |
| show interface tx-disable | test_cpoutil_tx_disable_query | true/false text cells, PORT lane count and common columns/resources |
| show interface speed application | test_cpoutil_application | Exact subport lane rows, populated configured/active cells and public AppSel/Host/Media display syntax or N/A |
| show interface lane-status | test_cpoutil_lane_status | Two public tables with connected-port rows. Require DataPathActivated for the OE lanes. ELS Not supported or unresolved laser mapping still allows checking OE. |
| show oe status / show els status | test_cpoutil_endpoint_status | OE ModuleReady; ELS nonempty/non-N/A status; OE Module State / ELS Status columns and associated rows |
| show oe temperature / show els temperature | test_cpoutil_endpoint_status | Finite numeric value and common column |
| show oe lpmode / show els lpmode | test_cpoutil_endpoint_status | On/Off text value and common column where implemented |
| config interface tx-disable | test_cpoutil_tx_disable | All associated restorable OE banks: save all, invert all, verify, restore all, verify, presence/link recovery |
| config oe lpmode / config els lpmode | test_cpoutil_low_power | All associated supported endpoints: save all, invert all, verify, restore all, verify, presence/link recovery |
| config oe reset / config els reset | test_cpoutil_reset | Deduplicated endpoints: rc=0, readable module, present interfaces and environment/link recovery |
| read-eeprom oe / els | test_cpoutil_eeprom_read | Each distinct associated endpoint once: rc=0, correct heading and nonempty hexdump |
| read-eeprom interface --oe / --els | test_cpoutil_eeprom_read | Each connected interface alias: rc=0, correct port/endpoint heading and nonempty hexdump |
| write-eeprom and EEPROM option matrices | Excluded | No writes, byte-content assertions or range/bank combinations |

Only the map case calls CLI map. Other cases obtain resource associations
directly from cpo.json and current PORT lanes, including breakout children.
All cpoutil queries use default text, including control snapshots, inverted
and restored readbacks, and reset recovery. No cpoutil JSON query is issued.
Required config selectors remain. Configuration files and the safe transport
envelope still use JSON; neither substitutes for the rendered CLI cells.

Map verifies OE/ELS types, the configured OE/bank/ELS association, OE bank bounds
and lane membership, and equality with current PORT ASIC lanes. Exact laser
mapping uses one-based JSON IDs normalized to zero-based CLI IDs. Without that
mapping, numeric lists, empty lists or the CLI's unresolved N/A placeholder are
valid; laser assignment is not guessed. All other map assertions remain active.
Optional displayed ELS bank is parsed for syntax only, not compared.

The default Application table renders selected descriptions rather than a
standalone Advertisement dictionary. Only displayed lane/cell syntax is tested;
the JSON-only advertisement fields are excluded. Raw DOM identities and cell
descriptions never cross the DUT output filter.

DOM requires Identifier, Identifier Abbreviation, Hardware Revision and CMIS
Revision in info, Temperature/Vcc in monitors, and the four high/low
alarm/warning thresholds for each in thresholds. It checks displayed field
presence with a nonempty value, not a specific identity, sensor value or limit.
Info N/A/Unknown placeholders are allowed. Missing required text fields fail;
optional channel/laser fields and vendor-specific extensions are not required.

Controls restore their original values and require previously up links to recover.
Low-power leaves interface admin and DOM settings unchanged, following sfputil
lpmode; TX and reset retain DOM/admin isolation and restoration.
Low-power supports either initial boolean. TX controls an entire OE bank:
uniform true or false can be inverted/restored; mixed lane states are excluded
because the setter has no per-lane mask. Unsupported low-power/TX setters are
logged; general failures fail. No supported/restorable objects means a
low-power/TX case skip. Reset also skips explicitly unsupported endpoints after
isolation cleanup and presence/link checks; all unsupported means a case skip.
Command, readback, connection and cleanup failures are not capability skips.

Reset uses the sfputil command/presence/recovery model without requiring
Application/TX snapshot equality or initial full-power/admin-up prerequisites.
Only previously oper-up links are required up afterward. CLI recovery is not
independent proof of a hardware reset pulse.

No test asserts vendor/model/serial identities, complete sensor semantics,
physical cabling or traffic. EEPROM sanity uses default CLI page selection;
only headings and a data-present flag leave the DUT. Writes, option matrices,
fault matrices and live breakout are excluded. See [test plan](cpoutil.md) for restoration and limits.
A fresh real testbed run of this revision is pending.
