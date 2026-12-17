# Dump State (`dump state`) Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/17/2026 | Khozema Miyaji | Initial version of test plan |

## Table of Contents

- [Definition/Abbreviation](#definitionabbreviation)
- [Introduction](#introduction)
- [Feature Overview](#feature-overview)
- [Existing Coverage and Gap Analysis](#existing-coverage-and-gap-analysis)
- [Scope](#scope)
- [Current Implementation Notes](#current-implementation-notes)
- [Testbed](#testbed)
- [Setup Configuration](#setup-configuration)
- [Related DUT CLI Commands](#related-dut-cli-commands)
- [Test Cases](#test-cases)
- [Requirements Traceability](#requirements-traceability)
- [Topology Applicability Matrix](#topology-applicability-matrix)
- [Automation Notes](#automation-notes)
- [Pre-validation Status](#pre-validation-status)
- [Open Questions for Reviewers](#open-questions-for-reviewers)
- [References](#references)

## Definition/Abbreviation

| **Term** | **Meaning** |
| -------- | ----------- |
| Module | A plugin of the dump utility, selected by the first argument. It is a subclass of `Executor` in `dump/plugins/`. The name is the lower-case class name, for example `vlan_member` |
| Identifier | The second argument. A key, or a part of a key, that the module understands (`Ethernet256`, `Vlan1000\|Ethernet256`, a trap id). `all` and a comma-separated list are accepted. `dump state --show` prints the identifier name of each module (for example `port_name`) |
| Unified view | The result of one `dump state` call. It is one JSON object per identifier, with one section per database that the module reads |
| Section | `CONFIG_DB`, `APPL_DB`, `ASIC_DB`, `STATE_DB`, or `CONFIG_FILE`. Each has `keys` and `tables_not_found` |
| `tables_not_found` | The list of tables in which the module found no key for the identifier. It is the "not present" signal of the utility. It is not an error |
| VID, RID | Virtual and real object ID of a SAI object. `ASIC_DB` `VIDTORID` maps `oid:0x...` (VID) to the vendor ID (RID). The utility adds the map as `vidtorid` to the `ASIC_DB` section |
| key map | The result with `--key-map` (`-k`): only the keys, no field-value pairs |
| FV | field-value pairs of a key (the result without `--key-map`) |
| GCU | Generic Config Updater (`config apply-patch`) |

## Introduction

### Objective

To check that a configuration change reached all the layers (CONFIG_DB, APPL_DB, ASIC_DB, STATE_DB), an operator has to know which tables and keys belong to a feature, and has to query each of them. The `dump state` command of `sonic-utilities` does this for a fixed list of modules and prints one unified view. Operators use it for debugging, and `generate_dump` (techsupport) calls it.

This test plan validates that `dump state`:

1. lists the modules and has a clean command-line interface (`--show`, arguments, unknown module, invalid namespace);
2. prints a unified view in the documented structure, with the options `--db`, `--table`, `--key-map`, `--verbose`, `all`, and comma-separated identifiers;
3. returns for each module the correct keys in each database for configured objects, and `tables_not_found` for objects that do not exist;
4. returns field-value pairs that are identical to the database content, and does not modify any database;
5. follows a configuration change (create and remove of an object) in all layers;
6. handles invalid input without a Python traceback where the source intends a message;
7. is usable on a multi-ASIC DUT with `--namespace`;
8. is collected by `generate_dump`.

The test plan does not test the content of the Redis tables themselves. That content belongs to the feature that owns the table (VLAN, ACL, and so on).

## Feature Overview

### Command

```text
dump state [OPTIONS] MODULE IDENTIFIER

  -s, --show            Display Modules Available
  -d, --db TEXT         Only dump from these Databases or the CONFIG_FILE   (repeatable)
  -t, --table           Print in tabular format
  -k, --key-map         Only fetch the keys matched, don't extract field-value dumps
  -v, --verbose         Prints any intermediate output to stdout useful for dev & troubleshooting
  -n, --namespace TEXT  Dump the redis-state for this namespace.
```

`dump` is a console script (`dump = dump.main:dump`, `setup.py` L226). `state` is its only sub-command. The utility only reads: it uses `keys`, `HGETALL`, and `HGET` through `SonicV2Connector` (and `redis-py` for DASH protobuf tables).

### Modules

The modules of the pinned source, with the identifier name that `dump state --show` prints, and the sections each module returns. The DUT (202511) printed the same 14 modules and identifiers.

| Module | Identifier | Example | Sections |
| ------ | ---------- | ------- | -------- |
| `port` | `port_name` | `Ethernet256` | CONFIG_DB, APPL_DB, ASIC_DB, STATE_DB |
| `vlan` | `vlan_name` | `Vlan1000` | CONFIG_DB, APPL_DB, ASIC_DB, STATE_DB |
| `vlan_member` | `vlan_member_name` | `Vlan1000\|Ethernet256` | CONFIG_DB, APPL_DB, ASIC_DB, STATE_DB |
| `portchannel` | `portchannel_name` | `PortChannel101` | CONFIG_DB, APPL_DB, ASIC_DB, STATE_DB |
| `portchannel_member` | `portchannel_member` | `PortChannel101\|Ethernet288` | CONFIG_DB, APPL_DB, ASIC_DB, STATE_DB |
| `interface` | `intf_name` | `PortChannel101`, `Vlan1000`, `Loopback0` | CONFIG_DB, APPL_DB, STATE_DB, ASIC_DB |
| `route` | `destination_network` | `0.0.0.0/0` | CONFIG_DB (only when a static route exists), APPL_DB, ASIC_DB |
| `acl_table` | `acl_table_name` | `DATAACL` | CONFIG_DB, APPL_DB, ASIC_DB |
| `acl_rule` | `acl_rule_name` | `DATAACL\|RULE_1` (or `DATAACL:RULE_1`) | CONFIG_DB, APPL_DB, ASIC_DB |
| `copp` | `trap_id` | `bgp` | CONFIG_DB, APPL_DB, ASIC_DB, STATE_DB, CONFIG_FILE |
| `fdb` | `Vlan:fdb_entry` | `Vlan1000:58:a2:e1:a5:50:20` | APPL_DB, ASIC_DB, STATE_DB |
| `evpn` | `Remote VNI` | `Vlan100:1.1.1.1` | APPL_DB, ASIC_DB, STATE_DB |
| `vxlan_tunnel` | `vxlan_tunnel_name` | `vtep1` | CONFIG_DB, APPL_DB, ASIC_DB, STATE_DB |
| `vxlan_tunnel_map` | `vxlan_tunnel_map_name` | `vtep1\|map_1000_Vlan1000` | CONFIG_DB, APPL_DB, ASIC_DB |

### Result structure

Observed on the DUT with `dump state port Ethernet256 --key-map` (see [Pre-validation Status](#pre-validation-status)):

```json
{
    "Ethernet256": {
        "CONFIG_DB": {"keys": ["PORT|Ethernet256"], "tables_not_found": []},
        "APPL_DB":   {"keys": ["PORT_TABLE:Ethernet256"], "tables_not_found": []},
        "ASIC_DB":   {"keys": ["ASIC_STATE:SAI_OBJECT_TYPE_HOSTIF:oid:0xd0000000009fe",
                               "ASIC_STATE:SAI_OBJECT_TYPE_PORT:oid:0x1000000000026"],
                      "tables_not_found": [],
                      "vidtorid": {"oid:0xd0000000009fe": "oid:0xc3000d00000025",
                                   "oid:0x1000000000026": "oid:0x1000000c3"}},
        "STATE_DB":  {"keys": ["PORT_TABLE|Ethernet256"], "tables_not_found": []}
    }
}
```

Without `--key-map`, each element of `keys` is an object `{"<key>": {"<field>": "<value>", ...}}`. The key separator is `|` in CONFIG_DB, STATE_DB, and ASIC_DB (after the `ASIC_STATE:<type>:` prefix), and `:` in APPL_DB.

### Data path

```text
dump state <module> <identifier> [options]
   |  main.py: check namespace, find module, "all" -> Module.get_all_args(ns), "a,b" -> list
   v
Module.execute({<ARG_NAME>: id, "namespace": ns})   -- per identifier
   |  MatchEngine.fetch(MatchRequest(db|file, table, key_pattern, field, value, return_fields))
   |     RedisSource: SonicV2Connector.keys / get_all / get       JsonSource: copp_cfg.json
   v
{db: {"keys": [...], "tables_not_found": [...]}}
   |  --db        : filter_out_dbs   (drops the sections not listed)
   |  vidtorid    : extract_rid      (ASIC_DB VIDTORID lookup for every oid key)
   |  no --key-map: populate_fv      (HGETALL for every key)
   v
print_dump: JSON (default) or grid tables (--table)
```

### Behaviors from the source

File names are in `dump/` of sonic-utilities, at commit `b284645` (master). Every row that was run on the DUT matched the source. The permalinks are in the [References](#references).

| Behavior | Source |
| -------- | ------ |
| `identifier == "all"` calls `get_all_args(namespace)` of the module. Otherwise the identifier is split at `,`. The result is one entry per identifier, in order | `main.py` L79-93 |
| A module that is not in `plugins.dump_modules` prints `No Matching Plugin has been Implemented` and exits through `ctx.exit()` (exit code 0) | `main.py` L68-70 |
| On a single-ASIC DUT, `-n <anything but the default>` prints `Namespace option is not valid for a single-ASIC device` and exits with code 0. On multi-ASIC, an unknown namespace prints `Namespace option is not valid. Choose one of [...]` | `main.py` L57-63 |
| `--show` is eager: it prints a two-column table (`Module`, `Identifier`) and exits before the arguments are checked | `main.py` L20-28, L41-42 |
| `--db` keeps only the listed sections (exact name match). A name that no section has gives an empty object for each identifier | `main.py` L94-95, L142-149 |
| `vidtorid` is added to the `ASIC_DB` section for every key that matches `ASIC_STATE:.*:oid:0x\w{1,14}`. The value is the RID, or `Real ID Not Found` | `main.py` L110-139 |
| Without `--key-map`, every key is replaced with `{key: HGETALL(key)}`. For `CONFIG_FILE` it is read from the JSON file | `main.py` L152-190 |
| `--table` prints one row per identifier and section. The `DUMP` column has the `Tables Not Found` grid (if any), then a `Keys` / `field-value pairs` grid, or `Keys Collected` with `--key-map`, then a `vid` / `rid` grid | `main.py` L205-247 |
| `--verbose` sets `VERBOSE=1`. The intermediate output (`MatchRequest`, `Filtered Keys`) is printed with `print()` to stdout | `main.py` L72-75, `helper.py` `verbose_print` |
| A `MatchRequest` with no key match returns an error string. `add_to_ret_template` turns it into an entry in `tables_not_found`, unless the module passes `add_to_tables_not_found=False` | `match_infra.py` L428-450, `plugins/executor.py` L32-41 |
| The identifier is used as a Redis glob pattern (`key_pattern`) for the key lookups of CONFIG_DB, APPL_DB, and STATE_DB. `vlan_member` adds `*` to the pattern | `match_infra.py` L188-189, `plugins/port.py` L34, `plugins/vlan_member.py` L41, L50, L55 |
| `acl_rule` accepts `<table>\|<rule>` or `<table>:<rule>`. Anything else raises `ValueError`, and `main.py` calls `click.fail`, which is not a function of `click` | `plugins/acl_rule.py` L34-44, `main.py` L89-92 |
| `route` removes the `CONFIG_DB` section when there is no `STATIC_ROUTE` for the prefix | `plugins/route.py` L72-73 |
| `route` finds the next hop type with the OID prefix (`0x50` group, `0x40` next hop, `0x60` router interface, `0x10` port). Any other value, or no next hop, is `DROP` and adds nothing | `plugins/route.py` L12-17, L144-154 |
| `route.get_all_args` queries with `self.ns` (the empty default) and not with the argument `ns` | `plugins/route.py` L61-65 |
| `interface.get_all_args` returns the keys of every `*INTERFACE` table that have exactly one `\|`, so an address key such as `PortChannel101\|10.0.0.56/31` is not an identifier | `plugins/interface.py` L29-41 |
| `copp` takes the default configuration from `/etc/sonic/copp_cfg.json` (section `CONFIG_FILE`) and a CONFIG_DB key only for a user override. Its `STATE_DB` queries do not pass the namespace | `plugins/copp.py` L66-67, L108-115, L241-300 |
| `generate_dump` runs `dump state <module> all --key-map` for every module (and `--namespace asic<N>` on multi-ASIC) | HLD section 5, DUT `/usr/local/bin/generate_dump` L2242-2254 |

## Existing Coverage and Gap Analysis

| Artifact | What it covers | Coverage of the feature |
| -------- | -------------- | ----------------------- |
| sonic-utilities `tests/dump_tests/dump_state_test.py`, `match_engine_test.py`, `dash_object_test.py`, `dash_util_test.py`, `module_tests/` | Unit tests with a mocked Redis (`mock_redis.py`): CLI options, `MatchEngine`, and each module against fixed mock data. The listing is from the pinned commit. The test bodies were not read | Unit level. No real DUT, no SAI, no change of the configuration, no multi-ASIC namespace |
| sonic-net/SONiC `doc/dump-utility/Dump-Utility.md` section 4 | Six unit-test synopses (MatchEngine, CLI options, namespace, one test per new module) | Unit level only |
| sonic-mgmt | No test case calls `dump state`. Search on `sonic-net/sonic-mgmt` master (indexed commit `0d463e2`) for `dump state` found only the unrelated `mclagdctl dump state` and a PMON document | None |
| `generate_dump` / `show techsupport` tests in sonic-mgmt | Collect the dump. They do not look for the files of `dump state` (not searched in detail, see Q9) | Not confirmed |

The gap is an end-to-end check on a real DUT that (a) the keys the modules return are the keys that are in the databases after real configuration, including the ASIC_DB objects that only a real `syncd` creates, (b) the unified view follows configuration changes, and (c) the multi-ASIC, `all`, and error paths work on an image. Unit tests with a mocked Redis cannot show (a) and (b).

## Scope

### In scope

- The `dump state` command with the options `--show`, `--db`, `--table`, `--key-map`, `--verbose`, and `--namespace`, the `all` keyword, and the comma-separated list.
- The 14 modules of the pinned source, for objects that exist and for objects that do not exist.
- The structure of the unified view, the vidtorid map, and the FV content.
- The effect of a configuration change on the unified view (VLAN, VLAN member, PortChannel, static route, ACL rule).
- Multi-ASIC namespaces.
- The collection by `generate_dump`.

### Out of scope

- The content and the correctness of the Redis tables, which belong to the feature that owns each table.
- Writing a new `dump` module (HLD sections 2.0 to 2.5), and `MatchEngine` and `MatchRequest` semantics in isolation (covered by `match_engine_test.py`).
- DASH protobuf decoding (`dash_util.py`, `RedisPySource`). No DASH module exists in the pinned `plugins/` directory, and a DUT that is not a DPU has no DASH table.
- `--db CONFIG_FILE` for modules other than `copp`. Only `copp` has a `CONFIG_FILE` (Q4).
- Performance of `dump state ... all` on very large tables (Q5).
- Tab completion of `MODULE` (`get_available_modules`).

## Current Implementation Notes

N2 to N10 were seen on a Broadcom single-ASIC DUT with a 202511 image (`SONiC.202511I20261217004920`, build commit `41e1183c7`). N1 is a comparison of the DUT output with the pinned source. N11 to N13 come from the pinned source and were not run (N13 is partly observed). The notes affect how the test cases are written.

| # | Behavior | Affected test cases | Tracking |
| - | -------- | ------------------- | -------- |
| N1 | The image on the DUT is not the pinned commit. The installed `main.py` has the `\w` pattern at L121 (pinned: L124) and prints a `SyntaxWarning` on stderr on Python 3.13. The module list and the output structure are the same | all | None. See Q1 |
| N2 | Every message path (`No Matching Plugin has been Implemented`, both namespace messages) exits through `ctx.exit()` without a code, which is exit code 0. A script cannot detect these errors by the exit code | TC-1.2, TC-1.4, TC-5.2 | See Q2 |
| N3 | A missing object is not an error. `keys` is empty and `tables_not_found` lists the tables. The module decides which tables it lists. `acl_table`, `acl_rule`, and `portchannel_member` (without a `\|` in the identifier) return empty lists in both fields, so "not present" and "nothing was searched" look the same. `vlan_member` without a `\|` lists the tables | TC-3.3, TC-3.5, TC-3.8, TC-3.9 | See Q3 |
| N4 | `acl_rule BADRULE` (no `\|` and no `:`) raises `ValueError` in the module. `main.py` handles it with `click.fail`, which does not exist in `click`, so the command ends with `AttributeError: module 'click' has no attribute 'fail'` and a traceback. The intended message is `Failed to execute plugin: Invalid rule name passed BADRULE` | TC-3.9, TC-2.8 | None. See Q2 |
| N5 | `--verbose` writes the debug lines to stdout, before the JSON. The stdout is then not valid JSON | TC-2.7 | None. The HLD says "to stdout" |
| N6 | `--db` with a name that no section has (`-d FOO`) gives `{"Vlan1000": {}}` and no message | TC-2.3 | See Q6 |
| N7 | The identifier is a Redis glob pattern for the non-ASIC tables. `port Ethernet25*` returns `PORT\|Ethernet256` in CONFIG_DB and nothing in ASIC_DB (the ASIC lookup needs the exact name). `vlan_member Vlan1000\|Ethernet2` returns four CONFIG_DB keys (`Ethernet256`, `264`, `272`, `280`), because the module appends `*`. `vlan Vlan*` returns `VLAN\|Vlan1000`. A test that passes a short name must not assume an exact match | TC-2.9 | See Q7 |
| N8 | `fdb` accepts a lower-case MAC and finds the upper-case ASIC_DB key (the module converts it). The `APPL_DB` section of a dynamic MAC has empty `keys` and an empty `tables_not_found`, because the module does not report the `APPL_DB` tables (`add_to_tables_not_found=False`) | TC-3.11 | None |
| N9 | `route` has no `CONFIG_DB` section (the section is removed, it is not empty) when there is no static route. A test must not read `result["CONFIG_DB"]` without a check. `route` for a prefix that is not in the table lists `ROUTE_TABLE`, `ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY`, and `ASIC_STATE:SAI_OBJECT_TYPE_VIRTUAL_ROUTER` in `tables_not_found` | TC-3.7 | None |
| N10 | `copp` for a default trap (`bgp`) has `CONFIG_DB` `keys: []` and `tables_not_found: []`. The default `COPP_TRAP\|bgp` and `COPP_GROUP\|queue4_group1` are in `CONFIG_FILE`. The `ASIC_DB` section has the trap, the trap group, the policer, and one queue key per port (64 on the DUT) | TC-3.10 | None |
| N11 | `route all` ignores the namespace (`self.ns`, not `ns`), so on multi-ASIC `dump state route all -n asic1` lists the routes of the default namespace. `copp` does not pass the namespace to its `STATE_DB` queries | TC-5.1 | None. See Q8 |
| N12 | `acl_table all` and `acl_rule all` take the identifiers from CONFIG_DB and from APPL_DB (`ACL_TABLE_TABLE`, `ACL_RULE_TABLE`) and join them. A name that is in both is one entry in the result (the result is keyed by identifier) | TC-2.6 | None |
| N13 | The `all` calls are not bounded. The DUT has 12819 `ROUTE_TABLE` keys, so `dump state route all` is a large operation (the probe batch that had it took minutes, the exact time was not measured). `generate_dump` calls `all` for every module | TC-2.6, TC-6.1 | See Q5 |

Differences between the HLD and the implementation. These are documentation differences, not test failures:

| HLD text | Implementation |
| -------- | -------------- |
| Section 2.1: `get_all_args()` "should return a tuple of list" | Every module returns a plain list |
| Section 3: describes only `acl_table` and `acl_rule` | The source has 14 modules. The other 12 are not in the HLD |

## Testbed

The test cases need only the DUT. No PTF, no neighbors, and no traffic are needed, so they run on any topology. The topology decides which objects exist (VLAN, PortChannel, routes, ACL tables), and the test cases discover them from CONFIG_DB. A test case skips with a reason when its object type does not exist.

| Topology | Use |
| -------- | --- |
| `t0`, `t0-*` | All groups. `t0` has VLAN, VLAN members, PortChannels, default route, ACL tables, FDB entries (after traffic or a neighbor), and COPP |
| `t1`, `t1-lag`, `t1-*` | Groups 1, 2, 3 (without `vlan`, `vlan_member`, `fdb`), and TC-4.x |
| `t2` chassis | Groups 1, 2, 3 on each card (each card has its own databases) |
| Multi-ASIC (`t1-multi-asic`) | All groups, and TC-5.x. The 3.x cases run once per namespace with `--namespace` |
| KVM (`vs`) | All groups except TC-6.1 (see Automation Notes). ASIC_DB content depends on the `vs` `syncd` (Q10) |
| VXLAN/EVPN topology | TC-3.13 and TC-3.14. On other topologies only the negative case TC-3.12 runs |

What differs per namespace:

- On a single-ASIC DUT, `dump state` reads the default namespace, and `-n` other than the default is refused (N2).
- On a multi-ASIC DUT, `-n asic<N>` selects the databases of that ASIC (`SonicV2Connector(namespace=ns)`). Without `-n`, the default (host) namespace is read.

## Setup Configuration

### Test objects

The tests use the objects that the topology already has. A test discovers them from CONFIG_DB, and does not hard-code a name. The observed values below are from the DUT (Juniper QFX5241, `t0`-like single-ASIC) and are examples.

| Object | How the test finds it | Observed on the DUT |
| ------ | --------------------- | ------------------- |
| A port with a name in `PORT` | First key of `PORT\|*` that is a VLAN member (`port`, `vlan_member`) | `Ethernet256` (66 ports) |
| A VLAN and a member | First `VLAN\|*` and `VLAN_MEMBER\|<vlan>\|*` | `Vlan1000`, `Vlan1000\|Ethernet256` |
| A PortChannel and a member | First `PORTCHANNEL\|*` and `PORTCHANNEL_MEMBER\|<lag>\|*` | `PortChannel101`, `PortChannel101\|Ethernet288` (4 PortChannels) |
| An L3 interface of each type | `PORTCHANNEL_INTERFACE`, `VLAN_INTERFACE`, `LOOPBACK_INTERFACE`, `INTERFACE` keys with one `\|` | `PortChannel101`, `Vlan1000`, `Loopback0`. No `INTERFACE` key |
| A learned MAC | `FDB_TABLE\|*` in STATE_DB | `Vlan1000:58:a2:e1:a5:50:20` |
| A route | `0.0.0.0/0` (ECMP), a connected route from `ROUTE_TABLE` | `0.0.0.0/0` (4 next hops), `10.0.0.56/31` |
| An ACL table | First key of `ACL_TABLE\|*` | `DATAACL` (6 tables, no rules) |
| A default trap | `bgp` (in `copp_cfg.json`) | `bgp` |
| Absent names | Fixed strings that are not in any table | `Ethernet9999`, `Vlan9999`, `NOSUCH`, `99.99.99.0/24`, `nosuchtrap` |

### Scratch objects (TC-4.x only)

| Object | Value | Why |
| ------ | ----- | --- |
| VLAN | `Vlan3999` (VLAN ID 3999) | A VLAN ID that the topologies do not use. The test checks that it is absent first |
| VLAN member | `Vlan3999\|<port>`, with a port that is not in another VLAN, `tagged` | Needs a port. On a topology where all ports are used, the test uses a port from the `ptfhost` ports that is down, or skips |
| Static route | `203.0.113.0/24` with next hop of the first BGP neighbor | Documentation prefix (RFC 5737). No traffic uses it |
| ACL rule | A rule `dump_state_rule` in the first ACL table with `DATAACL`-type, `PRIORITY` `9990`, `PACKET_ACTION` `DROP`, `SRC_IP` `203.0.113.1/32` | Matches only a documentation address |

Each scratch object is created by the test case that needs it, and removed in a `finally` block. A scratch object left behind makes the next run fail the "absent first" check.

### Standard checks

- **Structure check:** The result is a JSON object. Each identifier has only sections that the module declares, each section has `keys` and `tables_not_found` (lists), and `ASIC_DB` may have `vidtorid` (object).
- **Key check:** Every key in a section exists in the database of that section (`sonic-db-cli <DB> EXISTS <key>` returns 1). For `CONFIG_FILE`, the key is in `/etc/sonic/copp_cfg.json`.
- **FV check:** Without `--key-map`, the fields of every key are equal to `sonic-db-cli <DB> HGETALL <key>`.
- **Parse rule:** The test parses stdout only, and ignores stderr (N1). It does not use `--verbose` with a JSON parser (N5).
- **Unchanged check:** The set of keys of CONFIG_DB and APPL_DB is the same before and after the command (TC-7.1).

## Related DUT CLI Commands

| Purpose | Command |
| ------- | ------- |
| List modules | `dump state --show` (or `-s`) |
| Unified view, key map, JSON | `dump state <module> <id> --key-map` |
| Unified view with field-value pairs | `dump state <module> <id>` |
| One or more sections | `dump state <module> <id> --db CONFIG_DB --db ASIC_DB` |
| Table output | `dump state <module> <id> --table` |
| Many identifiers | `dump state port Ethernet256,Ethernet264`, `dump state port all` |
| Namespace | `dump state <module> <id> --namespace asic0` |
| Database content | `sonic-db-cli [-n asic0] <CONFIG_DB\|APPL_DB\|STATE_DB\|ASIC_DB> HGETALL '<key>'`, `KEYS '<pattern>'`, `EXISTS '<key>'` |
| VID to RID | `sonic-db-cli ASIC_DB HGET VIDTORID <oid>` |
| Configuration | `config vlan add 3999`, `config vlan member add 3999 <port>`, `config route add prefix 203.0.113.0/24 nexthop <ip>`, `config vlan del 3999` |
| Techsupport | `generate_dump`, `show techsupport` |

## Test Cases

Each test case that changes nothing is read-only. Only TC-4.x changes the configuration, and it restores it. Test cases marked **Pre-validated on 202511** were run on the DUT with the commands in the test case (read-only `dump state`, `show`, and `sonic-db-cli` commands only). See [Pre-validation Status](#pre-validation-status) for what was and was not run. The DUT is a shared CI/CD device, so the pre-validation did not change any configuration, and the CONFIG_DB and APPL_DB key sets were identical before and after (TC-7.1).

### 1. Command-Line Interface

#### TC-1.1 `--show` lists the modules

**Pre-validated on 202511.**

- **Steps:**
  1. Run `dump state --show`, and then `dump state -s`.
  2. Parse the table: skip the header and the separator line.
- **Expected:**
  - Both commands exit with 0 and print the same output.
  - The header is `Module              Identifier`.
  - The rows are exactly these 14 modules and identifiers, sorted by module name: `acl_rule acl_rule_name`, `acl_table acl_table_name`, `copp trap_id`, `evpn Remote VNI`, `fdb Vlan:fdb_entry`, `interface intf_name`, `port port_name`, `portchannel portchannel_name`, `portchannel_member portchannel_member`, `route destination_network`, `vlan vlan_name`, `vlan_member vlan_member_name`, `vxlan_tunnel vxlan_tunnel_name`, `vxlan_tunnel_map vxlan_tunnel_map_name`.
  - No module or identifier is missing, and none is added. A new module in a later image makes the test fail on purpose, so that its author adds test cases (Q11).

#### TC-1.2 Unknown module

**Pre-validated on 202511.**

- **Steps:** Run `dump state foo bar`, and `dump state PORT Ethernet256` (upper case).
- **Expected:**
  - The output is `No Matching Plugin has been Implemented`, and nothing else on stdout.
  - The exit code is 0 (N2). The module name is case-sensitive, so the second command gives the same message.

#### TC-1.3 Missing identifier

**Pre-validated on 202511** (message only).

- **Steps:** Run `dump state port`, and `dump state`.
- **Expected:**
  - `dump state port` prints `Try 'dump state --help' for help.` and `Error: Missing argument 'IDENTIFIER'.` The exit code is the usage-error code of `click`. It was not read on the DUT (the command was run in a pipe). The test asserts only "not 0" until it is confirmed.
  - `dump state` prints the usage error for `MODULE`.
  - `dump state --show` still works without the arguments (TC-1.1), because the option is eager.

#### TC-1.4 Namespace on a single-ASIC DUT

**Pre-validated on 202511.** Runs on single-ASIC only.

- **Steps:** Run `dump state port Ethernet256 -n asic0`, and `dump state port Ethernet256 --namespace asic0`.
- **Expected:** The output is `Namespace option is not valid for a single-ASIC device`, the exit code is 0 (N2), and no JSON is printed.

#### TC-1.5 `--help`

Not pre-validated.

- **Steps:** Run `dump state --help`.
- **Expected:** The exit code is 0. The usage line is `Usage: dump state [OPTIONS] MODULE IDENTIFIER`. The options `-s/--show`, `-d/--db`, `-t/--table`, `-k/--key-map`, `-v/--verbose`, and `-n/--namespace` are listed (HLD section 1.1).

### 2. Output and Options

#### TC-2.1 Key-map result structure

**Pre-validated on 202511** (`port`, `vlan`, `portchannel`, `interface`, `route`).

- **Parametrize:** `module, id` from the discovered objects.
- **Steps:** Run `dump state <module> <id> --key-map`, and parse stdout as JSON.
- **Expected:**
  - The exit code is 0. The top-level object has exactly one key, `<id>`.
  - Each section of the module (see the module table) is present, with the lists `keys` and `tables_not_found`. In key-map mode each element of `keys` is a string.
  - `ASIC_DB` has `vidtorid` when `keys` has a key that matches `ASIC_STATE:<type>:oid:0x<hex>`. Each key of `vidtorid` is the `oid:0x...` part of such a key, and each value starts with `oid:0x`. A key such as `SAI_OBJECT_TYPE_ROUTE_ENTRY:{...}` or `SAI_OBJECT_TYPE_FDB_ENTRY:{...}` has no entry (the key does not match the pattern).
  - Every key passes the key check.
  - On the DUT, `port Ethernet256` had 1 key in CONFIG_DB, APPL_DB, STATE_DB each, and 2 in ASIC_DB (the hostif and the port) with 2 `vidtorid` entries.

#### TC-2.2 Field-value result

**Pre-validated on 202511** (`port`: CONFIG_DB equality).

- **Steps:** Run `dump state port <port>` (no `--key-map`), and parse stdout. For each section and key, read `sonic-db-cli <DB> HGETALL <key>`.
- **Expected:**
  - Each element of `keys` is an object with one key, and the value is an object of fields.
  - The FV check passes for CONFIG_DB, APPL_DB, and STATE_DB. A field that changes at run time (`flap_count`, `oper_status`, `last_up_time` in APPL_DB) is compared only when the two reads give the same value, or is excluded by name.
  - ASIC_DB fields are strings, and a field of type list is a comma-separated string (the utility does not split it).
  - On the DUT, `PORT|Ethernet256` had 12 fields (`admin_status` `up`, `alias` `et-0/0/32`, `autoneg` `off`, `description` `Servers0:eth0`, `fec` `rs`, `index` `32`, `lanes` `281,282,283,284,285,286,287,288`, `mtu` `9100`, `pfc_asym` `off`, `speed` `800000`, `subport` `0`, `tpid` `0x8100`), identical to `HGETALL`.

#### TC-2.3 `--db` filter

**Pre-validated on 202511.**

- **Steps:**
  1. `dump state port <port> --key-map -d CONFIG_DB -d STATE_DB`.
  2. `dump state vlan <vlan> --key-map -d CONFIG_DB`.
  3. `dump state vlan <vlan> --key-map -d FOO`.
  4. `dump state vlan <vlan> --key-map -d config_db` (lower case).
- **Expected:**
  - After step 1, only `CONFIG_DB` and `STATE_DB` are in the object, with the same keys as the full result of TC-2.1. There is no `vidtorid` (the `ASIC_DB` section is gone).
  - After step 2, only `CONFIG_DB` is present.
  - After step 3, the result is `{"<vlan>": {}}`, with exit code 0 and no message (N6).
  - After step 4, the result is `{"<vlan>": {}}` too (the name match is case-sensitive; not run on the DUT with lower case, it follows from `main.py` L147).
  - For `copp`, `-d CONFIG_FILE` keeps only the `CONFIG_FILE` section (not run, Q4).

#### TC-2.4 `--table`

**Pre-validated on 202511.**

- **Steps:**
  1. `dump state port <port> --key-map --table`.
  2. `dump state vlan <vlan> --table -d CONFIG_DB`.
  3. `dump state port Ethernet9999 --table -d CONFIG_DB`.
- **Expected:**
  - Each output is one grid with the header `| port_name | DB_NAME | DUMP |` (the first column is the module's identifier name: `vlan_name` for `vlan`).
  - After step 1, there is one row per section in the order CONFIG_DB, APPL_DB, ASIC_DB, STATE_DB. The `DUMP` column has a `Keys Collected` grid. The `ASIC_DB` row has a second grid with the header `vid` and `rid`.
  - After step 2, the `DUMP` column has a `Keys` / `field-value pairs` grid. The key `VLAN|Vlan1000` has an inner grid with `field` and `value`. A field of type list (`dhcp_servers`) has one value per line (`192.0.0.1` to `192.0.0.4` on the DUT), and `vlanid` is `1000`.
  - After step 3, the `DUMP` column has a `Tables Not Found` grid with one row, `PORT`, and then an empty `Keys` / `field-value pairs` grid.
  - The exit code is 0.

#### TC-2.5 `--key-map` with `--table` and `--db`

Not pre-validated on its own (the parts are in TC-2.3 and TC-2.4).

- **Steps:** Run `dump state port <port> --key-map --db ASIC_DB --table` (HLD section 1.2).
- **Expected:** One row, with `DB_NAME` `ASIC_DB`, a `Keys Collected` grid with the hostif and the port key, and the `vid` / `rid` grid with two entries.

#### TC-2.6 `all` and a list of identifiers

**Pre-validated on 202511** (the number of identifiers per module).

- **Parametrize:** `module` takes `port`, `vlan`, `portchannel`, `interface`, `acl_table`, `route`, and the other modules that have objects.
- **Steps:**
  1. `dump state <module> all --key-map -d <first section>`, and count the top-level keys.
  2. Compare the set with the identifiers that the module defines (see Expected).
  3. `dump state vlan <vlan>,Vlan9999 --key-map -d CONFIG_DB`.
  4. `dump state port <port1>,<port2> --key-map`.
- **Expected:**
  - The identifiers of `all` are: `port`: the keys of `PORT\|*` (66 on the DUT, equal to the number of keys); `vlan`: `VLAN\|*` (1); `portchannel`: `PORTCHANNEL\|*` (4); `interface`: the keys of the `*INTERFACE` tables with one `\|` (6 on the DUT: `Loopback0`, `PortChannel101` to `PortChannel104`, `Vlan1000`); `acl_table`: `ACL_TABLE\|*` plus `ACL_TABLE_TABLE:*` (6, equal to the number of CONFIG_DB keys on the DUT); `route`: `ROUTE_TABLE:*` of APPL_DB (12819 on the DUT, equal to the number of keys, N13); `vlan_member`, `portchannel_member`, `acl_rule`: the part of the key after the first `\|`.
  - Every `all` result passes TC-2.1 for each identifier.
  - After step 3, the result has two keys, in the order of the list. `Vlan1000` has `VLAN|Vlan1000`, and `Vlan9999` has an empty `keys` and `tables_not_found` `["VLAN"]`.
  - After step 4, the result has the two ports, and each is equal to the result of the single call (the results do not depend on the other identifier).
  - A module with no object (for example `vxlan_tunnel` on `t0`) gives `{}` for `all`, and exit code 0 (not run).
  - The `route all` case is marked `slow` and runs only when the table has fewer than 1000 routes, or when `--run_slow_dump` is set (Q5).

#### TC-2.7 `--verbose`

**Pre-validated on 202511.**

- **Steps:** Run `dump state vlan <vlan> --key-map --verbose`, and the same with `-v`.
- **Expected:**
  - The exit code is 0. Stdout starts with `MatchRequest Checks Passed` and has the `MatchRequest:` blocks, for example `db:CONFIG_DB , table:VLAN , key_pattern:Vlan1000 , just_keys:True ,match_list: False` and `Filtered Keys:['VLAN|Vlan1000']`.
  - The JSON object follows the debug lines. Cutting stdout at the first line that is `{` and parsing the rest gives the result of TC-2.1 (N5).
  - Without `--verbose`, stdout has no `MatchRequest` text (the variable is set to `0`).

#### TC-2.8 Stdout and stderr

**Pre-validated on 202511.**

- **Steps:** Run `dump state port <port> --key-map` with stdout and stderr captured apart. Run `dump state acl_rule BADRULE --key-map` the same way.
- **Expected:**
  - For the first command, stdout is valid JSON, and the exit code is 0. On an image with Python 3.13 and the `\w` pattern, stderr has `SyntaxWarning: invalid escape sequence '\w'` (N1). The test ignores stderr, and does not fail on the warning.
  - For the second command, see TC-3.9. On the DUT, stdout is empty and stderr has a traceback that ends with `AttributeError: module 'click' has no attribute 'fail'` (N4).

#### TC-2.9 The identifier is a glob pattern

**Pre-validated on 202511.**

- **Steps:**
  1. `dump state port Ethernet25* --key-map -d CONFIG_DB -d ASIC_DB` (the test quotes the `*`).
  2. `dump state vlan_member <vlan>\|<first 10 characters of a member name> --key-map -d CONFIG_DB -d ASIC_DB` (the DUT: `Vlan1000|Ethernet2`).
  3. `dump state vlan 'Vlan*' --key-map -d CONFIG_DB`.
- **Expected (this records the current behavior, N7):**
  - Step 1: CONFIG_DB has the keys that match the glob (`PORT|Ethernet256` on the DUT), ASIC_DB has empty `keys` and `tables_not_found` `["ASIC_STATE:SAI_OBJECT_TYPE_HOSTIF", "ASIC_STATE:SAI_OBJECT_TYPE_PORT"]`.
  - Step 2: CONFIG_DB has every `VLAN_MEMBER|<vlan>|<prefix>*` key (4 on the DUT: `Ethernet256`, `Ethernet264`, `Ethernet272`, `Ethernet280`). ASIC_DB has empty `keys` and `tables_not_found` `["ASIC_STATE:SAI_OBJECT_TYPE_VLAN_MEMBER", "ASIC_STATE:SAI_OBJECT_TYPE_BRIDGE_PORT"]`.
  - Step 3: CONFIG_DB has all the VLAN keys (`VLAN|Vlan1000` on the DUT).
  - Exit code 0 in all steps. If a later image matches the exact name only, the test needs an update (Q7).

### 3. Modules

For each module the steps are the same, and the Expected lists the keys per section. Rule for all: when the object exists, the sections have the keys below and `tables_not_found` is empty (unless said otherwise). When it does not exist, `keys` is empty and `tables_not_found` has the tables listed in the test case. Key check and FV check apply.

#### TC-3.1 `port`

**Pre-validated on 202511.**

- **Steps:** `dump state port <port> --key-map`, then `dump state port Ethernet9999 --key-map`.
- **Expected:**
  - Existing port (`Ethernet256`): CONFIG_DB `PORT|Ethernet256`, APPL_DB `PORT_TABLE:Ethernet256`, STATE_DB `PORT_TABLE|Ethernet256`, and ASIC_DB `ASIC_STATE:SAI_OBJECT_TYPE_HOSTIF:oid:<h>` and `ASIC_STATE:SAI_OBJECT_TYPE_PORT:oid:<p>`. The hostif has `SAI_HOSTIF_ATTR_NAME` equal to the port name, and its `SAI_HOSTIF_ATTR_OBJ_ID` is `<p>`. `vidtorid` has both OIDs, and neither value is `Real ID Not Found`.
  - Absent port: `CONFIG_DB` `["PORT"]`, `APPL_DB` `["PORT_TABLE"]`, `ASIC_DB` `["ASIC_STATE:SAI_OBJECT_TYPE_HOSTIF", "ASIC_STATE:SAI_OBJECT_TYPE_PORT"]`, `STATE_DB` `["PORT_TABLE"]`, all `keys` empty, and no `vidtorid`.

#### TC-3.2 `vlan`

**Pre-validated on 202511.**

- **Steps:** `dump state vlan <vlan> --key-map`, then `dump state vlan Vlan9999 --key-map`.
- **Expected:**
  - Existing VLAN (`Vlan1000`): `VLAN|Vlan1000`, `VLAN_TABLE:Vlan1000`, `VLAN_TABLE|Vlan1000`, and one `ASIC_STATE:SAI_OBJECT_TYPE_VLAN:oid:<v>` whose `SAI_VLAN_ATTR_VLAN_ID` is `1000`. `vidtorid` has `<v>`.
  - Absent VLAN: `tables_not_found` is `["VLAN"]` (CONFIG_DB), `["VLAN_TABLE"]` (APPL_DB and STATE_DB), and `["ASIC_STATE:SAI_OBJECT_TYPE_VLAN"]` (ASIC_DB). The CONFIG_DB, APPL_DB, and STATE_DB lists were run for `Vlan9999` (CONFIG_DB only, TC-2.6). The ASIC_DB list is from the source (`Vlan.init_asic_vlan_info`), not run.

#### TC-3.3 `vlan_member`

**Pre-validated on 202511.**

- **Steps:** `dump state vlan_member <vlan>\|<port> --key-map`, then `dump state vlan_member <vlan> --key-map` (no `\|`).
- **Expected:**
  - Existing member (`Vlan1000|Ethernet256`): CONFIG_DB `VLAN_MEMBER|Vlan1000|Ethernet256`, APPL_DB `VLAN_MEMBER_TABLE:Vlan1000:Ethernet256`, STATE_DB `VLAN_MEMBER_TABLE|Vlan1000|Ethernet256`, and in ASIC_DB one `SAI_OBJECT_TYPE_VLAN_MEMBER` (`oid:0x27...`) and one `SAI_OBJECT_TYPE_BRIDGE_PORT` (`oid:0x3a...`), both in `vidtorid`. The VLAN member has `SAI_VLAN_MEMBER_ATTR_VLAN_ID` equal to the OID of the VLAN, and `SAI_VLAN_MEMBER_ATTR_BRIDGE_PORT_ID` equal to the bridge port.
  - No `\|` in the identifier: all `keys` are empty, and `tables_not_found` is `["VLAN_MEMBER"]` (CONFIG_DB), `["VLAN_MEMBER_TABLE"]` (APPL_DB and STATE_DB), and `["ASIC_STATE:SAI_OBJECT_TYPE_BRIDGE_PORT", "ASIC_STATE:SAI_OBJECT_TYPE_VLAN_MEMBER"]` (ASIC_DB). Exit code 0.
  - A port that is in the VLAN of CONFIG_DB but whose VLAN member object is missing in ASIC_DB is not reproducible on a healthy DUT (not tested).

#### TC-3.4 `portchannel`

**Pre-validated on 202511.**

- **Steps:** `dump state portchannel <lag> --key-map`, then `dump state portchannel PortChannel999 --key-map`.
- **Expected:**
  - Existing LAG (`PortChannel101`): `PORTCHANNEL|PortChannel101`, `LAG_TABLE:PortChannel101`, `LAG_TABLE|PortChannel101`, and one `ASIC_STATE:SAI_OBJECT_TYPE_LAG:oid:<l>` with `vidtorid` for `<l>`. The ASIC key is found through a member port, so the LAG must have a member.
  - Absent LAG: `tables_not_found` has `PORTCHANNEL`, `LAG_TABLE`, `LAG_TABLE`, and for ASIC_DB `ASIC_STATE:SAI_OBJECT_TYPE_LAG` (from the source: `fetch_lag_oid` returns an empty string, so the match fails; not run for the absent case).

#### TC-3.5 `portchannel_member`

**Pre-validated on 202511.**

- **Steps:** `dump state portchannel_member <lag>\|<port> --key-map`, then `dump state portchannel_member <lag> --key-map`.
- **Expected:**
  - Existing member (`PortChannel101|Ethernet288`): CONFIG_DB `PORTCHANNEL_MEMBER|PortChannel101|Ethernet288`, APPL_DB `LAG_MEMBER_TABLE:PortChannel101:Ethernet288` (the separator is `:`), STATE_DB `LAG_MEMBER_TABLE|PortChannel101|Ethernet288`, and one `ASIC_STATE:SAI_OBJECT_TYPE_LAG_MEMBER:oid:<m>` with `SAI_LAG_MEMBER_ATTR_PORT_ID` equal to the port OID. `vidtorid` has `<m>`.
  - No `\|`: the result has all four sections with empty `keys` and empty `tables_not_found` (N3), and exit code 0.

#### TC-3.6 `interface`

**Pre-validated on 202511.**

- **Parametrize:** `kind` takes `portchannel`, `vlan`, `loopback`, `port` (a port with an IP address, when one exists), and `no_ip_port`.
- **Steps:** `dump state interface <name> --key-map`.
- **Expected:**
  - The `<name>` key and every address key of the interface are in CONFIG_DB, APPL_DB (`INTF_TABLE:<name>`, `INTF_TABLE:<name>:<ip>/<len>`), and STATE_DB (`INTERFACE_TABLE|<name>`, `INTERFACE_TABLE|<name>|<ip>/<len>`). On the DUT, `PortChannel101` had 3 keys in each (the name and two addresses, `10.0.0.56/31` and `FC00::71/126`), `Vlan1000` had 3 (`192.168.0.1/26`, `fc02:1000::1/64`), and `Loopback0` had 3 (`10.1.0.32/32`, `FC00:1::32/128`).
  - ASIC_DB: `portchannel` and `vlan` have one `ASIC_STATE:SAI_OBJECT_TYPE_ROUTER_INTERFACE:oid:<r>` with `vidtorid` (`oid:0x6000000000a39` and `oid:0x6000000000a84` on the DUT). The type of the RIF is `SAI_ROUTER_INTERFACE_TYPE_PORT` for the LAG and `SAI_ROUTER_INTERFACE_TYPE_VLAN` for the VLAN.
  - `loopback`: ASIC_DB has `keys: []` and `tables_not_found: []`, because a Loopback has no RIF (`plugins/interface.py` `LpbRIF`).
  - `no_ip_port` (`Ethernet256`, `Ethernet9`): `tables_not_found` is `["INTERFACE"]` (CONFIG_DB), `["INTF_TABLE"]` (APPL_DB), `["INTERFACE_TABLE"]` (STATE_DB), and `["ASIC_STATE:SAI_OBJECT_TYPE_ROUTER_INTERFACE"]` (ASIC_DB).
  - A sub-interface (`Ethernet0.10`) and an L3 port with an IP address are not on the DUT, and are not pre-validated. The expected result for a sub-interface is a `SAI_ROUTER_INTERFACE_TYPE_SUB_PORT` RIF with the outer VLAN ID of the sub-interface (`plugins/interface.py` `SubIntfRif`).

#### TC-3.7 `route`

**Pre-validated on 202511** (without a static route).

- **Steps:** `dump state route 0.0.0.0/0 --key-map`, `dump state route <connected prefix> --key-map`, and `dump state route 99.99.99.0/24 --key-map`.
- **Expected:**
  - `0.0.0.0/0` (BGP default, 4 ECMP next hops on the DUT): APPL_DB `ROUTE_TABLE:0.0.0.0/0`. No `CONFIG_DB` section (N9). ASIC_DB: one `SAI_OBJECT_TYPE_ROUTE_ENTRY:{"dest":"0.0.0.0/0","switch_id":"oid:0x21000000000000","vr":"oid:<vr>"}`, one `SAI_OBJECT_TYPE_VIRTUAL_ROUTER:oid:<vr>`, one `SAI_OBJECT_TYPE_NEXT_HOP_GROUP`, one `SAI_OBJECT_TYPE_NEXT_HOP_GROUP_MEMBER` per next hop (4), one `SAI_OBJECT_TYPE_NEXT_HOP` per next hop (4), and one `SAI_OBJECT_TYPE_ROUTER_INTERFACE` per next-hop interface (4 on the DUT). `tables_not_found` is empty. `vidtorid` has the VR, the group, the members, the next hops, and the RIFs (14 on the DUT), and no entry for the route entry.
  - Connected prefix (`10.0.0.56/31`): APPL_DB `ROUTE_TABLE:10.0.0.56/31`, ASIC_DB the route entry, the VR, and one `ROUTER_INTERFACE` (`oid:0x6000000000a39`, the RIF of `PortChannel101`). `vidtorid` has 2 entries.
  - Absent prefix: no `CONFIG_DB` section, `APPL_DB` `tables_not_found` `["ROUTE_TABLE"]`, `ASIC_DB` `["ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY", "ASIC_STATE:SAI_OBJECT_TYPE_VIRTUAL_ROUTER"]`.
  - A prefix with `CLASS_BASED_NEXT_HOP_GROUP_TABLE` and a single next hop (`SAI_OBJECT_TYPE_NEXT_HOP`) are not on the DUT. The next-hop case has the keys `NEXT_HOP` and `ROUTER_INTERFACE` (`plugins/route.py` `SingleNextHop`). TC-4.3 adds a static route with one next hop.

#### TC-3.8 `acl_table`

**Pre-validated on 202511** (a table without rules).

- **Steps:** `dump state acl_table <table> --key-map`, then `dump state acl_table NOSUCH --key-map`.
- **Expected:**
  - Table without rules (`DATAACL` on the DUT): CONFIG_DB `["ACL_TABLE|DATAACL"]`, and `APPL_DB` and `ASIC_DB` have empty `keys` and empty `tables_not_found`. The ASIC objects are found only through a rule (`init_acl_table_asic_info` returns when there is no rule). If the table type (`type` field) is a custom type, `ACL_TABLE_TYPE|<type>` is added to CONFIG_DB (not on the DUT).
  - Table with a rule: ASIC_DB has `SAI_OBJECT_TYPE_ACL_TABLE`, the `ACL_TABLE_GROUP_MEMBER` entries, and the `ACL_TABLE_GROUP` keys (TC-4.4).
  - Absent table (`NOSUCH`): all sections have empty `keys` and empty `tables_not_found` (N3).

#### TC-3.9 `acl_rule`

**Partially pre-validated on 202511** (absent and invalid names only: the DUT has no ACL rule).

- **Steps:**
  1. `dump state acl_rule <table>\|<rule> --key-map` for a rule that exists (TC-4.4).
  2. `dump state acl_rule DATAACL\|RULE_1 --key-map` (absent).
  3. `dump state acl_rule BADRULE --key-map`.
- **Expected:**
  - After step 1: CONFIG_DB `ACL_RULE|<table>|<rule>`, and ASIC_DB `SAI_OBJECT_TYPE_ACL_COUNTER`, and `SAI_OBJECT_TYPE_ACL_ENTRY` of the table (the entry has `SAI_ACL_ENTRY_ATTR_TABLE_ID` equal to the table OID).
  - After step 2, on the DUT: all three sections have empty `keys` and empty `tables_not_found`, exit code 0.
  - After step 3, the intended result is the message `Failed to execute plugin: Invalid rule name passed BADRULE` and a non-zero exit code. The current result on the DUT is a Python traceback (`AttributeError: module 'click' has no attribute 'fail'`, N4). The test is `xfail(strict=False)` with the reason, and it asserts only that the output does not contain a result object.

#### TC-3.10 `copp`

**Pre-validated on 202511.**

- **Steps:** `dump state copp bgp --key-map`, then `dump state copp nosuchtrap --key-map`, then `dump state copp bgp --key-map -d CONFIG_FILE -d APPL_DB`.
- **Expected:**
  - Default trap `bgp`: `CONFIG_FILE` has `COPP_TRAP|bgp` and `COPP_GROUP|queue4_group1` (read from `/etc/sonic/copp_cfg.json`). `CONFIG_DB` has `keys: []` (no user override, N10). `APPL_DB` has `COPP_TABLE:queue4_group1`. `STATE_DB` has `COPP_TRAP_TABLE|bgp` and `COPP_GROUP_TABLE|queue4_group1`. `ASIC_DB` has `SAI_OBJECT_TYPE_HOSTIF_TRAP:oid:<t>` (with `SAI_HOSTIF_TRAP_ATTR_TRAP_TYPE` `SAI_HOSTIF_TRAP_TYPE_BGP`), `SAI_OBJECT_TYPE_HOSTIF_TRAP_GROUP:oid:<g>`, `SAI_OBJECT_TYPE_POLICER:oid:<p>`, and the `SAI_OBJECT_TYPE_QUEUE` keys whose `SAI_QUEUE_ATTR_INDEX` is the queue of the group (`4`; 64 keys on the DUT, one per port). The group name in APPL_DB and STATE_DB is the trap group of the trap in `copp_cfg.json`.
  - `nosuchtrap`: all sections have empty `keys`. `tables_not_found` is `["COPP_TRAP", "COPP_GROUP"]` in CONFIG_DB and `CONFIG_FILE`, `["COPP_TABLE"]` in APPL_DB, `["ASIC_STATE:SAI_OBJECT_TYPE_HOSTIF_TRAP", "ASIC_STATE:SAI_OBJECT_TYPE_HOSTIF_TRAP_GROUP"]` in ASIC_DB, and `["COPP_TRAP_TABLE", "COPP_GROUP_TABLE"]` in STATE_DB. The module prints an error to stderr for the unknown trap (source: `handle_error`, not read on the DUT).
  - With `-d CONFIG_FILE -d APPL_DB`, only these two sections are returned. The `CONFIG_FILE` content is the same with and without `--key-map` filtering (FV check against `/etc/sonic/copp_cfg.json`).

#### TC-3.11 `fdb`

**Pre-validated on 202511.**

- **Steps:** `dump state fdb <Vlan:mac> --key-map` with the MAC in lower case (`Vlan1000:58:a2:e1:a5:50:20`), then with an absent MAC (`Vlan1000:00:11:22:33:44:55`), then with `badkey`.
- **Expected:**
  - Learned MAC: STATE_DB `FDB_TABLE|Vlan1000:58:a2:e1:a5:50:20`. ASIC_DB has one `SAI_OBJECT_TYPE_FDB_ENTRY:{"bvid":"oid:<v>","mac":"58:A2:E1:A5:50:20","switch_id":"oid:0x21000000000000"}` (the MAC is upper case, `<v>` is the VLAN OID) and one `SAI_OBJECT_TYPE_BRIDGE_PORT:oid:<b>` (the bridge port of the entry, `oid:0x3a000000000a31` on the DUT). `vidtorid` has only the bridge port. APPL_DB has empty `keys` and empty `tables_not_found` for a dynamic MAC (N8).
  - Absent MAC: ASIC_DB `tables_not_found` `["ASIC_STATE:SAI_OBJECT_TYPE_FDB_ENTRY"]`, STATE_DB `["FDB_TABLE"]`.
  - `badkey` (not 6 colons): ASIC_DB `["ASIC_STATE:SAI_OBJECT_TYPE_FDB_ENTRY", "ASIC_STATE:SAI_OBJECT_TYPE_BRIDGE_PORT"]`, STATE_DB `["FDB_TABLE"]`.
  - A static MAC in APPL_DB (`FDB_TABLE:<key>`), `VXLAN_FDB_TABLE`, and `MCLAG_FDB_TABLE` keys are not on the DUT, and are not pre-validated.

#### TC-3.12 `evpn`, `vxlan_tunnel`, `vxlan_tunnel_map` (negative)

**Pre-validated on 202511** (negative cases, the DUT has no VXLAN).

- **Steps:** `dump state evpn Vlan100:1.1.1.1 --key-map`, `dump state vxlan_tunnel vtep1 --key-map`, `dump state vxlan_tunnel_map vtep1\|map_1000_Vlan1000 --key-map`.
- **Expected:** Exit code 0, all `keys` empty, and these `tables_not_found`:
  - `evpn`: APPL_DB `["VXLAN_REMOTE_VNI_TABLE"]`, ASIC_DB `["ASIC_STATE:SAI_OBJECT_TYPE_TUNNEL", "ASIC_STATE:SAI_OBJECT_TYPE_TUNNEL_MAP", "ASIC_STATE:SAI_OBJECT_TYPE_TUNNEL_TERM_TABLE_ENTRY"]`, STATE_DB `["VXLAN_TUNNEL_TABLE"]`.
  - `vxlan_tunnel`: CONFIG_DB `["VXLAN_TUNNEL"]`, APPL_DB `["VXLAN_TUNNEL_TABLE"]`, ASIC_DB the same three tables as `evpn`, STATE_DB `["VXLAN_TUNNEL_TABLE"]`.
  - `vxlan_tunnel_map`: CONFIG_DB `["VXLAN_TUNNEL_MAP"]`, APPL_DB `["VXLAN_TUNNEL_MAP_TABLE"]`, ASIC_DB `["ASIC_STATE:SAI_OBJECT_TYPE_TUNNEL_MAP_ENTRY", "ASIC_STATE:SAI_OBJECT_TYPE_TUNNEL_MAP"]`. There is no STATE_DB section.

#### TC-3.13 `vxlan_tunnel` and `vxlan_tunnel_map` (positive)

Not validated: no VXLAN configuration on the DUT. Runs on a VXLAN topology only.

- **Steps:** With a configured tunnel `<t>` and a map `<t>|<map>` (`VXLAN_TUNNEL`, `VXLAN_TUNNEL_MAP`), run `dump state vxlan_tunnel <t> --key-map` and `dump state vxlan_tunnel_map <t>\|<map> --key-map`.
- **Expected (from the source, `plugins/vxlan_tunnel.py` and `plugins/vxlan_tunnel_map.py`):**
  - `vxlan_tunnel`: CONFIG_DB `VXLAN_TUNNEL|<t>`, APPL_DB `VXLAN_TUNNEL_TABLE:<t>`, STATE_DB `VXLAN_TUNNEL_TABLE|<t>`, ASIC_DB one `SAI_OBJECT_TYPE_TUNNEL` whose `SAI_TUNNEL_ATTR_TYPE` is `SAI_TUNNEL_TYPE_VXLAN` and `SAI_TUNNEL_ATTR_ENCAP_SRC_IP` is the `src_ip` of APPL_DB, the `SAI_OBJECT_TYPE_TUNNEL_MAP` keys listed in `SAI_TUNNEL_ATTR_ENCAP_MAPPERS` and `SAI_TUNNEL_ATTR_DECAP_MAPPERS`, and the `SAI_OBJECT_TYPE_TUNNEL_TERM_TABLE_ENTRY` of the tunnel.
  - `vxlan_tunnel_map`: CONFIG_DB `VXLAN_TUNNEL_MAP|<t>|<map>`, APPL_DB `VXLAN_TUNNEL_MAP_TABLE:<t>:<map>` (the `\|` becomes `:`), ASIC_DB one `SAI_OBJECT_TYPE_TUNNEL_MAP_ENTRY` with `SAI_TUNNEL_MAP_ENTRY_ATTR_TUNNEL_MAP_TYPE` `SAI_TUNNEL_MAP_TYPE_VNI_TO_VLAN_ID`, the VNI of the CONFIG_DB entry as `SAI_TUNNEL_MAP_ENTRY_ATTR_VNI_ID_KEY`, and the VLAN ID of `vlan` as `SAI_TUNNEL_MAP_ENTRY_ATTR_VLAN_ID_VALUE`, and the `SAI_OBJECT_TYPE_TUNNEL_MAP` that it belongs to.

#### TC-3.14 `evpn` (positive)

Not validated: no EVPN on the DUT. Runs on an EVPN topology only.

- **Steps:** With a remote VNI `<vlan>:<ip>` in `VXLAN_REMOTE_VNI_TABLE`, run `dump state evpn <vlan>:<ip> --key-map`.
- **Expected (from the source, `plugins/evpn.py`):** APPL_DB `VXLAN_REMOTE_VNI_TABLE:<vlan>:<ip>`, STATE_DB `VXLAN_TUNNEL_TABLE|EVPN_<ip>`, and ASIC_DB the `SAI_OBJECT_TYPE_TUNNEL` with `SAI_TUNNEL_ATTR_ENCAP_DST_IP` equal to `<ip>` and type VXLAN, its tunnel maps, and its `TUNNEL_TERM_TABLE_ENTRY`.

### 4. Configuration Changes

These test cases change the configuration of the DUT, and restore it. They are not pre-validated (the DUT is shared, and the pre-validation was read-only). The expected keys come from the plugin source. The test polls `dump state` every 2 seconds for up to 60 seconds for each "appears" check, and for up to 60 seconds for each "disappears" check, because APPL_DB and ASIC_DB are updated asynchronously (Q12).

#### TC-4.1 Create and remove a VLAN

Not pre-validated.

- **Steps:**
  1. Check that `dump state vlan Vlan3999 --key-map` has `tables_not_found` in all four sections (absent first).
  2. `config vlan add 3999`.
  3. Poll `dump state vlan Vlan3999 --key-map` until the `ASIC_DB` section has a key.
  4. `config vlan del 3999`.
  5. Poll until all sections are empty again.
- **Expected:**
  - After step 3: CONFIG_DB `VLAN|Vlan3999`, APPL_DB `VLAN_TABLE:Vlan3999`, STATE_DB `VLAN_TABLE|Vlan3999`, ASIC_DB one `SAI_OBJECT_TYPE_VLAN:oid:<v>` with `SAI_VLAN_ATTR_VLAN_ID` `3999`, and `vidtorid` for `<v>`. `tables_not_found` is empty in each section.
  - After step 5: the result is the same as in step 1.
  - The result for `Vlan1000` (or the first existing VLAN) is the same before and after.

#### TC-4.2 Add and remove a tagged VLAN member

Not pre-validated.

- **Steps:**
  1. With `Vlan3999` from TC-4.1, take a port `<p>` that is a member of the first existing VLAN `<v0>`.
  2. Record `dump state vlan_member <v0>\|<p> --key-map`.
  3. `config vlan member add 3999 <p>` (tagged).
  4. Poll `dump state vlan_member Vlan3999\|<p> --key-map` until the `ASIC_DB` section has keys.
  5. Run `dump state vlan_member <v0>\|<p> --key-map` again.
  6. `config vlan member del 3999 <p>`, and poll until the member is gone.
- **Expected:**
  - After step 4: CONFIG_DB `VLAN_MEMBER|Vlan3999|<p>`, APPL_DB `VLAN_MEMBER_TABLE:Vlan3999:<p>`, STATE_DB `VLAN_MEMBER_TABLE|Vlan3999|<p>`, and in ASIC_DB one `SAI_OBJECT_TYPE_VLAN_MEMBER` whose `SAI_VLAN_MEMBER_ATTR_VLAN_ID` is the OID of `Vlan3999`, and the `SAI_OBJECT_TYPE_BRIDGE_PORT` of the port.
  - After step 5: the result is the same as in step 2. The `ASIC_DB` `SAI_OBJECT_TYPE_VLAN_MEMBER` key is the one of `<v0>`, and is not the key of `Vlan3999`. The bridge port key is the same as in step 4 (a port has one bridge port for all its VLANs).
  - After step 6: the result for `Vlan3999|<p>` has empty `keys`, and `tables_not_found` as in TC-3.3 for an absent member.

#### TC-4.3 Static route

Not pre-validated.

- **Steps:**
  1. Check that `dump state route 203.0.113.0/24 --key-map` shows no keys (absent first).
  2. `config route add prefix 203.0.113.0/24 nexthop <ip>`, with `<ip>` the address of a BGP neighbor (a connected next hop).
  3. Poll `dump state route 203.0.113.0/24 --key-map` until the `ASIC_DB` section has a route entry.
  4. `config route del prefix 203.0.113.0/24 nexthop <ip>`, and poll until the route is gone.
- **Expected:**
  - After step 3: a `CONFIG_DB` section with `STATIC_ROUTE|203.0.113.0/24` (the section appears now, N9; the key form is the one that `config route add` writes for the default VRF, to be confirmed on the first run), APPL_DB `ROUTE_TABLE:203.0.113.0/24`, and ASIC_DB one `SAI_OBJECT_TYPE_ROUTE_ENTRY` with `dest` `203.0.113.0/24`, one `SAI_OBJECT_TYPE_VIRTUAL_ROUTER`, one `SAI_OBJECT_TYPE_NEXT_HOP`, and one `SAI_OBJECT_TYPE_ROUTER_INTERFACE`. There is no `NEXT_HOP_GROUP` (single next hop). `vidtorid` has the VR, the next hop, and the RIF.
  - The next hop of the ASIC key has `SAI_NEXT_HOP_ATTR_ROUTER_INTERFACE_ID` equal to the RIF key.
  - After step 4: the result is the same as in step 1.

#### TC-4.4 ACL rule

Not pre-validated.

- **Steps:**
  1. Take an ACL table `<t>` of type `L3` (or the first table). Check that `dump state acl_rule <t>\|DUMP_STATE_RULE --key-map` has no keys.
  2. Write the rule: `sonic-db-cli CONFIG_DB HSET 'ACL_RULE|<t>|DUMP_STATE_RULE' PRIORITY 9990 PACKET_ACTION DROP SRC_IP 203.0.113.1/32`.
  3. Poll `dump state acl_rule <t>\|DUMP_STATE_RULE --key-map` until the `ASIC_DB` section has keys.
  4. Run `dump state acl_table <t> --key-map`, and `dump state acl_rule <t>:DUMP_STATE_RULE --key-map` (the `:` form).
  5. `sonic-db-cli CONFIG_DB DEL 'ACL_RULE|<t>|DUMP_STATE_RULE'`, and poll until the keys are gone.
- **Expected:**
  - After step 3: CONFIG_DB `ACL_RULE|<t>|DUMP_STATE_RULE`, and ASIC_DB one `SAI_OBJECT_TYPE_ACL_COUNTER:oid:<c>` (the counter of `COUNTERS_DB` `ACL_COUNTER_RULE_MAP` field `<t>|DUMP_STATE_RULE`) and one `SAI_OBJECT_TYPE_ACL_ENTRY` whose `SAI_ACL_ENTRY_ATTR_TABLE_ID` is the table OID. APPL_DB has empty `keys` (the CONFIG_DB rule is read by `orchagent` directly).
  - After step 4: the `acl_table` result now has CONFIG_DB `ACL_TABLE|<t>`, and in ASIC_DB `SAI_OBJECT_TYPE_ACL_TABLE:oid:<tbl>`, one `SAI_OBJECT_TYPE_ACL_TABLE_GROUP_MEMBER` per group of the table, and the `SAI_OBJECT_TYPE_ACL_TABLE_GROUP` keys. The `:` form gives the same keys as the `\|` form.
  - After step 5: the rule result is empty again, and the `acl_table` result is the same as in TC-3.8 (no rule, no ASIC keys).

### 5. Multi-ASIC

Not pre-validated: the DUT is single-ASIC. These test cases run on multi-ASIC DUTs only.

#### TC-5.1 `--namespace` selects the ASIC databases

- **Steps:** For each ASIC namespace `asic<N>`, with a port `<p>` of that ASIC:
  1. `dump state port <p> --key-map --namespace asic<N>`.
  2. `dump state port <p> --key-map` (no namespace).
  3. `dump state vlan <vlan> --key-map -n asic<N>` for a VLAN that is configured in that namespace.
  4. `dump state route all --key-map -d APPL_DB -n asic<N>`, and compare the number of identifiers with `sonic-db-cli -n asic<N> APPL_DB KEYS 'ROUTE_TABLE:*'`.
- **Expected:**
  - After step 1: the same structure as TC-3.1, and every key passes the key check against the database of `asic<N>` (`sonic-db-cli -n asic<N> ... EXISTS`). The ASIC_DB keys are the ones of that ASIC's `syncd`.
  - After step 2: the default (host) namespace is read, and has no `PORT` key for a front-panel port. The result has `tables_not_found` in all sections (source: `main.py` passes `DEFAULT_NAMESPACE`, `SonicV2Connector(namespace="")`).
  - After step 3: the keys of the VLAN in that namespace.
  - After step 4: the number of identifiers is equal to the number of `ROUTE_TABLE` keys of `asic<N>`. The source reads the default namespace (N11), so this step is expected to fail where the default namespace has a different number of routes. It is marked `xfail` with the reason (Q8).

#### TC-5.2 Invalid namespace

- **Steps:** Run `dump state port <p> --key-map -n asic99`.
- **Expected:** The output is `Namespace option is not valid. Choose one of ['asic0', 'asic1', ...]` (the list is `multi_asic.get_namespace_list()`), the exit code is 0 (N2), and no JSON is printed.

### 6. Techsupport

#### TC-6.1 `generate_dump` collects every module

Not pre-validated (only the script lines were read on the DUT).

- **Steps:**
  1. Run `show techsupport` (or `generate_dump`) with the shortest time window, and copy the archive to the test server.
  2. Extract it, and find the files of the unified dump (the HLD calls the folder `unified_dump_folder`, Q9).
  3. On a multi-ASIC DUT, find the files with the namespace suffix (HLD section 5: `port.asic0`).
- **Expected:**
  - There is one file for each module of `dump state --show` (14 on the pinned source). The file is the output of `dump state <module> all --key-map` (`generate_dump` L2242-2254), so it is a JSON object with one key for each identifier.
  - For a module with objects, the set of top-level keys is the set of identifiers of TC-2.6 at the time of the dump (a difference is allowed for the objects that changed between the two runs, for `route` and `fdb` only).
  - On multi-ASIC, the files exist per namespace (`asic0`, `asic1`, ...), and the files of the default namespace exist.
  - The `dump state` step does not make `generate_dump` fail, and does not add more than 60 seconds to it on a DUT with a default route table (Q5).

### 7. Safety

#### TC-7.1 `dump state` does not change the databases

**Pre-validated on 202511** (CONFIG_DB and APPL_DB key sets, after `dump state vlan Vlan1000` and `dump state port all`).

- **Steps:**
  1. Take the sorted key list of CONFIG_DB and APPL_DB with `sonic-db-cli <DB> KEYS '*'`, and the content (`HGETALL`) of CONFIG_DB.
  2. Run `dump state <module> all` for each module, once with and once without `--key-map`.
  3. Take the lists again.
- **Expected:**
  - The CONFIG_DB key list and content are identical before and after (the DUT: `087056c8...` before and after).
  - The APPL_DB key list is identical, or differs only by keys that the router or neighbors change by themselves (the test retries once, and then fails on a key of a table that the tested module reads and did not change by configuration; on the DUT: `599cccab...` before and after).
  - The exit code of every command is 0 (a module with no object gives `{}`).

## Requirements Traceability

| Requirement (HLD `Dump-Utility.md` at `e7a41e2`) | Test cases |
| ------------------------------------------------ | ---------- |
| 1.1 (1) a module as the first argument; (2) a second argument per module | TC-1.1, TC-1.2, TC-1.3, TC-3.x |
| 1.1 (3) the argument is a table key or a unique field value (`copp`: a trap id) | TC-3.1 to TC-3.14 |
| 1.1 (6) a comma-separated list | TC-2.6 |
| 1.1 (7) `all` | TC-2.6 |
| 1.2 (1) per-database filter `-d` | TC-2.3 |
| 1.2 (2) JSON by default, `-t` for tables | TC-2.1, TC-2.4 |
| 1.2 (3) `-s` lists the modules | TC-1.1 |
| 1.2 (4) `-k` for keys only | TC-2.1, TC-2.2, TC-2.5 |
| 1.2 (5) `-v` for intermediate output | TC-2.7 |
| 1.2 (6) `-n` namespace, and the single-ASIC message (HLD example L502) | TC-1.4, TC-5.1, TC-5.2 |
| 2.1 modules return the keys per database; VID to RID, FV, filtering, printing are common | TC-2.1 to TC-2.5, TC-3.x |
| 3.1, 3.2 ACL Table and ACL Rule | TC-3.8, TC-3.9, TC-4.4 |
| 4 (3, 4, 5) CLI options and namespace | Group 1, Group 2, TC-5.x (unit tests exist; these are the DUT tests) |
| 5 techsupport: `dump state <feature> all -k` for every module, suffix per namespace | TC-6.1 |
| Not in the HLD: modules other than ACL, change tracking, glob identifier, error paths | TC-3.x, Group 4, TC-2.9, TC-3.9 |

## Topology Applicability Matrix

| Test cases | t0 | t1 | t2 | Multi-ASIC | KVM |
| ---------- | -- | -- | -- | ---------- | --- |
| TC-1.1, TC-1.2, TC-1.3, TC-1.5 | Y | Y | Y | Y | Y |
| TC-1.4 | Y | Y | Y | N | Y |
| TC-2.x | Y | Y | Y | Y (default namespace) | Y |
| TC-3.1, TC-3.4, TC-3.5, TC-3.6 (each kind only when its object exists), TC-3.7, TC-3.8, TC-3.10, TC-3.12 | Y | Y | Y | Y (each namespace) | Y (Q10) |
| TC-3.2, TC-3.3, TC-3.11 | Y | N (no VLAN) | N | N | Y |
| TC-3.13, TC-3.14 | VXLAN topology | VXLAN topology | N | N | N |
| TC-4.1, TC-4.2 | Y | N | N | N | Y |
| TC-4.3, TC-4.4 | Y | Y | N (Q13) | N | Y |
| TC-5.x | N | N | N | Y | N |
| TC-6.1 | Y | Y | Y | Y | N |
| TC-7.1 | Y | Y | Y | Y | Y |

The test cases do not use a peer or traffic, except that TC-3.11 and TC-4.3 need a learned MAC and a BGP neighbor that the topology provides.

## Automation Notes

- **Location:** A new directory `tests/dump/` (Q12), with `test_dump_state_cli.py` (Groups 1 and 2), `test_dump_state_modules.py` (Group 3), `test_dump_state_config_change.py` (Group 4), `test_dump_state_multi_asic.py` (Group 5), `test_dump_state_techsupport.py` (TC-6.1), and a `conftest.py` with the helpers. Mark all with `pytest.mark.topology("any")`, and the group-specific skips in the matrix above.
- **Helper `dump_state(duthost, module, identifier, *opts, namespace=None, check_json=True)`:** runs `dump state` with `module_ignore_errors=True`, and returns `stdout`, `stderr`, `rc`, and the parsed JSON. It parses stdout only (N1) and does not parse when `-v` is in the options (N5).
- **Helper `assert_unified_view(result, module, id)`:** implements the structure, key, and FV checks of [Standard checks](#standard-checks).
- **Object discovery:** `sonic-db-cli [-n asic<N>] CONFIG_DB KEYS '<table>|*'` for each object type, and `skip` with a reason when one is absent. A test does not hard-code `Vlan1000` or `Ethernet256`.
- **Polling:** The Group 4 helper polls with `wait_until(60, 2, 0, ...)` (from `tests/common/utilities.py`, to be confirmed) and fails with the last result in the message.
- **Cleanup:** Group 4 uses a function-scoped fixture that removes `Vlan3999`, its members, `203.0.113.0/24`, and `DUMP_STATE_RULE` before and after each test case. A failed assertion does not leave an object.
- **Shared DUT:** Group 1 to 3, 7 are read-only and can run in parallel with other tests. Group 4 changes the configuration and runs alone. Use `config_reload` or a checkpoint (`tests/common/gu_utils.py`: `create_checkpoint`, `rollback`) to recover from a failed Group 4 teardown.
- **Slow cases:** `route all` and `generate_dump` are marked `slow` (N13, Q5).
- **Loganalyzer:** The read-only groups do not write to syslog. No ignore list is assumed.
- **Pre-validation:** See [Pre-validation Status](#pre-validation-status). The plan was run on one DUT with read-only commands.

## Pre-validation Status

DUT: Juniper QFX5241-64-OD (`x86_64-juniper_qfx5241-r0`), Broadcom, single ASIC, image `SONiC.202511I20261217004920` (build commit `41e1183c7`), Python 3.13. The commands were read-only: `dump state`, `show`, and `sonic-db-cli` reads. No configuration was changed. The DUT has a VLAN (`Vlan1000`), four PortChannels, a BGP default route, six ACL tables without rules, three learned MACs, and COPP defaults. It has no VXLAN, no EVPN, no static route, no sub-interface, and no ACL rule.

| Test case | Status | What was run or missing |
| --------- | ------ | ----------------------- |
| TC-1.1 | Pre-validated | `dump state --show`: 14 modules and identifiers. `-s` not run separately. A form without arguments worked |
| TC-1.2 | Pre-validated | `dump state foo bar`: message, exit code 0. Upper-case module name not run |
| TC-1.3 | Partly | Message `Missing argument 'IDENTIFIER'` seen. The exit code was not read |
| TC-1.4 | Pre-validated | `-n asic0`: message, exit code 0. Long option `--namespace` not run |
| TC-1.5 | Not validated | `--help` not run |
| TC-2.1 | Pre-validated | `port`, `vlan`, `portchannel`, `interface`, `route` with `-k` |
| TC-2.2 | Partly | `port -d CONFIG_DB -d APPL_DB` printed FV. CONFIG_DB FV equal to `HGETALL` for `PORT\|Ethernet256`. STATE_DB and ASIC_DB FV not compared (ASIC_DB FV printed) |
| TC-2.3 | Partly | Steps 1 to 3 run. Step 4 (lower-case DB name) not run |
| TC-2.4 | Pre-validated | `-k -t`, `-t -d CONFIG_DB` (VLAN), and the absent port with `-t` |
| TC-2.5 | Not validated | The combination `-k -d ASIC_DB -t` was not run. `-k -t` and `-d` were run |
| TC-2.6 | Partly | `all` identifier counts for `port` (66), `vlan` (1), `portchannel` (4), `interface` (6), `acl_table` (6), `route` (12819). The list `Vlan1000,Vlan9999` run. The two-port list and the empty-module `{}` not run. The times were not measured |
| TC-2.7 | Pre-validated | `-v` run. `--verbose` long form not run |
| TC-2.8 | Pre-validated | The `SyntaxWarning` on stderr and the `acl_rule BADRULE` traceback were seen |
| TC-2.9 | Pre-validated | The three globs run |
| TC-3.1 | Pre-validated | Existing and absent port |
| TC-3.2 | Partly | Existing VLAN. Absent VLAN only for CONFIG_DB (inside the list of TC-2.6) |
| TC-3.3 | Pre-validated | Existing member and no `\|` |
| TC-3.4 | Partly | Existing LAG. Absent LAG not run |
| TC-3.5 | Pre-validated | Existing member and no `\|` |
| TC-3.6 | Partly | `PortChannel101`, `Vlan1000`, `Loopback0`, `Ethernet256`, `Ethernet9`. No L3 port and no sub-interface. The RIF type was not read |
| TC-3.7 | Partly | `0.0.0.0/0`, `10.0.0.56/31`, `99.99.99.0/24`. No static route, no single next hop, no CBF group |
| TC-3.8 | Partly | `DATAACL` (no rule) and `NOSUCH`. No table with a rule, no custom type |
| TC-3.9 | Partly | `DATAACL\|RULE_1` (absent) and `BADRULE`. The DUT has no rule |
| TC-3.10 | Pre-validated | `bgp` and `nosuchtrap`. `-d CONFIG_FILE -d APPL_DB` not run. The stderr text for an unknown trap was not read |
| TC-3.11 | Pre-validated | Learned MAC (lower case), absent MAC, `badkey`. No static or VXLAN MAC |
| TC-3.12 | Pre-validated | Negative cases of the three modules |
| TC-3.13, TC-3.14 | Not validated | No VXLAN or EVPN on the DUT |
| TC-4.1 to TC-4.4 | Not validated | Need configuration changes. The expected keys are from the source |
| TC-5.1, TC-5.2 | Not validated | The DUT is single-ASIC |
| TC-6.1 | Not validated | Only `generate_dump` lines 2242 to 2254 were read. No archive was made |
| TC-7.1 | Partly | CONFIG_DB and APPL_DB key-set hashes equal before and after `dump state vlan Vlan1000` and `dump state port all`. Content and the full module loop not run |

## Open Questions for Reviewers

1. **Q1 Target version:** The DUT image (202511) has an older `dump/main.py` than master (`\w` warning at L121, not L124). The plan follows master (`b284645`). Are the 202511 and 202605 branches expected to behave the same? The pre-validation shows the same modules and output structure.
2. **Q2 Exit codes and `click.fail`:** The message paths exit with code 0 (N2). `acl_rule` with an invalid name ends with a traceback because `click.fail` does not exist (N4). Is the intended behavior a message and a non-zero exit code? If it is fixed, TC-3.9 step 3 changes from `xfail` to a normal test, and TC-1.2 and TC-1.4 get a non-zero exit code.
3. **Q3 Empty `tables_not_found`:** `acl_table`, `acl_rule`, and `portchannel_member` (no `\|`) return empty lists for an absent object, and the other modules list the tables (N3). Is this intended? The plan records the current behavior.
4. **Q4 `CONFIG_FILE`:** Only `copp` has a `CONFIG_FILE`. Should `-d CONFIG_FILE` for another module be an error and not an empty result (N6)? The plan does not test it.
5. **Q5 Cost of `all`:** The DUT has 12819 routes, and `dump state route all` is a large operation. `generate_dump` calls it for every module. Is there an accepted time limit? TC-6.1 uses 60 seconds as a proposal.
6. **Q6 Unknown `--db`:** `-d FOO` gives `{"<id>": {}}` with no message (N6). Is an error message wanted?
7. **Q7 Glob identifiers:** The identifier is a Redis glob for CONFIG_DB, APPL_DB, and STATE_DB, and `vlan_member` adds `*` (N7). Is this intended, or should the plugins match the exact name (a prefix such as `Vlan1000|Ethernet2` gives four members now)? TC-2.9 records the current behavior.
8. **Q8 Namespace in `route all` and `copp`:** `route.get_all_args` uses `self.ns` instead of `ns`, and `copp` does not pass the namespace to STATE_DB (N11). Both are bugs on a multi-ASIC DUT, if the source is right. TC-5.1 step 4 is `xfail` until they are fixed. Not run on a multi-ASIC DUT.
9. **Q9 Techsupport layout:** What is the path and the file name of the unified dump in the `show techsupport` archive on master and on 202511? The HLD says `unified_dump_folder`, and `generate_dump` L2250 uses `$UVDUMP/$addr`. Does a techsupport test in sonic-mgmt already look at it? It was not searched in detail.
10. **Q10 KVM:** Does the `vs` `syncd` create the ASIC_DB objects that the modules look up (hostif with `SAI_HOSTIF_ATTR_NAME`, FDB entry, route entry)? If not, the ASIC_DB expectations are skipped on KVM.
11. **Q11 Strict module list:** TC-1.1 fails when a module is added or removed. Is a strict list acceptable, or should the test check that the 14 known modules are present and only warn on others?
12. **Q12 Location and timing:** Is `tests/dump/` the right place? What polling time is accepted for the "appears" and "disappears" checks in Group 4 (60 seconds in the plan)?
13. **Q13 `t2` and Group 4:** Should the configuration-change test cases run on a `t2` chassis linecard (static route and ACL rule are per card)?

## References

- sonic-utilities `dump/` at commit `b284645fbe5db5e2963fe546437d6085386393a5` (master). The line numbers in this plan refer to this commit:
  - [`dump/main.py`](https://github.com/sonic-net/sonic-utilities/blob/b284645fbe5db5e2963fe546437d6085386393a5/dump/main.py): `--show` L20-28, options L38-52, `state` L53-108, `extract_rid` and `get_v_r_map` L110-139, `filter_out_dbs` L142-149, `populate_fv` L152-190, `print_dump` L205-247, `click.fail` L89-92
  - [`dump/match_infra.py`](https://github.com/sonic-net/sonic-utilities/blob/b284645fbe5db5e2963fe546437d6085386393a5/dump/match_infra.py): `MatchRequest` L35-136, `RedisSource` L170-199, `MatchEngine.fetch` L428-451
  - [`dump/match_helper.py`](https://github.com/sonic-net/sonic-utilities/blob/b284645fbe5db5e2963fe546437d6085386393a5/dump/match_helper.py), [`dump/helper.py`](https://github.com/sonic-net/sonic-utilities/blob/b284645fbe5db5e2963fe546437d6085386393a5/dump/helper.py)
  - [`dump/plugins/executor.py`](https://github.com/sonic-net/sonic-utilities/blob/b284645fbe5db5e2963fe546437d6085386393a5/dump/plugins/executor.py), [`port.py`](https://github.com/sonic-net/sonic-utilities/blob/b284645fbe5db5e2963fe546437d6085386393a5/dump/plugins/port.py), [`vlan.py`](https://github.com/sonic-net/sonic-utilities/blob/b284645fbe5db5e2963fe546437d6085386393a5/dump/plugins/vlan.py), [`vlan_member.py`](https://github.com/sonic-net/sonic-utilities/blob/b284645fbe5db5e2963fe546437d6085386393a5/dump/plugins/vlan_member.py), [`portchannel.py`](https://github.com/sonic-net/sonic-utilities/blob/b284645fbe5db5e2963fe546437d6085386393a5/dump/plugins/portchannel.py), [`portchannel_member.py`](https://github.com/sonic-net/sonic-utilities/blob/b284645fbe5db5e2963fe546437d6085386393a5/dump/plugins/portchannel_member.py), [`interface.py`](https://github.com/sonic-net/sonic-utilities/blob/b284645fbe5db5e2963fe546437d6085386393a5/dump/plugins/interface.py), [`route.py`](https://github.com/sonic-net/sonic-utilities/blob/b284645fbe5db5e2963fe546437d6085386393a5/dump/plugins/route.py), [`acl_table.py`](https://github.com/sonic-net/sonic-utilities/blob/b284645fbe5db5e2963fe546437d6085386393a5/dump/plugins/acl_table.py), [`acl_rule.py`](https://github.com/sonic-net/sonic-utilities/blob/b284645fbe5db5e2963fe546437d6085386393a5/dump/plugins/acl_rule.py), [`copp.py`](https://github.com/sonic-net/sonic-utilities/blob/b284645fbe5db5e2963fe546437d6085386393a5/dump/plugins/copp.py), [`fdb.py`](https://github.com/sonic-net/sonic-utilities/blob/b284645fbe5db5e2963fe546437d6085386393a5/dump/plugins/fdb.py), [`evpn.py`](https://github.com/sonic-net/sonic-utilities/blob/b284645fbe5db5e2963fe546437d6085386393a5/dump/plugins/evpn.py), [`vxlan_tunnel.py`](https://github.com/sonic-net/sonic-utilities/blob/b284645fbe5db5e2963fe546437d6085386393a5/dump/plugins/vxlan_tunnel.py), [`vxlan_tunnel_map.py`](https://github.com/sonic-net/sonic-utilities/blob/b284645fbe5db5e2963fe546437d6085386393a5/dump/plugins/vxlan_tunnel_map.py)
  - [`setup.py` L226](https://github.com/sonic-net/sonic-utilities/blob/b284645fbe5db5e2963fe546437d6085386393a5/setup.py#L226): `dump = dump.main:dump`
  - [`tests/dump_tests/`](https://github.com/sonic-net/sonic-utilities/tree/b284645fbe5db5e2963fe546437d6085386393a5/tests/dump_tests): the existing unit tests
- [Dump Utility HLD](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/dump-utility/Dump-Utility.md) (sonic-net/SONiC, commit `e7a41e216d32faf2cfaf437af3795c39e0a8b826`)
- sonic-mgmt search for `dump state` on master (indexed commit `0d463e2`): no test case. The only hits are the unrelated `mclagdctl dump state` and a PMON document.
- DUT evidence: `crdc-garnet-sonic-uk` (Juniper QFX5241-64-OD, `SONiC.202511I20261217004920`, build commit `41e1183c7`), `/usr/local/bin/generate_dump` L2242-2254, read-only commands only.
