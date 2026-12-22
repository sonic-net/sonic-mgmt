# Static Anycast Gateway (SAG) Control Plane and Lifecycle Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/22/2026 | Khozema Miyaji | Initial version of test plan |
| 0.2 | 12/22/2026 | Khozema Miyaji | Address review: preflight of names, addresses and MACs with an owned-object teardown; running CONFIG_DB snapshot restored independently of the saved file, also on a failed GCU rollback; restore of `WARM_RESTART_ENABLE_TABLE\|system` and of the file saved by the warm reboot finalizer; `VID_D` 3094 so that routed data plane cases use two VLANs of one VRF (TC-4.3, TC-9.1, TC-9.3); kernel repair with enable/disable before the MAC delete (TC-2.7, Restore); TC-4.4 uses a direct CONFIG_DB write instead of `config vlan proxy_arp`; TC-6.2 waits for the no-MAC state; fourth correction to the 2023 plan (save before reload) |

## Table of Contents

- [Definition/Abbreviation](#definitionabbreviation)
- [Introduction](#introduction)
- [Feature Overview](#feature-overview)
- [Scope](#scope)
- [Current Implementation Notes](#current-implementation-notes)
- [Bugs and Gaps Found](#bugs-and-gaps-found)
- [Testbed and Applicability](#testbed-and-applicability)
- [Setup and Restore](#setup-and-restore)
- [Related DUT CLI Commands](#related-dut-cli-commands)
- [Test Cases](#test-cases)
- [Requirements Traceability](#requirements-traceability)
- [Automation Notes](#automation-notes)
- [Open Questions for Reviewers](#open-questions-for-reviewers)
- [References](#references)

## Definition/Abbreviation

| **Term** | **Meaning** |
| -------- | ----------- |
| SAG | Static Anycast Gateway. One global gateway MAC that VLAN interfaces can use instead of the system MAC |
| Gateway MAC | CONFIG_DB `SAG\|GLOBAL` field `gateway_mac` |
| System MAC | CONFIG_DB `DEVICE_METADATA\|localhost` field `mac`. intfmgrd, vlanmgrd and orchagent call it `gMacAddress` |
| SAG flag | CONFIG_DB `VLAN_INTERFACE\|Vlan<id>` field `static_anycast_gateway` (`true` or `false`) |
| Vlan netdev | The Linux VLAN device `Vlan<id>` on top of the Linux bridge `Bridge`, created by vlanmgrd |
| RIF | SAI router interface. A VLAN interface has a RIF of type `SAI_ROUTER_INTERFACE_TYPE_VLAN` |
| VR | SAI virtual router. The default VRF and each named VRF have one |
| LL route | A `/128` IPv6 link-local route to the CPU port in ASIC_DB |
| `EUI64(mac)` | The IPv6 link-local address that the kernel and `RouteOrch::getLinkLocalEui64Addr()` derive from a MAC: flip bit 1 of the first octet, insert `ff:fe` |
| `MAC_A`, `MAC_B` | Test gateway MACs `00:ab:cd:00:30:91` and `00:ab:cd:00:30:92` |
| `LL_A`, `LL_B`, `LL_SYS` | `EUI64(MAC_A)` = `fe80::2ab:cdff:fe00:3091`, `EUI64(MAC_B)` = `fe80::2ab:cdff:fe00:3092`, `EUI64(system MAC)` |
| GCU | Generic Config Updater (`config apply-patch`) |
| PTF | Packet Test Framework container of the testbed |

## Introduction

### Objective

The SAG feature lets every leaf switch answer for the same gateway IP with the same MAC. In SONiC the gateway IP is the normal VLAN interface IP; SAG only replaces the MAC of the VLAN interface with one global gateway MAC, in the kernel and in the ASIC. The code was merged on master in 2026 (see [N1](#current-implementation-notes)).

This plan tests the control plane and the lifecycle of SAG as implemented today:

1. the CLI, the CONFIG_DB schema and the `show` output, including the warning when the gateway MAC is not set;
2. YANG validation and GCU add, replace and remove;
3. the kernel effects of intfmgrd: MAC of the Vlan netdev, the permanent bridge FDB entry, the IPv6 link-local address and the gratuitous ARP;
4. the APPL_DB tables and the orchagent effects: RIF source MAC and the per-VR IPv6 link-local route to the CPU;
5. MAC change and enable/disable per VLAN;
6. VLAN interface and IP removal ordering, and VLAN interfaces bound to a VRF;
7. persistence over `config reload`, swss restart, warm and cold reboot;
8. negative cases that reach the daemons through direct CONFIG_DB writes.

The plan was written from the code at pinned SHAs. No case was run on a device yet. Every expected result says where it comes from.

### Relation to the 2023 SAG test plan

sonic-mgmt master has [SAG-test-plan.md](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/docs/testplan/SAG-test-plan.md) from [sonic-mgmt PR 5486](https://github.com/sonic-net/sonic-mgmt/pull/5486) (merged 06/15/2023). It was written before the code was merged. Its tests, [sonic-mgmt PR 5488](https://github.com/sonic-net/sonic-mgmt/pull/5488), were closed without merge on 04/09/2026. There is no SAG test in `tests/`. This plan does not repeat the 2023 cases; [section 9](#9-data-plane-reference-to-the-2023-plan) refers to them.

| Area | 2023 plan | This plan |
| ---- | --------- | --------- |
| Host can ping the gateway IP and learns the gateway MAC (IPv4, IPv6) | IPv4 and IPv6 TC1 | TC-9.1 refers to it |
| Routing between two VLANs through the gateway | TC2 | TC-9.1 refers to it |
| MAC change, disable/enable, `config reload` with traffic | TC3, TC4, TC5 | TC-9.1 refers to them; the control plane side of the same events is in sections 3 to 7 |
| CLI rules, `show`, CONFIG_DB, warning without gateway MAC | - | Section 1 |
| YANG, GCU | - | Section 2 |
| Kernel: netdev MAC, bridge FDB, link-local, GARP | - | Section 3 |
| APPL_DB, RIF source MAC, LL route per VR | - | Section 4 |
| Ordering, VRF, removal, direct CONFIG_DB writes | - | Sections 6 and 8 |
| swss restart, warm and cold reboot | - | Section 7 |

Four steps of the 2023 plan do not match the merged code. They are listed here so that a test written from the 2023 plan uses the right steps; this plan does not change the 2023 file.

1. "config ipv4 address of SAG1 using CLI" ([L82](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/docs/testplan/SAG-test-plan.md?plain=1#L82)): there is no separate SAG IP. The gateway IP is the VLAN interface IP (`config interface ip add Vlan<id> ...`) ([HLD L256-L261](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/sag/sag-HLD.md?plain=1#L256-L261)).
2. "change mac address of SAG1 to MAC2 using CLI" ([L118](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/docs/testplan/SAG-test-plan.md?plain=1#L118)): the CLI refuses `mac_address add` while a MAC exists and refuses `mac_address del` while a VLAN interface has SAG enabled ([config/main.py L10866-L10871, L10884-L10892](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L10866-L10892)). A MAC change through the CLI is: disable on every VLAN, `del`, `add`, enable (TC-5.1).
3. "host2 is not pingable after step 9" after a disable ([L148](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/docs/testplan/SAG-test-plan.md?plain=1#L148)): a disable keeps the VLAN IP and gives the VLAN interface the system MAC again ([intfmgr.cpp L1111-L1123](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L1111-L1123)), so the host learns the system MAC and routing still works.
4. TC5 runs `config reload` right after the CLI configuration, without `config save` ([L157-L167](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/docs/testplan/SAG-test-plan.md?plain=1#L157-L167), [L255-L265](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/docs/testplan/SAG-test-plan.md?plain=1#L255-L265)). `config reload` flushes CONFIG_DB and loads `/etc/sonic/config_db.json` ([config/main.py L2548-L2580](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L2548-L2580)), so the SAG configuration would be gone after the reload. Run `config save -y` before the reload, with the preflight backups of this plan (running snapshot and saved file) so that the DUT can be restored (TC-7.1 does the same).

### Other existing coverage

| Where | What it covers | What it does not cover |
| ----- | -------------- | ---------------------- |
| sonic-utilities [tests/sag_test.py](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/tests/sag_test.py) | CLI with a mock CONFIG_DB: add, del, in-use del, enable without MAC, already enabled/disabled, unknown VLAN, `show` with and without MAC | Any daemon, non-colon MAC formats |
| sonic-swss [intfmgr_ut.cpp L303-L431](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/intfmgrd/intfmgr_ut.cpp#L303-L431), [intfsorch_ut.cpp L611-L645](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/intfsorch_ut.cpp#L611-L645) | `setSagFdbEntry` commands, `updateSagMac`, `doSagTask`, one enable and one disable in IntfsOrch | Repeated SETs, VLAN table updates, VRFs, restart; no DVS test |
| sonic-buildimage YANG tests [static_anycast_gateway.json](https://github.com/sonic-net/sonic-buildimage/blob/37d21e618824151c4d1611d09e359ef465698a6e/src/sonic-yang-models/tests/yang_model_tests/tests/static_anycast_gateway.json), [vlan.json L58-L68](https://github.com/sonic-net/sonic-buildimage/blob/37d21e618824151c4d1611d09e359ef465698a6e/src/sonic-yang-models/tests/yang_model_tests/tests/vlan.json#L58-L68) | Valid MAC, bad MAC format, key not `GLOBAL`, flag without gateway MAC, bad flag value | Multicast or zero MAC, `True`/`False` |
| sonic-mgmt [spytest/apis/routing/sag.py](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/spytest/apis/routing/sag.py#L23-L40) | A different SAG model (a gateway IP per interface through klish/UMF) | Not the community CLI or schema |
| Open [sonic-mgmt PR 27214](https://github.com/sonic-net/sonic-mgmt/pull/27214) (plan) and [sonic-mgmt PR 29645](https://github.com/sonic-net/sonic-mgmt/pull/29645) (SpyTest) | EVPN VXLAN single-homing; traffic after a gateway MAC delete/add and after SAG config remove/re-apply on all leaves | Single-DUT control plane state; this plan does not test EVPN |
| Open [sonic-mgmt PR 29641](https://github.com/sonic-net/sonic-mgmt/pull/29641) (EVPN-MH plan) | Uses `config vlan static-anycast-gateway enable` as setup | SAG itself |

## Feature Overview

### Configuration schema

```text
CONFIG_DB
  SAG|GLOBAL               gateway_mac = <unicast MAC, colon form>     (YANG: key must be GLOBAL, field mandatory)
  VLAN_INTERFACE|Vlan<id>  static_anycast_gateway = true | false        (YANG default false; true needs SAG|GLOBAL)

APPL_DB (written by intfmgrd)
  SAG_TABLE:GLOBAL         gateway_mac = <MAC, lower case>
  INTF_TABLE:Vlan<id>      all CONFIG_DB fields of the row, plus mac_addr = <gateway MAC> (enabled)
                                                               or 00:00:00:00:00:00 (disabled)
```

### Data path

```text
 config static-anycast-gateway mac_address add|del        config vlan static-anycast-gateway enable|disable <vid>
                 |                                                         |
                 v                                                         v
         CONFIG_DB SAG|GLOBAL                               CONFIG_DB VLAN_INTERFACE|Vlan<id>
                 |                                                         |
                 +---------------------> intfmgrd <------------------------+
                                            |  kernel: ip link set Vlan<id> down; ip link set Vlan<id> address <mac>;
                                            |          ip link set Vlan<id> up; bridge fdb replace <mac> dev Bridge vlan <id> permanent
                                            v
                  APPL_DB SAG_TABLE:GLOBAL, INTF_TABLE:Vlan<id> (mac_addr, static_anycast_gateway)
                                            |
                                            v
                  orchagent IntfsOrch: SAI_ROUTER_INTERFACE_ATTR_SRC_MAC_ADDRESS of the VLAN RIF
                                       route fe80::EUI64(gateway MAC)/128 -> CPU port, one per VR, reference counted
```

### Behaviors from the source

Permalinks are pinned to the submodules that sonic-buildimage master `37d21e61` builds: sonic-swss `7bccf36f`, sonic-utilities `02bbb60e`, sonic-sairedis `72a1b69d`, sonic-swss-common `83af2430`; to sonic-buildimage `37d21e61` itself, SONiC `692b056b` and sonic-mgmt `bfbbc14d` (master on 12/22/2026).

| Behavior | Source |
| -------- | ------ |
| The SAG code came with the EVPN-MH work: sonic-swss `f0c53b94` ([sonic-swss PR 4615](https://github.com/sonic-net/sonic-swss/pull/4615)), sonic-utilities `ec69c337` ([sonic-utilities PR 4247](https://github.com/sonic-net/sonic-utilities/pull/4247)), sonic-buildimage `7e3ed9e0` ([sonic-buildimage PR 27543](https://github.com/sonic-net/sonic-buildimage/pull/27543)) | `git log` of the files below |
| `mac_address add` takes any string that `netaddr.EUI` parses, rejects a multicast MAC, refuses when `SAG\|GLOBAL` exists, and writes the string unchanged. `del` takes no argument, refuses while a VLAN interface has the flag `true`, and deletes the row (or only the field when the row has other fields) | [config/main.py L10850-L10898](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L10850-L10898) |
| `config vlan static-anycast-gateway enable <vid>` needs a `VLAN_INTERFACE\|Vlan<vid>` row, refuses when the flag is already `true` or `gateway_mac` is empty, and writes `true`. `disable` refuses unless the flag is `true` and writes `false`. Both print `static-anycast-gateway setting saved to ConfigDB` | [config/vlan.py L452-L495](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/vlan.py#L452-L495), [utilities_common/cli.py L434-L436](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/utilities_common/cli.py#L434-L436) |
| `show static-anycast-gateway` reads CONFIG_DB only. It prints one row per VLAN with the flag `true`, the MAC on the first row only, nothing when no VLAN has the flag, and a warning line when a VLAN has the flag but there is no `gateway_mac`. `show vlan brief` has a `Static Anycast Gateway` column | [show/main.py L2679-L2703](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/main.py#L2679-L2703), [show/vlan.py L95-L120](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/vlan.py#L95-L120) |
| YANG: list `SAG_LIST`, key `name` with `pattern "GLOBAL"`, `gateway_mac` mandatory, type `yang:mac-address` | [sonic-static-anycast-gateway.yang L25-L48](https://github.com/sonic-net/sonic-buildimage/blob/37d21e618824151c4d1611d09e359ef465698a6e/src/sonic-yang-models/yang-models/sonic-static-anycast-gateway.yang#L25-L48) |
| YANG: `static_anycast_gateway` is `stypes:boolean_type` (`false\|true\|False\|True`), default `false`, with `must "current() = 'false' or .../SAG_LIST[name='GLOBAL']/gateway_mac"` and the message `static_anycast_gateway requires SAG GLOBAL gateway_mac to be configured` | [sonic-vlan.yang L168-L179](https://github.com/sonic-net/sonic-buildimage/blob/37d21e618824151c4d1611d09e359ef465698a6e/src/sonic-yang-models/yang-models/sonic-vlan.yang#L168-L179), [sonic-types.yang.j2 L309-L314](https://github.com/sonic-net/sonic-buildimage/blob/37d21e618824151c4d1611d09e359ef465698a6e/src/sonic-yang-models/yang-templates/sonic-types.yang.j2#L309-L314) |
| intfmgrd subscribes to CONFIG_DB `SAG` and reads the system MAC at start | [intfmgrd.cpp L31-L39, L57-L65](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgrd.cpp#L31-L65) |
| On each SET of a `Vlan*` row with the SAG flag and without `mac_addr`, intfmgrd reads `SAG\|GLOBAL` from CONFIG_DB. If it exists: for `true` it sets the netdev down, sets the gateway MAC, sets it up, runs `bridge fdb replace <mac> dev Bridge vlan <id> permanent` and adds `mac_addr` = gateway MAC; for `false` it deletes the FDB entry, sets the system MAC with the same down/up, and adds `mac_addr` = `00:00:00:00:00:00`; other values log `invalid SAG config "<v>", it should be "true" or "false"` (ERR). Without a SAG flag it adds `mac_addr` = `00:00:00:00:00:00`. A `mac_addr` field in the row wins over SAG | [intfmgr.cpp L1082-L1135](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L1082-L1135), [setSagFdbEntry L140-L180](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L140-L180) |
| On DEL of the row, intfmgrd waits until the netdev has no IP, then, only if its own list `m_sagIntfList` has the VLAN as `true`, deletes the FDB entry and sets the system MAC | [intfmgr.cpp L1170-L1219](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L1170-L1219) |
| On SET of `SAG\|GLOBAL`, intfmgrd writes APPL_DB `SAG_TABLE:GLOBAL` (MAC normalized by `MacAddress`) and calls `updateSagMac()`; on DEL it deletes the APPL_DB row and calls `updateSagMac(<system MAC>)`. A SET without `gateway_mac` logs `gateway_mac field is missing in SAG configuration` (ERR) and does nothing else | [intfmgr.cpp L1302-L1345](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L1302-L1345) |
| `updateSagMac()` walks CONFIG_DB `VLAN_INTERFACE`, and for each row with the flag `true` does the down/MAC/up, replaces the FDB entry and re-writes APPL_DB `INTF_TABLE` with all CONFIG_DB fields plus `mac_addr`. It does not update `m_sagIntfList` | [intfmgr.cpp L1454-L1511](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L1454-L1511) |
| IntfsOrch reads `mac_addr`; `00:00:00:00:00:00` means "use the port MAC, else the system MAC". It sets `SAI_ROUTER_INTERFACE_ATTR_SRC_MAC_ADDRESS` on the existing RIF when the MAC differs from its cached value | intfsorch.cpp [L785-L796](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L785-L796), [L1085-L1130](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L1085-L1130) |
| IntfsOrch sets `sagChanged` whenever the field `static_anycast_gateway` is in the SET (not only when it changes) and then adds or removes a reference to the LL route of the VR | intfsorch.cpp [L759-L775](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L759-L775), [L1027-L1044](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L1027-L1044) |
| `SAG_TABLE` SET only stores the MAC (`m_sagMac`). DEL removes the LL route of every VR in the reference table and clears it. The add creates `fe80::EUI64(m_sagMac)/128` to the CPU port on the first reference of a VR; the remove deletes it when the count reaches 0. Without `m_sagMac` the add logs `SAG MAC not set, doing nothing in VRF <vrf> in add` and the remove logs `SAG MAC not set, doing nothing in vrf <vrf> in remove` (NOTICE) | [intfsorch.cpp L1243-L1359](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L1243-L1359) |
| RouteOrch adds `fe80::EUI64(system MAC)/128` and `fe80::/10` to the CPU in the default VR at start. `addLinkLocalRouteToMe()` throws when the SAI create fails | [routeorch.cpp L169-L184, L194-L261](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L169-L261) |
| sairedis rejects the create of an existing route entry with `SAI_STATUS_ITEM_ALREADY_EXISTS` and logs `object key ... already exists` | [Meta.cpp L2441-L2456](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/meta/Meta.cpp#L2441-L2456) |
| A `VLAN_TABLE` SET with a `mac` makes PortsOrch store it as the VLAN MAC and set it as the RIF source MAC when the VLAN has a RIF. vlanmgrd sends `mac` (the system MAC unless `VLAN\|Vlan<id>` has `mac`) on every SET of a `VLAN` row | [portsorch.cpp L5906-L5967](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L5906-L5967), [intfsorch.cpp L254-L278](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L254-L278), [vlanmgr.cpp L354-L437](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/vlanmgr.cpp#L354-L437) |
| vlanmgrd creates the Vlan netdev with the system MAC; the `Bridge` has a `dummy` member, so a VLAN without ports is up | [vlanmgr.cpp L92-L132](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/vlanmgr.cpp#L92-L132) |
| orchagent registers `INTF_TABLE` and `SAG_TABLE` in IntfsOrch with the same priority. `Orch::doTask()` drains the consumers in table-name order (`INTF_TABLE` before `SAG_TABLE`); the warm restore runs it 3 times after `bake()`. An exception in a consumer is caught and the entry is retried | orchdaemon.cpp [L334-L339](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L334-L339), [L1302-L1344](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L1302-L1344); orch.cpp [L629-L658](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L629-L658), [L934-L970](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L934-L970) |
| A CONFIG_DB keyspace event other than `del` gives the subscriber all fields of the row | [subscriberstatetable.cpp L142-L157](https://github.com/sonic-net/sonic-swss-common/blob/83af2430bab45108cf60c29165bacb2d580bccbc/common/subscriberstatetable.cpp#L142-L157) |
| `MacAddress(string)` accepts only 17 characters with `:` or `-` separators and throws `invalid_argument` otherwise | macaddress.cpp [L20-L24](https://github.com/sonic-net/sonic-swss-common/blob/83af2430bab45108cf60c29165bacb2d580bccbc/common/macaddress.cpp#L20-L24), [L52-L80](https://github.com/sonic-net/sonic-swss-common/blob/83af2430bab45108cf60c29165bacb2d580bccbc/common/macaddress.cpp#L52-L80) |
| `config reload` (default file) validates `config_db.json` with YANG; on an error `config_file_yang_validation()` prints `<file> fails YANG validation! Error: ...` and raises `click.Abort` (exit 1, `Aborted!`) before any service stops; it resets failed services before the restart | config/main.py [L1923-L1953](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L1923-L1953), [L2413-L2456](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L2413-L2456), [L2596-L2601](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L2596-L2601) |
| GCU validates the whole target config (running config plus patch) with YANG | [patch_sorter.py L2402-L2416](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/generic_config_updater/patch_sorter.py#L2402-L2416) |
| Removing the last IP of an interface that is not bound to a VRF deletes its whole `VLAN_INTERFACE\|Vlan<id>` row | [config/main.py L7022-L7026](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L7022-L7026) |
| Kernel settings of the image: `net.ipv4.conf.all.arp_notify=1` (gratuitous ARP when a device comes up or changes its MAC), `accept_dad=0`, `keep_addr_on_down=1` | [90-sonic.conf L17, L31-L35](https://github.com/sonic-net/sonic-buildimage/blob/37d21e618824151c4d1611d09e359ef465698a6e/files/image_config/sysctl/90-sonic.conf#L17-L35) |
| The host image ships `netaddr==0.8.0` and Python `libyang==3.1.0` | [versions-py3 L41, L47](https://github.com/sonic-net/sonic-buildimage/blob/37d21e618824151c4d1611d09e359ef465698a6e/files/build/versions-public/host-image/versions-py3#L41-L47) |
| HLD: global MAC, per-VLAN knob, CONFIG_DB and APPL_DB tables, CLI, YANG, IPv6 link-local handling, "Warmboot ... No impacted", system test list | HLD [L55-L127](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/sag/sag-HLD.md?plain=1#L55-L127), [L134-L327](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/sag/sag-HLD.md?plain=1#L134-L327), [L333-L349](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/sag/sag-HLD.md?plain=1#L333-L349) |

## Scope

### In scope

- Single DUT, IPv4 and IPv6, default VRF and one named VRF.
- CLI, CONFIG_DB, `show`, YANG, GCU, intfmgrd kernel effects, APPL_DB, ASIC_DB (RIF and route entries), persistence.
- The data plane only as a reference to the 2023 plan, plus two cases where the result depends on the platform (TC-9.2, TC-9.3).

### Out of scope

- EVPN/VXLAN and MC-LAG use of SAG (open [sonic-mgmt PR 27214](https://github.com/sonic-net/sonic-mgmt/pull/27214), [sonic-mgmt PR 29645](https://github.com/sonic-net/sonic-mgmt/pull/29645), [sonic-mgmt PR 29641](https://github.com/sonic-net/sonic-mgmt/pull/29641)).
- Two DUTs on one L2 segment with the same gateway MAC.
- The per-VLAN `VLAN|Vlan<id>` `mac` field (dual ToR) together with SAG; see [Q4](#open-questions-for-reviewers).
- Scale: the code has no limit and the HLD names none.
- FRR: SAG does not change FRR configuration, so `docker_routing_config_mode` and frrcfgd do not change any expected result of this plan.

## Current Implementation Notes

1. **Branches.** SAG is on master and `202611`; it is not on `202511` or `202605`. Checked on 12/22/2026: sonic-buildimage `202611` (`b8a8e7d4`) builds sonic-swss `77f2a9c6` and sonic-utilities `e01741e3`. Their SAG code is the same as on master: the only differences in `intfmgrd.cpp`, `intfsorch.cpp` and `routeorch.cpp` are DB connection arguments, the `intfmgrd` logger call (same `NOTICE` default) and tunnel host routes, and `portsorch.cpp` and `orchdaemon.cpp` differ only in gearbox, counter and init code outside the VLAN and warm-restore paths used here; `intfmgr.cpp`, `vlanmgr.cpp`, `orch.cpp`, `config/vlan.py`, the SAG part of `config/main.py` and `show/main.py`, and both YANG files are identical. `202605` (`79de7921`, sonic-swss `4adc1f71`, sonic-utilities `0767ce9c`) and `202511` (`55f3b56d`, sonic-swss `177c7a00`, sonic-utilities `61e324d0`) have no `SAG` in `intfmgr.cpp` or `intfsorch.cpp`, no SAG CLI and no `sonic-static-anycast-gateway.yang`. The module must skip on images without the `show static-anycast-gateway` command (see [Automation Notes](#automation-notes)).
2. **CLI rules.** Enable needs the gateway MAC; the MAC cannot be deleted while it is in use and cannot be replaced in place. So through the CLI, the states "flag `true` without MAC" and "MAC replaced while enabled" cannot be reached. They can be reached through GCU (replace only, TC-2.5) and through direct CONFIG_DB writes or `config load` (section 8, TC-6.2).
3. **Every SET flaps the netdev.** intfmgrd runs the down/MAC/up sequence on every SET of a VLAN interface row that has the flag (`true` or `false`) while `SAG|GLOBAL` exists, not only when the flag changes. So `config vlan proxy_arp <vid> ...` on such a VLAN also takes the Vlan netdev down and up. A link down flushes the kernel neighbors of the device and removes its connected routes until it is up again. See G-11.
4. **IPv6 link-local.** The down/up makes the kernel generate the link-local address from the new MAC (`keep_addr_on_down=1` keeps only the global addresses). `accept_dad=0`, so the new address is not `tentative`. In the ASIC, the code adds `fe80::EUI64(gateway MAC)/128` to the CPU in each VR that has an enabled VLAN. In the default VR `fe80::/10` to the CPU already exists, so the extra route matters for named VRFs.
5. **IPv4.** With `arp_notify=1` the kernel sends a gratuitous ARP for each IPv4 address of the Vlan netdev when it comes up, with the netdev MAC as sender. So an enable announces the gateway MAC and a disable announces the system MAC. No IPv6 unsolicited NA is sent (`ndisc_notify` is not set by the image).
6. **Platform data path.** On KVM (`vs`) the Linux kernel forwards the packets: the result depends on the Vlan netdev MAC and the `Bridge` FDB entry, not on the RIF MAC. On hardware the RIF source MAC decides which frames are routed. The VPP SAI sets the RIF MAC on the VPP BVI of the VLAN ([SwitchVppFdb.cpp L2521-L2597](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/vpp/SwitchVppFdb.cpp#L2521-L2597)), so on VPP the RIF MAC also decides.
7. **One global MAC.** All enabled VLANs, in all VRFs, use the same gateway MAC; the LL route is the same prefix in each VR.

## Bugs and Gaps Found

Found while reading the code for this plan. All are derived from the code at the pinned SHAs; none was reproduced on a device. G-1 was checked by running `netaddr.EUI` 0.8.0 (the version the image ships) offline. None is filed yet; see [Q1](#open-questions-for-reviewers). Each gap that a test can see has its own test case, which holds only that check.

| ID | Gap | Evidence | Case |
| -- | --- | -------- | ---- |
| G-1 | `mac_address add` stores the input string unchanged. `netaddr.EUI` 0.8.0 accepts `00-ab-cd-00-30-91`, `00ab.cd00.3091`, `00abcd003091` and `0:ab:cd:0:30:91`; YANG accepts only `xx:xx:xx:xx:xx:xx`. Results (derived): every later GCU patch fails because GCU validates the whole running config; a saved `config_db.json` is refused by `config reload`; for the 14-, 12- and 15-character forms intfmgrd throws `invalid_argument` in `doSagTask()` on every retry (about once per second, the 1 s select timeout) and never writes APPL_DB; for the `-` form intfmgrd passes the raw string to `ip link set ... address` and `bridge fdb`, which take only `:` separators (not verified), while orchagent parses it and sets the RIF MAC, so kernel and ASIC disagree | [config/main.py L10857-L10867](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L10857-L10867), [intfmgr.cpp L1328-L1332](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L1328-L1332), intfmgrd.cpp [L17](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgrd.cpp#L17), [L68-L87](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgrd.cpp#L68-L87) | TC-1.3, TC-7.2 |
| G-2 | YANG accepts a multicast and the all-zero gateway MAC (`yang:mac-address` has no unicast rule); the CLI rejects multicast but accepts all-zero. Derived: the kernel refuses such an address for the Vlan netdev, orchagent sets a multicast MAC on the RIF; an all-zero MAC means "no SAG MAC" in orchagent | [sonic-static-anycast-gateway.yang L40-L45](https://github.com/sonic-net/sonic-buildimage/blob/37d21e618824151c4d1611d09e359ef465698a6e/src/sonic-yang-models/yang-models/sonic-static-anycast-gateway.yang#L40-L45), [intfsorch.cpp L1296-L1300](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L1296-L1300) | TC-2.3 |
| G-3 | YANG accepts `True` and `False`; intfmgrd accepts only `true` and `false` and logs `invalid SAG config "True", ...`; the CLI and `show` compare with `true`. [Configuration.md L1921](https://github.com/sonic-net/sonic-buildimage/blob/37d21e618824151c4d1611d09e359ef465698a6e/src/sonic-yang-models/doc/Configuration.md?plain=1#L1921) says the valid values are `true` and `false`. Also, `False` without a gateway MAC fails the `must` (only `'false'` passes) | [sonic-types.yang.j2 L309-L314](https://github.com/sonic-net/sonic-buildimage/blob/37d21e618824151c4d1611d09e359ef465698a6e/src/sonic-yang-models/yang-templates/sonic-types.yang.j2#L309-L314), [intfmgr.cpp L1124-L1126](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L1124-L1126) | TC-2.4 |
| G-4 | A replace of `gateway_mac` while VLANs are enabled (GCU allows it) updates the kernel, the FDB entry and the RIF, but IntfsOrch only stores the new MAC: the LL route of the old MAC stays in every VR and no route for the new MAC is created (the re-sent `INTF_TABLE` only adds a reference). A later MAC delete tries to remove the new MAC's route (`Failed to delete link local ipv6 route`, ERR) and the old route stays until swss restarts | [intfsorch.cpp L1243-L1323](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L1243-L1323), [routeorch.cpp L263-L284](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L263-L284) | TC-2.6 |
| G-5 | Removing the field `static_anycast_gateway` (YANG default `false`, GCU `remove`) is not handled as a disable: intfmgrd sees no SAG field and writes `mac_addr` `00:00:00:00:00:00` without restoring the kernel MAC or deleting the FDB entry; IntfsOrch sets the RIF to the system MAC but keeps `sag_enabled` and the LL route (no field, so no `sagChanged`). Kernel keeps the gateway MAC, ASIC has the system MAC | [intfmgr.cpp L1089-L1134](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L1089-L1134), [intfsorch.cpp L768-L775](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L768-L775) | TC-2.7 |
| G-6 | IntfsOrch counts a reference for every `INTF_TABLE` SET that carries `static_anycast_gateway` `true`, also when nothing changed (for example after `config vlan proxy_arp`, or when intfmgrd writes the row twice at start). One disable then removes only one reference and the LL route stays | intfsorch.cpp [L768-L775](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L768-L775), [L1027-L1044](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L1027-L1044), [L1304-L1322](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L1304-L1322) | TC-4.4, TC-7.4 |
| G-7 | Any SET of `VLAN\|Vlan<id>` (for example `description`, `admin_status`, `mtu`, DHCP servers) makes vlanmgrd send the system MAC in `VLAN_TABLE`, and PortsOrch sets it as the RIF source MAC. IntfsOrch still caches the gateway MAC, so the next `INTF_TABLE` SET does not set it back. The kernel keeps the gateway MAC. On hardware and VPP, routed traffic to the gateway MAC then fails | vlanmgr.cpp [L358](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/vlanmgr.cpp#L358), [L431-L437](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/vlanmgr.cpp#L431-L437), [portsorch.cpp L5959-L5967](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/portsorch.cpp#L5959-L5967), [intfsorch.cpp L1094-L1096](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L1094-L1096) | TC-4.5, TC-9.3 |
| G-8 | When the flag is `true` before `SAG\|GLOBAL` exists (direct write or `config load`) and the MAC is added later, `updateSagMac()` programs the kernel but does not put the VLAN in `m_sagIntfList`. A later delete of the VLAN interface row then does not restore the system MAC or delete the FDB entry | intfmgr.cpp [L1095-L1100](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L1095-L1100), [L1202-L1215](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L1202-L1215), [L1454-L1511](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L1454-L1511) | TC-6.2 |
| G-9 | Possible, timing dependent: if IntfsOrch handles the enabled `INTF_TABLE` row before `SAG_TABLE`, it logs `SAG MAC not set` and creates no LL route; a `SAG_TABLE` SET does not add routes for VLANs that are already enabled. In the warm restore `Orch::doTask()` drains `INTF_TABLE` before `SAG_TABLE` in the same pass. intfmgrd re-sends the row later in most sequences, which repairs it (and with G-6 adds one more reference) | [orch.cpp L934-L970](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orch.cpp#L934-L970), [orchdaemon.cpp L1311-L1344](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/orchdaemon.cpp#L1311-L1344) | TC-5.1, TC-7.6 |
| G-10 | A gateway MAC equal to the system MAC is accepted by the CLI and YANG. On enable in the default VRF, the create of `fe80::EUI64(system MAC)/128` fails because RouteOrch created it at start; orchagent logs the exception and the retry takes a second reference. A later MAC delete removes the system's own `LL_SYS` route from the default VR | routeorch.cpp [L174-L176](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L174-L176), [L248-L254](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/routeorch.cpp#L248-L254), [intfsorch.cpp L1275-L1291](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L1275-L1291) | TC-8.2 |
| G-11 | The netdev flap of N3 on SETs that do not change SAG. Not in the HLD | [intfmgr.cpp L1098-L1120](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L1098-L1120) | Recorded in TC-4.4 |
| G-12 | Removing the last IP of a SAG VLAN interface in the default VRF deletes the whole row and so disables SAG without a message; a new IP gives a VLAN interface without SAG | [config/main.py L7022-L7026](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L7022-L7026) | TC-6.1 (expected, documented) |
| G-13 | Minor CLI and `show` gaps: `show static-anycast-gateway` does not show the MAC when no VLAN is enabled; the `add` error `MAC address <new MAC> already exists` names the new MAC, not the configured one; the SAG commands always write the host namespace (`pass_db` gives the default `Db`), so they do not work on multi-ASIC | [show/main.py L2692-L2697](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/main.py#L2692-L2697), [config/main.py L10868-L10871](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L10868-L10871), [config/vlan.py L21-L29](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/vlan.py#L21-L29) | TC-1.1, TC-1.2 (expected, documented) |
| G-14 | HLD differs from the code: `mac_address del <mac_address>` (code: no argument, [HLD L158-L178](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/sag/sag-HLD.md?plain=1#L158-L178)); APPL_DB key `SAG_TABLE\|GLOBAL` (code: `SAG_TABLE:GLOBAL`, [HLD L113-L127](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/sag/sag-HLD.md?plain=1#L113-L127)); YANG `container GLOBAL` (code: list `SAG_LIST` with key `GLOBAL`); "delete old MAC generated IPv6 link-local to me route" (code adds one more route and never deletes the system one, [HLD L73-L75](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/sag/sag-HLD.md?plain=1#L73-L75)); the enable precondition and the in-use delete check are not in the HLD. [Configuration.md L1936-L1941](https://github.com/sonic-net/sonic-buildimage/blob/37d21e618824151c4d1611d09e359ef465698a6e/src/sonic-yang-models/doc/Configuration.md?plain=1#L1936-L1941) shows `mac_addr` and `static_anycast_gateway` `true` on one row, where `mac_addr` wins in intfmgrd until a gateway MAC change, which applies the gateway MAC anyway | Code links above | - |

## Testbed and Applicability

| Testbed | Use |
| ------- | --- |
| KVM `vms-kvm-t0` (`vs`) | All cases except TC-9.3. The VS SAI writes ASIC_DB, so the RIF and route checks run. The data plane is the kernel (N6). Warm reboot runs on KVM t0 in the PR checker ([pr_test_scripts.yaml L210](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/.azure-pipelines/pr_test_scripts.yaml#L210)) |
| Physical t0 | All cases. TC-9.2 and TC-9.3 check the ASIC data path |
| KVM t0 with VPP (`t0-vpp`) | Expected to run all cases (VPP applies the RIF MAC to the BVI, N6); not verified |

### Topology Applicability Matrix

| Section | KVM t0 | t0-vpp | Physical t0 | m0, mx | dualtor | t1-lag | Multi-ASIC, VOQ |
| ------- | ------ | ------ | ----------- | ------ | ------- | ------ | --------------- |
| 1, 2, 4, 5, 6, 8 | Y | Y (not verified) | Y | Y | N | Possible, not planned | N |
| 3 | Y | Y (not verified) | Y | Y | N | N for TC-3.3 | N |
| 7 | Y | Y (not verified) | Y | Y | N | Possible, not planned | N |
| 9 | Y except TC-9.3 | Y | Y | Y | N | N | N |

Reasons:

- t0, m0, mx: have `Vlan1000` with PTF-facing members; the test VLANs use one of these ports as a tagged member.
- dualtor: uses the per-VLAN `mac` field and the mux; the interplay with SAG is out of scope (Q4).
- t1-lag: has no VLAN ports for PTF. Sections without PTF could run on a VLAN without members, because the `Bridge` has the `dummy` member ([vlanmgr.cpp L99-L104](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/vlanmgr.cpp#L99-L104)) and the Vlan netdev is up. Not planned in this version (Q5).
- Multi-ASIC and VOQ: the SAG CLI writes only the host namespace (G-13), and these topologies have no VLAN interfaces.

The config mode of FRR (`docker_routing_config_mode`, frrcfgd) does not apply: no SAG code touches FRR. GCU always validates with YANG; the CLI cases use the CLI path.

## Setup and Restore

### Test constants

| Item | Value | Why |
| ---- | ----- | --- |
| `VID_A` | `3091` | Default VRF; not used by t0, t0-2vlans, m0 or mx (the preflight checks it on the DUT) |
| `VID_B` | `3092` | Bound to `VRF_S` |
| `VID_C` | `3093` | VLAN with no VLAN interface (negative cases) |
| `VID_D` | `3094` | Second VLAN interface in the default VRF (TC-4.3 and the routed data plane cases, which need two VLANs in one VRF) |
| `VRF_S` | `Vrf_sag01` | Named VRF; not a prefix of another name |
| `IP_A4`, `IP_A6` | `198.51.100.1/24`, `2001:db8:3091::1/64` | Documentation ranges, not announced by the testbed (the preflight checks it) |
| `IP_B4`, `IP_B6` | `203.0.113.1/24`, `2001:db8:3092::1/64` | Same |
| `IP_D4`, `IP_D6` | `192.0.2.1/24`, `2001:db8:3094::1/64` | Same |
| PTF hosts | `198.51.100.2`, `2001:db8:3091::2` on `VID_A`; `203.0.113.2`, `2001:db8:3092::2` on `VID_B`; `192.0.2.2`, `2001:db8:3094::2` on `VID_D` | Section 9 and TC-3.3 |
| `PORT_T` | The first `Vlan1000` member in `minigraph_vlans` with a PTF index; tagged member of `VID_A`, `VID_B` and `VID_D` | Untagged `Vlan1000` traffic is not touched |
| `MAC_A`, `MAC_B` | `00:ab:cd:00:30:91`, `00:ab:cd:00:30:92` | Unicast, not the system MAC, lower case |
| Waits | Poll every 1 s, up to 30 s, for each DB or kernel state | This plan's choice. intfmgrd and orchagent act on the keyspace notification; intfmgrd also runs its retries on a 1 s select timeout ([intfmgrd.cpp L17](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgrd.cpp#L17)) |

### Preflight and backups

Before it changes anything, the module:

1. Saves the running CONFIG_DB to `/etc/sonic/sag_running_pre.json` (`sudo config save -y /etc/sonic/sag_running_pre.json`; with a file name, `config save` does not touch `config_db.json`, [config/main.py L2038-L2083](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L2038-L2083)) and checks it with the same YANG validation that `config reload <file>` runs ([config/main.py L1923-L1953](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L1923-L1953)). If it fails, the module skips: neither GCU nor the restore reload can work on that DUT.
2. Copies `/etc/sonic/config_db.json` to `/etc/sonic/config_db.json.sag_bak` and records its `sha256sum`. Both backups are taken here, once, because TC-7.1, TC-7.2 and TC-7.7 run `config save` and the warm reboot finalizer of TC-7.5 also runs `config save -y` ([finalize-warmboot.sh L398-L400](https://github.com/sonic-net/sonic-buildimage/blob/37d21e618824151c4d1611d09e359ef465698a6e/files/image_config/warmboot-finalizer/finalize-warmboot.sh#L398-L400)).
3. Records the presence and value of STATE_DB `WARM_RESTART_ENABLE_TABLE|system` `enable`.
4. Records: the system MAC, `LL_SYS`, the CPU port OID (`SAI_SWITCH_ATTR_CPU_PORT`), the OID of the default VR (the `vr` of the `0.0.0.0/0` route entry), the source MAC of the `Vlan1000` RIF, and all `ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY` keys whose `dest` starts with `fe80::`.
5. Skips the module, naming the conflict, when any of these is true: `SAG|GLOBAL` exists or a `VLAN_INTERFACE` row has the flag `true` (SAG is in use by someone else); `VLAN|Vlan3091` to `VLAN|Vlan3094` or `VRF|Vrf_sag01` exists, or a netdev of that name exists (`config vlan add` fails on an existing VLAN, [config/vlan.py L124-L125](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/vlan.py#L124-L125), and a module that deleted it at teardown would remove someone else's object); an address of `INTERFACE`, `VLAN_INTERFACE`, `PORTCHANNEL_INTERFACE`, `VLAN_SUB_INTERFACE` or `LOOPBACK_INTERFACE` overlaps one of the six test subnets, or APPL_DB `ROUTE_TABLE` has a prefix inside them; `MAC_A` or `MAC_B` is the system MAC, is in `bridge fdb show`, or is in an ASIC_DB FDB entry.

### Base configuration

Module setup (all CLI; each command must exit 0). The module adds each object to an "owned" list right after the command that creates it succeeds, so that a teardown after a partial setup removes exactly what was created:

```text
sudo config vlan add 3091
sudo config vlan add 3092
sudo config vlan add 3093
sudo config vlan add 3094
sudo config vlan member add 3091 <PORT_T>
sudo config vlan member add 3092 <PORT_T>
sudo config vlan member add 3094 <PORT_T>
sudo config vrf add Vrf_sag01
sudo config interface vrf bind Vlan3092 Vrf_sag01
sudo config interface ip add Vlan3091 198.51.100.1/24
sudo config interface ip add Vlan3091 2001:db8:3091::1/64
sudo config interface ip add Vlan3092 203.0.113.1/24
sudo config interface ip add Vlan3092 2001:db8:3092::1/64
sudo config interface ip add Vlan3094 192.0.2.1/24
sudo config interface ip add Vlan3094 2001:db8:3094::1/64
```

The VR OID of `VRF_S` is the `vr` of the `203.0.113.1/32` route entry after setup.

Each case starts with no `SAG|GLOBAL` and the flag absent on the test VLAN interfaces, unless it says otherwise.
### Standard checks

| Check | How | Passes when |
| ----- | --- | ----------- |
| **K(vid, mac)** kernel | `cat /sys/class/net/Vlan<vid>/address`; `cat /sys/class/net/Bridge/address`; `ip -6 addr show dev Vlan<vid> scope link`; `ip -br link show dev Vlan<vid>` | Vlan netdev MAC = `mac`; `Bridge` MAC = system MAC; exactly one link-local address, `EUI64(mac)/64`, without `tentative` or `dadfailed`; state `UP`; `IP_*4` and `IP_*6` still on the netdev |
| **F(vid, mac, present)** bridge FDB | `bridge fdb show dev Bridge` | A line with `mac`, `vlan <vid>` and `permanent` is present / absent. Not checked when `mac` is the system MAC (intfmgrd skips it, [intfmgr.cpp L151-L155](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L151-L155)) |
| **A(vid, flag, mac)** APPL_DB | `sonic-db-cli APPL_DB HGET "INTF_TABLE:Vlan<vid>" static_anycast_gateway` and `... mac_addr`; `sonic-db-cli APPL_DB HGETALL "SAG_TABLE:GLOBAL"` | Fields equal `flag` and `mac` (only these two fields are compared); `SAG_TABLE:GLOBAL` = `{'gateway_mac': <gateway MAC, lower case>}` or absent |
| **R(vid, mac)** RIF | VLAN OID: the `ASIC_STATE:SAI_OBJECT_TYPE_VLAN:*` key with `SAI_VLAN_ATTR_VLAN_ID` = `vid`. RIF: the `ASIC_STATE:SAI_OBJECT_TYPE_ROUTER_INTERFACE:*` key with `SAI_ROUTER_INTERFACE_ATTR_TYPE` = `SAI_ROUTER_INTERFACE_TYPE_VLAN` and `SAI_ROUTER_INTERFACE_ATTR_VLAN_ID` = that OID | Exactly one RIF; `SAI_ROUTER_INTERFACE_ATTR_SRC_MAC_ADDRESS` = `mac` in upper case (sairedis prints `%02X`, [SaiSerialize.cpp L805-L816](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/meta/SaiSerialize.cpp#L805-L816)) |
| **L(vr, mac, present)** LL route | `ASIC_STATE:SAI_OBJECT_TYPE_ROUTE_ENTRY:*` keys with `"dest":"<EUI64(mac)>/128"` and `"vr":"<vr>"` | Present: exactly one, `SAI_ROUTE_ENTRY_ATTR_PACKET_ACTION` = `SAI_PACKET_ACTION_FORWARD`, `SAI_ROUTE_ENTRY_ATTR_NEXT_HOP_ID` = CPU port OID. Absent: none |
| **U** untouched | Compare with the module record | `Vlan1000` netdev MAC and RIF MAC = system MAC; `LL_SYS/128` and `fe80::/10` in the default VR; IP2ME routes `198.51.100.1/32`, `2001:db8:3091::1/128` (and the `VID_B` ones in `VRF_S`) present |
| **Z** logs | LogAnalyzer around each case | No `ERR` from `intfmgrd`, `orchagent` or `syncd` except the lines the case expects |

Short forms: **E(vid, vr, mac)** = K(vid, mac), F(vid, mac, present), A(vid, `true`, mac), R(vid, mac), L(vr, mac, present). **D(vid, vr, mac)** (disabled, `mac` was the gateway MAC) = K(vid, system MAC), F(vid, mac, absent), A(vid, `false`, `00:00:00:00:00:00`), R(vid, system MAC), L(vr, mac, absent) when no other VLAN of that VR is enabled.

### Restore

Artifacts and how the module restores them, in this order. Every step acts only on objects in the owned list.

| Artifact | Restore | Verify |
| -------- | ------- | ------ |
| PTF interfaces and sniffers | Removed in `finally` of each case | No PTF interface on VLAN 3091, 3092 or 3094 |
| SAG state of each owned VLAN interface | 1. If the flag is `true`: `config vlan static-anycast-gateway disable <vid>`. 2. If the kernel MAC of the Vlan netdev is not the system MAC, or `bridge fdb show dev Bridge` has `MAC_A` or `MAC_B` for the VLAN (left by G-5 or G-8; `updateSagMac()` acts only on rows whose flag is still `true`, so a MAC delete does not repair them, [intfmgr.cpp L1473-L1505](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L1473-L1505)): while a gateway MAC exists (add `MAC_A` first if none), run `config vlan static-anycast-gateway enable <vid>` and `disable <vid>`; the disable path restores the system MAC and deletes the FDB entry without `m_sagIntfList` ([intfmgr.cpp L1111-L1123](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L1111-L1123)). 3. `HDEL` the fields that the cases added (`static_anycast_gateway`, `proxy_arp`) and the `VLAN` `description` | K(vid, system MAC); no `MAC_A`/`MAC_B` FDB line; no SAG, `proxy_arp` or `description` field in the owned rows. Checked after every case, so the next case starts clean |
| `SAG\|GLOBAL` | `config static-anycast-gateway mac_address del`; if that fails (non-colon value, extra fields) `sonic-db-cli CONFIG_DB DEL "SAG\|GLOBAL"` | No `SAG\|GLOBAL`, no `SAG_TABLE:GLOBAL` |
| Stale LL routes (G-4) and the missing `LL_SYS` route (G-10) | Checked at the end of TC-2.6 (with TC-2.5) and TC-8.2, after the steps above: if any `fe80::` route key differs from the module record, restart swss with `restart_service_with_startlimit_guard()`. CONFIG_DB is kept, so the base configuration stays, and orchagent rebuilds the routes from it. G-6 needs no extra step: the MAC delete removes the route of every VR in the reference table | The `fe80::` route keys equal the module record; U passes; all critical processes up |
| GCU checkpoint (section 2) | `rollback()` and `delete_checkpoint()` of [gu_utils.py](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/common/gu_utils.py#L304-L372). The module does not use `rollback_or_reload()`: on a rollback failure it reloads `config_db.json` ([gu_utils.py L362-L372](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/common/gu_utils.py#L362-L372)), which drops unsaved running config that is not the module's. Instead, on a rollback failure the module runs `config reload -y /etc/sonic/sag_running_pre.json`, applies the base configuration again (owned list) and fails the case | `config list-checkpoints` has no test checkpoint |
| STATE_DB `WARM_RESTART_ENABLE_TABLE\|system` (TC-7.5) | `fast-reboot` sets it to `true` ([fast-reboot L1004-L1006](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/fast-reboot#L1004-L1006)); the finalizer writes `false` ([finalize-warmboot.sh L210-L217](https://github.com/sonic-net/sonic-buildimage/blob/37d21e618824151c4d1611d09e359ef465698a6e/files/image_config/warmboot-finalizer/finalize-warmboot.sh#L210-L217), [config/main.py L4839-L4845](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L4839-L4845)), not the old value. After the warm reboot the module waits until `systemctl is-active warmboot-finalizer` is not `active` or `activating`, up to 360 s (the finalizer waits up to 300 s for components, [finalize-warmboot.sh L336-L344](https://github.com/sonic-net/sonic-buildimage/blob/37d21e618824151c4d1611d09e359ef465698a6e/files/image_config/warmboot-finalizer/finalize-warmboot.sh#L336-L344), plus 60 s margin, this plan's choice); at teardown it deletes the key if it was absent before, or writes the recorded value | Presence and value equal the preflight record |
| Owned IPs, VRF binding, members, VLANs, VRF | Reverse order of the owned list, with explicit commands (`config interface ip remove`, `config interface vrf unbind`, `config vlan member del`, `config vlan del`). `config vrf del Vrf_sag01` runs only after a check that no interface other than `Vlan3092` is bound to it, because it also removes the IP configuration of every interface bound to the VRF ([config/main.py L8900-L8910](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L8900-L8910)) | No `Vlan3091` to `Vlan3094` netdev; no `Vrf_sag01` |
| `/etc/sonic/config_db.json` (TC-7.1, TC-7.2, TC-7.5, TC-7.7) | Copy `/etc/sonic/config_db.json.sag_bak` back; remove the backup | Same `sha256sum` as at preflight |
| Running CONFIG_DB | Compare `VLAN`, `VLAN_MEMBER`, `VLAN_INTERFACE`, `VRF`, `SAG`, `INTERFACE`, `PORTCHANNEL_INTERFACE` of `sonic-cfggen -d --print-data` with `/etc/sonic/sag_running_pre.json`. If they differ (for example after a reload in a failed rollback), run `config reload -y /etc/sonic/sag_running_pre.json` and compare again; then remove the file | The tables equal the preflight snapshot |

`config save` without a file name is used only in TC-7.1, TC-7.2 and TC-7.7 (and by the warm reboot finalizer in TC-7.5), always after the preflight backups. Service restarts in the module: TC-7.1 `config reload` (1), TC-7.3 swss restart through `restart_service_with_startlimit_guard()` (1), up to 2 more guarded swss restarts for the stale-route restore (after TC-2.6 and TC-8.2), one warm and one cold reboot; the guard resets the failed state and backs off when the start limit is hit; `config reload` runs `systemctl reset-failed` before it restarts the services ([config/main.py L2596-L2601](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L2596-L2601)). No single swss daemon is restarted.
## Related DUT CLI Commands

| Command | Use |
| ------- | --- |
| `config static-anycast-gateway mac_address add <mac>` / `del` | Set or delete the gateway MAC |
| `config vlan static-anycast-gateway enable <vid>` / `disable <vid>` | Set the flag of `VLAN_INTERFACE\|Vlan<vid>` |
| `show static-anycast-gateway` | Gateway MAC and enabled VLAN interfaces (CONFIG_DB) |
| `show vlan brief` | `Static Anycast Gateway` column |
| `config vlan proxy_arp <vid> enabled\|disabled` | A non-SAG change of the VLAN interface row (TC-4.4) |
| `config apply-patch <file>` | GCU |
| `ip`, `bridge`, `sonic-db-cli` | Kernel and DB state |

## Test Cases

Click errors exit with code 2 and end with `Error: <message>`; the cases check only the exit code and the `Error:` line. "Unchanged" means the CONFIG_DB, APPL_DB, kernel and ASIC_DB state of the checks above is the same as before the step. Each case ends with Z. For each case, "Fails when" names the wrong behavior the checks catch.

### 1. CLI, CONFIG_DB and show

#### TC-1.1 Add the gateway MAC

1. `sudo config static-anycast-gateway mac_address add 00:ab:cd:00:30:91`.
2. `sonic-db-cli CONFIG_DB HGETALL "SAG|GLOBAL"`; `show static-anycast-gateway`.
3. Check A for `SAG_TABLE:GLOBAL`, K(3091, system MAC), R(3091, system MAC), L(default VR, `MAC_A`, absent), U.

Expected:

- Step 1 exits 0 with no output.
- `SAG|GLOBAL` = `{'gateway_mac': '00:ab:cd:00:30:91'}`; `SAG_TABLE:GLOBAL` = `{'gateway_mac': '00:ab:cd:00:30:91'}`.
- No VLAN is enabled, so the MAC is not shown (G-13):

  ```text
  Static Anycast Gateway Information
  MacAddress    Interfaces
  ------------  ------------
  ```

- Kernel, RIF and routes unchanged: the MAC alone changes nothing (`updateSagMac()` acts only on rows with the flag `true`).

Fails when: the CLI does not write CONFIG_DB, intfmgrd does not write APPL_DB, or a MAC without an enabled VLAN changes a VLAN.

#### TC-1.2 CLI input checks

Run each command in the table and check the result.

| Precondition | Command | Expected |
| ------------ | ------- | -------- |
| none | `mac_address add zz:11:22:33:44:55` | Exit 2, `Error: static-anycast-gateway MAC address zz:11:22:33:44:55 format is not valid.` |
| none | `mac_address add 00:11:22:33:44` | Exit 2, same message with `00:11:22:33:44` |
| none | `mac_address add 01:00:5e:00:00:01` | Exit 2, `Error: static-anycast-gateway MAC address 01:00:5e:00:00:01 is multicast, only allow unicast.` |
| none | `mac_address add ff:ff:ff:ff:ff:ff` | Exit 2, multicast message |
| `MAC_A` set | `mac_address add 00:ab:cd:00:30:92` | Exit 2, `Error: static-anycast-gateway MAC address 00:ab:cd:00:30:92 already exists. Remove it first` (the new MAC is named, G-13); `SAG\|GLOBAL` still `MAC_A` |
| none | `mac_address del` | Exit 2, `Error: static-anycast-gateway MAC address not found.` |
| `MAC_A` set, flag `true` on 3091 and 3092 | `mac_address del` | Exit 2, `Error: static-anycast-gateway MAC address is in use by VLAN interfaces: Vlan3091, Vlan3092` (sorted) |
| none | `vlan static-anycast-gateway enable 3091` | Exit 2, `Error: static-anycast-gateway requires SAG GLOBAL gateway_mac to be configured`; no flag written |
| `MAC_A` set | `vlan static-anycast-gateway enable 3093` (VLAN without VLAN interface) | Exit 2, `Error: Interface Vlan3093 does not exist` |
| `MAC_A` set | `vlan static-anycast-gateway enable 4000` (no VLAN) | Exit 2, `Error: Interface Vlan4000 does not exist` |
| `MAC_A` set, flag `true` on 3091 | `vlan static-anycast-gateway enable 3091` | Exit 2, `Error: static-anycast-gateway is already enabled` |
| flag absent on 3091 | `vlan static-anycast-gateway disable 3091` | Exit 2, `Error: static-anycast-gateway is already disabled` |
| none | `vlan static-anycast-gateway enable abc` | Exit 2, the `Error:` line contains `is not a valid integer` (click type check; the rest of the text depends on the click version) |

For every row: CONFIG_DB `SAG` and `VLAN_INTERFACE` unchanged, kernel and ASIC unchanged.

Fails when: a bad input reaches CONFIG_DB, or a precondition check is missing.

#### TC-1.3 Non-colon MAC formats are rejected or normalized

1. For each of `00-ab-cd-00-30-91`, `00ab.cd00.3091`, `00abcd003091`, `0:ab:cd:0:30:91`, `00:AB:CD:00:30:91`: run `sudo config static-anycast-gateway mac_address add <value>`, read `SAG|GLOBAL`, then `sonic-db-cli CONFIG_DB DEL "SAG|GLOBAL"`.

Expected (YANG type `yang:mac-address`, [Configuration.md L2685-L2696](https://github.com/sonic-net/sonic-buildimage/blob/37d21e618824151c4d1611d09e359ef465698a6e/src/sonic-yang-models/doc/Configuration.md?plain=1#L2685-L2696)): either exit 2, or exit 0 with `gateway_mac` = `00:ab:cd:00:30:91` or `00:AB:CD:00:30:91` (colon form). The upper-case colon form is valid YANG and must be accepted.

Fails when: CONFIG_DB holds a value that YANG rejects. On master and `202611` the first four values are stored as typed (G-1); this case is the only check of G-1.

#### TC-1.4 Enable and disable through the CLI

1. Add `MAC_A`. `sudo config vlan static-anycast-gateway enable 3091`; then `enable 3092`.
2. `sonic-db-cli CONFIG_DB HGET "VLAN_INTERFACE|Vlan3091" static_anycast_gateway`; same for 3092; `show static-anycast-gateway`; `show vlan brief`.
3. `sudo config vlan static-anycast-gateway disable 3091`; repeat step 2.

Expected:

- Each command exits 0 and prints `static-anycast-gateway setting saved to ConfigDB`.
- After step 1: both flags `true`; `show static-anycast-gateway` prints the header lines and two rows, `00:ab:cd:00:30:91  Vlan30xx` and `                   Vlan30yy`, in any order of the two VLANs (CONFIG_DB key order, so the test compares the set of VLAN names and that the MAC is on the first row only):

  ```text
  Static Anycast Gateway Information
  MacAddress         Interfaces
  -----------------  ------------
  00:ab:cd:00:30:91  Vlan3091
                     Vlan3092
  ```

- `show vlan brief`: `Static Anycast Gateway` = `enabled` for 3091 and 3092, `disabled` for 1000, 3093 and 3094.
- After step 3: 3091 flag `false`, `show vlan brief` `disabled` for 3091, `show static-anycast-gateway` has only `Vlan3092` (with the MAC).
- E(3091, default VR, `MAC_A`) after step 1 and D(3091, default VR, `MAC_A`) after step 3 (details in sections 3 and 4).

Fails when: the CLI writes another value, or `show` does not follow CONFIG_DB.

#### TC-1.5 Gateway MAC delete after disable

1. From TC-1.4 step 3, `sudo config vlan static-anycast-gateway disable 3092`, then `sudo config static-anycast-gateway mac_address del`.

Expected: both exit 0; `SAG|GLOBAL` and `SAG_TABLE:GLOBAL` gone; D(3091, ...), D(3092, `VRF_S` VR, ...); L(any VR, `MAC_A`, absent); U.

Fails when: the delete leaves APPL_DB, kernel or ASIC state of the MAC.

#### TC-1.6 Warning when the flag is set without a gateway MAC

The CLI and YANG cannot create this state (N2). It comes from a direct write, a `config load` or an old saved file.

1. No `SAG|GLOBAL`. `sonic-db-cli CONFIG_DB HSET "VLAN_INTERFACE|Vlan3091" static_anycast_gateway true`.
2. `show static-anycast-gateway`; `show vlan brief`.
3. Check K(3091, system MAC), R(3091, system MAC), no new `fe80::` route key, A(3091, `true`, -) (the `mac_addr` field is not checked: this SET does not write it).

Expected:

- Step 2, exit 0, exactly (from [show/main.py L2699-L2703](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/show/main.py#L2699-L2703) and [tests/sag_test.py L15-L20](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/tests/sag_test.py#L15-L20)):

  ```text
  Static Anycast Gateway Information
  Warning: static-anycast-gateway is enabled on VLAN interfaces but SAG gateway_mac is not configured
  MacAddress    Interfaces
  ------------  ------------
  ```

- `show vlan brief` shows `enabled` for 3091 (it reads only the flag).
- Kernel and RIF keep the system MAC; no new LL route. orchagent logs `SAG MAC not set, doing nothing in VRF <vrf> in add` (NOTICE, [intfsorch.cpp L1296-L1300](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L1296-L1300)).

Fails when: the warning is missing, or a daemon applies some MAC without `SAG|GLOBAL`. Restore: `HDEL` the field.

### 2. YANG and GCU

All patches are applied with `apply_patch()` and checked with `expect_op_success()` or `expect_op_failure()` ([gu_utils.py L119-L217](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/common/gu_utils.py#L119-L217)), inside a checkpoint. The SAG table is added and removed at `/SAG`: a key-level remove that empties a table is rewritten by GCU on master ([sonic-utilities PR 4856](https://github.com/sonic-net/sonic-utilities/pull/4856)) but not on `202611` (sonic-utilities `e01741e3`), and a table-level path works on both.

#### TC-2.1 GCU adds the MAC and enables in one patch

1. Apply:

   ```json
   [
     {"op": "add", "path": "/SAG", "value": {"GLOBAL": {"gateway_mac": "00:ab:cd:00:30:91"}}},
     {"op": "add", "path": "/VLAN_INTERFACE/Vlan3091/static_anycast_gateway", "value": "true"}
   ]
   ```

2. Check E(3091, default VR, `MAC_A`) and U.
3. Apply `[{"op": "replace", "path": "/VLAN_INTERFACE/Vlan3091/static_anycast_gateway", "value": "false"}, {"op": "remove", "path": "/SAG"}]`.

Expected: both patches succeed. The target configs are valid; GCU orders the moves so that each step is valid (`SAG` before the flag in step 1, the flag before the `SAG` removal in step 3). This order is derived from the GCU design (each move is validated), not run. After step 3: D(3091, default VR, `MAC_A`), no `SAG|GLOBAL`.

Fails when: GCU applies the flag before `SAG` (the `must` fails), or the daemons do not react to GCU writes like to the CLI.

#### TC-2.2 GCU rejects invalid SAG config

Each patch must fail (`expect_op_failure()`), with `Given patch will produce invalid config` in the output, and CONFIG_DB unchanged.

| Precondition | Patch | Rule |
| ------------ | ----- | ---- |
| none | add `/SAG` `{"global": {"gateway_mac": "00:ab:cd:00:30:91"}}` | Key pattern `GLOBAL` (message `SAG entry name must be GLOBAL`) |
| none | add `/SAG` `{"GLOBAL": {"gateway_mac": "00-ab-cd-00-30-91"}}` | `yang:mac-address` pattern |
| none | add `/SAG` `{"GLOBAL": {"gateway_mac": "00:ab:cd:00:30"}}` | Pattern |
| none | add `/SAG` `{"GLOBAL": {}}` | `gateway_mac` is mandatory |
| none | add `/VLAN_INTERFACE/Vlan3091/static_anycast_gateway` `true` | `must`: `static_anycast_gateway requires SAG GLOBAL gateway_mac to be configured` |
| `MAC_A`, flag `true` on 3091 | remove `/SAG` | Same `must` |
| `MAC_A` | add `/VLAN_INTERFACE/Vlan3091/static_anycast_gateway` `yes` | `boolean_type` pattern |
| none | add `/VLAN_INTERFACE/Vlan3091/static_anycast_gateway` `False` | Same `must` (only `'false'` passes it, G-3) |

The test asserts the stable token `Given patch will produce invalid config`, and the `error-message` text where the table names one; the rest of the libyang text is not asserted (it differs between libyang versions).

Fails when: an invalid value reaches CONFIG_DB through GCU.

#### TC-2.3 GCU rejects a multicast or all-zero gateway MAC

1. Apply add `/SAG` `{"GLOBAL": {"gateway_mac": "01:00:5e:00:00:01"}}`; then the same with `00:00:00:00:00:00`.

Expected: both fail and CONFIG_DB is unchanged, as the CLI does for multicast (TC-1.2). On master and `202611` YANG accepts both (G-2); this case is the only check of G-2.

#### TC-2.4 A flag value that YANG accepts and intfmgrd does not

1. `MAC_A` set. Apply add `/VLAN_INTERFACE/Vlan3091/static_anycast_gateway` `True`.
2. Read the syslog, `show vlan brief`, K(3091, ...), R(3091, ...).

Expected: either GCU rejects `True`, or SAG is enabled (E(3091, default VR, `MAC_A`)). On master and `202611` GCU accepts it, intfmgrd logs `invalid SAG config "True", it should be "true" or "false"` (ERR, tag `intfmgrd`, [intfmgr.cpp L1124-L1126](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L1124-L1126)), the kernel and RIF keep the system MAC and `show vlan brief` shows `disabled` (G-3). This case is the only check of G-3.

#### TC-2.5 GCU replaces the gateway MAC while enabled: kernel, FDB and RIF

1. `MAC_A`, enable 3091 and 3092 through the CLI. Check E(3091, default VR, `MAC_A`). This setup and step 2 are shared with TC-2.6 (one replace).
2. Apply `[{"op": "replace", "path": "/SAG/GLOBAL/gateway_mac", "value": "00:ab:cd:00:30:92"}]`.
3. Check K(3091, `MAC_B`), K(3092, `MAC_B`), F(3091, `MAC_B`, present), F(3091, `MAC_A`, absent), same for 3092, A(3091, `true`, `MAC_B`), R(3091, `MAC_B`), R(3092, `MAC_B`), `SAG_TABLE:GLOBAL` = `MAC_B`.

Expected: GCU succeeds (YANG allows a replace; the CLI does not, N2). All checks of step 3 pass: `updateSagMac()` deletes the old FDB entry and sets the new MAC ([intfmgr.cpp L1476-L1504](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L1476-L1504)).

Fails when: a VLAN keeps `MAC_A` in the kernel, the FDB or the RIF.

#### TC-2.6 GCU replace of the gateway MAC moves the LL routes

1. Steps 1 and 2 of TC-2.5.
2. Check L(default VR, `MAC_B`, present), L(`VRF_S` VR, `MAC_B`, present), L(default VR, `MAC_A`, absent), L(`VRF_S` VR, `MAC_A`, absent).

Expected: all four pass. On master and `202611` the `MAC_A` routes stay and no `MAC_B` route is created (G-4); this case is the only check of G-4. TC-2.5 and TC-2.6 share one setup (one replace, a class-scoped fixture) and one restore: disable both VLANs, delete the MAC, then the stale-route step of [Restore](#restore).

#### TC-2.7 GCU removes the flag field

1. `MAC_A`, enable 3091 through the CLI. Check E(3091, default VR, `MAC_A`).
2. Apply `[{"op": "remove", "path": "/VLAN_INTERFACE/Vlan3091/static_anycast_gateway"}]`.
3. Check D(3091, default VR, `MAC_A`) without its A part, and check `INTF_TABLE:Vlan3091` `mac_addr` = `00:00:00:00:00:00`.

Expected: GCU succeeds (the leaf has a default). The removed field means `false`, so the state is the disabled state. On master and `202611` the RIF gets the system MAC but the kernel keeps `MAC_A`, the FDB entry stays and the LL route stays (G-5); this case is the only check of G-5. Restore: a MAC delete cannot repair the VLAN, because `updateSagMac()` acts only on rows whose flag is still `true` ([intfmgr.cpp L1129-L1134](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L1129-L1134), [L1473-L1505](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L1473-L1505)). While `MAC_A` still exists, run `config vlan static-anycast-gateway enable 3091` and `disable 3091`, then delete the MAC; check K(3091, system MAC), F(3091, `MAC_A`, absent) and L(default VR, `MAC_A`, absent) before the next case.

#### TC-2.8 GCU rejects a VLAN interface row for a VLAN that does not exist

1. `MAC_A` set. Apply add `/VLAN_INTERFACE/Vlan4000` `{"static_anycast_gateway": "true"}`.

Expected: fails (`leafref` of `VLAN_INTERFACE_LIST` `name`, [sonic-vlan.yang L106-L111](https://github.com/sonic-net/sonic-buildimage/blob/37d21e618824151c4d1611d09e359ef465698a6e/src/sonic-yang-models/yang-models/sonic-vlan.yang#L106-L111)); no `VLAN_INTERFACE|Vlan4000`.

Fails when: a flag can be set on a VLAN that does not exist.

### 3. Kernel (intfmgrd)

#### TC-3.1 Enable: Vlan netdev, bridge FDB, link-local

1. Record the `ip -6 addr` and `ip -4 addr` output of `Vlan3091`. Add `MAC_A`, `config vlan static-anycast-gateway enable 3091`.
2. Check K(3091, `MAC_A`), F(3091, `MAC_A`, present), K(1000, system MAC), A(3091, `true`, `MAC_A`).

Expected:

- `/sys/class/net/Vlan3091/address` = `00:ab:cd:00:30:91`; `/sys/class/net/Bridge/address` = system MAC (the `Bridge` and other VLANs keep it).
- `bridge fdb show dev Bridge` has one line with `00:ab:cd:00:30:91`, `vlan 3091` and `permanent` (the command is `bridge fdb replace <mac> dev Bridge vlan <id> permanent`, [intfmgr.cpp L171-L172](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L171-L172)). Without this entry the bridge does not pass frames for `MAC_A` up to the Vlan netdev.
- `ip -6 addr show dev Vlan3091 scope link` lists only `fe80::2ab:cdff:fe00:3091/64`, not `LL_SYS`, without `tentative` (N4).
- The global addresses `198.51.100.1/24` and `2001:db8:3091::1/64` are still on `Vlan3091` (`keep_addr_on_down=1`, IPv4 is kept on down).

Fails when: the MAC is set on the wrong device, the FDB entry is missing, or the link-local address is not regenerated.

#### TC-3.2 Disable: back to the system MAC

1. From TC-3.1, `config vlan static-anycast-gateway disable 3091`.
2. Check K(3091, system MAC), F(3091, `MAC_A`, absent), A(3091, `false`, `00:00:00:00:00:00`).

Expected: all pass; the only link-local address is `LL_SYS/64`; the global addresses are still there ([intfmgr.cpp L1111-L1123](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L1111-L1123)).

Fails when: the disable leaves `MAC_A` in the kernel or the FDB.

#### TC-3.3 Gratuitous ARP on enable and disable

1. On PTF, start a sniffer on the port of `PORT_T` for ARP with VLAN tag 3091.
2. `config vlan static-anycast-gateway enable 3091` (with `MAC_A` set). Wait 5 s.
3. `config vlan static-anycast-gateway disable 3091`. Wait 5 s.

Expected (N5; the kernel sends at the up event, so 5 s is this plan's margin):

- After step 2: at least one ARP with VLAN 3091, Ethernet source `00:ab:cd:00:30:91`, `hwsrc` = `00:ab:cd:00:30:91`, `psrc` = `pdst` = `198.51.100.1`.
- After step 3: the same with the system MAC.
- No GARP with `198.51.100.1` and VLAN 1000.

Fails when: hosts are not told about the MAC change, or the announcement uses the old MAC.

Platform: needs PTF; runs on KVM because the kernel's frames leave through the `vs` taps.

### 4. APPL_DB and ASIC_DB (orchagent)

#### TC-4.1 Enable: RIF source MAC and LL route

1. Record the RIF OID of 3091 (R) and the `fe80::` route keys.
2. Add `MAC_A`, enable 3091.
3. Check R(3091, `MAC_A`), L(default VR, `MAC_A`, present), U, and the RIF OID.

Expected:

- `SAI_ROUTER_INTERFACE_ATTR_SRC_MAC_ADDRESS` = `00:AB:CD:00:30:91`; the RIF OID is the one of step 1 (the attribute is set, the RIF is not re-created, [intfsorch.cpp L1096-L1105](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L1096-L1105)).
- One new route key, `"dest":"fe80::2ab:cdff:fe00:3091/128"` in the default VR, `SAI_PACKET_ACTION_FORWARD`, next hop = CPU port.
- `Vlan1000` RIF MAC, `LL_SYS/128`, `fe80::/10` and the IP2ME routes of 3091 unchanged.
- Syslog: `Set router interface mac 00:ab:cd:00:30:91 for port Vlan3091 success` (NOTICE, [intfsorch.cpp L1119-L1120](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L1119-L1120)).

Fails when: the RIF keeps the system MAC, the RIF is re-created (its neighbors and routes would flap), or the LL route is missing or in the wrong VR.

#### TC-4.2 Disable: RIF and route

1. From TC-4.1, disable 3091.

Expected: R(3091, system MAC), L(default VR, `MAC_A`, absent), same RIF OID, U.

Fails when: the RIF keeps `MAC_A` or the route stays after the last disable.

#### TC-4.3 Two VLANs in one VR share the route

1. Add `MAC_A`, enable 3091 and 3094 (both in the default VRF).
2. Disable 3091. Check L(default VR, `MAC_A`, present), R(3094, `MAC_A`).
3. Disable 3094. Check L(default VR, `MAC_A`, absent).

Expected: after step 1 exactly one route key for `LL_A` in the default VR; syslog has `Ref count (2) for link local ipv6 route fe80::2ab:cdff:fe00:3091/128` (NOTICE, [intfsorch.cpp L1317-L1322](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L1317-L1322)). Step 2: the route stays. Step 3: the route is gone.

Fails when: the first disable removes the route that the other VLAN still uses, or the last one does not remove it.

#### TC-4.4 Disable after another change of the VLAN interface row

1. Add `MAC_A`, enable 3091. Check E(3091, default VR, `MAC_A`).
2. Start `sudo timeout 20 ip -o monitor link dev Vlan3091` in the background with output to `/tmp/sag_mon.txt`. Run `sonic-db-cli CONFIG_DB HSET "VLAN_INTERFACE|Vlan3091" proxy_arp disabled` (a valid YANG value that changes nothing: intfmgrd writes `0` to the `proxy_arp_pvlan` and `proxy_arp` sysctls of `Vlan3091`, [intfmgr.cpp L684-L715](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L684-L715), and IntfsOrch returns early because proxy ARP is already off, [intfsorch.cpp L394-L408](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L394-L408)). The CLI `config vlan proxy_arp` is not used, because it also renders `/etc/ndppd.conf`, may add a supervisor program and restarts ndppd in the swss container ([config/vlan.py L255-L284, L303-L305](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/vlan.py#L255-L305)). Wait until the monitor ends.
3. Disable 3091. Check L(default VR, `MAC_A`, absent).

Expected: step 3 passes: no LL route remains after the last disable. On master and `202611` the route stays (G-6): step 2 sends `INTF_TABLE` with `static_anycast_gateway` `true` again and the count becomes 2. This case is the only check of G-6 at run time.

Recorded, not asserted (G-11): whether `/tmp/sag_mon.txt` shows `Vlan3091` going down and up during step 2. Remove `/tmp/sag_mon.txt` in `finally`. Restore: `HDEL` the `proxy_arp` field.

#### TC-4.5 VLAN table update keeps the gateway MAC on the RIF

1. Add `MAC_A`, enable 3091. Check R(3091, `MAC_A`).
2. Apply `[{"op": "add", "path": "/VLAN/Vlan3091/description", "value": "sag-test"}]` ([sonic-vlan.yang L278-L282](https://github.com/sonic-net/sonic-buildimage/blob/37d21e618824151c4d1611d09e359ef465698a6e/src/sonic-yang-models/yang-models/sonic-vlan.yang#L278-L282)).
3. Check R(3091, `MAC_A`) after 30 s.

Expected: R passes. On master and `202611` the RIF MAC becomes the system MAC (G-7) while K(3091, `MAC_A`) still passes; this case is the only check of G-7. Restore: remove the description.

### 5. MAC change and enable/disable lifecycle

#### TC-5.1 MAC change through the CLI

1. Add `MAC_A`, enable 3091 and 3092. Check E(3091, default VR, `MAC_A`), E(3092, `VRF_S` VR, `MAC_A`).
2. Disable 3091 and 3092, `mac_address del`, `mac_address add 00:ab:cd:00:30:92`, enable 3091 and 3092 (each command exits 0).
3. Check E(3091, default VR, `MAC_B`), E(3092, `VRF_S` VR, `MAC_B`), F(3091, `MAC_A`, absent), F(3092, `MAC_A`, absent), L(both VRs, `MAC_A`, absent), U.

Expected: all pass; nothing of `MAC_A` remains. If L(`MAC_B`, present) fails, compare the order of the `SAG_TABLE` and `INTF_TABLE` NOTICE lines in the syslog (G-9) before reporting.

Fails when: the old MAC stays anywhere, or the new MAC is not programmed after a CLI change sequence.

#### TC-5.2 Repeated enable and disable

1. Add `MAC_A`. Repeat 5 times: enable 3091, check E(3091, default VR, `MAC_A`), disable 3091, check D(3091, default VR, `MAC_A`).
2. Delete the MAC.

Expected: every check passes in every round; at the end the `fe80::` route keys equal the module record, `bridge fdb show dev Bridge` has no `MAC_A` line, and the RIF OID of 3091 is the one before step 1. 5 rounds is this plan's choice: enough to see a leak that grows per round, each round takes about 10 s (estimate, not measured).

Fails when: a route, an FDB entry or a RIF leaks per cycle.

### 6. Ordering, removal and VRF

#### TC-6.1 Removing the last IP removes SAG

1. Add `MAC_A`, enable 3091. Check E(3091, default VR, `MAC_A`).
2. `sudo config interface ip remove Vlan3091 198.51.100.1/24`. Check E(3091, default VR, `MAC_A`), with K requiring only `IP_A6` on the netdev (the IPv6 address is still there, so the row stays).
3. `sudo config interface ip remove Vlan3091 2001:db8:3091::1/64`.
4. Check: no `VLAN_INTERFACE|Vlan3091` (the CLI deletes the row, G-12); no `INTF_TABLE:Vlan3091`; no RIF for VLAN 3091; K(3091, system MAC) without the IP part; F(3091, `MAC_A`, absent); L(default VR, `MAC_A`, absent); `show static-anycast-gateway` has no `Vlan3091`.
5. Add both IPs again. Check D(3091, default VR, `MAC_A`) without the A part: the new row has no flag.

Expected: all pass ([intfmgr.cpp L1170-L1219](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L1170-L1219), [intfsorch.cpp L653-L668](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L653-L668)). Step 5 documents G-12.

Fails when: the deleted interface leaves the gateway MAC in the kernel, the FDB or the ASIC.

#### TC-6.2 Flag set before the gateway MAC, then the VLAN interface is removed

1. No `SAG|GLOBAL`. `sonic-db-cli CONFIG_DB HSET "VLAN_INTERFACE|Vlan3091" static_anycast_gateway true`. Wait until APPL_DB `INTF_TABLE:Vlan3091` has `static_anycast_gateway` `true` and the syslog (after the case marker) has the orchagent NOTICE `SAG MAC not set, doing nothing in VRF <vrf> in add`. Only then go on: if intfmgrd handled the flag after the MAC was added, it would read `SAG|GLOBAL` in `doIntfGeneralTask()` and set `m_sagIntfList` ([intfmgr.cpp L1094-L1100](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L1094-L1100)), and the case would not see G-8.
2. `sudo config static-anycast-gateway mac_address add 00:ab:cd:00:30:91`. Check K(3091, `MAC_A`), F(3091, `MAC_A`, present), R(3091, `MAC_A`).
3. Remove both IPs of `Vlan3091` (the row is deleted, TC-6.1).
4. Check K(3091, system MAC) without the IP part and F(3091, `MAC_A`, absent).

Expected: step 2 passes (`updateSagMac()` programs the VLAN). Step 4 passes. On master and `202611` the kernel keeps `MAC_A` and the FDB entry (G-8); this case is the only check of G-8. Restore: add `IP_A4` and `IP_A6` back, then `config vlan static-anycast-gateway enable 3091` and `disable 3091` (`MAC_A` is still set; the disable path does not depend on `m_sagIntfList`, [intfmgr.cpp L1111-L1123](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L1111-L1123)), then delete the MAC; check K(3091, system MAC) and F(3091, `MAC_A`, absent).

#### TC-6.3 VRF-bound VLAN interface

1. Add `MAC_A`, enable 3091 (default VRF) and 3092 (`VRF_S`).
2. Check E(3092, `VRF_S` VR, `MAC_A`), E(3091, default VR, `MAC_A`); `ip -d link show dev Vlan3092` shows `master Vrf_sag01`; exactly one `LL_A` route key per VR (2 in total).
3. Disable 3092. Check D(3092, `VRF_S` VR, `MAC_A`); L(default VR, `MAC_A`, present); E(3091, default VR, `MAC_A`).
4. Remove both IPs of `Vlan3092` and enable 3092 again. Check that `VLAN_INTERFACE|Vlan3092` still exists (bound to a VRF, so the CLI keeps the row) and E(3092, `VRF_S` VR, `MAC_A`) without the IP part.

Expected: all pass. The VR of each route follows the VRF of the interface ([intfsorch.cpp L1027-L1044](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L1027-L1044)). Restore: disable, add the IPs back.

Fails when: the route goes to the default VR for a VRF interface, one VRF's disable removes the other VRF's route, or a VRF-bound row loses SAG when its IPs go.

### 7. Persistence

In each case of this section the state before the event is: `MAC_A`, 3091 and 3092 enabled, E checks passing. "Full check" = E(3091, default VR, `MAC_A`), E(3092, `VRF_S` VR, `MAC_A`), U, `show static-anycast-gateway` with both VLANs, and no other `fe80::` route key than the module record plus the two `LL_A` keys. RIF and VR OIDs are read again after the event; they are not compared with the old ones.

#### TC-7.1 `config save` and `config reload`

1. Back up `config_db.json` (Restore). `sudo config save -y`; in the file, the `Vlan3091` and `Vlan3092` rows of `VLAN_INTERFACE` have `static_anycast_gateway` `true` and the file has `"SAG": {"GLOBAL": {"gateway_mac": "00:ab:cd:00:30:91"}}`.
2. `config_reload(duthost, safe_reload=True)` ([config_reload.py L361](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/common/config_reload.py#L361)).
3. Full check.

Expected: full check passes. CONFIG_DB comes from the file; swss starts cold, vlanmgrd re-creates the `Bridge` and the Vlan netdevs with the system MAC, and intfmgrd applies the gateway MAC from CONFIG_DB.

Fails when: SAG is not restored from the saved file, or the boot-time order of `SAG` and `VLAN_INTERFACE` processing loses the MAC or the route.

#### TC-7.2 Saved file with a gateway MAC that YANG rejects

1. The module backup of `config_db.json` exists (Restore). Disable 3091 and 3092, delete the MAC. `sudo config static-anycast-gateway mac_address add 00-ab-cd-00-30-91` (accepted on master, G-1); `sudo config save -y`.
2. `sudo config reload -y`.

Expected: step 2 exits 1 with `/etc/sonic/config_db.json fails YANG validation! Error:` and `Aborted!` before any service stops (`config_file_yang_validation()` raises `click.Abort` itself, [config/main.py L1944-L1947](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L1944-L1947), called at [config/main.py L2413-L2456](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L2413-L2456)); `systemctl is-active swss` stays `active` and its `ActiveEnterTimestamp` does not change. If step 1 is refused (G-1 fixed), the case writes the same value with `sonic-db-cli` before `config save`, so it still checks the reload guard. Then copy the backup back at once, so that no later reboot loads this file.

Fails when: `config reload` loads a file that YANG rejects.

#### TC-7.3 swss restart

1. `restart_service_with_startlimit_guard(duthost, "swss")` ([dut_utils.py L170](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/common/helpers/dut_utils.py#L170)); wait for the critical processes.
2. Full check.

Expected: passes. CONFIG_DB (not saved) is kept; APPL_DB and ASIC_DB are rebuilt.

Fails when: SAG state is lost or doubled after a cold swss start.

#### TC-7.4 Disable after the swss restart removes the LL route

1. Runs right after TC-7.3, on the state that TC-7.3 leaves (3091 and 3092 enabled), with no restore between the two cases. Disable 3091.
2. Check L(default VR, `MAC_A`, absent).

Expected: passes. A failure means that intfmgrd sent `INTF_TABLE:Vlan3091` with the flag `true` twice during the start and IntfsOrch counted 2 references (G-6 at start, timing dependent). This case holds only that check.

#### TC-7.5 Warm reboot: kernel, FDB, RIF

1. `reboot(duthost, localhost, reboot_type='warm')` ([reboot.py L377](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/tests/common/reboot.py#L377)). No `config save` before it: warm reboot keeps CONFIG_DB through the Redis dump. The warm reboot sets `WARM_RESTART_ENABLE_TABLE|system`, and the finalizer runs `config save -y` at its end; both are restored from the preflight records (Restore). The checks of step 2 start after the finalizer is done (up to 360 s, Restore).
2. Check K, F, A and R of the full check for 3091 and 3092, U, and `show static-anycast-gateway`.

Expected: passes. The new kernel gets the Vlan netdevs from vlanmgrd and the gateway MAC from the intfmgrd warm replay; orchagent restores `INTF_TABLE` with `mac_addr` from the APPL_DB dump.

Fails when: the warm path does not replay SAG to the new kernel or the ASIC.

#### TC-7.6 Warm reboot: LL routes

1. On the boot of TC-7.5 (a module-scoped fixture does the warm reboot once; TC-7.5 and TC-7.6 both use it and TC-7.6 runs right after TC-7.5), check L(default VR, `MAC_A`, present) and L(`VRF_S` VR, `MAC_A`, present).

Expected: both pass. This case is separate because G-9 may make it fail after a warm reboot; if it fails, the syslog of the boot has `SAG MAC not set, doing nothing in VRF <vrf> in add` before the `SAG_TABLE` NOTICE `process key gateway_mac, value 00:ab:cd:00:30:91` ([intfsorch.cpp L1252](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/intfsorch.cpp#L1252)).

#### TC-7.7 Cold reboot

1. The module backup of `config_db.json` exists (Restore). `sudo config save -y`. `reboot(duthost, localhost, reboot_type='cold')`.
2. Full check.

Expected: passes; CONFIG_DB comes from the saved file.

Fails when: SAG does not survive a cold boot from the saved file.

### 8. Negative cases through direct CONFIG_DB writes

These states cannot be made with the CLI or GCU. They come from scripts, `config load` or old files, so the daemons must handle them.

#### TC-8.1 `SAG|GLOBAL` without `gateway_mac`

1. `sonic-db-cli CONFIG_DB HSET "SAG|GLOBAL" note x`.
2. Read the syslog; check `SAG_TABLE:GLOBAL`, K(3091, system MAC), R(3091, system MAC).
3. `show static-anycast-gateway`; `sudo config vlan static-anycast-gateway enable 3091`.

Expected: intfmgrd logs `gateway_mac field is missing in SAG configuration` (ERR, [intfmgr.cpp L1323-L1327](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/cfgmgr/intfmgr.cpp#L1323-L1327)); no `SAG_TABLE:GLOBAL`; nothing else changes. The enable fails with `requires SAG GLOBAL gateway_mac to be configured`. Restore: `DEL "SAG|GLOBAL"`.

Fails when: a row without a MAC is passed to APPL_DB or applied to a VLAN.

#### TC-8.2 Gateway MAC equal to the system MAC

1. `sudo config static-anycast-gateway mac_address add <system MAC>` (exit 0). Enable 3091.
2. Check K(3091, system MAC), R(3091, system MAC), L(default VR, system MAC, present) (this is `LL_SYS`).
3. Disable 3091; `mac_address del`.
4. Check L(default VR, system MAC, present): `LL_SYS/128` is still in the default VR.

Expected: either the CLI refuses the system MAC in step 1, or step 4 passes. On master and `202611`, step 1 is accepted, orchagent logs `Failed to create link local ipv6 route` and `Exception caught` (ERR) in step 1, and step 3 removes `LL_SYS/128` from the default VR (G-10); this case is the only check of G-10. LogAnalyzer ignores these ERR lines in this case only. Restore: the stale-route step of [Restore](#restore) (a guarded swss restart brings `LL_SYS/128` back).

### 9. Data plane (reference to the 2023 plan)

#### TC-9.1 The 2023 cases on the current CLI

Run IPv4 and IPv6 TC1 to TC5 of the [2023 plan](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/docs/testplan/SAG-test-plan.md) on `VID_A` and `VID_D` (host1 and host2 are the PTF hosts of the two VLANs; both are in the default VRF, so the routed cases work without route leaking between VRFs), with the four changes of [Relation to the 2023 SAG test plan](#relation-to-the-2023-sag-test-plan). After each 2023 step that changes SAG, also run the matching E or D check of this plan, so that a data plane failure can be tied to the kernel, the RIF or the route. On KVM this checks the kernel path; on hardware and VPP the ASIC path.

#### TC-9.2 Link-local gateway in a named VRF

1. `MAC_A`, enable 3092. On PTF (VLAN 3092 sub-interface), `ping -6 -c 3 -I <ptf intf> fe80::2ab:cdff:fe00:3091` and send an NS for `fe80::2ab:cdff:fe00:3091`.

Expected: 3 replies; the NA has `tgt` `fe80::2ab:cdff:fe00:3091` and the target link-layer option `00:ab:cd:00:30:91`. On hardware this needs the `LL_A` route in the `VRF_S` VR (N4), because a named VR has no `fe80::/10` CPU route.

Fails when: hosts in a named VRF cannot reach the link-local gateway that the kernel uses as the source of its NDs.

#### TC-9.3 Routed traffic after a VLAN table update (hardware and VPP)

1. `MAC_A`, enable 3091 and 3094 (both in the default VRF). From the PTF host of 3091 (ARP entry for `198.51.100.1` = `MAC_A`), send 100 UDP packets to `192.0.2.2` with destination MAC `MAC_A`; all 100 must reach the PTF host of 3094 (the baseline; if it fails, the case fails here, not as G-7). Then apply the description patch of TC-4.5 to `Vlan3091`.
2. After 30 s, send the same 100 packets again.

Expected: 100 packets reach the PTF host of 3094 in step 2 (tolerance 0; this plan's choice for a lossless single-flow test). On hardware and VPP with G-7, none arrive; on KVM the kernel routes them, so the case is skipped on `vs`. This case is the only data plane check of G-7. Restore: remove the description.

## Requirements Traceability

| HLD item | Cases |
| -------- | ----- |
| Global gateway MAC, per-VLAN knob ([L55-L56](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/sag/sag-HLD.md?plain=1#L55-L56)) | TC-1.1, TC-1.4, TC-2.1 |
| VLAN interface uses the gateway MAC instead of the CPU MAC; IP not changed ([L69-L71](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/sag/sag-HLD.md?plain=1#L69-L71)) | TC-3.1, TC-3.2, TC-4.1, TC-4.2 |
| IPv6 link-local route to me for the gateway MAC ([L73-L74](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/sag/sag-HLD.md?plain=1#L73-L74)) | TC-3.1, TC-4.1 to TC-4.4, TC-2.6, TC-6.3, TC-7.6, TC-8.2, TC-9.2 |
| Disabled by default ([L75](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/sag/sag-HLD.md?plain=1#L75)) | TC-1.1, TC-2.7, TC-6.1 |
| CONFIG_DB `SAG\|GLOBAL`, `static_anycast_gateway`; APPL_DB `SAG_TABLE` ([L84-L127](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/sag/sag-HLD.md?plain=1#L84-L127)) | TC-1.1, TC-1.4, TC-3.1 |
| CLI add, del, no in-place change, enable, disable ([L134-L220](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/sag/sag-HLD.md?plain=1#L134-L220)) | TC-1.2 to TC-1.5, TC-5.1 |
| `show static-anycast-gateway`, `show vlan brief` column ([L221-L253](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/sag/sag-HLD.md?plain=1#L221-L253)) | TC-1.1, TC-1.4, TC-1.6 |
| YANG ([L263-L321](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/sag/sag-HLD.md?plain=1#L263-L321)) | TC-2.1 to TC-2.8 |
| Warm and fast boot "No impacted" ([L326-L327](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/sag/sag-HLD.md?plain=1#L326-L327)) | TC-7.5, TC-7.6 (fast reboot: Q3) |
| System tests 1 and 2 ([L335-L349](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/sag/sag-HLD.md?plain=1#L335-L349)): kernel MAC, RIF MAC, IPv4/IPv6 IP2ME, trap to CPU, host learns the MAC, disable gives the CPU MAC | TC-3.1, TC-3.2, TC-4.1, TC-4.2 (U has the IP2ME routes), TC-9.1 |

## Automation Notes

- Module `tests/vlan/test_static_anycast_gateway.py` (proposed), `pytest.mark.topology('t0', 'm0', 'mx')`, skipped on dualtor.
- Feature gate: skip the module when `show static-anycast-gateway --help` exits non-zero (images before `202611`, N1).
- Cases TC-1.3, TC-2.3, TC-2.4, TC-2.6, TC-2.7, TC-4.4, TC-4.5, TC-6.2, TC-8.2 and TC-9.3 each check one gap (G-1 to G-10) and nothing else, so that a conditional `xfail` tied to the issue of that gap covers exactly that check. They are not marked until the issues exist; until then they fail on master and `202611`.
- TC-7.6 and TC-7.4 check timing-dependent paths (G-9, G-6). They hold only that check, so a failure does not hide other results.
- ASIC_DB reads use `sonic-db-cli ASIC_DB` with exact keys found by a `KEYS` pattern on the attribute values; no OID is compared across a reboot or a restart (R/L read again).
- Section 2 uses one GCU checkpoint per case; a failed rollback reloads the preflight running snapshot and re-applies the base configuration (Restore), not `rollback_or_reload()`.
- LogAnalyzer: expected ERR lines are ignored only in the case that expects them (TC-2.4, TC-8.1, TC-8.2, and the G-4 restore).
- PTF: VLAN sub-interfaces on the `PORT_T` PTF port for VLAN 3091, 3092 and 3094, created in the fixture and removed in `finally`.

## Open Questions for Reviewers

1. G-1 to G-10 are not filed yet. Should each be an issue in sonic-utilities (G-1, G-13), sonic-buildimage (G-2, G-3, G-14) or sonic-swss (G-4 to G-11), or is any of them intended?
2. TC-1.3, TC-2.3 and TC-2.4 expect "reject or normalize". Which is preferred: the CLI writes the canonical lower-case colon form, or it rejects other forms?
3. Fast reboot is not in section 7. CONFIG_DB survives it through the Redis dump and orchagent starts cold, as after a swss restart. Should TC-7.3 run once more after a fast reboot?
4. Dual ToR uses `VLAN|Vlan<id>` `mac`. vlanmgrd sets that MAC on the Vlan netdev and the `Bridge`, and intfmgrd sets the gateway MAC on the same netdev. Is SAG supported on dual ToR? If yes, a case is needed.
5. Sections 1, 2, 4 to 8 do not need PTF and could run on KVM t1-lag with VLANs without members. Is that worth a second PR-checker job?
6. N3 and G-11: should intfmgrd skip the down/up when the MAC does not change? Today `config vlan proxy_arp` on a SAG VLAN flushes its neighbors.

## References

- [SAG HLD](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/sag/sag-HLD.md)
- [2023 SAG test plan](https://github.com/sonic-net/sonic-mgmt/blob/bfbbc14dc803c5a1550c9f211d2e436a560c463b/docs/testplan/SAG-test-plan.md), [sonic-mgmt PR 5486](https://github.com/sonic-net/sonic-mgmt/pull/5486), [sonic-mgmt PR 5488](https://github.com/sonic-net/sonic-mgmt/pull/5488)
- Implementation: [sonic-swss PR 4615](https://github.com/sonic-net/sonic-swss/pull/4615), [sonic-utilities PR 4247](https://github.com/sonic-net/sonic-utilities/pull/4247), [sonic-buildimage PR 27543](https://github.com/sonic-net/sonic-buildimage/pull/27543)
- RIF MAC preference for VLAN ports: [sonic-swss PR 4816](https://github.com/sonic-net/sonic-swss/pull/4816)
- [Configuration.md SAG section](https://github.com/sonic-net/sonic-buildimage/blob/37d21e618824151c4d1611d09e359ef465698a6e/src/sonic-yang-models/doc/Configuration.md?plain=1#L2685-L2696)
