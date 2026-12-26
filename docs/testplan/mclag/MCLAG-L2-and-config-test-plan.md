# MCLAG L2 and Configuration Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/19/2026 | Khozema Miyaji | Initial version of test plan |
| 0.2 | 12/19/2026 | Khozema Miyaji | Review: no-op GCU patch as the validity check; heartbeat interval `keepalive_interval + 1` s (TC-2.2, TC-8.4); immediate session down on `iccpd` kill (TC-7.2); N16 table-creating write depends on the `jsonpatch` version; answers to Q1, Q2, Q3, Q6, Q7 moved into the plan; full links |
| 0.3 | 12/21/2026 | Khozema Miyaji | Review: N16 `JsonPointerException` also in TC-1.2 and the TC-1.3 CLI rows, setup rows created before validation is enabled, `202511` pins jsonpatch 1.34 or later; ACL path `OUT_PORTS` lists member ports and has no ASIC_DB entry until [sonic-swss#5234](https://github.com/sonic-net/sonic-swss/pull/5234) (TC-4.1, TC-4.4, N9); marked steps split into separate tests or parametrized cases (mark scope) |
| 0.4 | 12/24/2026 | Khozema Miyaji | Review follow-up (mark scope): the TC-4.6 duplicate check is a separate test (xfail N8, and N9 on ACL platforms), so the N8 mark no longer covers the `APPL_DB` `traffic_disable` check, whose sequence now follows the `iccpd` code (N8); TC-7.2 checks "Session up" after the restore in the unmarked test, because an `xfail` mark also covers a failure in fixture teardown |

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
| MCLAG | Multi-chassis link aggregation. Two switches (peers) present one LACP PortChannel to a client |
| ICCP | Inter-Chassis Communication Protocol (RFC 7275), the TCP session between the peers |
| `iccpd` | ICCP daemon in the `iccpd` container |
| `mclagsyncd` | Daemon in the `iccpd` container that connects `iccpd` with the SONiC databases |
| `mclagdctl` | Debug CLI of `iccpd` (`mclagdctl -i <domain> dump ...`) |
| Peer link | Link (port or PortChannel) between the peers that carries data traffic when needed |
| Keepalive link | L3 path between `source_ip` and `peer_ip` that carries the ICCP session |
| MCLAG interface | PortChannel that is a member of the MCLAG domain (`MCLAG_INTERFACE`) |
| Orphan port | Port or PortChannel connected to only one peer |
| Isolation | Filter on the peer link ingress that stops traffic from the peer link to MCLAG interfaces that are up on both peers |
| Unique IP | Per-peer IP address on a VLAN interface of an MCLAG VLAN (`MCLAG_UNIQUE_IP`) |
| GCU | Generic Config Updater (`config apply-patch`), which validates changes against the SONiC YANG models |
| PTF | Packet Test Framework host of the testbed |

## Introduction

### Objective

MCLAG lets a server or a downstream switch connect one LACP PortChannel to two SONiC switches, so that the loss of a switch or a link does not cut the client off. SONiC implements MCLAG with `iccpd` and `mclagsyncd` in the `iccpd` container, and with the MCLAG paths of `fdborch`, the isolation group orch, and `fdbsyncd` in `swss`.

The existing sonic-mgmt plan [`tests/mclag/MCLAG_Test_Plan.md`](https://github.com/sonic-net/sonic-mgmt/blob/41f26cdbbb1c4962b6461defcc9b170cd0ffe33f/tests/mclag/MCLAG_Test_Plan.md) (Rev 0.1) covers the L3 scenario only. This plan does not change it. It adds:

1. the configuration surface (`config mclag` CLI, YANG through GCU, CONFIG_DB) and the state that `iccpd` and `mclagsyncd` derive from it, which a single DUT can verify;
2. the L2 scenario: FDB sync, MAC move, peer link isolation, ARP and ND sync, unique IP;
3. failure and persistence events with L2 traffic: member, peer link and keepalive events, `iccpd` restart, config reload, reboot, warm reboot;
4. scale, logs, and the `mclagdctl` debug output.

## Feature Overview

### Configuration schema

[`sonic-mclag.yang`](https://github.com/sonic-net/sonic-buildimage/blob/5f8769ce782af66f5b5afa035a20ca70780c6ba9/src/sonic-yang-models/yang-models/sonic-mclag.yang) defines three tables:

```
MCLAG_DOMAIN|<domain_id>                  ; 1..4095, max-elements 1
    "source_ip"          : <IPv4>
    "peer_ip"            : <IPv4>
    "peer_link"          : <PORT or PORTCHANNEL name>     ; leafref union
    "keepalive_interval" : 1..60       (YANG default 1)
    "session_timeout"    : 1..3600     (YANG default 30, see N3)
    must (keepalive_interval * 3) <= session_timeout

MCLAG_INTERFACE|<domain_id>|<PortChannel>  ; leafrefs to MCLAG_DOMAIN and PORTCHANNEL
    "if_type"            : "PortChannel"

MCLAG_UNIQUE_IP|<Vlan>                     ; leafref to VLAN (2026-11-19), Vlan4095 refused,
    "unique_ip"          : "enable"        ; must: an MCLAG_DOMAIN exists
```

The CLI is [`config/mclag.py`](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/mclag.py):

```
config mclag add <domain_id> <source_ip> <peer_ip> [<peer_ifname>]
config mclag del <domain_id>
config mclag keepalive-interval <domain_id> <1-60>
config mclag session-timeout <domain_id> <3-3600>
config mclag member {add|del} <domain_id> <PortChannel>[,<PortChannel>...]
config mclag unique-ip {add|del} <Vlan>[,<Vlan>...]
```

There is no `show mclag` command. State is read with `mclagdctl` (a wrapper on the host runs `docker exec iccpd mclagdctl`) and from STATE_DB.

Example:

```json
{
    "MCLAG_DOMAIN": {
        "100": {
            "source_ip": "10.100.1.1",
            "peer_ip": "10.100.1.2",
            "peer_link": "PortChannel0100",
            "keepalive_interval": "1",
            "session_timeout": "15"
        }
    },
    "MCLAG_INTERFACE": {
        "100|PortChannel0001": {"if_type": "PortChannel"},
        "100|PortChannel0002": {"if_type": "PortChannel"}
    },
    "MCLAG_UNIQUE_IP": {
        "Vlan1000": {"unique_ip": "enable"}
    }
}
```

### Data path

```
CONFIG_DB MCLAG_DOMAIN / MCLAG_INTERFACE / MCLAG_UNIQUE_IP
   |  mclagsyncd (SubscriberStateTable) -> socket -> iccpd
   v
iccpd  <====== ICCP TCP session (source_ip <-> peer_ip) ======>  iccpd on the peer
   |  port state, role, system MAC, MACs, ARP/ND, isolation, learn mode
   v
mclagsyncd
   |-- STATE_DB  MCLAG_TABLE|<id>                  oper_status, role, system_mac, peer_mac
   |-- STATE_DB  MCLAG_LOCAL_INTF_TABLE|<po>       port_isolate_peer_link
   |-- STATE_DB  MCLAG_REMOTE_INTF_TABLE|<id>|<po> oper_status
   |-- APPL_DB   MCLAG_FDB_TABLE:Vlan<id>:<mac>    port, type      -> fdborch -> ASIC FDB
   |-- APPL_DB   ISOLATION_GROUP_TABLE:MCLAG_ISO_GRP (TYPE bridge-port, PORTS, MEMBERS)
   |             or APPL_DB ACL_TABLE:mclag + ACL_RULE_TABLE:mclag:mclag (OUT_PORTS, DROP)
   |-- APPL_DB   LAG_TABLE / PORT_TABLE learn_mode, LAG_TABLE traffic_disable
   v
fdborch: remote MACs with SAI_FDB_ENTRY_ATTR_ALLOW_MAC_MOVE; STATE_DB MCLAG_REMOTE_FDB_TABLE
   |  fdbsyncd
   v
Linux bridge FDB (remote MACs), kernel neighbors (ARP/ND synced by iccpd)
```

Behaviors from the source that the test cases depend on (permalinks in [References](#references)):

| Behavior | Source |
| -------- | ------ |
| `mclagsyncd` sends only changed domain attributes to `iccpd`. A removed `keepalive_interval` or `session_timeout` is sent as -1 and `iccpd` restores the default (1 s, 15 s). | `processMclagDomainCfg` in `mclaglink.cpp`; `mlacp_link_handler.c` |
| `iccpd` checks the session every scheduler loop: the session goes down when `now - last_heartbeat > session_timeout`. Keepalives are sent when `time(NULL) - heartbeat_send_time > keepalive_time`; `time()` counts whole seconds and the loop waits up to 100 ms, so one heartbeat is sent about every `keepalive_interval + 1` seconds (+-0.1 s). | `heartbeat_check`, `mlacp_sync_send_heartbeat`, `EPOLL_TIMEOUT_MSEC` |
| The isolation group is `MCLAG_ISO_GRP` of type `bridge-port`, `PORTS` = peer link, `MEMBERS` = MCLAG interfaces that are up on the peer. When no member is left, the group is deleted. The isolation group is used only when the `platform` environment variable of the `iccpd` container (the `asic_type`, exported by `iccpd.sh`) is Broadcom, Centec, Clounix, Marvell Prestera or Marvell Teralynx; every other platform, including `vs` and Mellanox, uses the ACL `mclag` with `OUT_PORTS` and `PACKET_ACTION` `DROP`. | `setPortIsolate`, `setPortIsolate_acl` |
| `STATE_DB MCLAG_TABLE` `role` is `active` or `standby` (lower case); `mclagdctl` prints `Active` or `Standby`. | `mclaglink.cpp` |
| `iccpd` and `mclagsyncd` are started by `iccpd.sh` (`mclagsyncd &`, then `iccpd`) under supervisord with `autorestart=false`, and the container has no `critical_processes` file, so a process that exits is not restarted. `iccpd.service` has `Requires=` and `After=` `swss.service`, so a `swss` restart also restarts `iccpd`. | `dockers/docker-iccpd`, `iccpd.service.j2` |
| `MCLAG_LOCAL_INTF_TABLE|<po>` `port_isolate_peer_link` is `true` or `false`; the row is deleted when the MCLAG interface is removed. | `mclaglink.cpp` |
| `mclagdctl -i <id> dump state` prints `The MCLAG's keepalive is: OK/ERROR`, `MCLAG info sync is: completed/incomplete`, `Domain id`, `Local Ip`, `Peer Ip`, `Peer Link Interface`, `Keepalive time`, `sesssion Timeout ` (sic), `Peer Link Mac`, `Role: Active/Standby/None`, `MCLAG Interface`, `Loglevel`. Other dumps: `arp`, `nd`, `mac`, `unique_ip`, `portlist local`, `portlist peer`, `debug counters`. | `mclagdctl.c` |
| `iccpd` handles SIGUSR1 as the warm-reboot notification: it tells the peer and increments the in-memory `Warmboot` debug counter (reset when `iccpd` restarts). The peer logs the warm-reboot messages at DEBUG level only; at session up `iccpd` logs the notice `ICCP session up: warm reboot yes/no, role active/standby`, where `yes` comes only from `SONIC_BOOT_TYPE=warm` in `/proc/cmdline`. On `master` nothing sends SIGUSR1 to `iccpd` (N11). The default `iccpd` log level is NOTICE. | `iccp_main.c`, `mlacp_link_handler.c`, `scheduler.c`, `logger.c` |

## Existing Coverage and Gap Analysis

| Area | Existing coverage | Gap closed by this plan |
| ---- | ----------------- | ----------------------- |
| L3 MCLAG on t0-mclag | [`test_mclag_l3.py`](https://github.com/sonic-net/sonic-mgmt/blob/41f26cdbbb1c4962b6461defcc9b170cd0ffe33f/tests/mclag/test_mclag_l3.py): keepalive state, teamd system id, member down/up, keepalive link down, session timeout 25 s, active down, standby down, peer link down (9 cases). Skipped for `asic_type in ['vs']` in `tests_mark_conditions.yaml` and listed in `pr_test_skip_scripts.yaml`, so it does not run in PR CI | none, referenced only |
| CLI argument handling | sonic-utilities `tests/mclag_test.py` with a mocked DB | on-device CLI vs YANG vs daemon (TC-1.x) |
| YANG | sonic-yang-models `tests/mclag.json` | GCU path on device, default values (TC-1.6, TC-1.11) |
| `fdborch` MCLAG paths | sonic-swss DVS `test_mclag_fdb.py` writes `APPL_DB MCLAG_FDB_TABLE` directly; `test_mclag_cfg.py` writes CONFIG_DB only; `test_acl_mclag.py` checks the ACL table | end-to-end ICCP FDB sync and MAC move (TC-3.x). sonic-vs has no `iccpd`, so ICCP is never run in CI |
| Peer link isolation | DVS ACL table creation only | isolation group content and data plane BUM checks (TC-4.x) |
| ARP/ND sync, unique IP, gateway MAC | none | TC-5.x |
| L2 failure events, restart, reload, warm reboot | none (L3 events only) | TC-6.x, TC-7.x |
| Scale, logs, `mclagdctl` | 24 MCLAG interfaces in L3 setup; `mclagdctl dump state` keepalive only | TC-8.x |

## Scope

### In scope

- `config mclag` CLI, GCU and `config load` paths for `MCLAG_DOMAIN`, `MCLAG_INTERFACE`, `MCLAG_UNIQUE_IP`, and the resulting `iccpd` and DB state.
- L2 MCLAG on the `t0-mclag` topology: ICCP session, roles, FDB sync, MAC move, isolation, ARP/ND sync, unique IP.
- Member, peer link and keepalive link events with L2 traffic; `iccpd` and `swss` restart; config reload; cold reboot; warm reboot if the image supports it (see N11).
- Scale and logs.

### Out of scope

- The L3 scenario already covered by `MCLAG_Test_Plan.md`.
- VXLAN tunnel as peer link, EVPN multihoming, static anycast gateway with EVPN ([sonic-swss#5135](https://github.com/sonic-net/sonic-swss/pull/5135)).
- MCLAG with more than two peers or more than one domain (the YANG model allows one domain).
- IGMP snooping over MCLAG, LACP fallback ([sonic-buildimage#14953](https://github.com/sonic-net/sonic-buildimage/issues/14953)).
- The `sonic-mgmt-framework` (KLISH/REST) MCLAG commands in the HLD.

## Current Implementation Notes

The plan describes the target behavior. Where the current `master` code differs, the affected test cases describe both, so that the automation can mark them as expected failures with a reason and remove the mark when the implementation changes. N1 to N16 come from reading the `master` source at the SHAs in [References](#references); none of them was reproduced on a device (see [Pre-validation Status](#pre-validation-status)).

| # | Area | Current behavior | Affected test cases | Tracking |
| - | ---- | ---------------- | ------------------- | -------- |
| N1 | CLI validation | `config/mclag.py` sets `ADHOC_VALIDATION = False` (the other config modules set `True`), so the CLI does not check the domain id range, IPv4 addresses, peer link or member names itself and relies on YANG validation, which does not run either (N16). For example, `config mclag add 5000 ...` is written to CONFIG_DB and then makes every later YANG validation of the config (GCU) fail. YANG uses `inet:ipv4-address`, which checks only the format, so GCU accepts `0.0.0.0`, broadcast, multicast and class E addresses that the ad-hoc CLI check refuses. | TC-1.3, TC-1.7, TC-1.8 | [sonic-buildimage#21339](https://github.com/sonic-net/sonic-buildimage/issues/21339), [sonic-utilities#4875](https://github.com/sonic-net/sonic-utilities/pull/4875) (open PR) |
| N2 | `config mclag add` without `peer_ifname` | The CLI writes `peer_link` = the string `None` (`str(None)`). The HLD says the peer interface is optional for L3 MCLAG. YANG (leafref) would reject `None`, but the CLI does not run YANG validation (N16), so the row is written in both `yang_validation` modes; a later GCU patch then fails. The existing `test_mclag_l3.py` uses this form (`apply_mclag` in `mclag_helpers.py`), so it depends on this behavior. [sonic-utilities#4875](https://github.com/sonic-net/sonic-utilities/pull/4875) makes the peer link mandatory, which differs from the HLD and from YANG (`peer_link` is not `mandatory` in `sonic-mclag.yang`), and would break the L3 setup. | TC-1.2 | [sonic-utilities#4875](https://github.com/sonic-net/sonic-utilities/pull/4875) (open PR); no issue |
| N3 | Default session timeout | YANG `session_timeout` has `default 30`. The HLD, the CLI (which assumes 15 when the field is absent), `iccpd` (`HEARTBEAT_TIMEOUT_SEC 15`) and `tests/mclag/mclag_helpers.py` (`DEFAULT_SESSION_TIMEOUT = 15`) use 15. A GCU patch that sets `keepalive_interval` 10 without `session_timeout` passes the YANG `must` (3 * 10 <= 30) while the CLI refuses it, and `iccpd` then runs with a 10 s keepalive and a 15 s timeout. The CLI also requires `session_timeout` to be a multiple of `keepalive_interval`; YANG, `iccpd` and the HLD do not (the HLD only requires `session_timeout >= 3 * keepalive_interval`), so the target is that the CLI drops this rule (no issue filed for it). | TC-1.6, TC-2.3 | [sonic-buildimage#31827](https://github.com/sonic-net/sonic-buildimage/issues/31827) (open) |
| N4 | Duplicate CLI registration | `config/main.py` registers `mclag.mclag_member` and `mclag.mclag_unique_ip` at the top level as well, so `config member ...` and `config unique-ip ...` exist. Their callbacks read `ctx.obj['db']`, but at the top level `ctx.obj` is a `Db` object, so they fail with a Python error. | TC-1.10 | [sonic-utilities#2310](https://github.com/sonic-net/sonic-utilities/pull/2310), [sonic-utilities#3088](https://github.com/sonic-net/sonic-utilities/pull/3088) (both closed without merge) |
| N5 | Deleting referenced objects | `config portchannel del` does not check `MCLAG_INTERFACE` or `MCLAG_DOMAIN` `peer_link`. `config vlan del` does not check `MCLAG_UNIQUE_IP`. The rows stay (in both `yang_validation` modes, N16) and then fail validation of the whole config. | TC-1.12 | VLAN: [sonic-utilities#5092](https://github.com/sonic-net/sonic-utilities/pull/5092) (open PR); repair: [sonic-utilities#5091](https://github.com/sonic-net/sonic-utilities/pull/5091) (open PR); PortChannel: not reported |
| N6 | MAC learning on the peer link | `iccpd` switches learning on the peer link (kernel bridge port, and `learn_mode` in `APPL_DB LAG_TABLE` or `PORT_TABLE` through `mclagsyncd`) at several session state changes (`set_peerlink_learn_kernel` callers), not when the peer link is configured. [sonic-buildimage#30814](https://github.com/sonic-net/sonic-buildimage/pull/30814) disables it at configuration time. `learn_mode` on `PORTCHANNEL` is not in the YANG model. | TC-4.5 | [sonic-buildimage#30814](https://github.com/sonic-net/sonic-buildimage/pull/30814), [#30815](https://github.com/sonic-net/sonic-buildimage/pull/30815), [#28471](https://github.com/sonic-net/sonic-buildimage/issues/28471) (open) |
| N7 | Anycast gateway VLAN MAC, crash recovery | `iccpd` can overwrite anycast gateway VLAN MACs. A killed `iccpd` or `mclagsyncd` is not restarted (supervisord `autorestart=false`, no `critical_processes` in `docker-iccpd`); the container keeps running without the process until `systemctl restart iccpd`. | TC-5.7, TC-7.2 | [sonic-buildimage#30812](https://github.com/sonic-net/sonic-buildimage/pull/30812) (open PR); no issue |
| N8 | `traffic_disable` | The HLD adds `traffic_disable` to `APPL_DB LAG_TABLE` so that a member stays disabled until the peer acknowledges. `iccpd` and `mclagsyncd` set it on `master` (`true` when an MCLAG interface goes down while the session is up, `false` when the peer acknowledges the interface up); `portsorch` does not handle it. | TC-4.6, TC-6.1 | [sonic-swss#2167](https://github.com/sonic-net/sonic-swss/issues/2167) (open) |
| N9 | Isolation implementation per platform | `mclagsyncd` uses the isolation group only on Broadcom, Centec, Clounix, Marvell Prestera and Marvell Teralynx, and the egress ACL on every other platform, including `vs` and Mellanox. If they merge, [sonic-swss#5233](https://github.com/sonic-net/sonic-swss/pull/5233) adds `mellanox` and [sonic-swss#5135](https://github.com/sonic-net/sonic-swss/pull/5135) adds `vpp` to the isolation group list; `vs` stays on the ACL path. On the ACL path, `OUT_PORTS` lists the member ports of the MCLAG interfaces (`iccpd` sends `<PortChannel>,<members>`, `mclagsyncd` removes the `PortChannel*` names), but `mclagsyncd` creates the `mclag` table with type `L3`, which has no `OUT_PORTS` match. So orchagent refuses the rule: the ACL platforms have no ACL entry in ASIC_DB and orchagent logs `Match SAI_ACL_ENTRY_ATTR_FIELD_OUT_PORTS in rule mclag is not supported by table mclag` and `Unknown or invalid rule attribute 'OUT_PORTS : ...'` at ERR, until [sonic-swss#5234](https://github.com/sonic-net/sonic-swss/pull/5234) (type `MCLAG`) merges. On these platforms the loganalyzer check of the 2 DUT cases ignores these two errors, and the peer link is not isolated, so the duplicate checks of TC-4.2, of the TC-4.2 rerun in TC-4.4 and of TC-4.6 are expected to fail; they are marked xfail with N9 (reason only) for ACL platforms (`asic_type` condition). | TC-4.1, TC-4.2, TC-4.4, TC-4.6 | [sonic-swss#5233](https://github.com/sonic-net/sonic-swss/pull/5233), [#5234](https://github.com/sonic-net/sonic-swss/pull/5234), [#5135](https://github.com/sonic-net/sonic-swss/pull/5135) (open PRs); no issue |
| N10 | `iccpd` receive retry | After `RECV_RETRY_MAX` retries of a partial ICCP message, `iccpd` calls `usleep(session_timeout * 1000000 - total_retry_time)` with `int` operands: it blocks the single-threaded daemon for a full session timeout, and the product overflows for `session_timeout` above 2147. | TC-2.2 (3600 s point), TC-8.1 | Not reported |
| N11 | Warm reboot | `iccpd` implements the warm-reboot notification on SIGUSR1 and the HLD describes FDB reconciliation, but nothing on `master` sends SIGUSR1 to `iccpd`: sonic-utilities `scripts/fast-reboot` (also run as `warm-reboot`) has no `iccpd` step, and sonic-buildimage `files/scripts/teamd.sh` sends USR1 only to `teamd`. `warm reboot yes` in the session-up notice comes only from `/proc/cmdline`, so it does not show that the peer was notified. The `Warmboot` counter is in `iccpd` memory and restarts at 0 with `iccpd`; the peer logs the notification at DEBUG level only. TC-7.6 needs a peer-side check before it is enabled. | TC-7.6 | Not reported (answer to Q3 in the review) |
| N12 | Image and CI | `iccpd` is built only with `INCLUDE_ICCPD=y` (default `n`, and no sonic-buildimage pipeline sets it); the feature is `disabled` by default. sonic-vs images do not contain `iccpd`, and `ansible/testbed.yaml`, `ansible/vtestbed.yaml` and `ansible/veos_vtb` have no `t0-mclag` entry, so no CI on `master` can run either module. | all | VPP KVM: [sonic-buildimage#25816](https://github.com/sonic-net/sonic-buildimage/issues/25816), [#26088](https://github.com/sonic-net/sonic-buildimage/issues/26088); testbed: [sonic-mgmt#13903](https://github.com/sonic-net/sonic-mgmt/issues/13903) |
| N13 | Domain config batch in `mclagsyncd` | `processMclagDomainCfg` uses `return`, not `continue`, for a SET with no change and for a DEL of an unknown domain, so the rest of the popped batch is dropped. On domain DEL it removes the `MCLAG_INTERFACE` subscriber; if the domain DEL is processed before the interface DELs that `config mclag del` writes first, the per-interface cleanup (`deleteLocalIfPortIsolate`) may not run. Suspected from the source only. | TC-1.9, TC-8.3 | Not reported (needs a device) |
| N14 | `iccpd` robustness | Known memory and bounds issues in `iccpd` and `mclagsyncd`; a crash on member shutdown has been reported. | TC-6.1, TC-8.4 | [sonic-buildimage#28695](https://github.com/sonic-net/sonic-buildimage/issues/28695), [#28696](https://github.com/sonic-net/sonic-buildimage/issues/28696), [#28697](https://github.com/sonic-net/sonic-buildimage/issues/28697), [#30801](https://github.com/sonic-net/sonic-buildimage/pull/30801), [sonic-swss#4378](https://github.com/sonic-net/sonic-swss/issues/4378), [#2913](https://github.com/sonic-net/sonic-swss/issues/2913), FDB delete: [sonic-swss#5103](https://github.com/sonic-net/sonic-swss/pull/5103) |
| N15 | Domain delete with unique IP rows | `config mclag del` removes `MCLAG_INTERFACE` rows and the domain, but not `MCLAG_UNIQUE_IP` rows. YANG requires a domain for every `MCLAG_UNIQUE_IP` row (`must ... "mclag not configured"`). The rows stay (in both `yang_validation` modes, N16) and every later GCU patch fails validation. | TC-1.9 | [sonic-utilities#5218](https://github.com/sonic-net/sonic-utilities/issues/5218) (open) |
| N16 | YANG validation of the CLI | With `config yang_config_validation enable`, `ValidatedConfigDBConnector` sends each CLI write through `GenericUpdater.apply_patch(..., sort=False)`. `PatchApplier.apply` validates the target config against YANG only in the patch sorter, which `sort=False` skips; only the empty-table and field-operation checks run. So `config mclag` (and other CLI commands that use `ValidatedConfigDBConnector`) write the same rows with validation enabled or disabled. If the validation ran, its error would be a `ValueError` `Given patch will produce invalid config`, which `config mclag add` reports as `Invalid ConfigDB. Error: ...`. Reproduced in sonic-utilities unit tests with the real GCU and YANG models, not on a device. A write that creates the table (for example the first `config mclag add` when `MCLAG_DOMAIN` is empty) depends on the `jsonpatch` version on the DUT: with `sort=False` each operation is its own change, and the config passed to the next change has no empty tables. jsonpatch 1.32 and 1.33 put each `add` value into the config by reference, so after `simulate_patch()` the first operation (`add /MCLAG_DOMAIN`) holds the whole entry and the write succeeds (a 202511 device checked has jsonpatch 1.33). jsonpatch 1.34 and later copy the value, so the second change fails with `JsonPointerException: member 'MCLAG_DOMAIN' not found`; the `master` host image pins jsonpatch 1.48, and the `202511` branch pins 1.34 or later since 2026-10-10 ([sonic-buildimage#30067](https://github.com/sonic-net/sonic-buildimage/pull/30067); 1.48 now), so new `202511` images fail the same way. The version dependency is derived from the code and a local jsonpatch test, not run on a `master` device. `config apply-patch` sorts by default and validates. | TC-1.1, TC-1.2, TC-1.3, TC-1.7, TC-1.8, TC-1.9, TC-1.12 | [sonic-utilities#5219](https://github.com/sonic-net/sonic-utilities/issues/5219) (open), fix [sonic-utilities#5220](https://github.com/sonic-net/sonic-utilities/pull/5220) (open PR) |

## Testbed

The L2 and event test cases use the `t0-mclag` topology ([`ansible/vars/topo_t0-mclag.yml`](https://github.com/sonic-net/sonic-mgmt/blob/41f26cdbbb1c4962b6461defcc9b170cd0ffe33f/ansible/vars/topo_t0-mclag.yml)), the same as the L3 plan:

```
                 +---------------------- PTF ----------------------+
                 | bond<k> (LACP)            orphan1      orphan2  |
                 +----+-------------+-----------+------------+-----+
                      |             |           |            |
              member of PC<k>  member of PC<k>  |            |
                      |             |           |            |
                 +----+-----+  peer link  +-----+----+       |
                 |  DUT1    |=============|   DUT2   |-------+
                 | (dut1)   |  PC0100     |  (dut2)  |
                 +----+-----+             +-----+----+
                      |   keepalive link (L3)   |
                      +-------------------------+
                        10.100.1.1/30 - .2/30
```

- `dut1` and `dut2` are `duthosts[0]` and `duthosts[1]` (fixtures `duthost1` and `duthost2` in `tests/mclag/conftest.py`).
- Each DUT has 26 host ports to the PTF (`0.0@0` .. `0.25@25` on `dut1`, `1.0@32` .. `1.25@57` on `dut2`) and two interconnect links (ports 26 and 27) used as keepalive link and peer link member (fixture `keep_and_peer_link_member`). As in the L3 module (`collect` fixture), host port `i` of both DUTs forms MCLAG interface `PortChannel{i+1:04d}` (`PortChannel0001` .. `PortChannel0024`), and the last two host ports of each DUT are orphan ports.
- Each MCLAG interface has one member on each DUT. On the PTF, the two links form a Linux 802.3ad bond named like the PortChannel (`PortChannel0001` on the PTF is called `bond1` in this plan, `bond<k>` in general). `tests/mclag/templates/ptf_portchannel.j2` creates these bonds with an L3 address `172.16.<k>.2/24` for the L3 test; the L2 module needs a variant of the template without the address (the hosts are emulated with `ptfadapter`).
- `orphan1` is a host port on `dut1` only, `orphan2` a host port on `dut2` only.
- The peer link is `PortChannel0100`; the keepalive link uses `10.100.1.1/30` and `10.100.1.2/30` as in `mclag_helpers.py`.
- The image on both DUTs must contain the `iccpd` docker (`docker images | grep docker-iccpd`) and the feature must be enabled (`config feature state iccpd enabled`).

Single-DUT test cases (marked "1 DUT" in the [Topology Applicability Matrix](#topology-applicability-matrix)) run on any `t0` testbed whose image has `iccpd`. They configure a domain whose peer does not exist, so the ICCP session stays down. The fixture creates `PortChannel0100`, `PortChannel0001` and `PortChannel0002` without members, `Vlan1000` if it does not exist and `Vlan2000`, and removes them in teardown.

## Setup Configuration

### Test addresses and names

| Item | Value |
| ---- | ----- |
| Domain id | `100` |
| `source_ip` / `peer_ip` | `10.100.1.1` / `10.100.1.2` on `dut1`, reversed on `dut2` |
| Peer link | `PortChannel0100` |
| MCLAG interfaces | `PortChannel0001` .. `PortChannel{n:04d}` (default 6, up to 24 with `--amount_mclag_intf`, fixture `mclag_intf_num`) |
| L2 VLAN | `Vlan1000`, untagged members: MCLAG interfaces, `orphan1`/`orphan2`; tagged member: peer link |
| Second VLAN for unique IP | `Vlan2000`, `192.168.20.1/24` on `dut1`, `192.168.20.2/24` on `dut2` |
| Same-IP gateway | `Vlan1000` `192.168.0.1/21` and `fc02:1000::1/64` on both DUTs (the `t0-mclag` VLAN prefixes) |
| Client hosts (PTF) | `192.168.0.10` .. on `bond<k>`, `192.168.0.100` on `orphan1`, `192.168.0.200` on `orphan2`; MACs `02:00:00:00:<k>:<n>` |

### Sample configuration (dut1)

```
config feature state iccpd enabled
config portchannel add PortChannel0100
config portchannel member add PortChannel0100 <peer link member>
config interface ip add <keepalive port> 10.100.1.1/30
config vlan add 1000
config vlan member add -u 1000 PortChannel0001
config vlan member add -u 1000 PortChannel0002
config vlan member add -u 1000 <orphan1>
config vlan member add 1000 PortChannel0100
config mclag add 100 10.100.1.1 10.100.1.2 PortChannel0100
config mclag member add 100 PortChannel0001,PortChannel0002
```

`dut2` uses the same commands with `10.100.1.2`, `10.100.1.1` and `<orphan2>`.

Persistence and restore (both modules):

1. Before any change, the module fixture copies `/etc/sonic/config_db.json` to a backup file on each DUT (as `setup_mclag` in `test_mclag_l3.py` does) and records the `DEVICE_METADATA|localhost` `yang_config_validation` value.
2. The L2 module runs `config save -y` after the setup, so that the reboot cases (TC-6.4, TC-7.5) come back with the MCLAG configuration. No test case saves a configuration that contains an invalid row (see the cleanup rule in [Test Cases](#test-cases)).
3. Teardown, in this order: stop PTF traffic, remove the PTF bonds and addresses, move the backup back to `/etc/sonic/config_db.json`, and run `config_reload(duthost, safe_reload=True, ignore_loganalyzer=loganalyzer)` on each DUT. The L3 module restores the same way but reboots both DUTs instead of `config reload`; a reload is enough here because no case changes state that only a reboot restores.

### State checks used by the test cases

- **Session up:** on both DUTs `mclagdctl -i 100 dump state` shows `The MCLAG's keepalive is: OK` and `MCLAG info sync is: completed`; one DUT shows `Role: Active` and the other `Role: Standby`; `STATE_DB MCLAG_TABLE|100` has `oper_status` `up` and `role` `active` or `standby` (lower case) matching `mclagdctl`.
- **Remote MAC on DUT `X`:** `APPL_DB MCLAG_FDB_TABLE:Vlan1000:<mac>` with `port` and `type`; an `ASIC_DB` `SAI_OBJECT_TYPE_FDB_ENTRY` for `<mac>` in the `Vlan1000` bridge with `SAI_FDB_ENTRY_ATTR_ALLOW_MAC_MOVE` `true`; `show mac -a <mac>` on `X` shows the port; `bridge fdb show | grep <mac>` shows the entry on the kernel port; `mclagdctl -i 100 dump mac` lists the MAC with its port and the remote flag.
- **Local MAC on DUT `X`:** `STATE_DB FDB_TABLE|Vlan1000:<mac>` with `port` and `type` `dynamic`, and no `APPL_DB MCLAG_FDB_TABLE` row for it.
- **Logs:** loganalyzer on both DUTs; no `ERR` from `iccpd`, `mclagsyncd`, `orchagent` or `syncd` unless the test case expects one.

## Related DUT CLI Commands

| Command | Purpose |
| ------- | ------- |
| `config mclag add/del`, `config mclag member add/del`, `config mclag keepalive-interval`, `config mclag session-timeout`, `config mclag unique-ip add/del` | Configuration |
| `config apply-patch <patch>` | GCU path |
| `mclagdctl -i <id> dump state` | Session, role, timers, peer link, MCLAG interfaces |
| `mclagdctl -i <id> dump portlist local` / `dump portlist peer` | Local and peer interface state, isolation, traffic disable |
| `mclagdctl -i <id> dump mac` / `dump arp` / `dump nd` / `dump unique_ip` | Synced MACs, ARP, ND, unique IP VLANs |
| `mclagdctl -i <id> dump debug counters` | ICCP and netlink counters, warm reboot counter |
| `sonic-db-cli STATE_DB keys 'MCLAG*'`, `sonic-db-cli APPL_DB keys 'MCLAG_FDB_TABLE*'`, `sonic-db-cli APPL_DB hgetall ISOLATION_GROUP_TABLE:MCLAG_ISO_GRP` | DB checks |
| `show mac`, `show arp`, `show ndp`, `show interfaces portchannel`, `teamdctl <pc> state` | Data plane state |

## Test Cases

Conventions:

- "1 DUT" test cases run on `dut1` only, with `peer_ip` pointing to an address that does not answer. "2 DUT" test cases need `t0-mclag`.
- Every test case ends with the loganalyzer check from [State checks](#state-checks-used-by-the-test-cases) and restores the configuration it changed.
- Cleanup of invalid rows: a case that writes an invalid row to CONFIG_DB (the "current" results of N1, N2, N5, N15) removes it with `sonic-db-cli CONFIG_DB del '<key>'` (GCU cannot patch a config that already fails validation), then checks that `mclagdctl -i <id> dump state` no longer shows the domain; if it still does, the case restarts the `iccpd` service (`systemctl restart iccpd`, never a single process) and checks again. The configuration is never saved while such a row exists.
- "Target" is the behavior that the test asserts. "Current" is the behavior expected on today's `master` code where it differs; see [Current Implementation Notes](#current-implementation-notes).
- Each CLI case that writes through `ValidatedConfigDBConnector` (`config mclag add/del`, `member`, `unique-ip`, and the delete commands of TC-1.12) is run twice, with YANG config validation disabled (default) and enabled (`config yang_config_validation enable`), parametrized as `yang_validation`. On current `master` both runs are expected to write the same rows (N16). The only difference depends on the `jsonpatch` version on the DUT (N16): with jsonpatch 1.34 or later (the `master` and `202511` host images pin 1.48), a write that creates a table fails with `JsonPointerException: member '<table>' not found` in the `enabled` run, exits 1 and writes nothing; with 1.32 or 1.33 it writes the same rows as the `disabled` run. Only one domain can exist, so every `config mclag add` of a new domain creates `MCLAG_DOMAIN`: this applies to TC-1.1, TC-1.2, each CLI row of TC-1.3, TC-1.7 step 1 and TC-1.8 rows 2 and 3 (each row starts with no `MCLAG_UNIQUE_IP` row). Rows that a case needs before its own write (for example the domain of TC-1.4, TC-1.5, TC-1.7, TC-1.8, TC-1.9 and TC-1.12, and the members of TC-1.7 steps 2 and 3 and of TC-1.9) are created before the test enables validation, so that only the write under test runs with validation enabled. The test reads `python3 -c 'import jsonpatch; print(jsonpatch.__version__)'` on the DUT, expects the failure only for 1.34 or later, and marks it xfail with N16. The `enabled` run detects when the CLI starts to validate ([sonic-utilities#5220](https://github.com/sonic-net/sonic-utilities/pull/5220)). `config mclag keepalive-interval` and `session-timeout` write with the plain `ConfigDBConnector` and are run once.
- Validity check ("no-op GCU patch"): `config apply-patch` with `[{"op": "replace", "path": "/DEVICE_METADATA/localhost/hostname", "value": "<current hostname>"}]`. It changes nothing, but GCU validates the whole target config against YANG, so it succeeds on a valid config and fails when an invalid row exists (for example `MCLAG Domain ID out of range` for `MCLAG_DOMAIN|5000`). The module fixture runs it once before any change; if it fails there, the DUT config is already invalid and the cases skip this check with the GCU error in the reason.

### 1. Configuration and Validation (1 DUT)

#### TC-1.1 Add a domain with a peer link

- **Steps:**
  1. `config mclag add 100 10.100.1.1 10.100.1.2 PortChannel0100`.
  2. Wait up to 10 seconds.
- **Expected:**
  - `CONFIG_DB MCLAG_DOMAIN|100` has exactly `source_ip` `10.100.1.1`, `peer_ip` `10.100.1.2`, `peer_link` `PortChannel0100`.
  - `mclagdctl -i 100 dump state` shows `Domain id: 100`, `Local Ip: 10.100.1.1`, `Peer Ip: 10.100.1.2`, `Peer Link Interface: PortChannel0100`, `Keepalive time: 1`, `sesssion Timeout : 15`, `The MCLAG's keepalive is: ERROR`.
  - Syslog has the `mclagsyncd` notice `domain cfg processing; mandatory args present; Domain [100] send to iccpd` and the `iccpd` notice `recv cfg msg ; domain_id:100` (both at NOTICE level, the default). The state checks above are the pass criteria; the log lines are collected for debugging.
  - `STATE_DB MCLAG_TABLE|100` does not have `oper_status` `up` (the row may not exist before the first session; its absence is not a failure, an `up` value is).

#### TC-1.2 Add a domain without a peer link (L3 form)

- **Steps:** `config mclag add 100 10.100.1.1 10.100.1.2`.
- **Expected (target, HLD: the peer interface is optional for L3 MCLAG, and `peer_link` is not `mandatory` in `sonic-mclag.yang`):** the command succeeds and `MCLAG_DOMAIN|100` has no `peer_link` field; `mclagdctl` shows an empty `Peer Link Interface`.
- **Current (N2, N16):** in both `yang_validation` modes, `peer_link` is the string `None` and `mclagdctl` shows `Peer Link Interface: None`; the no-op GCU patch then fails. Mark xfail with N2. Clean up as in the conventions. With jsonpatch 1.34 or later, the `enabled` run instead fails with `JsonPointerException` and writes no row, so the no-op GCU patch succeeds; mark that run xfail with N16.

#### TC-1.3 Invalid domain arguments

- **Parametrize:** each row is run alone, through the CLI and through GCU (`config apply-patch` adding the same `MCLAG_DOMAIN` row).

| Case | Argument |
| ---- | -------- |
| domain id | `0`, `4096`, `65536` |
| `source_ip` / `peer_ip` | `0.0.0.0`, `255.255.255.255`, `224.1.1.1`, `240.0.0.1`, `fc00::1`, `abcd` |
| peer link | `Ethernet999` (not in `PORT`), `PortChannel9999` (not in `PORTCHANNEL`), `Loopback0`, `Vlan1000` |

- **Expected:**
  - Every case is rejected with a non-zero exit code and an error that names the argument; CONFIG_DB is unchanged; `mclagdctl -i <id> dump state` shows no new domain.
  - After the case, the no-op GCU patch (see the conventions) still succeeds, which shows that no invalid row was left.
- **Current (N1, N16):** in both `yang_validation` modes, the CLI accepts all rows and writes them as given, and for the domain id, `fc00::1`, `abcd` and peer link rows the no-op GCU patch then fails; `mclagsyncd` and `iccpd` receive the row, so the case checks that both processes still run and then cleans up as in the conventions. GCU (`config apply-patch`, which validates) rejects the domain id, `fc00::1`, `abcd` and peer link rows, but accepts `0.0.0.0`, `255.255.255.255`, `224.1.1.1` and `240.0.0.1`, because `inet:ipv4-address` checks only the format. Mark these rows xfail with N1. With jsonpatch 1.34 or later, every CLI row of the `enabled` run fails with `JsonPointerException` (exit code 1) and leaves no row, so CONFIG_DB is unchanged and the no-op GCU patch succeeds, but the error does not name the argument; mark these runs xfail with N16.

#### TC-1.4 Only one domain

- **Steps:** with domain `100` configured, run `config mclag add 200 10.100.1.1 10.100.1.2 PortChannel0100`, then apply a GCU patch that adds `MCLAG_DOMAIN|200`.
- **Expected:** the CLI fails with `only one mclag Domain can be configured. Already one domain 100 configured`; GCU fails on `max-elements 1`; CONFIG_DB has only `MCLAG_DOMAIN|100`.

#### TC-1.5 Modify a domain

- **Steps:** with TC-1.1 applied, run `config mclag add 100 10.100.1.1 10.100.1.3 Ethernet<k>` (a port that exists and is not in a PortChannel).
- **Expected:** `MCLAG_DOMAIN|100` has `peer_ip` `10.100.1.3` and `peer_link` `Ethernet<k>`; `mclagdctl` shows both new values within 10 seconds without restarting `iccpd`; syslog has the `iccpd` notice `recv cfg msg ; domain_id:100` with `peer_ip:10.100.1.3 peer_ifname:Ethernet<k>` (collected for debugging; the `mclagdctl` values are the pass criteria). The 2 DUT effect of a change is in TC-2.4.

#### TC-1.6 Keepalive interval and session timeout

- **Parametrize:** `(keepalive_interval, session_timeout)`, starting each row from a domain with neither field set. The CLI applies `session-timeout` first (if given) and then `keepalive-interval`; both commands write with the plain `ConfigDBConnector`, so the CLI rows are not run per `yang_validation`. GCU applies one patch with the given fields.

| Row | keepalive | session | CLI target | GCU target |
| --- | --------- | ------- | ---------- | ---------- |
| a | 0 | - | reject (range 1-60) | reject (range) |
| b | 61 | - | reject (range 1-60) | reject (range) |
| c | - | 2 | reject (range 3-3600) | reject (`must`) |
| d | - | 3601 | reject (range) | reject (range) |
| e | 1 | 3 | accept | accept |
| f | 60 | 3600 | accept | accept |
| g | 5 | 14 | session accepted, keepalive rejected (14 < 3 * 5) | reject (`must`) |
| h | 4 | 14 | accept (only `14 >= 3 * 4` is required, Q1) | accept |
| i | 10 | - | reject (assumed default 15 < 3 * 10) | reject (target), accept (current, N3) |
| j | 5 | 15 | accept | accept |

- **Expected:**
  - Accepted values: CONFIG_DB has them; `mclagdctl` shows `Keepalive time` and `sesssion Timeout ` with the values within 10 seconds.
  - Rejected values: CONFIG_DB and `mclagdctl` keep the previous values.
  - Removing `session_timeout` with GCU sets `mclagdctl` back to `sesssion Timeout : 15`, and removing `keepalive_interval` sets `Keepalive time: 1`.
- **Current (N3):** row `i` is accepted by GCU because YANG uses a default of 30; `mclagdctl` then shows `Keepalive time: 10` and `sesssion Timeout : 15`. Mark row `i` GCU as xfail with N3. Row `h` CLI: the session timeout is accepted and the keepalive interval is rejected, because 14 is not a multiple of 4; this rule is only in the CLI (N3). Mark the CLI row `h` xfail with a reason only (no issue covers this rule).
#### TC-1.7 MCLAG members

- **Steps:**
  1. `config mclag member add 100 PortChannel0001,PortChannel0002`.
  2. `config mclag member del 100 PortChannel0002`.
  3. Run each invalid case: `Ethernet4`, `PortChannelabcd`, `PortChannel10000`, `PortChannel0099` (valid name, not configured), and domain `200` (not configured).
- **Tests:** steps 1, 2 and 3 are separate tests (`test_mclag_member_add`, `test_mclag_member_del` and `test_mclag_member_invalid[<case>]`, each also parametrized by `yang_validation`), so that a mark on one step does not hide the others. Steps 2 and 3 create the domain and the members they start from in setup, before the test enables validation.
- **Expected:**
  - After step 1: `CONFIG_DB MCLAG_INTERFACE|100|PortChannel0001` and `|PortChannel0002` with `if_type` `PortChannel`; `mclagdctl -i 100 dump state` shows `MCLAG Interface: PortChannel0001,PortChannel0002` (order not checked); `mclagdctl -i 100 dump portlist local` lists both.
  - After step 2: only `PortChannel0001` remains in CONFIG_DB and `mclagdctl`; `STATE_DB MCLAG_LOCAL_INTF_TABLE|PortChannel0002` does not exist.
  - Step 3: every case fails and CONFIG_DB is unchanged. Current (N1, N16): in both `yang_validation` modes all five cases are written to `MCLAG_INTERFACE`; mark xfail with N1 and clean up as in the conventions.

#### TC-1.8 Unique IP configuration

- **Tests:** each row is a parametrized case (`test_mclag_unique_ip[<row>]`, and per `yang_validation` for the CLI rows), so that the mark of one row does not hide the others. Rows that need the domain, `Vlan2000` with an IP, or an existing row create them in setup, before the test enables validation.
- **Steps and expected:**

| Step | Expected |
| ---- | -------- |
| `config mclag unique-ip add Vlan2000` with no domain | fails with `MCLAG not configured`; GCU fails with `mclag not configured` |
| with domain 100, `config mclag unique-ip add Vlan2000` | `CONFIG_DB MCLAG_UNIQUE_IP|Vlan2000` `unique_ip` `enable`; `mclagdctl -i 100 dump unique_ip` lists `Vlan2000` |
| `config mclag unique-ip add Vlan3000` (VLAN does not exist) | fails (target; YANG leafref since 2026-11-19). Current (N1, N16): the CLI only checks the `Vlan` prefix and writes the row in both `yang_validation` modes (with jsonpatch 1.34 or later, the `enabled` run fails with `JsonPointerException` and writes nothing); GCU rejects it. Mark the CLI row xfail with N1 |
| `MCLAG_UNIQUE_IP|Vlan4095` through GCU | fails; the message depends on [sonic-buildimage#31578](https://github.com/sonic-net/sonic-buildimage/pull/31578) and [#31680](https://github.com/sonic-net/sonic-buildimage/pull/31680) (open), which move the Vlan4095 check into the VLAN name pattern |
| `config mclag unique-ip add Ethernet0` | fails with `Ethernet0 is invalid!, name should have prefix 'Vlan'` |
| add on a VLAN that already has an IP (`Vlan1000` on a `t0`) | the CLI fails with `is configured with IP ..., remove the IP configuration and reconfigure`; GCU accepts the same row, because the YANG check of `VLAN_INTERFACE` addresses is commented out in `sonic-mclag.yang` (the GCU row is removed again at once) |
| add on a VLAN bound to a non-default VRF | fails with `is configured with Non default VRF` |
| `config mclag unique-ip del Vlan2000` while `Vlan2000` has an IP | fails; the row stays |
| remove the IP, then `del` | the row is removed; `mclagdctl dump unique_ip` no longer lists it |

#### TC-1.9 Domain delete cleans all state

- **Steps:**
  1. Configure TC-1.1, TC-1.7 step 1 and, in `test_mclag_del_unique_ip` only, `unique-ip add Vlan2000` (in setup, before the test enables validation).
  2. `config mclag del 100`.
  3. Wait up to 10 seconds.
- **Tests:** two tests, so that the N15 mark does not hide the DB checks: `test_mclag_del` runs the steps without the unique IP row and checks every item below except the last two; `test_mclag_del_unique_ip` runs them with the unique IP row and checks only the last two items (target and current).
- **Expected:**
  - The command prints `MCLAG Domain delete takes care of deleting all associated MCLAG Interfaces`.
  - CONFIG_DB has no `MCLAG_DOMAIN|100` and no `MCLAG_INTERFACE|100|*`.
  - STATE_DB has no `MCLAG_TABLE|100`, no `MCLAG_LOCAL_INTF_TABLE|*` and no `MCLAG_REMOTE_INTF_TABLE|100|*`.
  - APPL_DB has no `ISOLATION_GROUP_TABLE:MCLAG_ISO_GRP`, no `ACL_TABLE:mclag`, no `ACL_RULE_TABLE:mclag:mclag`, and no `MCLAG_FDB_TABLE:*`; ASIC_DB has no `SAI_OBJECT_TYPE_ISOLATION_GROUP` created for MCLAG.
  - `mclagdctl -i 100 dump state` does not show domain 100.
  - Target: the command either refuses while `MCLAG_UNIQUE_IP` rows exist (and names them) or removes them; in both cases the no-op GCU patch then succeeds (see Q5).
  - Current (N15, N16): in both `yang_validation` modes, `MCLAG_UNIQUE_IP|Vlan2000` stays and the no-op GCU patch fails. Mark xfail with N15 ([sonic-utilities#5218](https://github.com/sonic-net/sonic-utilities/issues/5218)) and remove the row with `sonic-db-cli`.
- **Note:** N13 describes how STATE_DB rows could be left. `test_mclag_del` runs steps 1 to 3 ten times in a loop and checks the state after each run.

#### TC-1.10 CLI command tree

- **Steps:** `config --help`, `config mclag --help`, `config member add 100 PortChannel0001`, `config unique-ip add Vlan2000`.
- **Tests:** `test_mclag_help` checks `config mclag --help` (no mark); `test_mclag_top_level_commands` checks `config --help`, `config member` and `config unique-ip` (N4 mark).
- **Expected (target):** `config mclag --help` lists `add`, `del`, `keepalive-interval`, `session-timeout`, `member`, `unique-ip`; `config --help` does not list `member` or `unique-ip` at the top level.
- **Current (N4):** `config member` and `config unique-ip` exist and fail with a Python `TypeError`. Mark `test_mclag_top_level_commands` xfail with N4.

#### TC-1.11 GCU add and remove of the complete MCLAG configuration

- **Steps:** apply one JSON patch that adds `MCLAG_DOMAIN|100` (with `keepalive_interval` 1 and `session_timeout` 15), two `MCLAG_INTERFACE` rows and `MCLAG_UNIQUE_IP|Vlan2000`; then apply the reverse patch; then `config replace` with the original config.
- **Expected:** after the add patch, the same CONFIG_DB and `mclagdctl` state as the CLI steps of TC-1.1, TC-1.7 and TC-1.8; after the remove patch, the state of TC-1.9; `config replace` succeeds and the final CONFIG_DB equals the saved one.

#### TC-1.12 Deleting objects that MCLAG references

- **Steps and expected:**

| Step | Target | Current |
| ---- | ------ | ------- |
| `config portchannel del PortChannel0001` while it is in `MCLAG_INTERFACE` (no members, not a VLAN member) | fails, the error names the MCLAG domain | succeeds; `MCLAG_INTERFACE|100|PortChannel0001` stays (N5) |
| `config portchannel del PortChannel0100` while it is the `peer_link` (no members) | fails | succeeds; `peer_link` still names it (N5) |
| `config vlan del 2000` while `MCLAG_UNIQUE_IP|Vlan2000` exists | fails | succeeds (N5, [sonic-utilities#5092](https://github.com/sonic-net/sonic-utilities/pull/5092)) |

`config portchannel del` refuses a PortChannel that has members or VLAN membership for other reasons, so the PortChannels are used without members. Each row is a parametrized case (`test_mclag_referenced_del[<row>]`, per `yang_validation`), and the domain, member and unique IP rows are created in setup, before the test enables validation. On current `master` the "current" column applies in both `yang_validation` modes (N16). In each "current" row, the test checks that the no-op GCU patch fails and then removes the stale row with `sonic-db-cli` and re-creates the deleted object.

### 2. ICCP Session and Domain State (2 DUT)

#### TC-2.1 Session establishment and roles

- **Steps:** apply the [sample configuration](#sample-configuration-dut1) on both DUTs; wait up to 60 seconds.
- **Expected:**
  - "Session up" from [State checks](#state-checks-used-by-the-test-cases) on both DUTs; exactly one `Active`.
  - `STATE_DB MCLAG_TABLE|100` on both DUTs: `oper_status` `up`, `role` matching `mclagdctl`, `system_mac` equal on both DUTs and equal to the MAC of the active DUT, `peer_mac` equal to the other DUT's MAC.
  - `STATE_DB MCLAG_REMOTE_INTF_TABLE|100|PortChannel{k:04d}` on each DUT with `oper_status` `up` for each MCLAG interface.
  - `teamdctl PortChannel{k:04d} state dump` on both DUTs shows the same `team_device.ifinfo.dev_addr`/LACP system id (the L3 plan checks this for L3; here it is checked with the L2 VLAN setup).
  - PTF: each `bond<k>` has both slaves in LACP `collecting/distributing`.

#### TC-2.2 Keepalive interval and session timeout on the wire

- **Parametrize:** `(keepalive_interval, session_timeout)` in `(1, 3)`, `(1, 15)`, `(5, 15)`, `(10, 60)`, `(60, 3600)` on both DUTs.
- **Steps:**
  1. Apply the values on both DUTs; check "Session up".
  2. Capture the keepalive link on `dut1` for `5 * (keepalive_interval + 1)` seconds (`tcpdump -i <keepalive port> tcp port 8888`, `ICCP_TCP_PORT` in `iccp_csm.h`) with no configuration or traffic change, so that the ICCP messages are heartbeats only.
  3. Shut down the keepalive link on `dut2` and record the time `t0`.
  4. Poll `mclagdctl -i 100 dump state` on `dut1` every second.
- **Expected:**
  - Step 2: TCP segments with payload from each side, at least 4 per side, at intervals of `keepalive_interval + 1` seconds +-0.5 s (`iccpd` sends a heartbeat when `time(NULL) - heartbeat_send_time > keepalive_time` in whole seconds, and its loop waits up to 100 ms).
  - Step 4: `dut1` shows `The MCLAG's keepalive is: ERROR` and `STATE_DB MCLAG_TABLE|100` `oper_status` `down` not before `t0 + session_timeout - keepalive_interval - 2` and not after `t0 + session_timeout + 3` seconds (the timer starts at the last message received from the peer, which is up to about `keepalive_interval + 1` seconds before `t0`).
  - After startup of the link, "Session up" within `session_timeout + 10` seconds.
  - For `(60, 3600)`, steps 3 and 4 are skipped (one hour); only steps 1 and 2 run (the capture takes 305 seconds), and N10 is noted in the test log.

#### TC-2.3 Default timers

- **Steps:** configure the domain without `keepalive_interval` and `session_timeout`; then set and remove them with the CLI (`config mclag session-timeout 100 30`, then a GCU `remove` of the field).
- **Expected:** `mclagdctl` shows `Keepalive time: 1` and `sesssion Timeout : 15` before the change and again after the removal; the session does not flap during the change (no `iccpd connection timeout` and no `change state from` notice in syslog).
- **Note (N3):** the YANG default (30) differs; the test asserts the daemon value 15, which matches the HLD.

#### TC-2.4 Runtime change of domain attributes

- **Steps:** with the session up: (a) change `keepalive_interval` and `session_timeout` on both DUTs; (b) change the peer link on `dut1` to a different PortChannel that is not connected; (c) restore.
- **Expected:** (a) no session flap, `mclagdctl` shows the new values within 10 seconds; (b) `mclagdctl` shows the new peer link and syslog shows the ICCP consistency check failure or peer link down, L2 traffic between `orphan1` and `orphan2` stops; (c) "Session up" and traffic recover within 60 seconds.

#### TC-2.5 Mismatched configuration between peers

- **Parametrize:** `dut2` with (a) domain id `200`, (b) `peer_ip` `10.100.1.9`, (c) peer link of a different type (port instead of PortChannel).
- **Expected:** the session does not reach `MCLAG info sync is: completed` (a, b) or reports the peer link mismatch from the consistency check (c); no MCLAG FDB sync happens (`APPL_DB MCLAG_FDB_TABLE` empty on both DUTs); no crash of `iccpd` or `mclagsyncd`.

### 3. L2 FDB Sync and MAC Move (2 DUT)

All test cases start from TC-2.1 with traffic from the PTF to make MACs known. "Learned on `X`" means a frame with that source MAC is sent once into port `X`, and then every 5 seconds to keep it from aging unless the test says otherwise.

#### TC-3.1 MAC learned on an MCLAG interface

- **Steps:** learn `02:00:00:00:01:01` on `bond1` through the link to `dut1` only (send on the PTF port that is the `dut1` member).
- **Expected:**
  - `dut1`: local MAC on `PortChannel0001`.
  - `dut2`: remote MAC with `port` `PortChannel0001`, `type` `dynamic`; ASIC FDB entry on `PortChannel0001` with `SAI_FDB_ENTRY_ATTR_ALLOW_MAC_MOVE` `true`; kernel `bridge fdb` entry on `PortChannel0001`; `STATE_DB MCLAG_REMOTE_FDB_TABLE` has an entry for the MAC in `Vlan1000`.
  - Both DUTs: `mclagdctl -i 100 dump mac` lists the MAC on `PortChannel0001`.
  - Known unicast to the MAC from `orphan2` leaves `dut2` on its `PortChannel0001` member, not on the peer link (peer link TX counters do not increase by the packet count).

#### TC-3.2 MAC learned on an orphan port

- **Steps:** learn `02:00:00:00:0a:01` on `orphan1`.
- **Expected:** `dut2` has the remote MAC with `port` `PortChannel0100` (the peer link); traffic from `orphan2` to the MAC crosses the peer link once and is received only on `orphan1`.

#### TC-3.3 Static MAC sync

- **Steps:** on `dut1`, `config mac add 02:00:00:00:01:aa 1000 PortChannel0001`.
- **Expected:** `dut2` has the remote MAC with `type` `static`; learning the same MAC on `orphan2` does not move it on either DUT (the ASIC and `show mac` keep `PortChannel0001`); `config mac del` removes it from both DUTs within 10 seconds. Related: [sonic-buildimage#19909](https://github.com/sonic-net/sonic-buildimage/issues/19909).

#### TC-3.4 MAC move from orphan to MCLAG interface

- **Steps:** learn `M` on `orphan1` (TC-3.2), then send from `M` on `bond1`.
- **Expected:** within 5 seconds, `dut1` local `M` on `PortChannel0001`, `dut2` remote `M` on `PortChannel0001` (no longer on the peer link); one entry per DUT, no flapping in the next 30 seconds.

#### TC-3.5 MAC move from MCLAG interface to the peer's orphan port

- **Steps:** learn `M` on `bond1` (TC-3.1), then stop that traffic and send from `M` on `orphan2`.
- **Expected:** `dut2` local `M` on `orphan2`; `dut1` remote `M` on `PortChannel0100`; traffic from `orphan1` to `M` crosses the peer link and arrives on `orphan2` only.

#### TC-3.6 Aging

- **Steps:** set FDB aging to 60 s on both DUTs (`APPL_DB SWITCH_TABLE:switch` `fdb_aging_time` through `swssconfig`, as `tests/fdb/test_fdb_mac_expire.py` does); learn `M` on the `dut1` member of `bond1` once, then stop.
- **Expected:** `M` is removed from `dut1` after 60 to 120 seconds and then from `dut2` within 10 seconds; `dut2` does not age `M` on its own before `dut1` (remote MACs are installed with aging disabled, HLD 2.1.6).

#### TC-3.7 FDB flush

- **Steps:** with TC-3.1 and TC-3.2 MACs learned, run `sonic-clear fdb all` on `dut1`; continue traffic.
- **Expected:** both DUTs relearn or resync the MACs within 10 seconds; no stale `APPL_DB MCLAG_FDB_TABLE` row on `dut2` for a MAC that `dut1` no longer has after traffic stops and aging completes.

### 4. Peer Link Isolation (2 DUT)

#### TC-4.1 Isolation state

- **Steps:** from TC-2.1 with two MCLAG interfaces up on both DUTs.
- **Expected:**
  - Isolation group platforms (Broadcom, Centec, Clounix, Marvell Prestera, Marvell Teralynx; N9): `APPL_DB ISOLATION_GROUP_TABLE:MCLAG_ISO_GRP` with `TYPE` `bridge-port`, `PORTS` `PortChannel0100`, `MEMBERS` `PortChannel0001,PortChannel0002` (order not checked); ASIC_DB has one `SAI_OBJECT_TYPE_ISOLATION_GROUP` with two members and the peer link bridge port has `SAI_BRIDGE_PORT_ATTR_ISOLATION_GROUP` set.
  - ACL platforms (all others, including `vs` and Mellanox; N9): `APPL_DB ACL_TABLE:mclag` with `ports` `PortChannel0100`, and `ACL_RULE_TABLE:mclag:mclag` with `OUT_PORTS` = the member ports of `PortChannel0001` and `PortChannel0002` on this DUT (order not checked) and `PACKET_ACTION` `DROP`. `iccpd` sends `<PortChannel>,<members>` for each MCLAG interface and on this path `mclagsyncd` removes the `PortChannel*` names; orchagent accepts only physical ports in `OUT_PORTS`. Target: ASIC_DB has a `SAI_OBJECT_TYPE_ACL_ENTRY` whose `SAI_ACL_ENTRY_ATTR_FIELD_OUT_PORTS` lists the port objects of these member ports and whose `SAI_ACL_ENTRY_ATTR_ACTION_PACKET_ACTION` is `SAI_PACKET_ACTION_DROP`. Current (N9): the `mclag` table has type `L3`, which has no `OUT_PORTS` match, so ASIC_DB has no ACL entry and orchagent logs `Unknown or invalid rule attribute 'OUT_PORTS : ...'` at ERR. The ASIC_DB check of this branch is a separate test (`test_isolation_acl_asic_db`), marked xfail with N9 (reason only), so that the mark does not hide the other checks. The test selects the branch from `asic_type` and checks ASIC_DB on both paths.
  - `STATE_DB MCLAG_LOCAL_INTF_TABLE|PortChannel{k:04d}` `port_isolate_peer_link` `true`.
  - `mclagdctl -i 100 dump portlist local` shows `IsIsolateWithPeerlink: Yes` and `IsTrafficDisable: No` for both.

#### TC-4.2 BUM traffic is not sent back to MCLAG interfaces

- **Parametrize:** `traffic` in `broadcast` (ARP request), `unknown_unicast`, `l2_multicast` (`01:00:5e:01:01:01`).
- **Steps:** send 1000 frames in `Vlan1000` from `orphan1`.
- **Expected:**
  - Each `bond<k>` receives 1000 frames in total over its two links (none duplicated: the `dut2` link of the bond receives 0 frames that came over the peer link).
  - `orphan2` receives 1000 frames.
  - Repeat from `orphan2`: the same with the DUTs swapped.

#### TC-4.3 Known unicast does not use the peer link

- **Steps:** learn `M1` on `bond1`; send 1000 frames to `M1` from `orphan1` and from `orphan2`.
- **Expected:** frames from `orphan1` egress the `dut1` member of `bond1`, frames from `orphan2` the `dut2` member; the peer link TX counter on both DUTs increases by less than 10 (control traffic only).

#### TC-4.4 Isolation follows the remote member state

- **Steps:** shut down `PortChannel0001` on `dut2` (`config interface shutdown PortChannel0001`); then start it up.
- **Expected after shutdown:**
  - `dut1`: `STATE_DB MCLAG_REMOTE_INTF_TABLE|100|PortChannel0001` `oper_status` `down`; `MCLAG_LOCAL_INTF_TABLE|PortChannel0001` `port_isolate_peer_link` `false`; the isolation `MEMBERS` no longer list `PortChannel0001` (on ACL platforms, the `OUT_PORTS` no longer list the member ports of `PortChannel0001`).
  - BUM from `orphan2` reaches `bond1` once, through the peer link and the `dut1` member.
  - MACs that `dut2` had learned on `PortChannel0001` point to `PortChannel0100` on `dut2`, and traffic from `orphan2` to them is delivered through the peer link.
- **Expected after startup:** the state of TC-4.1 within 10 seconds; no duplicate frames in TC-4.2 run again. The TC-4.2 rerun is a separate test (`test_isolation_restored_bum`), so that its N9 mark on ACL platforms does not hide the state checks.

#### TC-4.5 MAC learning on the peer link

- **Steps:** with the session up, send a frame with a new source MAC `M` into the peer link (for example by learning `M` on `orphan2` and flooding to `dut1`), then check `dut1`.
- **Expected (target):** learning on the peer link is disabled: `APPL_DB LAG_TABLE:PortChannel0100` `learn_mode` `disable`, the kernel bridge port `PortChannel0100` has `learning off` (`bridge -d link show dev PortChannel0100`), and `M` on `dut1` is only present as a remote MAC from ICCP (`APPL_DB MCLAG_FDB_TABLE`), never as a local `STATE_DB FDB_TABLE` entry on the peer link.
- **Current (N6):** record the `learn_mode` value before the session comes up and after. The "before" check is a separate test (`test_peer_link_learn_mode_before_session`), marked xfail with N6; the checks with the session up are not marked.

#### TC-4.6 Member traffic is enabled after the peer acknowledges

- **Steps:** on `dut1`, shut down and start up `PortChannel0001` while capturing `APPL_DB LAG_TABLE:PortChannel0001` with `sonic-db-cli APPL_DB monitor` (or polling every 100 ms) and sending BUM from `orphan2`.
- **Tests:** each test runs the steps; the duplicate check is a separate test (`test_member_up_no_duplicates`), as in TC-6.1, so that its mark does not hide the `traffic_disable` check (`test_member_up_traffic_disable`, not marked).
- **Expected (HLD 3.3.1):**
  - `traffic_disable` is `true` after the shutdown (`iccpd` sets it when `PortChannel0001` goes down while the session is up) and stays `true` until `dut2` acknowledges the interface up (`IfUpAck`, which `dut2` sends after it has updated its isolation for `PortChannel0001`); then it is set back to `false`, within 10 seconds after `PortChannel0001` is up again.
  - `bond1` receives no duplicate frames during the transition.
- **Current (N8):** `iccpd` and `mclagsyncd` set `traffic_disable` as above, but `portsorch` does not act on it; the duplicate check may fail during the transition. Mark `test_member_up_no_duplicates` xfail with N8 (and with N9 on ACL platforms).

### 5. ARP/ND Sync, Unique IP and Gateway MAC (2 DUT)

Setup for this section: `Vlan1000` `192.168.0.1/21` and `fc02:1000::1/64` on both DUTs (same IP), and `Vlan2000` with unique IP (`MCLAG_UNIQUE_IP|Vlan2000` on both DUTs, then `192.168.20.1/24` on `dut1` and `192.168.20.2/24` on `dut2`; `bond1` is also a member of `Vlan2000`).

#### TC-5.1 ARP sync from an MCLAG interface

- **Steps:** from host `192.168.0.10` on the `dut1` link of `bond1`, send an ARP request for `192.168.0.1`.
- **Expected:**
  - `dut1`: kernel neighbor `192.168.0.10 dev Vlan1000 lladdr <mac> REACHABLE`, `APPL_DB NEIGH_TABLE:Vlan1000:192.168.0.10`.
  - `dut2` within 5 seconds: kernel neighbor and `APPL_DB NEIGH_TABLE:Vlan1000:192.168.0.10` with the same MAC; ASIC neighbor entry; `mclagdctl -i 100 dump arp` on both DUTs lists `192.168.0.10` with `Vlan1000` and the MAC.
  - Traffic to `192.168.0.10` that `dut2` routes (sent from a PTF port in another routed subnet of `dut2`) is forwarded without an ARP request from `dut2`.

#### TC-5.2 ND sync

- **Steps:** as TC-5.1 with a neighbor solicitation from `fc02:1000::10` for `fc02:1000::1`.
- **Expected:** as TC-5.1 for IPv6: `APPL_DB NEIGH_TABLE:Vlan1000:fc02:1000::10` on both DUTs; `mclagdctl -i 100 dump nd` on both DUTs lists it.

#### TC-5.3 ARP sync from an orphan port and ARP delete

- **Steps:** (a) ARP from `192.168.0.100` on `orphan1`; (b) `ip neigh del 192.168.0.100 dev Vlan1000` on `dut1` (or `sonic-clear arp`) and stop the host.
- **Expected:** (a) `dut2` has the neighbor with the MAC, and its FDB points the MAC to the peer link (TC-3.2); (b) the neighbor is removed from `dut2` within 10 seconds or after the kernel's failed resolution, and no stale `APPL_DB NEIGH_TABLE` row remains on either DUT after 60 seconds.

#### TC-5.4 Unique IP reachability

- **Steps:** ping `192.168.20.2` from `dut1` and `192.168.20.1` from `dut2` over `Vlan2000`; from a PTF host `192.168.20.10` on `bond1`, ping both addresses.
- **Expected:**
  - All pings succeed (0% loss of 10).
  - `mclagdctl -i 100 dump unique_ip` lists `Vlan2000` on both DUTs.
  - Each DUT has the peer's `Vlan2000` MAC in its FDB on `PortChannel0100` (HLD 3.3.6: the peer VLAN interface MAC is installed pointing to the peer link because learning there is disabled).
  - Each DUT has an ARP entry for the other DUT's `Vlan2000` address.

#### TC-5.5 Unique IP enable order and disable

- **Steps:** (a) try `config mclag unique-ip add Vlan1000` while `Vlan1000` has an IP; (b) remove the IP from `Vlan2000` on both DUTs, `config mclag unique-ip del Vlan2000`, add the same IP `192.168.20.1/24` on both.
- **Expected:** (a) refused as in TC-1.8; (b) `MCLAG_UNIQUE_IP|Vlan2000` removed; `mclagdctl dump unique_ip` empty; the shared gateway behaves as in TC-5.6.

#### TC-5.6 Same-IP gateway MAC on the standby

- **Steps:** read the MAC of `Vlan1000` on both DUTs (`ip link show Vlan1000`, `APPL_DB INTF_TABLE:Vlan1000` `mac_addr`); from `bond1` hosts, send routed traffic with destination MAC = active DUT MAC, hashed to both links.
- **Expected:** the standby DUT uses the active DUT's system MAC for `Vlan1000` (the same MAC on both DUTs) and routes frames sent to it; ARP replies for `192.168.0.1` from either DUT carry the same MAC; no traffic loss. Related: [sonic-buildimage#19618](https://github.com/sonic-net/sonic-buildimage/issues/19618), [#19556](https://github.com/sonic-net/sonic-buildimage/issues/19556).

#### TC-5.7 Anycast gateway MAC is kept

- **Pre-condition:** the image supports a static anycast gateway MAC on the VLAN (`SAG` configuration); otherwise skip.
- **Steps:** configure an anycast gateway MAC on `Vlan1000` on both DUTs; bring the ICCP session down and up (keepalive link shutdown/startup).
- **Expected:** the `Vlan1000` MAC stays the anycast MAC in the kernel and `APPL_DB INTF_TABLE` during and after the session change.
- **Current (N7):** `iccpd` may set the VLAN MAC to the system MAC; mark xfail with N7 until [sonic-buildimage#30812](https://github.com/sonic-net/sonic-buildimage/pull/30812) is merged.

### 6. Link Events with L2 Traffic (2 DUT)

Traffic for this section: a continuous bidirectional L2 stream between `bond1` hosts and `orphan1`/`orphan2` hosts in `Vlan1000` (1000 pps per flow, 16 source MACs per bond so that both bond links carry traffic). Loss is measured from the PTF counters.

#### TC-6.1 MCLAG member down and up

- **Parametrize:** `event` in `admin` (`config interface shutdown PortChannel0001` on `dut1`) and `carrier` (shut down the `dut1` member on the fanout with `fanouthosts` on a physical testbed; on KVM, set the PTF-side interface down).
- **Expected during the event:**
  - Traffic to and from `bond1` moves to the `dut2` link; loss under 1 second of traffic per flow.
  - `dut2`: `MCLAG_REMOTE_INTF_TABLE|100|PortChannel0001` `oper_status` `down`; isolation updated as in TC-4.4.
  - `dut1`: MACs learned on `PortChannel0001` now point to `PortChannel0100` (`APPL_DB`/ASIC) and traffic from `orphan1` to them crosses the peer link.
  - No crash of `iccpd`, `mclagsyncd`, `teamd` or `orchagent` ([sonic-swss#2913](https://github.com/sonic-net/sonic-swss/issues/2913)).
- **Expected after the restore:** the state of TC-2.1 and TC-4.1; loss under 1 second; no duplicates at `bond1`. The duplicate check is a separate parametrized case (`test_member_flap_no_duplicates[<event>]`) marked xfail with N8 (and with N9 on ACL platforms), so that the mark does not hide the other checks.

#### TC-6.2 Peer link down and up

- **Steps:** shut down `PortChannel0100` on `dut1`; wait 30 seconds; start it up.
- **Expected:** the ICCP session stays up (the keepalive link is separate); MACs that pointed to the peer link are removed on both DUTs (HLD test 9.2.7); `orphan1` to `orphan2` traffic stops while the peer link is down and recovers within 10 seconds after startup; traffic between `bond1` and each orphan port continues through the local DUT. The L3 plan has a peer link case for L3 only.

#### TC-6.3 Keepalive link down while the peer link is up

- **Steps:** shut down the keepalive interface on `dut2` for `session_timeout + 30` seconds; then start it up.
- **Expected:** after `session_timeout`, both DUTs show `The MCLAG's keepalive is: ERROR` and `STATE_DB MCLAG_TABLE|100` `oper_status` `down`; the standby DUT changes the LACP system id of its MCLAG interfaces back to its own MAC (the check of `test_keepalive_link_down` in the L3 plan), so the PTF bond keeps only one aggregator active; L2 traffic loss during the change is under `session_timeout + 3` seconds; after startup, "Session up", FDB and ARP state of sections 3 and 5 are resynced (`mclagdctl dump mac` equal on both DUTs within 30 seconds). The L3 plan covers the L3 side of this event.

#### TC-6.4 Reboot of the active or the standby DUT

- **Parametrize:** `target` in `active`, `standby`.
- **Steps:** `reboot` the target DUT with traffic running.
- **Expected:** traffic through the other DUT continues with loss under 3 seconds; after the target is back, "Session up", sections 3 and 4 checks pass, and the role assignment is the same as before or is documented in the test log.

### 7. Process Restart and Persistence

#### TC-7.1 `iccpd` container restart (2 DUT)

- **Steps:** `systemctl restart iccpd` on `dut1` with traffic running.
- **Expected:**
  - The container is running again within 30 seconds; "Session up" within 60 seconds.
  - `APPL_DB MCLAG_FDB_TABLE`, `NEIGH_TABLE` and the isolation state on both DUTs are the same before and after (compare sets of MAC, port, type and isolation members).
  - No stale entries: MACs that aged while `iccpd` was down are not present after resync.
  - Traffic between `bond1` and the orphan ports: loss limits are reported, not asserted, in the first version (Q4).

#### TC-7.2 `iccpd` or `mclagsyncd` process crash (2 DUT)

- **Steps:** `docker exec iccpd pkill -9 -x iccpd`; wait 60 seconds; check; restore with `systemctl restart iccpd` and wait for "Session up". Repeat with `mclagsyncd`.
- **Tests:** two tests per process. They use a module-scoped `process` fixture and `test_process_kill_peer_drop` is defined after `test_process_kill_auto_restart`, so for each process pytest runs the marked test first and the unmarked test next:
  - `test_process_kill_auto_restart[<process>]` checks the target. Its fixture teardown restores with `systemctl restart iccpd` and waits up to 60 seconds for "Session up", but does not assert it: an `xfail` mark also covers a failure in the fixture teardown of the marked test (pytest reports it as `XFAIL`, not as an error).
  - `test_process_kill_peer_drop[<process>]` first checks "Session up", which also checks the restore after the marked test. Then it kills the process, checks the peer side, restores with `systemctl restart iccpd` (in a `finally` block, so that the restore also runs when a check fails) and checks "Session up" after the restore in the test. So a failed restore is reported as a failure of this test, not as `XFAIL`.
- **Expected (target):** the killed process is restarted (or the container is restarted) without manual action, and the state after recovery is the same as after TC-7.1.
- **Current (N7):** nothing restarts the process: `docker-iccpd` has no `critical_processes` file and supervisord runs `iccpd.sh` with `autorestart=false`; the container stays `Up` without the process. When `iccpd` is killed, the kernel closes its TCP socket, so the peer does not wait for `session_timeout`: its `recv()` returns 0 or fails, it logs `Peer disconnect for header read error[...]` at WARNING and drops the session at once (`STATE_DB MCLAG_TABLE|100` `oper_status` `down` on the peer within 5 seconds). `iccpd connection timeout (heartbeat)` occurs only when the TCP connection stays open (TC-2.2, TC-6.3). Record container and process state. Mark `test_process_kill_auto_restart[<process>]` xfail with N7 (reason only; [sonic-buildimage#30812](https://github.com/sonic-net/sonic-buildimage/pull/30812) is a PR, so it is not used as a mark condition); `test_process_kill_peer_drop[<process>]` is not marked.

#### TC-7.3 `swss` restart (2 DUT)

- **Steps:** `systemctl restart swss` on `dut1` (this also restarts dependent services; `iccpd.service` has `Requires=swss.service`, so `iccpd` restarts too).
- **Expected:** after recovery, the state of TC-2.1, TC-3.1, TC-4.1 and TC-5.1; the `iccpd` container has a new start time, and the MCLAG FDB and isolation are reprogrammed.

#### TC-7.4 Config reload (1 DUT and 2 DUT)

- **Steps:** check that no invalid row from section 1 is left (the no-op GCU patch succeeds); `config save -y`; `config reload -y` (with `ignore_loganalyzer=loganalyzer`). The module backup of `config_db.json` (see [Sample configuration](#sample-configuration-dut1)) is restored in teardown.
- **Expected:** 1 DUT: CONFIG_DB MCLAG tables and `mclagdctl dump state` the same as before. 2 DUT: also "Session up" within 120 seconds and the checks of sections 3 and 4.

#### TC-7.5 Cold reboot of both DUTs

- **Steps:** `config save -y` on both DUTs (the module backup is restored in teardown), `reboot` both.
- **Expected:** after both are up, the checks of TC-2.1, TC-3.1, TC-4.1 and TC-5.4 pass without any manual step.

#### TC-7.6 Warm reboot (2 DUT)

- **Pre-condition:** warm reboot is supported on the platform, a component sends the warm-reboot notification (SIGUSR1) to `iccpd` (none on `master`, N11), and the peer-side check below is defined. Otherwise skip with the reason. Not automated in the first version.
- **Steps:** `warm-reboot` on `dut1` with traffic running.
- **Expected:**
  - Peer side (required): `dut2` shows that it received the warm-reboot notification from `dut1` before `dut1` went down, and it keeps the MACs learned on `dut1`'s MCLAG interfaces on those interfaces instead of moving them to the peer link. The exact check is defined when a sender of SIGUSR1 exists.
  - After `dut1` is back, its syslog has the `iccpd` notice `ICCP session up: warm reboot yes`. This only shows that `iccpd` read `SONIC_BOOT_TYPE=warm` from `/proc/cmdline`; it passes also when the peer got no notification, so it is not a pass criterion on its own. The `Warmboot` debug counter cannot be used: it is kept in `iccpd` memory and restarts at 0; the peer logs the notification at DEBUG level only.
  - Data plane loss on flows through `dut1` within the platform's warm-reboot limit (the same limit as `tests/platform_tests/test_advanced_reboot.py`).
  - After reconciliation, `APPL_DB MCLAG_FDB_TABLE` on both DUTs matches the MACs learned on the other DUT (HLD section 6), and no MAC pointing to the peer link remains for a host that is behind an MCLAG interface.

### 8. Scale, Churn and Logs (2 DUT unless noted)

#### TC-8.1 MAC scale

- **Steps:** learn `N` MACs on `bond1` through the `dut1` link, where `N` is 40000 (HLD 1.1.3) or the platform FDB size minus 10 percent, whichever is lower; then stop the traffic and flush.
- **Expected:** `dut2` has all `N` remote MACs in `APPL_DB MCLAG_FDB_TABLE` and ASIC within 120 seconds; CRM `fdb_entry` used on `dut2` increases by `N`; `iccpd` and `mclagsyncd` CPU below 80 percent after sync; no `iccpd connection timeout` in syslog; after flush and aging, both DUTs return to the starting count.

#### TC-8.2 MCLAG interface and VLAN scale

- **Steps:** configure the maximum number of MCLAG interfaces of the testbed (`--mclag_intf_num`, up to 24) and 100 VLANs on each MCLAG interface and the peer link.
- **Expected:** "Session up"; `MCLAG_REMOTE_INTF_TABLE` has every interface `up`; isolation `MEMBERS` lists every interface; TC-4.2 passes on three sample VLANs.

#### TC-8.3 Configuration churn (1 DUT and 2 DUT)

- **Steps:** 20 times: add the domain and two members, wait 2 seconds, `config mclag del 100`; then add the domain once more.
- **Expected:** after every delete, the state of TC-1.9; after the final add, "Session up" (2 DUT) and no leftover rows (N13).

#### TC-8.4 Logs and debug counters (1 DUT and 2 DUT)

- **Steps:** run TC-2.1 and leave the testbed idle for 10 minutes; collect `mclagdctl -i 100 dump debug counters` at the start and the end.
- **Expected:** no `ERR` or `WARNING` from `iccpd` or `mclagsyncd` in syslog during the idle time; the error counters of `dump debug counters` (for example `Receive error`, `Unexpected message type`) do not increase; the ICCP message counters to and from the peer increase, consistent with one heartbeat per `keepalive_interval + 1` seconds (about 300 in each direction in 10 minutes for `keepalive_interval` 1); no `/var/core/iccpd*` or `/var/core/mclagsyncd*` file is created.

## Requirements Traceability

| Requirement (HLD section) | Test cases |
| ------------------------- | ---------- |
| Enhancements 1.1.2, 2.1.1, 2.1.2, 3.8.1.1.1, 3.8.1.1.2: `config mclag add/del` (optional peer interface), member add/del, dynamic configuration | TC-1.1 to TC-1.5, TC-1.7, TC-1.9 to TC-1.12, TC-2.4, TC-8.3 |
| Enhancements 2.1.3, 2.1.4, 3.8.1.1.2: keepalive 1-60 (default 1), session timeout 1-3600 (default 15), timeout >= 3 * keepalive | TC-1.6, TC-2.2, TC-2.3, TC-2.4 |
| MCLAG HLD 5.3, 5.5, 5.6; Enhancements 3.2.3, 3.3.5: role election, heartbeat, consistency check, STATE_DB domain state | TC-2.1, TC-2.2, TC-2.5, TC-4.4, TC-6.1, TC-6.3 |
| MCLAG HLD 7.2.1 to 7.2.4; Enhancements 3.3.3: MAC sync and MAC move | TC-3.1 to TC-3.5, TC-3.7, TC-8.1 |
| Enhancements 1.1.1, 2.1.5, 3.3.3.1: static MAC sync | TC-3.3 |
| Enhancements 2.1.6: remote MACs not aged | TC-3.6 |
| MCLAG HLD 7.2.5; Enhancements 3.3.6: peer link MAC learning | TC-4.5, TC-5.4 |
| MCLAG HLD 7.2.6; Enhancements 2.1.8, 3.3.4, 3.7.1: BUM flooding and peer link isolation (isolation group or ACL) | TC-4.1 to TC-4.4 |
| Enhancements 3.3.1: traffic enabled after the peer acknowledges | TC-4.6, TC-6.1 |
| MCLAG HLD 7.1.4: ARP and ND sync | TC-5.1, TC-5.2, TC-5.3 |
| Enhancements 1.1.5, 2.1.9, 3.3.6, 3.8.1.1.3: unique IP | TC-1.8, TC-5.4, TC-5.5 |
| MCLAG HLD 6.3: L2 scenario gateway (same IP and MAC on both peers) | TC-5.6, TC-5.7 |
| MCLAG HLD 7.2.2, 7.3.1, 7.3.2, 7.4: member, keepalive link, peer device and peer link failure | TC-6.1 to TC-6.4 |
| Enhancements 3.3.2 and 8: configuration from CONFIG_DB at startup and on change, recovery | TC-7.1 to TC-7.5 |
| Enhancements 1.1.4, 6: warm reboot, FDB reconciliation | TC-7.6 |
| Enhancements 1.1.3, 7: 40K MACs, 4K VLANs | TC-8.1, TC-8.2 |
| Enhancements 5: `mclagdctl dump state` and `dump debug counters` | TC-1.1, TC-2.1, TC-8.4 |

## Topology Applicability Matrix

"1 DUT" runs on any `t0` testbed whose image has `iccpd`. "KVM" means the case can run on a virtual testbed once the sonic-vs image is built with `INCLUDE_ICCPD=y` (N12); data plane checks on KVM are functional only (no loss limits). On `vs`, `mclagsyncd` uses the ACL isolation path (N9). "First version" is what the first automation PRs implement; the other cases stay in the plan and are implemented when the listed condition is met.

| Test cases | 1 DUT | t0-mclag | KVM | First version |
| ---------- | ----- | -------- | --- | ------------- |
| TC-1.1 to TC-1.12 | yes | yes (on `dut1`) | yes | yes (`test_mclag_config.py`) |
| TC-2.1 to TC-2.5 | no | yes | yes, if a two-DUT KVM t0-mclag is available | yes |
| TC-3.1 to TC-3.7 | no | yes | functional only | yes |
| TC-4.1 | no | yes | `APPL_DB` ACL checks (ACL path on `vs`) | yes |
| TC-4.2 to TC-4.5 | no | yes | functional only | yes |
| TC-4.6 | no | yes | no | yes (`traffic_disable` check); the duplicate check is xfail (N8, not implemented in `portsorch`) |
| TC-5.1 to TC-5.6 | no | yes | functional only | yes |
| TC-5.7 | no | yes, if the image supports an anycast gateway MAC | no | no (N7) |
| TC-6.1 to TC-6.4 | no | yes | no (loss limits) | yes on hardware; loss limits per Q4 |
| TC-7.1 to TC-7.3, TC-7.5 | no | yes | functional only | yes |
| TC-7.4 | yes (1 DUT part) | yes | yes | yes |
| TC-7.6 | no | yes, if supported (N11) | no | no (N11: nothing sends SIGUSR1 to `iccpd`; peer-side check needed) |
| TC-8.1, TC-8.2 | no | yes | no | hardware only (FDB and VLAN scale) |
| TC-8.3, TC-8.4 | yes (1 DUT part) | yes | yes | yes |

## Automation Notes

- **Modules:**
  - `tests/mclag/test_mclag_config.py`: TC-1.x and the 1 DUT parts of TC-7.4, TC-8.3 and TC-8.4. It uses `duthosts.rand_one_dut_hostname`, enables the `iccpd` feature in a module fixture, and skips with `pytest.skip("iccpd docker not in image")` when `docker images -q docker-iccpd` is empty. It does not need `t0-mclag` and can be the first PR.
  - `tests/mclag/test_mclag_l2.py`: sections 2 to 8 on `t0-mclag`. It reuses `duthost1`, `duthost2`, `collect`, `mg_facts`, `mclag_intf_num`, `keep_and_peer_link_member` and `update_and_clean_ptf_agent` from `tests/mclag/conftest.py`, and `config_peer_link_and_keep_alive` and `check_lags_on_ptf` from `mclag_helpers.py`. It does not reuse `apply_mclag` (L3 form without a peer link, N2) or `tear_down` (which reboots both DUTs); it adds an L2 variant that passes `PortChannel0100` as peer link and the teardown described in [Sample configuration](#sample-configuration-dut1). A new module fixture `l2_vlan_setup` puts the MCLAG PortChannels, orphan ports and the peer link in `Vlan1000` without L3 addresses, and an L2 variant of `ptf_portchannel.j2` creates the PTF bonds without addresses.
- **Helpers to add to `mclag_helpers.py`:** `get_mclag_state(duthost, domain)` that parses `mclagdctl -i <id> dump state` into a dict (note the `sesssion Timeout ` key); `wait_session_up(duthost1, duthost2, timeout)` that waits for the explicit values of "Session up"; `get_remote_macs(duthost)` that reads `APPL_DB MCLAG_FDB_TABLE:*`; `get_isolation(duthost)` that reads `ISOLATION_GROUP_TABLE:MCLAG_ISO_GRP` or the `mclag` ACL, selected by `asic_type` (N9).
- **Parametrization:** `yang_validation` (`disabled`, `enabled`) for the TC-1.x cases listed in the conventions; the fixture finalizer writes back the `yang_config_validation` value recorded at setup (or removes the field if it was absent).
- **Expected failures:** `tests/common/plugins/conditional_mark/tests_mark_conditions.yaml` evaluates only issue URLs as open or closed, so only issues are used as conditions: N1 ([sonic-buildimage#21339](https://github.com/sonic-net/sonic-buildimage/issues/21339)), N3 ([sonic-buildimage#31827](https://github.com/sonic-net/sonic-buildimage/issues/31827)), N8 ([sonic-swss#2167](https://github.com/sonic-net/sonic-swss/issues/2167)), N15 ([sonic-utilities#5218](https://github.com/sonic-net/sonic-utilities/issues/5218)), N16 ([sonic-utilities#5219](https://github.com/sonic-net/sonic-utilities/issues/5219)). N2, N4, N5 (PortChannel), N6, N7, N9, N10 and N13 have no issue (only PRs or nothing); their cases use an xfail with a reason and no auto-clearing condition until an issue with exactly that scope exists. Where several issues keep one mark, use `conditions_logical_operator: or`.
- **Mark scope:** a conditional mark applies to a whole test (or one parametrized case), not to one step: the keys of `tests_mark_conditions.yaml` are test names ([`README.md#L40`](https://github.com/sonic-net/sonic-mgmt/blob/41f26cdbbb1c4962b6461defcc9b170cd0ffe33f/tests/common/plugins/conditional_mark/README.md#L40)), and an `xfail` hides every failure of the test while its issue is open. So each step or check that has its own "current" result is a separate test or a parametrized case, and the mark uses its name as the key: TC-1.3, TC-1.6, TC-1.8 and TC-1.12 per row; TC-1.7 per step; TC-1.9, TC-1.10, TC-4.1 (ACL ASIC_DB check), TC-4.4 (TC-4.2 rerun), TC-4.5 (before session up), TC-4.6 (duplicate check), TC-6.1 (duplicate check) and TC-7.2 (automatic restart) as separate tests named in the test cases. The `yang_validation` parameter is part of each CLI key, so an N16 mark covers only the `enabled` run. An `xfail` mark also covers a failure in the fixture teardown of the marked test (pytest reports it as `XFAIL`, not as an error), so a marked test does not check its own restore: the check after the restore is in an unmarked test (TC-7.2).
- **Skip on KVM:** the existing `asic_type in ['vs']` skip is an entry for `mclag/test_mclag_l3.py` only; add the same entry for `mclag/test_mclag_l2.py` and list it in `pr_test_skip_scripts.yaml` until a vs image with `iccpd` and a KVM `t0-mclag` are used in CI (N12). The directory entry `mclag:` (dualtor and lossy topologies) applies to both. `test_mclag_config.py` skips itself when the docker image is missing, so no new mark is needed for it.
- **Traffic:** `ptfadapter` with `testutils.send` and `testutils.count_matched_packets_all_ports` over the bond member ports (from `get_member_ptf_map`), so that a frame received on both members of a bond is counted as a duplicate. Continuous traffic for section 6 and TC-7.x: a PTF background sender with per-flow sequence numbers in the payload, so that loss and duplicates are counted per flow.
- **Loganalyzer:** each negative case in TC-1.x adds the expected `mclagsyncd`/GCU error to `ignore_regex`; TC-2.2, TC-6.x and TC-7.x add `iccpd connection timeout (heartbeat)` and `Peer disconnect` to the expected messages; every `config_reload()` call passes `ignore_loganalyzer=loganalyzer`. On ACL platforms (N9), the 2 DUT cases add the two orchagent `OUT_PORTS` errors of N9 to `ignore_regex` until [sonic-swss#5234](https://github.com/sonic-net/sonic-swss/pull/5234) merges.
- **Cleanup:** see [Sample configuration](#sample-configuration-dut1) for the backup, save and restore order. Single cases remove valid rows with GCU and invalid rows with `sonic-db-cli` (see the conventions), and check TC-1.9 state. A case that kills or stops a process restores it by restarting the whole `iccpd` service, never a single process.
- **Runtime estimate:** `test_mclag_config.py` about 15 minutes per `yang_validation` value; `test_mclag_l2.py` about 2.5 hours without TC-7.5, TC-7.6 and TC-8.1. `swss` is restarted once per module (TC-7.3), so the `swss.service` start limit is not reached.

## Pre-validation Status

This plan has **not** been run on a device. The images available to the author (202511, Broadcom TH5) do not contain the `iccpd` docker or the `iccpd` feature, and no `t0-mclag` testbed is available. All expected values come from the `master` source at the SHAs in [References](#references) and from the HLDs. N1 to N16 are source findings. N3, N15 and N16 are filed ([sonic-buildimage#31827](https://github.com/sonic-net/sonic-buildimage/issues/31827), [sonic-utilities#5218](https://github.com/sonic-net/sonic-utilities/issues/5218), [sonic-utilities#5219](https://github.com/sonic-net/sonic-utilities/issues/5219); N16 was reproduced in unit tests); N10 and N13 are not reported and should be confirmed (code review, a device run) before automation marks depend on them. The first automation PR (`test_mclag_config.py`) needs a T0 image built with `INCLUDE_ICCPD=y`.

## Open Questions for Reviewers

Q4 and Q5 are open. Q1, Q2, Q3, Q6 and Q7 were answered in the review of this plan; the answers are applied in the sections named below.

1. **Q1 (answered):** The HLD has no "multiple of" rule; it only requires `session_timeout >= 3 * keepalive_interval` (`MCLAG_Enhancements_HLD.md` L529-L536), and YANG and `iccpd` do not need a multiple. Target: the CLI drops the rule, so TC-1.6 row `h` is "accept" on both paths (N3).
2. **Q2 (answered):** The peer link is optional for L3 MCLAG ("optional for L3 MCLAG, mandatory for L2 MCLAG config", HLD L509-L517), and `peer_link` is not `mandatory` in `sonic-mclag.yang`; [sonic-utilities#4875](https://github.com/sonic-net/sonic-utilities/pull/4875) differs from both (TC-1.2, N2).
3. **Q3 (answered):** Nothing sends SIGUSR1 to `iccpd` on `master`, and `warm reboot yes` comes only from `/proc/cmdline`. TC-7.6 needs a peer-side check before it is enabled (N11, TC-7.6).
4. **Q4:** What loss limits should TC-6.x and TC-7.1 assert? The first version reports loss for TC-7.1 and asserts the limits in the test cases for section 6.
5. **Q5:** Should `config mclag del` remove `MCLAG_UNIQUE_IP` rows or refuse while they exist (N15)?
6. **Q6 (answered):** No CI on `master` can run either module: no testbed file has a `t0-mclag` entry and no sonic-buildimage pipeline sets `INCLUDE_ICCPD` (N12). A lab `t0-mclag` testbed ([sonic-mgmt#13903](https://github.com/sonic-net/sonic-mgmt/issues/13903) asks for an example testbed file) or a two-DUT KVM `t0-mclag` with a vs image that includes `iccpd` ([sonic-buildimage#25816](https://github.com/sonic-net/sonic-buildimage/issues/25816), [#26088](https://github.com/sonic-net/sonic-buildimage/issues/26088)) is still needed to run `test_mclag_l2.py`.
7. **Q7 (answered):** If they merge, [sonic-swss#5233](https://github.com/sonic-net/sonic-swss/pull/5233) moves `mellanox` and [sonic-swss#5135](https://github.com/sonic-net/sonic-swss/pull/5135) moves `vpp` to the isolation group; `vs` stays on the ACL path. TC-4.1 checks ASIC_DB on both paths (N9).

## References

- sonic-mgmt (`41f26cdbbb1c4962b6461defcc9b170cd0ffe33f`):
  - [`tests/mclag/MCLAG_Test_Plan.md`](https://github.com/sonic-net/sonic-mgmt/blob/41f26cdbbb1c4962b6461defcc9b170cd0ffe33f/tests/mclag/MCLAG_Test_Plan.md), [`tests/mclag/test_mclag_l3.py`](https://github.com/sonic-net/sonic-mgmt/blob/41f26cdbbb1c4962b6461defcc9b170cd0ffe33f/tests/mclag/test_mclag_l3.py), [`tests/mclag/conftest.py`](https://github.com/sonic-net/sonic-mgmt/blob/41f26cdbbb1c4962b6461defcc9b170cd0ffe33f/tests/mclag/conftest.py) ([`#L20-L37`](https://github.com/sonic-net/sonic-mgmt/blob/41f26cdbbb1c4962b6461defcc9b170cd0ffe33f/tests/mclag/conftest.py#L20-L37) option, [`#L62-L84`](https://github.com/sonic-net/sonic-mgmt/blob/41f26cdbbb1c4962b6461defcc9b170cd0ffe33f/tests/mclag/conftest.py#L62-L84) teardown, [`#L108-L134`](https://github.com/sonic-net/sonic-mgmt/blob/41f26cdbbb1c4962b6461defcc9b170cd0ffe33f/tests/mclag/conftest.py#L108-L134) `collect`), [`tests/mclag/mclag_helpers.py#L35-L43`](https://github.com/sonic-net/sonic-mgmt/blob/41f26cdbbb1c4962b6461defcc9b170cd0ffe33f/tests/mclag/mclag_helpers.py#L35-L43), [`#L346-L362`](https://github.com/sonic-net/sonic-mgmt/blob/41f26cdbbb1c4962b6461defcc9b170cd0ffe33f/tests/mclag/mclag_helpers.py#L346-L362) (`apply_mclag`), [`test_mclag_l3.py#L44-L87`](https://github.com/sonic-net/sonic-mgmt/blob/41f26cdbbb1c4962b6461defcc9b170cd0ffe33f/tests/mclag/test_mclag_l3.py#L44-L87) (setup, backup, `config save`), [`templates/ptf_portchannel.j2`](https://github.com/sonic-net/sonic-mgmt/blob/41f26cdbbb1c4962b6461defcc9b170cd0ffe33f/tests/mclag/templates/ptf_portchannel.j2)
  - [`ansible/vars/topo_t0-mclag.yml`](https://github.com/sonic-net/sonic-mgmt/blob/41f26cdbbb1c4962b6461defcc9b170cd0ffe33f/ansible/vars/topo_t0-mclag.yml), [`tests_mark_conditions.yaml#L3917-L3929`](https://github.com/sonic-net/sonic-mgmt/blob/41f26cdbbb1c4962b6461defcc9b170cd0ffe33f/tests/common/plugins/conditional_mark/tests_mark_conditions.yaml#L3917-L3929)
- HLDs (SONiC `e7a41e216d32faf2cfaf437af3795c39e0a8b826`):
  - [`doc/mclag/Sonic-mclag-hld.md`](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/mclag/Sonic-mclag-hld.md)
  - [`doc/mclag/MCLAG_Enhancements_HLD.md`](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/mclag/MCLAG_Enhancements_HLD.md) (timers [#L529-L536](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/mclag/MCLAG_Enhancements_HLD.md#L529-L536), peer interface [#L509-L517](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/mclag/MCLAG_Enhancements_HLD.md#L509-L517))
  - [`doc/mclag/iccpd-code-introduction.md`](https://github.com/sonic-net/SONiC/blob/e7a41e216d32faf2cfaf437af3795c39e0a8b826/doc/mclag/iccpd-code-introduction.md)
- sonic-buildimage (`5f8769ce782af66f5b5afa035a20ca70780c6ba9`):
  - [`sonic-mclag.yang#L79-L102`](https://github.com/sonic-net/sonic-buildimage/blob/5f8769ce782af66f5b5afa035a20ca70780c6ba9/src/sonic-yang-models/yang-models/sonic-mclag.yang#L79-L102), [`#L132-L166`](https://github.com/sonic-net/sonic-buildimage/blob/5f8769ce782af66f5b5afa035a20ca70780c6ba9/src/sonic-yang-models/yang-models/sonic-mclag.yang#L132-L166)
  - [`src/iccpd/include/scheduler.h#L40-L42`](https://github.com/sonic-net/sonic-buildimage/blob/5f8769ce782af66f5b5afa035a20ca70780c6ba9/src/iccpd/include/scheduler.h#L40-L42), [`src/iccpd/src/scheduler.c#L73-L88`](https://github.com/sonic-net/sonic-buildimage/blob/5f8769ce782af66f5b5afa035a20ca70780c6ba9/src/iccpd/src/scheduler.c#L73-L88), [`#L187-L214`](https://github.com/sonic-net/sonic-buildimage/blob/5f8769ce782af66f5b5afa035a20ca70780c6ba9/src/iccpd/src/scheduler.c#L187-L214), [`src/iccpd/include/iccp_csm.h#L121-L122`](https://github.com/sonic-net/sonic-buildimage/blob/5f8769ce782af66f5b5afa035a20ca70780c6ba9/src/iccpd/include/iccp_csm.h#L121-L122)
  - [`src/iccpd/src/mlacp_link_handler.c#L3126-L3156`](https://github.com/sonic-net/sonic-buildimage/blob/5f8769ce782af66f5b5afa035a20ca70780c6ba9/src/iccpd/src/mlacp_link_handler.c#L3126-L3156), [`src/iccpd/src/iccp_main.c#L124-L178`](https://github.com/sonic-net/sonic-buildimage/blob/5f8769ce782af66f5b5afa035a20ca70780c6ba9/src/iccpd/src/iccp_main.c#L124-L178), [`src/iccpd/src/mclagdctl/mclagdctl.c`](https://github.com/sonic-net/sonic-buildimage/blob/5f8769ce782af66f5b5afa035a20ca70780c6ba9/src/iccpd/src/mclagdctl/mclagdctl.c)
  - [`dockers/docker-iccpd`](https://github.com/sonic-net/sonic-buildimage/tree/5f8769ce782af66f5b5afa035a20ca70780c6ba9/dockers/docker-iccpd) ([`supervisord.conf`](https://github.com/sonic-net/sonic-buildimage/blob/5f8769ce782af66f5b5afa035a20ca70780c6ba9/dockers/docker-iccpd/supervisord.conf), [`iccpd.sh`](https://github.com/sonic-net/sonic-buildimage/blob/5f8769ce782af66f5b5afa035a20ca70780c6ba9/dockers/docker-iccpd/iccpd.sh)), [`files/build_templates/iccpd.service.j2`](https://github.com/sonic-net/sonic-buildimage/blob/5f8769ce782af66f5b5afa035a20ca70780c6ba9/files/build_templates/iccpd.service.j2), [`rules/config#L247-L248`](https://github.com/sonic-net/sonic-buildimage/blob/5f8769ce782af66f5b5afa035a20ca70780c6ba9/rules/config#L247-L248), [`files/build_templates/init_cfg.json.j2#L96`](https://github.com/sonic-net/sonic-buildimage/blob/5f8769ce782af66f5b5afa035a20ca70780c6ba9/files/build_templates/init_cfg.json.j2#L96)
  - [`src/iccpd/src/mlacp_link_handler.c#L2251-L2253`](https://github.com/sonic-net/sonic-buildimage/blob/5f8769ce782af66f5b5afa035a20ca70780c6ba9/src/iccpd/src/mlacp_link_handler.c#L2251-L2253) (session up notice), [`src/iccpd/src/scheduler.c#L364-L368`](https://github.com/sonic-net/sonic-buildimage/blob/5f8769ce782af66f5b5afa035a20ca70780c6ba9/src/iccpd/src/scheduler.c#L364-L368) (warm boot detection), [`src/iccpd/src/logger.c#L74`](https://github.com/sonic-net/sonic-buildimage/blob/5f8769ce782af66f5b5afa035a20ca70780c6ba9/src/iccpd/src/logger.c#L74) (default level)
  - Filed issues: [sonic-buildimage#31827](https://github.com/sonic-net/sonic-buildimage/issues/31827) (N3)
- sonic-buildimage (`b448f2bc1a3a28bbba37bec4d1f266a782dc5102`):
  - [`src/iccpd/src/mlacp_fsm.c#L414-L425`](https://github.com/sonic-net/sonic-buildimage/blob/b448f2bc1a3a28bbba37bec4d1f266a782dc5102/src/iccpd/src/mlacp_fsm.c#L414-L425) (heartbeat send), [`src/iccpd/src/mlacp_link_handler.c#L1156-L1157`](https://github.com/sonic-net/sonic-buildimage/blob/b448f2bc1a3a28bbba37bec4d1f266a782dc5102/src/iccpd/src/mlacp_link_handler.c#L1156-L1157) (isolation destinations `<PortChannel>,<members>`, N9), [`src/iccpd/include/scheduler.h#L44`](https://github.com/sonic-net/sonic-buildimage/blob/b448f2bc1a3a28bbba37bec4d1f266a782dc5102/src/iccpd/include/scheduler.h#L44) (`EPOLL_TIMEOUT_MSEC`), [`src/iccpd/src/scheduler.c#L152-L167`](https://github.com/sonic-net/sonic-buildimage/blob/b448f2bc1a3a28bbba37bec4d1f266a782dc5102/src/iccpd/src/scheduler.c#L152-L167) and [`#L255-L257`](https://github.com/sonic-net/sonic-buildimage/blob/b448f2bc1a3a28bbba37bec4d1f266a782dc5102/src/iccpd/src/scheduler.c#L255-L257) (`Peer disconnect`), [`#L357-L371`](https://github.com/sonic-net/sonic-buildimage/blob/b448f2bc1a3a28bbba37bec4d1f266a782dc5102/src/iccpd/src/scheduler.c#L357-L371) (warm boot from `/proc/cmdline`)
  - N8 `traffic_disable`: [`src/iccpd/src/mlacp_link_handler.c#L2105-L2110`](https://github.com/sonic-net/sonic-buildimage/blob/b448f2bc1a3a28bbba37bec4d1f266a782dc5102/src/iccpd/src/mlacp_link_handler.c#L2105-L2110) (disable when the interface goes down), [`#L3602-L3652`](https://github.com/sonic-net/sonic-buildimage/blob/b448f2bc1a3a28bbba37bec4d1f266a782dc5102/src/iccpd/src/mlacp_link_handler.c#L3602-L3652) (disable only with the session up; enable), [`src/iccpd/src/mlacp_fsm.c#L544-L552`](https://github.com/sonic-net/sonic-buildimage/blob/b448f2bc1a3a28bbba37bec4d1f266a782dc5102/src/iccpd/src/mlacp_fsm.c#L544-L552) (the peer sends `IfUpAck` after it has processed the interface up), [`#L859-L861`](https://github.com/sonic-net/sonic-buildimage/blob/b448f2bc1a3a28bbba37bec4d1f266a782dc5102/src/iccpd/src/mlacp_fsm.c#L859-L861) (enable on `IfUpAck`)
  - [`sonic-device_metadata.yang`](https://github.com/sonic-net/sonic-buildimage/blob/b448f2bc1a3a28bbba37bec4d1f266a782dc5102/src/sonic-yang-models/yang-models/sonic-device_metadata.yang) ([`#L94`](https://github.com/sonic-net/sonic-buildimage/blob/b448f2bc1a3a28bbba37bec4d1f266a782dc5102/src/sonic-yang-models/yang-models/sonic-device_metadata.yang#L94) `hostname`), [`files/scripts/teamd.sh#L88-L91`](https://github.com/sonic-net/sonic-buildimage/blob/b448f2bc1a3a28bbba37bec4d1f266a782dc5102/files/scripts/teamd.sh#L88-L91) (USR1 to `teamd` only)
  - N16 `jsonpatch` pins: [`files/build/versions-public/host-image/versions-py3#L37`](https://github.com/sonic-net/sonic-buildimage/blob/b448f2bc1a3a28bbba37bec4d1f266a782dc5102/files/build/versions-public/host-image/versions-py3#L37) (`jsonpatch==1.48`), [`rules/config#L412`](https://github.com/sonic-net/sonic-buildimage/blob/b448f2bc1a3a28bbba37bec4d1f266a782dc5102/rules/config#L412) (py3 pins enforced by default); `202511` (`7fe1092b5ad921132a6adf7f273be6f5c4b24910`): [`files/build/versions/host-image/versions-py3#L37`](https://github.com/sonic-net/sonic-buildimage/blob/7fe1092b5ad921132a6adf7f273be6f5c4b24910/files/build/versions/host-image/versions-py3#L37) (`jsonpatch==1.48`; 1.33 until [sonic-buildimage#30067](https://github.com/sonic-net/sonic-buildimage/pull/30067)); jsonpatch 1.33 [`AddOperation`](https://github.com/stefankoegl/python-json-patch/blob/v1.33/jsonpatch.py#L272-L305) stores the `value` by reference
- sonic-utilities (`02bbb60e76b013e0bfbadec35d257444a2d68f0f`):
  - [`config/mclag.py`](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/mclag.py) ([#L9](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/mclag.py#L9), [#L119-L162](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/mclag.py#L119-L162), [#L167-L200](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/mclag.py#L167-L200), [#L203-L266](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/mclag.py#L203-L266))
  - [`config/main.py#L2021-L2024`](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L2021-L2024), [`#L3196-L3233`](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/main.py#L3196-L3233), [`tests/mclag_test.py`](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/tests/mclag_test.py)
  - N16: [`config/validated_config_db_connector.py#L94-L103`](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/validated_config_db_connector.py#L94-L103), [`generic_config_updater/generic_updater.py#L158-L163`](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/generic_config_updater/generic_updater.py#L158-L163), [`generic_config_updater/patch_sorter.py#L2412-L2416`](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/generic_config_updater/patch_sorter.py#L2412-L2416); table-creating write: [`validated_config_db_connector.py#L47-L65`](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/config/validated_config_db_connector.py#L47-L65), [`gu_common.py#L560-L570`](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/generic_config_updater/gu_common.py#L560-L570), [`generic_updater.py#L172-L175`](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/generic_config_updater/generic_updater.py#L172-L175), [`change_applier.py#L141-L179`](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/generic_config_updater/change_applier.py#L141-L179)
  - N11: [`scripts/fast-reboot`](https://github.com/sonic-net/sonic-utilities/blob/02bbb60e76b013e0bfbadec35d257444a2d68f0f/scripts/fast-reboot) (no `iccpd` step)
  - Filed issues: [sonic-utilities#5218](https://github.com/sonic-net/sonic-utilities/issues/5218) (N15)
- sonic-swss (`1b47784f1f113e863bb5d2086159a5a48cbfdd5d`):
  - [`mclagsyncd/mclaglink.cpp#L190-L280`](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/mclagsyncd/mclaglink.cpp#L190-L280) (isolation group; platform list [#L190-L201](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/mclagsyncd/mclaglink.cpp#L190-L201)), [`#L282-L375`](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/mclagsyncd/mclaglink.cpp#L282-L375) (ACL; type `L3` [#L329](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/mclagsyncd/mclaglink.cpp#L329), `PortChannel*` names removed from `OUT_PORTS` [#L345-L364](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/mclagsyncd/mclaglink.cpp#L345-L364)), [`#L379-L417`](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/mclagsyncd/mclaglink.cpp#L379-L417) (learn mode), [`#L625-L900`](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/mclagsyncd/mclaglink.cpp#L625-L900) (domain config), [`#L988-L1070`](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/mclagsyncd/mclaglink.cpp#L988-L1070) (interface config), [`#L1288-L1316`](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/mclagsyncd/mclaglink.cpp#L1288-L1316) (`traffic_disable` in `APPL_DB LAG_TABLE`, N8)
  - [`orchagent/fdborch.cpp`](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/fdborch.cpp), N9 ACL path in [`orchagent/aclorch.cpp`](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/aclorch.cpp): `OUT_PORTS` physical ports only [#L1099-L1105](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/aclorch.cpp#L1099-L1105), match check [#L3110-L3121](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/aclorch.cpp#L3110-L3121), `L3` type without `OUT_PORTS` [#L4071-L4085](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/aclorch.cpp#L4071-L4085), rule error [#L6162](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/orchagent/aclorch.cpp#L6162); DVS tests [`tests/test_mclag_fdb.py`](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/tests/test_mclag_fdb.py), [`tests/test_mclag_cfg.py`](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/tests/test_mclag_cfg.py), [`tests/test_acl_mclag.py`](https://github.com/sonic-net/sonic-swss/blob/1b47784f1f113e863bb5d2086159a5a48cbfdd5d/tests/test_acl_mclag.py)
- Issues and PRs: see the Tracking column of [Current Implementation Notes](#current-implementation-notes).
