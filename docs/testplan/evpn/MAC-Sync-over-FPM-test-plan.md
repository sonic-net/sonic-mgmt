# MAC Learning Synchronization over the FPM Channel Test Plan

## Test Plan Revision History

| Rev | Date       | Author         | Change Description           |
| --- | ---------- | -------------- | ---------------------------- |
| 0.1 | 12/27/2026 | Khozema Miyaji | Initial version of test plan |
| 0.2 | 12/28/2026 | Khozema Miyaji | Review changes: the [sonic-mgmt#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581), [sonic-mgmt#29641](https://github.com/sonic-net/sonic-mgmt/pull/29641) and [sonic-mgmt#30185](https://github.com/sonic-net/sonic-mgmt/pull/30185) rows describe what those PRs check; TC-4.1 to TC-4.3 name the [sonic-mgmt#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) checks that they repeat; TC-1.1 no longer runs `show fdb mac-sync-mode`; TC-2.3 removed until Q4 is answered; TC-5.1 folded into TC-5.2 (one restart on the rig); group 8 added (EVPN multihoming over FPM on `dualtor-aa`, module 4), with R4 now covered by TC-8.2; dualtor skip limited to modules 2 and 3. The other test case IDs are unchanged |

## Table of Contents

- [Definition/Abbreviation](#definitionabbreviation)
- [Introduction](#introduction)
- [Feature Overview](#feature-overview)
- [Existing Coverage and Gap Analysis](#existing-coverage-and-gap-analysis)
- [Scope](#scope)
- [Current Implementation Notes](#current-implementation-notes)
- [Testbed](#testbed)
- [Safety Rules](#safety-rules)
- [Setup Configuration](#setup-configuration)
- [Related DUT CLI Commands](#related-dut-cli-commands)
- [Test Cases](#test-cases)
- [Requirements Traceability](#requirements-traceability)
- [Topology Applicability Matrix](#topology-applicability-matrix)
- [Automation Notes](#automation-notes)
- [Pre-validation Summary](#pre-validation-summary)
- [Open Questions for Reviewers](#open-questions-for-reviewers)
- [References](#references)

## Definition/Abbreviation

| **Term** | **Meaning** |
| -------- | ----------- |
| FPM | Forwarding Plane Manager channel between zebra (`dplane_fpm_sonic` module) and fpmsyncd in the bgp container |
| MacSync | The class in fpmsyncd (`fpmsyncd/macsync.cpp`) that sends local MACs to zebra and writes remote MACs to APPL_DB `VXLAN_FDB_TABLE` in fpm mode |
| fdbsyncd | Daemon in the swss container. In kernel mode it programs local MACs into the kernel bridge FDB and writes remote MACs to APPL_DB `VXLAN_FDB_TABLE` |
| Kernel mode | `mac_sync_mode` `kernel` (the default): MACs go between SONiC and zebra through the kernel bridge FDB |
| FPM mode | `mac_sync_mode` `fpm`: local MACs go from fpmsyncd to zebra, and remote MACs from zebra to fpmsyncd, over FPM |
| Configured mode | `CONFIG_DB FDB_SYNC\|global` `mac_sync_mode`, or `fpm` when `DEVICE_METADATA\|localhost` `subtype` is `L3EvpnMH` |
| Running mode | `STATE_DB FDB_SYNC\|global` `mac_sync_mode`, written by fpmsyncd when it starts |
| `--kernel-mac-ext-learn` | zebra option. The supervisord template adds it to the zebra command line in fpm mode and with `L3EvpnMH` |
| Local MAC | A MAC learned or provisioned on a local port: STATE_DB `FDB_TABLE\|Vlan<id>:<mac>` |
| Remote MAC | A MAC learned from BGP EVPN (Type-2): APPL_DB `VXLAN_FDB_TABLE:Vlan<id>:<mac>` |
| Stale sweep | MacSync withdraws the `VXLAN_FDB_TABLE` rows that zebra does not send again after fpmsyncd connects to zebra (master only, see N6) |
| bgp restart | `systemctl restart bgp` through `restart_service_with_startlimit_guard()` (see [Safety Rules](#safety-rules)) |
| Marker | A `logger -t MACSYNC_TEST <id>` line written before a step. Log checks read `/var/log/syslog` after the marker only |
| Rig | The EVPN L2 fixture of [sonic-mgmt#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) (open): two FRR leaves on the test server with eBGP `l2vpn evpn` to the DUT |

## Introduction

### Objective

In kernel mode, SONiC and FRR exchange MACs through the Linux kernel bridge FDB: fdbsyncd writes the MACs the ASIC learns into the kernel, zebra reads them from there, and fdbsyncd reads the remote MACs that zebra writes into the kernel. MAC Learning Synchronization over the FPM Channel adds a second mode, `fpm`. In this mode fpmsyncd sends the local MACs to zebra and receives the remote MACs from zebra over the FPM channel, and the kernel bridge FDB is only an output of zebra. One CONFIG_DB field, `FDB_SYNC|global` `mac_sync_mode`, selects the mode, and a bgp restart applies it.

The feature is merged on master and on `202611`. sonic-mgmt has no test for it and no test plan. This test plan validates that:

1. the CLI, the YANG model and `config reload` accept only `kernel` and `fpm`, and `show mac sync-mode` reports the configured and the running mode;
2. a bgp restart applies the configured mode to zebra, fpmsyncd and fdbsyncd, and nothing changes before it;
3. in fpm mode, local MACs (dynamic, static, deleted, on a port that is down) reach zebra over FPM, and fdbsyncd does not program them into the kernel;
4. in fpm mode, remote MACs (dynamic, sticky, withdrawn, on a removed VNI) reach APPL_DB and the ASIC from fpmsyncd;
5. a bgp restart in fpm mode keeps the remote MACs that zebra sends again and withdraws the others (master);
6. a mode switch with remote MACs in APPL_DB hands them over between fpmsyncd and fdbsyncd;
7. a swss warm restart keeps the remote MAC rows in fpm mode and reconciles them in kernel mode;
8. on a two-leaf EVPN multihoming testbed in fpm mode, a MAC that only the ES peer has, a give-back while the peer keeps the MAC, and a BGP withdraw while the MAC is still local leave zebra, STATE_DB and APPL_DB as the code expects;
9. every test case leaves the DUT with its original mode, configuration and services.

## Feature Overview

### Configuration schema

```
CONFIG_DB FDB_SYNC|global
    mac_sync_mode    enum kernel | fpm    YANG default kernel (no row in a new image)
CONFIG_DB DEVICE_METADATA|localhost
    subtype          L3EvpnMH             the device always runs fpm mode
STATE_DB FDB_SYNC|global
    mac_sync_mode    kernel | fpm         written by fpmsyncd when it starts
```

### Data path

1. The ASIC learns a MAC. fdborch writes STATE_DB `FDB_TABLE|Vlan<id>:<mac>` with `port` and `type`.
2. FPM mode: MacSync reads the STATE_DB change and sends an `RTM_NEWNEIGH` (or `RTM_DELNEIGH`) with `NTF_EXT_LEARNED` to zebra over FPM. A `static` entry also gets `NTF_STICKY` and `NUD_NOARP` (S2 L1114-L1214).
3. `dplane_fpm_sonic` reads the message (S7 L1522-L1527, L1552-L1567) and gives the MAC to zebra as a local MAC (S7 L1167-L1186), unless the port is down. zebra writes the kernel entry and BGP advertises a Type-2 route.
4. zebra sends each remote MAC over FPM (S7 L1570-L1592). MacSync writes APPL_DB `VXLAN_FDB_TABLE:Vlan<id>:<mac>` with `remote_vtep`, `type` and `vni` (S2 L1375-L1392, L1472-L1477), and fdborch programs the ASIC.
5. In fpm mode fdbsyncd ignores the local MACs (S5 L1110-L1115) and does not write `VXLAN_FDB_TABLE` (S5 L132-L142).
6. Kernel mode: MacSync drops the STATE_DB updates (S2 L1024-L1028), and fdbsyncd runs `bridge fdb replace ... extern_learn` for each local MAC (S5 L1117-L1136).

### Mode selection

- The supervisord template of the bgp container adds `--kernel-mac-ext-learn` to zebra when `FDB_SYNC|global` `mac_sync_mode` is exactly `fpm` or the subtype is `L3EvpnMH` (S9 L12-L14, L29-L30). `docker_init.sh` renders the template from CONFIG_DB each time the container starts (S10 L19-L29).
- fpmsyncd reads the mode once, when it starts: fpm only for the exact value `fpm` or for `L3EvpnMH`. It writes the result to STATE_DB and logs it at NOTICE (S2 L279-L289).
- fdbsyncd runs in the swss container, which a bgp restart does not restart. It follows the STATE_DB mode (S5 L147-L162, L317-L332). A change logs `FdbSync: mac_sync_mode is now <mode>` (S5 L164-L200). A change to kernel takes over the remote rows in APPL_DB (S5 L213-L303).
- `config fdb mac-sync-mode` writes CONFIG_DB only. The mode takes effect at the next bgp restart (S13 L15311-L15324).

### Sources

| # | Source | What it shows |
| - | ------ | ------------- |
| S1 | [HLD mac-over-fpm.md](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/mac/mac-over-fpm.md) | Requirements (L110-L146), flows (L262-L278), resynchronization (L328-L334), configuration (L355-L418), warm restart (L420-L432), testing (L457-L493) |
| S2 | [sonic-swss fpmsyncd/macsync.cpp](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp) | MacSync: mode, local MACs, remote MACs, stale sweep, log lines |
| S3 | [sonic-swss fpmsyncd/fpmsyncd.cpp](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/fpmsyncd.cpp) and [macsync.h](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.h#L82-L84) | Logger default NOTICE (L93), connection loop (L169-L205), warm start (L213-L253), stale mark (L270-L278); sweep constants |
| S4 | [sonic-swss fdbsyncd/fdbsyncd.cpp](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fdbsyncd/fdbsyncd.cpp) | Logger default NOTICE (L18), warm start (L49-L75), replay (L122-L141), reconcile (L155-L164) |
| S5 | [sonic-swss fdbsyncd/fdbsync.cpp](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fdbsyncd/fdbsync.cpp) | Mode handling (L122-L211), take-over (L213-L303), local MACs (L1059-L1136) |
| S6 | [sonic-swss orchagent/fdborch.cpp](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/fdborch.cpp) | APPL_DB `FDB_TABLE` and `VXLAN_FDB_TABLE` consumer (L1124-L1385), saved entries (L1971-L2017), age-out (L880-L900) |
| S7 | [sonic-buildimage dplane_fpm_sonic.c](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c) | MACs from and to SONiC in zebra |
| S8 | [sonic-buildimage FRR patch 0127](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/patch/0127-zebra-let-a-dataplane-module-learn-local-MACs.patch#L20-L62) | zebra takes local MACs from the module, rereads them when an L2VNI is added or `advertise-all-vni` is set |
| S9 | [sonic-buildimage supervisord.conf.common.j2](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/dockers/docker-fpm-frr/frr/supervisord/supervisord.conf.common.j2#L12-L30) | zebra command line |
| S10 | [sonic-buildimage docker_init.sh](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/dockers/docker-fpm-frr/docker_init.sh#L19-L29) | Template rendering at container start |
| S11 | [sonic-buildimage sonic-fdb-sync.yang](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-yang-models/yang-models/sonic-fdb-sync.yang#L20-L48) | `FDB_SYNC` container `global`, leaf `mac_sync_mode` enum `kernel`/`fpm`, default `kernel` |
| S12 | [sonic-utilities config/main.py](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L11397-L11425) and [show/main.py](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/show/main.py#L1307-L1346) | `config fdb mac-sync-mode`, `show mac sync-mode` |
| S13 | [sonic-utilities Command-Reference.md](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/doc/Command-Reference.md#L15278-L15324) | Documented CLI and output |
| S14 | [FRR zebra/zebra_evpn_mac.c](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_evpn_mac.c#L602-L722) and [zebra_vxlan.c](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_vxlan.c#L3604-L3644) | `show evpn mac vni <vni> mac <mac> json` fields |
| S15 | [sonic-buildimage sonic_yang_ext.py](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-yang-mgmt/sonic_yang_ext.py#L977-L1002) and [config/main.py](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L1924-L1955) | YANG check of `config reload` |
| S16 | [sonic-swss-common common/logger.cpp](https://github.com/sonic-net/sonic-swss-common/blob/83af2430bab45108cf60c29165bacb2d580bccbc/common/logger.cpp#L118-L179) | `LOGGER\|<daemon>` table: default level written when absent |
| S17 | [sonic-mgmt#28581 test_vxlan_evpn_l2.py](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L1-L99) (open) | The EVPN L2 rig that groups 4 and 6 and TC-5.2 reuse |
| S18 | [sonic-swss fpmsyncd/macsync.cpp at 202611](https://github.com/sonic-net/sonic-swss/blob/77f2a9c663ed60c3da00e71e604d0d211f56263d/fpmsyncd/macsync.cpp) and [fdbsync.cpp at 202611](https://github.com/sonic-net/sonic-swss/blob/77f2a9c663ed60c3da00e71e604d0d211f56263d/fdbsyncd/fdbsync.cpp) | The `202611` code (see the branch table) |
| S19 | [sonic-mgmt#29641 evpn_mh_test_plan.md](https://github.com/sonic-net/sonic-mgmt/blob/bd47c21c0b875ee5211aa7f725776b705d5e1656/docs/testplan/evpn_mh/evpn_mh_test_plan.md) and [sonic-mgmt#29067 tests/evpn_mh/conftest.py](https://github.com/sonic-net/sonic-mgmt/blob/a4a2fb65c8090507a6f00db95e6779fd59be998b/tests/evpn_mh/conftest.py) (both open) | The `dualtor-aa` EVPN multihoming setup and the `--evpn-mh-mac-over-fpm` fixtures that group 8 reuses |
| S20 | [FRR zebra/zebra_evpn_mac.c](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_evpn_mac.c) and [zebra_evpn.c](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_evpn.c) | MACs synced from an ES peer: flags, hold timer, JSON fields (group 8) |

### Behavior taken from the code

| Behavior | Source |
| -------- | ------ |
| fpmsyncd logs `MacSync: mac_sync_mode is <kernel\|fpm>` at NOTICE when it starts, with `, fixed by the L3EvpnMH subtype` for `L3EvpnMH`, and writes the mode to STATE_DB | [macsync.cpp L279-L289](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L279-L289) |
| A value other than the exact `fpm` (for example `FPM`) runs kernel mode | [macsync.cpp L284](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L284-L284), [supervisord template L13-L14](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/dockers/docker-fpm-frr/frr/supervisord/supervisord.conf.common.j2#L13-L14) |
| In kernel mode MacSync drops STATE_DB `FDB_TABLE` updates | [macsync.cpp L1024-L1028](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L1024-L1028) |
| Local MAC sent: INFO `MacSync: sent local MAC <add\|del> Vlan<id>:<mac> port <port> ifindex <n>`, with ` (static, sticky)` for a static entry | [macsync.cpp L1210-L1212](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L1210-L1212) |
| Static: `NTF_STICKY` and `NUD_NOARP`; dynamic: `NUD_REACHABLE` only | [macsync.cpp L1186-L1194](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L1186-L1194) |
| A delete of a MAC that was never sent logs INFO `local MAC ... was never sent to zebra, nothing to withdraw` | [macsync.cpp L1126-L1137](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L1126-L1137) |
| A local learn of a key that has a remote row removes the row: INFO `MacSync: removed remote MAC <key>, learnt locally` | [macsync.cpp L1098-L1111](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L1098-L1111) |
| Remote MAC row: `remote_vtep`, `type` (`static` only for a sticky MAC without an ES), `vni`; INFO `MacSync: added remote MAC <key> vtep <ip> vni <vni>` | [macsync.cpp L1375-L1392](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L1375-L1392), [L1472-L1477](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L1472-L1477) |
| A remote MAC that zebra sends again with the same row is not written again: INFO `MacSync: remote MAC <key> unchanged` | [macsync.cpp L1455-L1469](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L1455-L1469) |
| Remote MAC withdrawn: INFO `MacSync: removed remote MAC <key>` | [macsync.cpp L1315](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L1315-L1315) |
| A deleted VxLAN netdev `<tunnel>-<vlan id>` withdraws its remote MACs: NOTICE `MacSync: <netdev> deleted, withdrew its <n> remote MACs` | [macsync.cpp L330-L389](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L330-L389) |
| At each connect in fpm mode, every `VXLAN_FDB_TABLE` key is stale: NOTICE `MacSync: <n> remote MACs wait for zebra to send them again`. None stale: no line | [macsync.cpp L406-L462](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L406-L462) |
| Stale rows go after 120 s and 10 s of quiet once zebra has sent a remote MAC, or at 600 s with no remote MAC; in a bgp warm start at the warm restart timer: NOTICE `MacSync: withdrew <n> remote MACs zebra did not send again` | [macsync.h L82-L84](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.h#L82-L84), [macsync.cpp L476-L539](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L476-L539) |
| fpmsyncd and fdbsyncd log at NOTICE unless `LOGGER\|<daemon>` `LOGLEVEL` says otherwise; when the row has no level, the daemon writes `NOTICE` and `SYSLOG` there | [fpmsyncd.cpp L93](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/fpmsyncd.cpp#L93-L93), [fdbsyncd.cpp L18](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fdbsyncd/fdbsyncd.cpp#L18-L18), [logger.cpp L118-L179](https://github.com/sonic-net/sonic-swss-common/blob/83af2430bab45108cf60c29165bacb2d580bccbc/common/logger.cpp#L118-L179) |
| fdbsyncd in fpm mode: INFO `Ignore kernel update, MAC sync runs over FPM, MAC Vlan<id>:<mac>`; in kernel mode INFO `Success cmd: bridge fdb replace <mac> dev <port> master dynamic extern_learn vlan <id>, res=..., ret=0`. Both only with an EVPN NVO | [fdbsync.cpp L1095-L1136](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fdbsyncd/fdbsync.cpp#L1095-L1136) |
| fdbsyncd registers `VXLAN_FDB_TABLE` for warm restart reconciliation only in kernel mode | [fdbsync.cpp L132-L142](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fdbsyncd/fdbsync.cpp#L132-L142) |
| During a warm restart fdbsyncd holds a mode change: NOTICE `FdbSync: mac_sync_mode '<mode>' held until warm-restart reconciliation completes`, applied after `VXLAN FDB VNI Reconcillation Complete` | [fdbsync.cpp L164-L211](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fdbsyncd/fdbsync.cpp#L164-L211), [fdbsyncd.cpp L155-L164](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fdbsyncd/fdbsyncd.cpp#L155-L164) |
| A switch to kernel: NOTICE `FdbSync: took over <n> remote MACs from APPL_DB, removed <m> on local Ethernet Segment ports` | [fdbsync.cpp L301-L302](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fdbsyncd/fdbsync.cpp#L301-L302) |
| zebra holds a MAC on a port that is down, and gives the static ones to zebra when the port comes up: INFO `fpm_hw_macs_port_up: <port> is up, gave zebra <n> static MAC(s) held while it was down` | [dplane_fpm_sonic.c L1167-L1186](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L1167-L1186), [L1431-L1453](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L1431-L1453) |
| When zebra rereads the local MACs (L2VNI added, `advertise-all-vni`), the module gives them back: INFO `fpm_hw_macs_give_back: gave zebra <n> MAC(s) the hardware has` | [dplane_fpm_sonic.c L1385-L1423](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L1385-L1423), [patch 0127 L48-L53](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/patch/0127-zebra-let-a-dataplane-module-learn-local-MACs.patch#L48-L53) |
| zebra logs INFO to syslog | [daemons.common.conf.j2 L8-L9](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/dockers/docker-fpm-frr/frr/common/daemons.common.conf.j2#L8-L9) |
| `show evpn mac vni <vni> mac <mac> json` prints `{}` when EVPN is off or the MAC is not there. A local MAC has `type` `local`, `intf`, `ifindex`, `vlan`; a remote MAC `type` `remote` and `remoteVtep`; `stickyMac` only for a sticky MAC | [zebra_vxlan.c L3604-L3644](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_vxlan.c#L3604-L3644), [zebra_evpn_mac.c L623-L652](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_evpn_mac.c#L623-L652) |
| A MAC on an Ethernet Segment prints `esi`, and `intf` is the access port of the local ES. A MAC that zebra has only from an ES peer's Type-2 route is `type` `local` with `peerActive` (or `peerProxy`) and `localInactive`; `peerActiveHold` is printed while the hold timer runs | [zebra_evpn_mac.c L319-L334](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_evpn_mac.c#L319-L334), [L676-L691](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_evpn_mac.c#L676-L691), [L1700-L1715](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_evpn_mac.c#L1700-L1715) |
| When an ES peer withdraws the Type-2 route of a MAC that zebra has as local, zebra keeps the MAC local, clears `peerProxy`, and starts the hold timer when `peerActive` is set. The hold time is `macHoldtime` in `show evpn json`, 1080 s by default. In fpm mode zebra runs with `--kernel-mac-ext-learn`: a local-inactive MAC that is no longer static is flushed at the withdraw, and at the timer's expiry a local-inactive MAC is flushed while an active one only loses `peerActive` | [patch 0034 L110-L130](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/patch/0034-zebra-mac-sync-update-del-expiry-in-extern_learn-mod.patch#L110-L130), [patch 0127 L168-L182](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/patch/0127-zebra-let-a-dataplane-module-learn-local-MACs.patch#L168-L182), [zebra_evpn.c L1631-L1633](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_evpn.c#L1631-L1633), [zebra_evpn_mac.c L1592-L1612](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_evpn_mac.c#L1592-L1612), [zebra_evpn_mh.c L3591](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_evpn_mh.c#L3591-L3591), [zebra_evpn_mh.h L276](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_evpn_mh.h#L276-L276) |
| `dplane_fpm_sonic` sends zebra's MACs to fpmsyncd only when they are remote, so a local MAC, or one that zebra has from an ES peer, writes no `VXLAN_FDB_TABLE` row | [dplane_fpm_sonic.c L3950-L3957](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L3950-L3957) |
| When zebra writes the kernel entry of a MAC that it holds local-inactive, or removes the entry of a MAC that the hardware still has, the module gives the MAC back to zebra (per-MAC line at debug only). When the hardware loses a MAC that an ES peer still advertises, zebra keeps it local-inactive | [dplane_fpm_sonic.c L1285-L1330](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L1285-L1330), [L1044-L1049](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L1044-L1049), [L1093-L1125](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L1093-L1125) |
| The bgp service allows 3 starts in 1200 s | [bgp.service.j2 L13-L14](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/files/build_templates/per_namespace/bgp.service.j2#L13-L14) |

## Existing Coverage and Gap Analysis

| Artifact | What it covers | What it does not cover |
| -------- | -------------- | ---------------------- |
| [sonic-swss tests/mock_tests/fpmsyncd/macsync_ut.cpp](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/fpmsyncd/macsync_ut.cpp) | MacSync with mocked FPM and DB: message encoding, remote rows, stale sweep timers | A real zebra, kernel, orchagent and ASIC |
| [sonic-swss fdbsyncd_ut.cpp L3057-L3269](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/fdbsyncd/fdbsyncd_ut.cpp#L3057-L3269) | fdbsyncd mode: ownership, take-over, ES ports, hold during a warm restart | The order of events across real daemons and restarts |
| [sonic-utilities tests/fdb_mac_sync_mode_test.py](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/tests/fdb_mac_sync_mode_test.py) and [multi_asic_fdb_mac_sync_mode_test.py](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/tests/multi_asic_fdb_mac_sync_mode_test.py) | CLI and `show` output with mocked DBs, YANG check of a saved file, namespaces | A real `config reload` and the restart that applies the mode |
| [sonic-buildimage fpm_mac_test.c](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/dplane_fpm_sonic/tests/fpm_mac_test.c) | Encoding and decoding of MAC messages in `dplane_fpm_sonic` | zebra state, give-back, held MACs |
| `tests/fdb/` in sonic-mgmt | Local learning, aging, flush and MAC move in kernel mode (the default) | Any `mac_sync_mode`, any EVPN |
| [sonic-mgmt#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) (open) | EVPN L2 with FRR leaves, in the mode that the DUT runs (`kernel` unless it is set); the module has no option to run in fpm mode. `test_type2_remote_mac` ([L486-L553](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L486-L553)) checks the APPL_DB `remote_vtep`, the ASIC entry and the traffic of `MAC_R1` and `MAC_R2`, and the withdraw of `MAC_R1`: TC-4.1 (both modes) and TC-4.3 (fpm mode) repeat the APPL_DB and ASIC_DB checks. `test_sticky_remote_mac_not_displaced_by_local_learn` ([L765-L804](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L765-L804)) adds `MAC_STICKY` and checks that it stays on l1 when H0 sources frames from it, without reading APPL_DB or zebra: TC-4.2 repeats the add. Only `test_remote_mac_replaced_by_local` (TC-4.4) sets `fpm`, through its `fpm_mac_sync` fixture ([L815-L866](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L815-L866)), on hardware only, and skips when no mode is published ([L94-L99](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L94-L99)). The fixture reads the STATE_DB mode and the zebra option after the bgp restart, as TC-2.1 does on any topology | The mode itself; in fpm mode the fpmsyncd and fdbsyncd lines, the APPL_DB `type` and `vni`, the zebra view, VNI removal; local MACs to zebra, the stale sweep, mode switches, warm restart. Its `test_neigh_resolve_after_mac_age_out` ([L1364-L1449](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L1364-L1449)) fails when orchagent does not resolve the neighbor after an age-out, so in fpm mode it would pin N4 rather than answer Q2 |
| [sonic-mgmt#29641](https://github.com/sonic-net/sonic-mgmt/pull/29641) (open), code in [sonic-mgmt#29067](https://github.com/sonic-net/sonic-mgmt/pull/29067) (open) | Test plan for EVPN multihoming on `dualtor-aa`, Cisco-8000 only ([L136-L138](https://github.com/sonic-net/sonic-mgmt/blob/bd47c21c0b875ee5211aa7f725776b705d5e1656/docs/testplan/evpn_mh/evpn_mh_test_plan.md#L136-L138)). With `--evpn-mh-mac-over-fpm` ([L146-L153](https://github.com/sonic-net/sonic-mgmt/blob/bd47c21c0b875ee5211aa7f725776b705d5e1656/docs/testplan/evpn_mh/evpn_mh_test_plan.md#L146-L153), [L175-L176](https://github.com/sonic-net/sonic-mgmt/blob/bd47c21c0b875ee5211aa7f725776b705d5e1656/docs/testplan/evpn_mh/evpn_mh_test_plan.md#L175-L176)) the suite sets `config fdb mac-sync-mode fpm` on both ToRs, runs `config save -y`, restarts bgp, and checks that zebra runs `-M dplane_fpm_sonic` and `--kernel-mac-ext-learn` and that the FPM socket on port 2620 is connected, then runs the same 13 cases ([mac_sync.py L117-L159](https://github.com/sonic-net/sonic-mgmt/blob/a4a2fb65c8090507a6f00db95e6779fd59be998b/tests/evpn_mh/mac_sync.py#L117-L159), [L221-L247](https://github.com/sonic-net/sonic-mgmt/blob/a4a2fb65c8090507a6f00db95e6779fd59be998b/tests/evpn_mh/mac_sync.py#L221-L247), [conftest.py L248-L259](https://github.com/sonic-net/sonic-mgmt/blob/a4a2fb65c8090507a6f00db95e6779fd59be998b/tests/evpn_mh/conftest.py#L248-L259)). Its FPM run is still to be reported ([L418-L419](https://github.com/sonic-net/sonic-mgmt/blob/bd47c21c0b875ee5211aa7f725776b705d5e1656/docs/testplan/evpn_mh/evpn_mh_test_plan.md#L418-L419)) | The STATE_DB running mode, the fpmsyncd lines, the zebra MAC flags and `VXLAN_FDB_TABLE`: none of the 13 cases reads them. Give-back, MACs that only the ES peer has, and a withdraw while the MAC is still local (group 8) |
| [sonic-mgmt#30185](https://github.com/sonic-net/sonic-mgmt/pull/30185) (open) | Test plan for L3 EVPN multihoming neighbor sync on `L3EvpnMH`, which always runs fpm. At its rev 0.3 its N5 makes each pin check in fpm mode pass/fail on the APPL_DB `VXLAN_FDB_TABLE:Vlan<vid>:<host-mac>` row (`ifname` the bond) and the ASIC entry, and a diagnostic only in kernel mode ([L181](https://github.com/sonic-net/sonic-mgmt/blob/25ab3c6d258c956950af4df0569059c9f0c8d323/docs/testplan/evpn/EVPN-L3MH-Neighbor-Sync-test-plan.md#L181-L181), [L252](https://github.com/sonic-net/sonic-mgmt/blob/25ab3c6d258c956950af4df0569059c9f0c8d323/docs/testplan/evpn/EVPN-L3MH-Neighbor-Sync-test-plan.md#L252-L252)); TC-2.2 and TC-2.3 check the row while the sync lasts and after it ends ([L317-L333](https://github.com/sonic-net/sonic-mgmt/blob/25ab3c6d258c956950af4df0569059c9f0c8d323/docs/testplan/evpn/EVPN-L3MH-Neighbor-Sync-test-plan.md#L317-L333)). It owns R6 | Setting `mac_sync_mode`: the subtype fixes it |

Gaps that this plan covers:

- **G1:** no device test applies a mode: zebra command line, STATE_DB, fpmsyncd and fdbsyncd after a bgp restart (groups 1, 2).
- **G2:** no device test of the YANG check in `config reload` for `FDB_SYNC` (TC-1.5, TC-1.6).
- **G3:** no device test sends local MACs to zebra over FPM: dynamic, static (sticky), deleted, on a port that is down, give-back (group 3).
- **G4:** no device test of remote MACs from fpmsyncd to APPL_DB and ASIC_DB, sticky, withdraw, VNI removal (group 4). [sonic-mgmt#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) checks the APPL_DB `remote_vtep` and the ASIC entry in the mode that the DUT runs (see the TC-4.1 to TC-4.3 overlap notes).
- **G5:** no device test of the resynchronization after a bgp restart in fpm mode (group 5).
- **G6:** no device test of a mode switch with remote MACs in APPL_DB (group 6).
- **G7:** no device test of a swss warm restart in each mode (group 7).
- **G8:** no sonic-buildimage config-engine test checks `--kernel-mac-ext-learn` on the zebra command line (N8). TC-1.5, TC-2.1, TC-2.2 and TC-2.4 read the command line on the DUT.
- **G9:** no device test reads zebra, STATE_DB or APPL_DB for multihomed MACs in fpm mode: a MAC that only the ES peer has, a give-back while the peer keeps the MAC, a BGP withdraw while the MAC is still local (group 8). The [sonic-mgmt#29641](https://github.com/sonic-net/sonic-mgmt/pull/29641) suite checks the zebra options and the FPM connection, and its 13 cases read none of these.

## Scope

In scope:

- Single-homed EVPN-VXLAN L2 on `t0` and on the EVPN L2 rig, in both modes.
- Two-leaf EVPN multihoming in fpm mode on `dualtor-aa`, with the setup of [sonic-mgmt#29641](https://github.com/sonic-net/sonic-mgmt/pull/29641) (group 8): a MAC that only the ES peer has, a give-back while the peer keeps the MAC, and a BGP withdraw while the MAC is still local. The HLD names multihoming as the primary target (S1 L445-L447) and lists these cases (S1 L476-L477, L487-L490).
- CLI, YANG, `config reload`, the `L3EvpnMH` subtype, multi-ASIC namespaces.
- Apply by bgp restart, resynchronization after a bgp restart, mode switch, swss warm restart.
- Every log line that the steps check, at the level the code writes it.

Out of scope:

- The other EVPN multihoming cases of the HLD (S1 L476-L482): ageing (N4, Q2), a move between Ethernet Segments, remote MACs behind an ES (L2 nexthop groups), ES link failure, and failover at scale. [sonic-mgmt#29641](https://github.com/sonic-net/sonic-mgmt/pull/29641) checks the traffic of ES link failures in its test cases 6, 8 and 11 ([L277-L364](https://github.com/sonic-net/sonic-mgmt/blob/bd47c21c0b875ee5211aa7f725776b705d5e1656/docs/testplan/evpn_mh/evpn_mh_test_plan.md#L277-L364)), with the same pass criteria in both modes ([L153](https://github.com/sonic-net/sonic-mgmt/blob/bd47c21c0b875ee5211aa7f725776b705d5e1656/docs/testplan/evpn_mh/evpn_mh_test_plan.md#L153-L153)). Group 8 runs in fpm mode only; kernel mode on `dualtor-aa` is the [sonic-mgmt#29641](https://github.com/sonic-net/sonic-mgmt/pull/29641) default run. TC-6.1 checks only that no ES row is removed on a single-homed DUT.
- `L3EvpnMH` neighbor sync: see [sonic-mgmt#30185](https://github.com/sonic-net/sonic-mgmt/pull/30185). TC-1.4 and TC-2.4 check only the mode that the subtype selects.
- MCLAG in fpm mode. The HLD says that it is not covered (S1 L448-L451).
- Warm reboot, fast reboot, and an FPM connection drop without a restart. The HLD calls their reconciliation future scope (S1 L420-L435).
- Scale and the operation count against the kernel baseline (S1 L492-L493): no topology in sonic-mgmt fills the L2 FDB with EVPN MACs.
- Remote EVPN neighbors (MAC/IP routes) in fpm mode. On `202611`, FRR patch 0032 keeps zebra from installing them in the kernel when it runs with `--kernel-mac-ext-learn` ([series L24](https://github.com/sonic-net/sonic-buildimage/blob/c0c54000eaa22a34fec9947ccd0539fce03592e2/src/sonic-frr/patch/series#L24-L24)). Master drops that patch ([sonic-buildimage#30398](https://github.com/sonic-net/sonic-buildimage/pull/30398)). No TC routes to a remote host or reads `NEIGH_TABLE` (Q8).
- The kernel FDB flags of zebra's entries in fpm mode: [sonic-buildimage#31284](https://github.com/sonic-net/sonic-buildimage/pull/31284) (open) changes them (N11).

## Current Implementation Notes

All notes come from the code at the pinned SHAs (see [References](#references)). None was seen on a device.

| # | Behavior | Affected test cases | Tracking |
| - | -------- | ------------------- | -------- |
| N1 | The HLD shows `show fdb mac-sync-mode` (S1 L377, L384-L391). The image has only `show mac sync-mode` ([show/main.py L1323-L1346](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/show/main.py#L1323-L1346)). | TC-1.1 runs `show mac sync-mode`. No case checks that `show fdb mac-sync-mode` is absent, so that the answer to Q1 does not fail a test | Q1 |
| N2 | `show mac sync-mode` prints two lines, `Configured: <mode>` and `Running: <mode>`, and the note `The configured mode takes effect when the bgp container restarts.` when they differ. `Running` is `unknown` while STATE_DB has no mode ([L1317-L1320](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/show/main.py#L1317-L1320)). The HLD shows one word (S1 L384-L391). | TC-1.1, TC-1.2 | Q1 |
| N3 | A value other than `kernel` and `fpm` can be written to CONFIG_DB with `sonic-db-cli` (the CLI and YANG refuse it). fpmsyncd, fdbsyncd and the supervisord template then run kernel mode, `show` prints the value as `Configured`, and the next `config reload` of a file that holds it fails the YANG check. | TC-1.6. No case runs a bgp restart with such a value until Q4 is answered | Q4 |
| N4 | In fpm mode, fdborch still asks for a neighbor resolve when a MAC ages out ([fdborch.cpp L880-L900](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/fdborch.cpp#L880-L900), [neighorch.cpp L430-L452](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/neighorch.cpp#L430-L452)). The HLD says that it does not (S1 L268-L269, L469-L470). This plan does not test aging. | None | Q2 |
| N5 | fdbsyncd follows the STATE_DB mode that fpmsyncd publishes, not CONFIG_DB, and holds a change during a swss warm restart until its reconciliation is done ([fdbsync.cpp L147-L200](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fdbsyncd/fdbsync.cpp#L147-L200)). The HLD says that fdbsyncd follows `mac_sync_mode` (S1 L360). | TC-2.1, TC-2.2, TC-2.4, group 7 | None |
| N6 | The HLD calls reconciliation after a restart future scope (S1 L136-L137, L333-L334, L427-L429). On master, fpmsyncd withdraws the remote rows that zebra does not send again after a connect ([sonic-swss#5112](https://github.com/sonic-net/sonic-swss/pull/5112)). `202611` does not have it. | TC-5.2 | Q3 |
| N7 | When zebra reconnects to a running fpmsyncd (zebra restarts alone), fpmsyncd does not send the local MACs again ([macsync.cpp L300-L309](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L300-L309)). A bgp restart restarts both, so the tests use it. [sonic-swss#5285](https://github.com/sonic-net/sonic-swss/pull/5285) (open) sends them again on every reconnect; TC-3.8 expects the same lines with it. | TC-3.8 | [sonic-swss#5285](https://github.com/sonic-net/sonic-swss/pull/5285) |
| N8 | No sonic-buildimage config-engine test renders the supervisord template with `FDB_SYNC` (HLD testing item S1 L472). | TC-2.1, TC-2.2, TC-2.4 | None |
| N9 | `config fdb` has `-n` (required on a multi-ASIC device). On a single-ASIC device, `-n` accepts only the empty namespace, so `-n asic99` fails with exit code 2 ([multi_asic.py L101-L105](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/utilities_common/multi_asic.py#L101-L105)). The `show mac` namespace callback does not call `is_multi_asic()` ([L136-L140](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/utilities_common/multi_asic.py#L136-L140)), so a bad name reaches `sync-mode`, which fails with `Unknown Namespace asic99` and exit code 2 ([L244-L253](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/utilities_common/multi_asic.py#L244-L253)). | TC-1.3, TC-1.7 | None |
| N10 | A switch to kernel removes the remote rows on local ES ports (`ifname` rows) from APPL_DB ([fdbsync.cpp L213-L303](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fdbsyncd/fdbsync.cpp#L213-L303)). The HLD says that no state is carried across a mode change (S1 L412-L413). | TC-6.1 | None |
| N11 | In fpm mode the kernel entry of a local MAC is written by zebra, and [sonic-buildimage#31284](https://github.com/sonic-net/sonic-buildimage/pull/31284) (open) changes its flags. The plan reads zebra, not the kernel, in fpm mode. | Group 3 | [sonic-buildimage#31284](https://github.com/sonic-net/sonic-buildimage/pull/31284) |
| N12 | fdbsyncd reads the `L3EvpnMH` subtype only when it starts ([fdbsync.cpp L126](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fdbsyncd/fdbsync.cpp#L126-L126)). A subtype set at run time reaches fdbsyncd only through the mode that fpmsyncd publishes. | TC-2.4 | None |

Differences between the HLD and the implementation. These are documentation differences, not test failures:

| HLD text | Implementation |
| -------- | -------------- |
| `show fdb mac-sync-mode` (S1 L377) | Not there. `show mac sync-mode` (N1) |
| `show` prints `kernel` or `fpm` (S1 L384-L393) | Two lines and a note (N2) |
| fdbsyncd follows `mac_sync_mode` (S1 L360) | fdbsyncd follows the STATE_DB mode (N5) |
| fdbOrch does not resolve the neighbor of an aged-out MAC in fpm mode (S1 L268-L269) | It does (N4) |
| No reconciliation after a restart (S1 L333-L334) | Master withdraws the rows that zebra does not send again (N6) |
| No state is carried across a mode change (S1 L412-L413) | fdbsyncd takes over the remote rows on a switch to kernel (N10) |

## Testbed

| Topology | Use |
| -------- | --- |
| `t0` KVM (`vs`) | Groups 1 (except TC-1.7), 2, 3 (except TC-3.7) and 7. Groups 4, 5 and 6 with the rig (except TC-4.4) |
| `t0` hardware | All test cases except TC-1.7 and group 8 |
| `t1-lag` (KVM and hardware) | Groups 1 (except TC-1.7) and 2 (no VLAN, so no local MAC) |
| `t0-vpp`, `t1-lag-vpp` | Groups 1 (except TC-1.7) and 2. The VXLAN tests of the VPP jobs ([pr_test_scripts.yaml L763-L776](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/.azure-pipelines/pr_test_scripts.yaml#L763-L776), [L935-L939](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/.azure-pipelines/pr_test_scripts.yaml#L935-L939)) use no BGP EVPN, and the rig has no VPP case, so this plan does not run groups 3 to 7 there (Q6) |
| `multi-asic-t1-lag` (KVM) | TC-1.7 only |
| `t2`, `lt2` (single-ASIC) | Groups 4, 5 and 6, which the rig of [sonic-mgmt#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) supports |
| `dualtor-aa` hardware, Cisco-8000 | Group 8 only, in fpm mode, with the setup of [sonic-mgmt#29641](https://github.com/sonic-net/sonic-mgmt/pull/29641) and the fixtures of [sonic-mgmt#29067](https://github.com/sonic-net/sonic-mgmt/pull/29067), which skip any other topology name and any ToR that is not `cisco-8000` ([conftest.py L97-L124](https://github.com/sonic-net/sonic-mgmt/blob/a4a2fb65c8090507a6f00db95e6779fd59be998b/tests/evpn_mh/conftest.py#L97-L124)) |

Groups 4, 5 and 6 need the rig: two FRR containers on the test server, with eBGP `ipv4` and `l2vpn evpn` to the DUT. The rig takes two VLAN members as routed ports and maps VLAN 2100 to VNI 12100 and VLAN 2101 to VNI 12101 ([L210-L238](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L210-L238)). Leaf `l1` (VTEP `10.255.91.1`) serves both VNIs and leaf `l2` (VTEP `10.255.92.1`) serves VNI 12100 only.

Group 8 uses the `dualtor-aa` roles of [sonic-mgmt#29641](https://github.com/sonic-net/sonic-mgmt/pull/29641) ([L117-L123](https://github.com/sonic-net/sonic-mgmt/blob/bd47c21c0b875ee5211aa7f725776b705d5e1656/docs/testplan/evpn_mh/evpn_mh_test_plan.md#L117-L123)): PE1 is the upper ToR and PE2 the lower ToR; H1 is dual-homed on Ethernet Segment ES-H1 through server pair 0 on PE1 and pair 27 on PE2 (`PortChannel105`, VLAN 10); VLAN 10 maps to L2VNI 5010; the PTF sends the host frames. The virtual dual-ToR of [sonic-mgmt#28213](https://github.com/sonic-net/sonic-mgmt/pull/28213) (open) adds a testbed README and the topology file `topo_evpn-mh-dualtor.yml` at its head, with no test; the [sonic-mgmt#29067](https://github.com/sonic-net/sonic-mgmt/pull/29067) fixtures accept only the topology name `dualtor-aa` ([topology.py L15](https://github.com/sonic-net/sonic-mgmt/blob/a4a2fb65c8090507a6f00db95e6779fd59be998b/tests/evpn_mh/topology.py#L15-L15), [L70-L72](https://github.com/sonic-net/sonic-mgmt/blob/a4a2fb65c8090507a6f00db95e6779fd59be998b/tests/evpn_mh/topology.py#L70-L72)), so group 8 does not run there.

TC-3.7 and TC-4.4 run on hardware only. The vs SAI that the pinned sonic-buildimage master and `202611` build keys a learned MAC by MAC and VLAN, and only refreshes the timestamp when the MAC comes in on another port ([sonic-sairedis SwitchStateBaseFdb.cpp L517-L531](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/SwitchStateBaseFdb.cpp#L517-L531), [FdbInfo.cpp L106-L120](https://github.com/sonic-net/sonic-sairedis/blob/72a1b69deb871b7cedbd4c450cf5a7c457787904/vslib/FdbInfo.cpp#L106-L120)), so it reports no move. The rig runs its fpm move case on hardware only for the same reason ([L819-L824](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L819-L824)). [sonic-sairedis#2114](https://github.com/sonic-net/sonic-sairedis/pull/2114) (merged) adds MAC moves to the vs SAI, after the commit that the pinned images build; with it, both cases can move to KVM.

## Safety Rules

1. **bgp restarts:** every bgp restart goes through `restart_service_with_startlimit_guard(duthost, "bgp")` ([dut_utils.py L170-L215](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/common/helpers/dut_utils.py#L170-L215)). The bgp service allows 3 starts in 1200 s ([bgp.service.j2 L13-L14](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/files/build_templates/per_namespace/bgp.service.j2#L13-L14)), and modules 1 and 2 make more than 3 (each test case names its count). The guard runs `systemctl reset-failed` first. On a multi-ASIC DUT it uses `is_namespaced=True`, which restarts `bgp@0`, so TC-1.7 changes the mode of `asic0` only. Module 3 restarts bgp with the rig's `restart_bgp()` ([vxlan_evpn_l2_helpers.py L363-L376](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/vxlan_evpn_l2_helpers.py#L363-L376)) instead. It also runs `systemctl reset-failed bgp` first, and then puts the rig's BGP config back.
2. **One restart per mode change:** `ensure_running_mode(mode)` restarts bgp only when STATE_DB `FDB_SYNC|global` `mac_sync_mode` is not the wanted mode. After a restart it waits for a new fpmsyncd PID and for the fpmsyncd NOTICE after the marker (up to 300 s).
3. **Mode restore:** a module fixture saves the `FDB_SYNC|global` `mac_sync_mode` field of CONFIG_DB (value, or "absent") and the running mode. Teardown writes the field back (`HSET`, or `HDEL` when it was absent) and calls `ensure_running_mode()` with the saved running mode.
4. **Log level restore:** the fixture saves `LOGLEVEL` of `LOGGER|fpmsyncd` and `LOGGER|fdbsyncd` (value, or "absent"; the daemons write `NOTICE` when it is absent, S16) and sets `INFO`. Teardown writes the saved value back, or deletes the field when it was absent.
5. **DUT config restore:** every object that a test adds is deleted in teardown in the reverse order: VXLAN map, NVO, tunnel, `advertise-all-vni`, the subtype (`HDEL`), test FDB rows (`swssconfig` with `"OP": "DEL"`), test files under `/etc/sonic`, the admin status of a port. Teardown checks that `show vxlan tunnel`, `show mac`, `DEVICE_METADATA|localhost` and the `FDB_SYNC` field are as before the module.
6. **No `config save`** except in TC-1.5, which uses `backup_and_restore_config_db_module` ([duthost_utils.py L76-L82](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/common/fixtures/duthost_utils.py#L76-L82)). `config reload` is run only in TC-1.5 and TC-1.6, at the end of their module, and by the autouse module fixture `restore_config_by_config_reload` of `tests/vxlan/conftest.py` after module 3 ([L367-L372](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/vxlan/conftest.py#L367-L372)). That reload runs after the mode restore of module 3, and loads the saved `config_db.json`, as for every module in `tests/vxlan`.
7. **No `vtysh write`:** `advertise-all-vni` is added with `vtysh -c` and is not saved. A bgp restart drops it, so the fixture adds it again after each restart.
8. **Warm restart flag:** group 7 saves STATE_DB `WARM_RESTART_ENABLE_TABLE|swss` `enable` (value, or "absent") and writes it back in teardown. A failed warm restart is followed by a cold `systemctl restart swss`.
9. **Skip on a shared EVPN setup:** class A of module 2 and module 3 skip when CONFIG_DB has a `VXLAN_TUNNEL` before the test, so that they do not change a VXLAN setup that they did not create.
10. **Module 4 (group 8):** the EVPN multihoming setup, the mode and its restore come from the module fixtures of [sonic-mgmt#29067](https://github.com/sonic-net/sonic-mgmt/pull/29067): `evpn_mh_config_checkpoint` checkpoints both ToRs before the setup and rolls them back after the module, and `evpn_mh_mac_sync_mode` sets `fpm`, runs `config save -y` and restarts bgp once on each ToR ([conftest.py L248-L259](https://github.com/sonic-net/sonic-mgmt/blob/a4a2fb65c8090507a6f00db95e6779fd59be998b/tests/evpn_mh/conftest.py#L248-L259), [mac_sync.py L202-L247](https://github.com/sonic-net/sonic-mgmt/blob/a4a2fb65c8090507a6f00db95e6779fd59be998b/tests/evpn_mh/mac_sync.py#L202-L247)). Module 4 makes no bgp restart of its own. Its only other change is a `vtysh -c` toggle of `advertise-all-vni` on one ToR, which the case puts back in teardown; teardown then waits until `show evpn vni 5010 json` on that ToR is not `{}`.

## Setup Configuration

| Item | Value | Why |
| ---- | ----- | --- |
| Feature check | Skip the module when STATE_DB `FDB_SYNC\|global` has no `mac_sync_mode` while fpmsyncd runs | `202605` and `202511` do not have the feature |
| Branch check | TC-4.5 and TC-5.2 skip on `202611` (release check in the conditional mark file). The TC-4.4 checks are not run there (see [Automation Notes](#automation-notes)) | `202611` has no stale sweep, no `onVxlanLinkDel`, no `unchanged` line and no `learnt locally` line (see [References](#references)) |
| VXLAN (module 2 class A) | `config vxlan add vtep1 <Loopback0 IPv4>`, `config vxlan evpn_nvo add nvo1 vtep1`, `config vxlan map add vtep1 1000 11000` | fdbsyncd logs its local MAC lines only with an EVPN NVO ([fdbsync.cpp L1095-L1099](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fdbsyncd/fdbsync.cpp#L1095-L1099)). zebra drops a local MAC of a VLAN with no L2VNI (S8 L48-L53) |
| `advertise-all-vni` | `vtysh -c 'configure terminal' -c 'router bgp <DEVICE_METADATA bgp_asn>' -c 'address-family l2vpn evpn' -c 'advertise-all-vni'`, only when it is not there | zebra has EVPN state only with it ([zebra_vxlan.c L3615-L3618](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_vxlan.c#L3615-L3618)) |
| Log level | `LOGGER\|fpmsyncd` and `LOGGER\|fdbsyncd` `LOGLEVEL` `INFO` | The MAC lines are INFO; the daemons log NOTICE by default |
| Test VLAN and port | The first VLAN with an oper-up member (`Vlan1000` on `t0`), and its first member `<P>`; `<P2>` the second member | Local MACs |
| Test MACs | `02:fe:00:00:00:01` dynamic (fpm), `02:fe:00:00:00:02` dynamic (kernel), `02:fe:00:00:00:03` static, `02:fe:00:00:00:04` static on a down port, `02:fe:00:00:00:05` stale remote row on the rig (TC-5.2), `02:fe:00:00:00:06` remote row of group 7; group 8: `02:fe:00:00:01:01` (TC-8.1), `02:fe:00:00:01:02` (TC-8.2), `02:fe:00:00:01:03` (TC-8.3) | Locally administered, not used by other tests. Group 8 uses one MAC per case, because zebra keeps an ES MAC after the case (hold timer, ageing) |
| Static MAC and remote rows | A JSON file under `/etc/sonic/` applied with `docker exec swss swssconfig <file>`, as in `test_fdb_flush.py` ([L266-L344](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/fdb/test_fdb_flush.py#L266-L344)) | `FDB_TABLE:Vlan1000:<mac>` with `port` and `type` `static`; `VXLAN_FDB_TABLE:Vlan<id>:<mac>` with `remote_vtep` `192.0.2.1`, `type` `dynamic`, and the VNI of the VLAN (`Vlan1000` and `11000` in group 7, `Vlan2100` and `12100` on the rig in TC-5.2) |
| Routing config mode | The DUT's own `docker_routing_config_mode` (`separated`, `split`, `split-unified` or `unified`) and `frr_mgmt_framework_config`. The tests change neither. No case is skipped or expects a different result per mode | `docker_init.sh` renders the supervisord template, and with it the zebra option, before it reads the mode ([L19-L30](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/dockers/docker-fpm-frr/docker_init.sh#L19-L30), [L72-L121](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/dockers/docker-fpm-frr/docker_init.sh#L72-L121)). The tests add FRR config only with `vtysh -c`, and write no `frr.conf`. No case uses BFD, so `software_bfd` does not matter |
| `yang_config_validation` | Either value | `config fdb mac-sync-mode` writes through `ValidatedConfigDBConnector` ([config/main.py L11404-L11425](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L11404-L11425)), which runs the YANG check only when the flag is `enable` ([validated_config_db_connector.py L11-L24](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/validated_config_db_connector.py#L11-L24)). The click choice and the subtype check run first, so TC-1.2 to TC-1.4 give the same result. `config reload` checks the file with either value (TC-1.5, TC-1.6) |
| Timeouts | Mode applied 300 s; MAC in zebra or APPL_DB 60 s (rig: 120 s, `CONVERGE`); poll 2 s | bgp needs about one minute to start |

### Standard checks

- **Marker:** `logger -t MACSYNC_TEST <test id> <step>` before a step. A log check reads `sudo awk '/MACSYNC_TEST <test id> <step>/{f=1} f' /var/log/syslog`, and it matches the daemon name and the text.
- **Running mode:** `sonic-db-cli STATE_DB HGET 'FDB_SYNC|global' mac_sync_mode`, and the fpmsyncd NOTICE `MacSync: mac_sync_mode is <mode>` after the marker.
- **zebra option:** `pgrep -a -x zebra` has `--kernel-mac-ext-learn` (fpm) or not (kernel).
- **fpmsyncd PID:** `docker exec bgp supervisorctl pid fpmsyncd`.
- **Local MAC in zebra:** `vtysh -c 'show evpn mac vni <vni> mac <mac> json'` prints `{"<mac>": {...}}`. The object has `type` `local`, `intf` `<P>`, `vlan` `<id>`, and `stickyMac` `true` only for a static MAC. `{}` means that zebra does not have the MAC.
- **Remote MAC:** APPL_DB `VXLAN_FDB_TABLE:Vlan<id>:<mac>` fields, and one ASIC_DB `SAI_OBJECT_TYPE_FDB_ENTRY` for the MAC with `SAI_FDB_ENTRY_ATTR_ENDPOINT_IP` the VTEP (the rig's `remote_fdb_dip()`).
- **Healthy:** after each restart, `wait_critical_processes()` passes and no `ERR` line of fpmsyncd, fdbsyncd or orchagent is in syslog after the marker, other than the lines that the module's loganalyzer ignores (see [Automation Notes](#automation-notes)).

## Related DUT CLI Commands

| Purpose | Command |
| ------- | ------- |
| Set mode | `sudo config fdb mac-sync-mode <kernel\|fpm>`, on multi-ASIC `sudo config fdb -n asic<N> mac-sync-mode <kernel\|fpm>` |
| Show mode | `show mac sync-mode`, `show mac -n asic<N> sync-mode` |
| Rows | `sonic-db-cli CONFIG_DB HGETALL 'FDB_SYNC\|global'`, `sonic-db-cli STATE_DB HGETALL 'FDB_SYNC\|global'` |
| Apply | `sudo systemctl reset-failed bgp; sudo systemctl restart bgp` (through the guard) |
| zebra | `pgrep -a -x zebra`, `vtysh -c 'show evpn mac vni <vni> json'`, `vtysh -c 'show evpn mac vni <vni> mac <mac> json'` |
| Local MACs | `show mac -v <vlan id>`, `sonic-db-cli STATE_DB HGETALL 'FDB_TABLE\|Vlan<id>:<mac>'` |
| Remote MACs | `sonic-db-cli APPL_DB KEYS 'VXLAN_FDB_TABLE:*'`, `sonic-db-cli APPL_DB HGETALL 'VXLAN_FDB_TABLE:Vlan<id>:<mac>'` |
| Kernel | `bridge fdb show br Bridge \| grep <mac>` (kernel mode only) |
| Logs | `sudo grep -E 'fpmsyncd.*MacSync\|fdbsyncd.*FdbSync\|zebra.*fpm_hw_macs' /var/log/syslog` |
| Warm restart | `sudo config warm_restart enable swss`, `sonic-db-cli STATE_DB HGET 'WARM_RESTART_TABLE\|fdbsyncd' state` |

## Test Cases

Labels:

- **Not pre-validated**: derived from the code at the pinned SHAs (see [References](#references)). No step was run on a device (see [Pre-validation Summary](#pre-validation-summary)).

Each test case also names the topologies, the branches, and the number of bgp restarts that it makes. The test cases of a group run in the order shown. Every case starts with a marker, and its log checks read syslog after that marker only.

Four modules hold the test cases (see [Automation Notes](#automation-notes)):

- `tests/fdb/test_fdb_mac_sync_mode.py`: groups 1 and 2. No VXLAN is needed.
- `tests/fdb/test_fdb_mac_sync_fpm.py`: group 3 (class A, with VXLAN) and group 7 (class B, without VXLAN).
- `tests/vxlan/test_vxlan_evpn_mac_sync_fpm.py`: groups 4, 5 and 6, on the rig. TC-4.4 is the exception: its checks go into the rig's own test (see [Automation Notes](#automation-notes)).
- `tests/evpn_mh/test_evpn_mh_mac_sync_fpm.py`: group 8, on `dualtor-aa` with the [sonic-mgmt#29067](https://github.com/sonic-net/sonic-mgmt/pull/29067) fixtures.

### 1. CLI, YANG and `config reload`

#### TC-1.1 `show mac sync-mode` without a configured mode

**Not pre-validated.** `t0` and `t1-lag` (KVM and hardware), `t0-vpp`, `t1-lag-vpp`. `master`, `202611`. bgp restarts: 0.

- **Steps:**
  1. Read the running mode R: `sonic-db-cli STATE_DB HGET 'FDB_SYNC|global' mac_sync_mode`.
  2. `sonic-db-cli CONFIG_DB HDEL 'FDB_SYNC|global' mac_sync_mode`.
  3. Run `show mac sync-mode`.
- **Expected:**
  - R is `kernel` or `fpm`.
  - Step 3 exits with 0 and prints `Configured: kernel` and `Running: <R>`. It prints `The configured mode takes effect when the bgp container restarts.` only when R is `fpm` (N2).

#### TC-1.2 `config fdb mac-sync-mode` writes CONFIG_DB only

**Not pre-validated.** Topologies of TC-1.1. `master`, `202611`. bgp restarts: 0.

- **Parametrize:** the mode M that R is not, then R again.
- **Steps:**
  1. Read R, the zebra command line, and the fpmsyncd PID (standard checks).
  2. Marker. Run `sudo config fdb mac-sync-mode <M>`.
  3. Read `sonic-db-cli CONFIG_DB HGET 'FDB_SYNC|global' mac_sync_mode` and run `show mac sync-mode`.
  4. Wait 30 s. Read STATE_DB, the zebra command line and the fpmsyncd PID again.
- **Expected:**
  - Step 2 exits with 0.
  - CONFIG_DB holds `M`. `show` prints `Configured: <M>`, `Running: <R>`, and the note when M is not R. When M is R, there is no note.
  - STATE_DB, the zebra command line and the fpmsyncd PID are as in step 1.
  - After the marker, syslog has no `MacSync: mac_sync_mode is` line and no `FdbSync: mac_sync_mode is now` line.

#### TC-1.3 Invalid mode and namespace

**Not pre-validated.** Topologies of TC-1.1. `master`, `202611`. bgp restarts: 0.

- **Parametrize:** `bridge`, `FPM`, `Kernel`, `""`.
- **Steps:**
  1. Read the `FDB_SYNC|global` row of CONFIG_DB.
  2. Run `sudo config fdb mac-sync-mode <value>`, and `sudo config fdb mac-sync-mode` with no value.
  3. Run `show mac -n asic99 sync-mode`.
  4. On a single-ASIC DUT, run `sudo config fdb -n asic99 mac-sync-mode fpm`.
  5. Read the `FDB_SYNC|global` row again.
- **Expected:**
  - Step 2 exits with 2 and prints a click `Invalid value` error (for a value) or a `Missing argument` error (for no value). The test matches these words only, because the rest of the text changes with the click version.
  - Step 3 exits with 2 and prints `Error: Unknown Namespace asic99` (N9).
  - Step 4 exits with 2 and prints a click `Invalid value` error for `--namespace` (N9).
  - The row is the same as in step 1.

#### TC-1.4 The `L3EvpnMH` subtype accepts `fpm` only

**Not pre-validated.** Topologies of TC-1.1. `master`, `202611`. bgp restarts: 0.

- **Precondition:** `DEVICE_METADATA|localhost` has no `subtype`. If it has one, the case is skipped.
- **Steps:**
  1. `sonic-db-cli CONFIG_DB HSET 'DEVICE_METADATA|localhost' subtype L3EvpnMH`.
  2. Run `sudo config fdb mac-sync-mode kernel`.
  3. Run `sudo config fdb mac-sync-mode fpm`.
  4. `HDEL` the `mac_sync_mode` field and run `show mac sync-mode`.
  5. Teardown: `HDEL` the subtype, write the saved `mac_sync_mode` field back.
- **Expected:**
  - Step 2 exits with 2, prints `Error: An L3EvpnMH device synchronizes MACs over FPM only` ([config/main.py L11415-L11417](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L11415-L11417)), and does not change the field.
  - Step 3 exits with 0 and writes `fpm`.
  - Step 4 prints `Configured: fpm` with no field ([show/main.py L1307-L1314](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/show/main.py#L1307-L1314)).

#### TC-1.5 `config save` and `config reload` keep the mode

**Not pre-validated.** Topologies of TC-1.1. `master`, `202611`. bgp restarts: 1, in teardown when the saved running mode is `kernel` (the reload also restarts bgp). Runs after group 2, as the second last case of the module.

- **Precondition:** the running config passes the YANG check of `config reload`. Write it with `sonic-cfggen -d --print-data` (what `config save` writes, [config/main.py L2088](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L2088-L2088)) to a file under `/tmp`, and run `sudo python3 -c 'from config.main import config_file_yang_validation as v; v("<file>")'`. If it does not exit with 0, the case is skipped: step 4 would fail on a table that this feature does not own.
- **Steps:**
  1. Use `backup_and_restore_config_db_module`.
  2. `sudo config fdb mac-sync-mode fpm`, then `sudo config save -y`.
  3. Check that `/etc/sonic/config_db.json` has `"FDB_SYNC": {"global": {"mac_sync_mode": "fpm"}}`.
  4. Marker. Run `sudo config reload -y` on the DUT, without `-f`, then `wait_critical_processes()` ([processes_utils.py L110](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/common/platform/processes_utils.py#L110-L110)). Do not use the `config_reload()` helper here: it adds `-f` when the image supports it ([config_reload.py L448-L457](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/common/config_reload.py#L448-L457)), and `-f` skips the YANG check of the default file.
- **Expected:**
  - Step 4 exits with 0. The YANG check of `/etc/sonic/config_db.json` passes ([config/main.py L2414-L2456](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L2414-L2456)) and the critical processes run.
  - STATE_DB `FDB_SYNC|global` holds `fpm`. zebra runs with `--kernel-mac-ext-learn`.
  - After the marker: `MacSync: mac_sync_mode is fpm`, and the last `FdbSync: mac_sync_mode is now` line says `fpm`.
  - `show mac sync-mode` prints `Configured: fpm`, `Running: fpm`, and no note.
  - Teardown writes the saved field back and runs `ensure_running_mode()` with the saved running mode.

#### TC-1.6 `config reload` of a file with an invalid `FDB_SYNC` row

**Not pre-validated.** Topologies of TC-1.1. `master`, `202611`. bgp restarts: 0. Runs last in the module.

- **Parametrize:** `mac_sync_mode` `bridge`; key `FDB_SYNC|foo` with `mac_sync_mode` `fpm`; field `foo` `bar` in `FDB_SYNC|global`.
- **Precondition:** the unchanged `/etc/sonic/config_db.json` passes the same check: `sudo python3 -c 'from config.main import config_file_yang_validation as v; v("/etc/sonic/config_db.json")'` exits with 0. Otherwise the case is skipped: step 3 would fail on another table, and the case would pass without reading the `FDB_SYNC` change.
- **Steps:**
  1. Copy `/etc/sonic/config_db.json` to `/etc/sonic/mac_sync_test.json` and make the change in the copy with `jq`.
  2. Read the fpmsyncd PID and the `ActiveEnterTimestamp` of `swss` and `bgp`.
  3. Run `sudo config reload -y /etc/sonic/mac_sync_test.json`, without `-f`, after `wait_critical_processes()` passes (without `-f`, the command also exits with 1 while the system starts, [config/main.py L2372-L2380](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L2372-L2380)).
  4. Delete the copy.
- **Expected:**
  - Step 3 exits with 1 and prints `/etc/sonic/mac_sync_test.json fails YANG validation! Error:` and `Aborted!` ([config/main.py L1924-L1955](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L1924-L1955), [L2457-L2463](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L2457-L2463)).
  - The fpmsyncd PID and both timestamps are as in step 2. CONFIG_DB is not changed.
  - For the key `foo` and the field `foo`, the error text has `All Keys are not parsed in FDB_SYNC` ([sonic_yang_ext.py L571-L578](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-yang-mgmt/sonic_yang_ext.py#L571-L578)).

#### TC-1.7 Mode per namespace on a multi-ASIC DUT

**Not pre-validated.** `multi-asic-t1-lag` (KVM). `master`, `202611`. bgp restarts: 2 (`bgp@0`).

- **Steps:**
  0. For each namespace, read the `mac_sync_mode` field of `sonic-db-cli -n <ns> CONFIG_DB` and of `sonic-db-cli -n <ns> STATE_DB`.
  1. Run `sudo config fdb mac-sync-mode fpm` with no `-n`.
  2. Run `sudo config fdb -n asic0 mac-sync-mode fpm`.
  3. Run `show mac sync-mode` and `show mac -n asic0 sync-mode`.
  4. Marker. Restart `bgp@0` with the guard (`is_namespaced=True`). Wait for `asic0`'s STATE_DB to hold `fpm`.
  5. Run `show mac sync-mode`. Read the zebra command line of each namespace: `sudo ip netns identify <pid>` for each `pgrep -x zebra` PID.
  6. Teardown: write the saved field of `asic0` back and restart `bgp@0` again.
- **Expected:**
  - Step 1 exits with 2 and prints a click `Missing option` error for `--namespace` (the option is required on a multi-ASIC device, [multi_asic.py L148-L178](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/utilities_common/multi_asic.py#L148-L178)). No field changes.
  - Step 2 changes `sonic-db-cli -n asic0 CONFIG_DB` only. The CONFIG_DB and STATE_DB fields of the other namespaces stay as in step 0, also after step 4.
  - Step 3 prints a `<namespace>:` header for each namespace, with `  Configured:` and `  Running:` lines under it. Only `asic0` has `Configured: fpm` and the note. With `-n asic0`, only `asic0` is printed, with no header.
  - After step 4, there is exactly one `MacSync: mac_sync_mode is fpm` line after the marker. Only the zebra of `asic0` runs with `--kernel-mac-ext-learn`. `show` prints `Running: fpm` for `asic0` only.

### 2. Apply by bgp restart

Each case runs `ensure_running_mode()` at the start, so that it starts from the running mode it names.

#### TC-2.1 `kernel` to `fpm`

**Not pre-validated.** `t0` and `t1-lag` (KVM and hardware), `t0-vpp`, `t1-lag-vpp`. `master`, `202611`. bgp restarts: 1.

- **Steps:**
  1. Start from the running mode `kernel`. Read the fpmsyncd PID.
  2. `sudo config fdb mac-sync-mode fpm`. Marker. bgp restart.
  3. Wait for a new fpmsyncd PID and for STATE_DB to hold `fpm` (300 s).
- **Expected:**
  - After the marker: fpmsyncd `MacSync: mac_sync_mode is fpm` (NOTICE) once, and fdbsyncd `FdbSync: mac_sync_mode is now fpm` (NOTICE) once. The test does not check the order of the two lines: two processes write them.
  - zebra runs with `--kernel-mac-ext-learn`.
  - `show mac sync-mode` prints `Configured: fpm`, `Running: fpm`, and no note.
  - Healthy (standard check).

#### TC-2.2 `fpm` to no configured mode

**Not pre-validated.** Topologies of TC-2.1. `master`, `202611`. bgp restarts: 1.

- **Steps:**
  1. Start from the running mode `fpm` (after TC-2.1).
  2. `sonic-db-cli CONFIG_DB HDEL 'FDB_SYNC|global' mac_sync_mode`. Marker. bgp restart.
  3. Wait for a new fpmsyncd PID and for STATE_DB to hold `kernel`.
- **Expected:**
  - After the marker: `MacSync: mac_sync_mode is kernel`, `FdbSync: mac_sync_mode is now kernel` and `FdbSync: took over <N> remote MACs from APPL_DB, removed <M> on local Ethernet Segment ports`. Before the restart, N is the number of `VXLAN_FDB_TABLE` rows with a `remote_vtep` or `nexthop_group` field, and M the number of rows with an `ifname` field and neither of those two. Both are 0 on a DUT without EVPN, and M is 0 without an Ethernet Segment ([fdbsync.cpp L213-L303](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fdbsyncd/fdbsync.cpp#L213-L303)).
  - zebra runs without `--kernel-mac-ext-learn`.
  - `show mac sync-mode` prints `Configured: kernel`, `Running: kernel`, and no note.

#### TC-2.4 The `L3EvpnMH` subtype runs `fpm`

**Not pre-validated.** Topologies of TC-2.1. `master`, `202611`. bgp restarts: 2.

- **Precondition:** as TC-1.4.
- **Steps:**
  1. Start from the running mode `kernel`, with no `mac_sync_mode` field.
  2. `HSET` the subtype `L3EvpnMH`. Marker. bgp restart. Wait for STATE_DB to hold `fpm`.
  3. `HDEL` the subtype. Marker. bgp restart. Wait for STATE_DB to hold `kernel`.
- **Expected:**
  - After step 2: `MacSync: mac_sync_mode is fpm, fixed by the L3EvpnMH subtype` and `FdbSync: mac_sync_mode is now fpm` (fdbsyncd follows STATE_DB, N12). zebra runs with `--kernel-mac-ext-learn`. `show` prints `Configured: fpm`, `Running: fpm`.
  - After step 3: `MacSync: mac_sync_mode is kernel` with no suffix, and `FdbSync: mac_sync_mode is now kernel`. zebra runs without the option.

### 3. Local MACs over FPM

Module 2, class A. Setup: VXLAN and `advertise-all-vni` (see [Setup Configuration](#setup-configuration)), `LOGGER` at `INFO`. Precondition: APPL_DB has no `VXLAN_FDB_TABLE` key. The class first runs `ensure_running_mode("kernel")`, and TC-3.2 and the kernel part of TC-3.3 run in kernel mode. Then the class runs `ensure_running_mode("fpm")`, and the other cases run in fpm mode. These two switches make 1 or 2 bgp restarts (2 when the DUT runs `fpm` at the start), which the counts of the cases do not include. A dynamic MAC is learned by sending 3 frames with that source MAC from the PTF port of `<P>`. The test sends them again before each check, so that the MAC does not age.

#### TC-3.1 A dynamic MAC goes to zebra over FPM

**Not pre-validated.** `t0` (KVM and hardware). `master`, `202611`. bgp restarts: 0.

- **Steps:**
  1. Marker. Learn `02:fe:00:00:00:01` on `<P>`.
  2. Wait for STATE_DB `FDB_TABLE|Vlan1000:02:fe:00:00:00:01` (`type` `dynamic`, `port` `<P>`).
  3. Read zebra: `show evpn mac vni 11000 mac 02:fe:00:00:00:01 json`.
- **Expected:**
  - fpmsyncd: `MacSync: sent local MAC add Vlan1000:02:fe:00:00:00:01 port <P> ifindex <n>`, with no ` (static, sticky)` suffix.
  - fdbsyncd: `Ignore kernel update, MAC sync runs over FPM, MAC Vlan1000:02:fe:00:00:00:01`. No `Success cmd:` line with the MAC.
  - zebra: `type` `local`, `intf` `<P>`, `vlan` 1000, no `stickyMac` (within 60 s).

#### TC-3.2 Kernel mode control: fdbsyncd writes the kernel

**Not pre-validated.** `t0` (KVM and hardware). `master`, `202611`. bgp restarts: 0 (runs before the class switches to fpm).

- **Steps:**
  1. Running mode `kernel`. Marker. Learn `02:fe:00:00:00:02` on `<P>`.
  2. Read STATE_DB and zebra as in TC-3.1.
- **Expected:**
  - fdbsyncd: `Success cmd: bridge fdb replace 02:fe:00:00:00:02 dev <P> master dynamic extern_learn vlan 1000, res=, ret=0` ([fdbsync.cpp L1117-L1136](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fdbsyncd/fdbsync.cpp#L1117-L1136)).
  - No `MacSync: sent local MAC` line.
  - zebra: `type` `local`, `intf` `<P>`.

#### TC-3.3 A static MAC goes to zebra as sticky

**Not pre-validated.** `t0` (KVM and hardware). `master`, `202611`. bgp restarts: 0.

- **Parametrize:** kernel mode (control, before the switch) and fpm mode.
- **Steps:**
  1. Marker. Apply `FDB_TABLE:Vlan1000:02:fe:00:00:00:03` with `port` `<P>` and `type` `static` with `swssconfig`.
  2. Wait for STATE_DB `FDB_TABLE|Vlan1000:02:fe:00:00:00:03` with `type` `static`. Read zebra.
  3. Kernel mode only: delete the MAC with `swssconfig` `"OP": "DEL"`.
- **Expected:**
  - fpm mode: `MacSync: sent local MAC add Vlan1000:02:fe:00:00:00:03 port <P> ifindex <n> (static, sticky)`. zebra: `type` `local`, `stickyMac` `true`.
  - Kernel mode: `Success cmd: bridge fdb replace 02:fe:00:00:00:03 dev <P> master static vlan 1000, res=, ret=0`. zebra: `type` `local`, no `stickyMac` (zebra reads sticky only from `NTF_STICKY`, [rt_netlink.c L4170](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/rt_netlink.c#L4170-L4170)).

#### TC-3.4 A deleted static MAC is withdrawn from zebra

**Not pre-validated.** `t0` (KVM and hardware). `master`, `202611`. bgp restarts: 0.

- **Steps:**
  1. After TC-3.3 (fpm mode). Marker. Delete `FDB_TABLE:Vlan1000:02:fe:00:00:00:03` with `swssconfig` `"OP": "DEL"`.
  2. Wait for the STATE_DB key to go. Read zebra.
- **Expected:**
  - `MacSync: sent local MAC del Vlan1000:02:fe:00:00:00:03 port <P> ifindex <n> (static, sticky)`.
  - zebra prints `{}` for the MAC (within 60 s).
  - No `was never sent to zebra` line.

#### TC-3.5 A static MAC on a port that is down reaches zebra when the port comes up

**Not pre-validated.** `t0` (KVM and hardware). `master`, `202611`. bgp restarts: 0.

- **Steps:**
  1. `sudo config interface shutdown <P2>`. Wait for its oper status `down`.
  2. Marker. Apply `FDB_TABLE:Vlan1000:02:fe:00:00:00:04` with `port` `<P2>` and `type` `static`.
  3. Wait for the STATE_DB key. Wait 10 s. Read zebra.
  4. Marker. `sudo config interface startup <P2>`. Wait for its oper status `up`. Read zebra.
- **Expected:**
  - After step 3: `MacSync: sent local MAC add Vlan1000:02:fe:00:00:00:04 port <P2> ifindex <n> (static, sticky)`. zebra prints `{}` (the module holds the MAC, [dplane_fpm_sonic.c L1167-L1186](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L1167-L1186)).
  - After step 4: zebra `fpm_hw_macs_port_up: <P2> is up, gave zebra 1 static MAC(s) held while it was down`. zebra: `type` `local`, `intf` `<P2>`, `stickyMac` `true` (within 60 s).
  - The MAC stays for TC-3.6 and TC-3.8. Teardown deletes it.

#### TC-3.6 zebra gets the MACs back when `advertise-all-vni` is set again

**Not pre-validated.** `t0` (KVM and hardware). `master`, `202611`. bgp restarts: 0.

- **Steps:**
  1. Refresh `02:fe:00:00:00:01`. Check that zebra has it and `02:fe:00:00:00:04`.
  2. `vtysh` `no advertise-all-vni` under `address-family l2vpn evpn`. Wait until zebra prints `{}` for both MACs.
  3. Marker. `vtysh` `advertise-all-vni`.
  4. Teardown: if step 3 did not run, `vtysh` `advertise-all-vni` again, so that the next cases have it.
- **Expected:**
  - zebra: `fpm_hw_macs_give_back: gave zebra <n> MAC(s) the hardware has`, with n at least 1 ([dplane_fpm_sonic.c L1385-L1423](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L1385-L1423)).
  - zebra has `02:fe:00:00:00:01` (`type` `local`, `intf` `<P>`) and `02:fe:00:00:00:04` (`stickyMac` `true`) again, within 60 s. fpmsyncd sends nothing for them: no `sent local MAC` line after the marker for these MACs.

#### TC-3.7 A MAC that moves to another port moves in zebra

**Not pre-validated.** `t0` hardware only (see [Testbed](#testbed)). `master`, `202611`. bgp restarts: 0.

- **Steps:**
  1. Refresh `02:fe:00:00:00:01` on `<P>`. Marker.
  2. Send 3 frames with that source MAC from the PTF port of `<P2>`.
- **Expected:**
  - STATE_DB names `port` `<P2>`.
  - `MacSync: sent local MAC add Vlan1000:02:fe:00:00:00:01 port <P2> ifindex <n>`.
  - zebra: `intf` `<P2>` (within 60 s).

#### TC-3.8 Local MACs are sent again after a bgp restart

**Not pre-validated.** `t0` (KVM and hardware). `master`, `202611`. bgp restarts: 1.

- **Steps:**
  1. Refresh `02:fe:00:00:00:01`. List the STATE_DB `FDB_TABLE|Vlan1000:*` keys.
  2. Marker. bgp restart. Wait for STATE_DB `fpm`. Add `advertise-all-vni` again.
- **Expected:**
  - For each STATE_DB key of step 1 that is still there, at least one `MacSync: sent local MAC add <key> ...` line after the marker. The STATE_DB subscriber reads the table when the first FPM connection is up ([macsync.cpp L300-L309](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L300-L309)).
  - zebra has `02:fe:00:00:00:01` and `02:fe:00:00:00:04` (`stickyMac` `true`) within 120 s.
  - `master`: no `remote MACs wait for zebra` line (no `VXLAN_FDB_TABLE` key in class A).

### 4. Remote MACs over FPM

Module 3, on the rig. The module starts in kernel mode and switches to fpm in TC-6.2. The leaves add a MAC with `r.leaves.fdb("add", <leaf>, <mac>, <vlan>, static=...)`, and the case waits for it with the rig's `leaf_mac()` or `add_remote_macs()` ([L408-L417](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L408-L417), [L721-L734](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L721-L734)).

#### TC-4.1 A remote MAC goes from zebra to APPL_DB and the ASIC

**Not pre-validated.** Rig on `t0`, `t2`, `lt2` (KVM and hardware). `master`, `202611`. bgp restarts: 0.

Overlap with [sonic-mgmt#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581): its `test_type2_remote_mac` ([L486-L535](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L486-L535)) adds the same `MAC_R1` and checks the APPL_DB `remote_vtep`, the ASIC_DB entry and the traffic, in the mode that the DUT runs. The kernel part of this case repeats the APPL_DB and ASIC_DB checks. New here: the fpm part, the `type` and `vni` fields, zebra, and the fpmsyncd and fdbsyncd lines.

- **Parametrize:** kernel mode (control, first case of the module) and fpm mode (after TC-6.2).
- **Steps:**
  0. fpm part only: `MAC_R1` is still there from the kernel part and TC-6.2. l1 deletes it with `remove_remote_macs()`, and the case waits for the APPL_DB row to go (120 s). Otherwise the add of step 1 changes nothing on the leaf, zebra sends nothing, and fpmsyncd logs no line after the marker.
  1. Marker. l1 adds `02:4c:45:a1:00:01` (`MAC_R1`) in VLAN 2100. Wait for the row and the ASIC_DB entry (120 s).
  2. Read APPL_DB `VXLAN_FDB_TABLE:Vlan2100:02:4c:45:a1:00:01` and zebra `show evpn mac vni 12100 mac 02:4c:45:a1:00:01 json`.
- **Expected:**
  - The row has `remote_vtep` `10.255.91.1`, `type` `dynamic`, `vni` `12100`. One ASIC_DB FDB entry has the endpoint IP `10.255.91.1`. zebra: `type` `remote`, `remoteVtep` `10.255.91.1`.
  - fpm mode: fpmsyncd `MacSync: added remote MAC Vlan2100:02:4c:45:a1:00:01 vtep 10.255.91.1 vni 12100`. fdbsyncd `Ignore kernel remote MAC, MAC sync runs over FPM, key Vlan2100:02:4c:45:a1:00:01` ([fdbsync.cpp L1848-L1852](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fdbsyncd/fdbsync.cpp#L1848-L1852)). No `VXLAN_FDB_TABLE: ADD_KEY` line for the MAC.
  - Kernel mode: fdbsyncd logs a line that starts with `VXLAN_FDB_TABLE: ADD_KEY Vlan2100:02:4c:45:a1:00:01 vtep:10.255.91.1 type:dynamic vni:12100` (it ends with ` ifname:<device>`, [fdbsync.cpp L1584-L1585](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fdbsyncd/fdbsync.cpp#L1584-L1585)). No `MacSync: added remote MAC` line.

#### TC-4.2 A sticky remote MAC is `static`

**Not pre-validated.** Rig (KVM and hardware). `master`, `202611`. bgp restarts: 0.

Overlap with [sonic-mgmt#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581): its `test_sticky_remote_mac_not_displaced_by_local_learn` ([L765-L804](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L765-L804)) adds the same `MAC_STICKY` with `leaf_mac(..., static=True)` and checks that it stays on l1 when H0 sources frames from it (ASIC_DB entry, `show mac`, STATE_DB and traffic on hardware; l2's view on KVM). It reads neither APPL_DB nor zebra. New here: the APPL_DB `type` `static`, the fpmsyncd line and zebra `stickyMac`.

- **Steps:**
  1. Marker. l1 adds `02:4c:45:a1:00:6a` (`MAC_STICKY`) with `static=True`. Wait with `leaf_mac(..., static=True)`.
- **Expected:**
  - The row has `remote_vtep` `10.255.91.1`, `type` `static`, `vni` `12100`, and one ASIC_DB entry is there.
  - `MacSync: added remote MAC Vlan2100:02:4c:45:a1:00:6a vtep 10.255.91.1 vni 12100`.
  - zebra: `type` `remote`, `stickyMac` `true`.

#### TC-4.3 A withdrawn remote MAC is removed

**Not pre-validated.** Rig (KVM and hardware). `master`, `202611`. bgp restarts: 0.

Overlap with [sonic-mgmt#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581): its `test_type2_remote_mac` ([L536-L543](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L536-L543)) checks that the APPL_DB row and the ASIC_DB entry of `MAC_R1` go after l1 withdraws it, in the mode that the DUT runs. This case repeats that check for `MAC_R2` in fpm mode. New here: the fpmsyncd line and zebra.

- **Steps:**
  1. l2 adds `02:4c:45:a2:00:01` (`MAC_R2`). Wait for the row.
  2. Marker. l2 deletes it (`remove_remote_macs()`, [L420-L424](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L420-L424)).
- **Expected:**
  - `MacSync: removed remote MAC Vlan2100:02:4c:45:a2:00:01` (INFO, [macsync.cpp L1315](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L1315-L1315)).
  - The APPL_DB row and the ASIC_DB entry go within 120 s. zebra prints `{}` for the MAC.

#### TC-4.4 A remote MAC that a local port learns is replaced

**Not pre-validated.** Rig on hardware only. `master` only. bgp restarts: 0. This case adds the checks below to the rig's `test_remote_mac_replaced_by_local` ([L869](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L869-L869)) when it runs in fpm mode. It is not a new test.

- **Steps:**
  1. l1 adds `02:4c:45:a1:00:6c` (`MAC_TO_LOCAL`). Wait for the row.
  2. Marker. Send frames with that source MAC from the PTF port of the rig's H0.
- **Expected:**
  - `MacSync: sent local MAC add Vlan2100:02:4c:45:a1:00:6c port <H0 port> ifindex <n>` and `MacSync: removed remote MAC Vlan2100:02:4c:45:a1:00:6c, learnt locally` ([macsync.cpp L1098-L1111](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L1098-L1111)).
  - The APPL_DB row goes. STATE_DB has the MAC on the H0 port. zebra: `type` `local`.
  - `202611` has no `learnt locally` path (see [References](#references)), so the added checks do not run there. The rig's own checks of the test still run (see [Automation Notes](#automation-notes)).

#### TC-4.5 Remote MACs go with their VNI map

**Not pre-validated.** Rig (KVM and hardware). `master` only. bgp restarts: 0.

- **Steps:**
  1. l1 adds `02:4c:45:b1:00:01` in VLAN 2101. Wait for `VXLAN_FDB_TABLE:Vlan2101:02:4c:45:b1:00:01` with `vni` `12101`. Let n be the number of `VXLAN_FDB_TABLE:Vlan2101:*` keys (1 when the rig has no other MAC in VLAN 2101).
  2. Marker. `sudo config vxlan map del vtep1 2101 12101`.
  3. `sudo config vxlan map add vtep1 2101 12101`. Wait for the row (120 s).
  4. Teardown: if step 3 did not run, `sudo config vxlan map add vtep1 2101 12101`. l1 deletes the MAC.
- **Expected:**
  - After step 2: all n rows and their ASIC_DB entries go within 120 s. fpmsyncd logs `MacSync: removed remote MAC <key>, vtep1-2101 is gone` (INFO) for each of them, and `MacSync: vtep1-2101 deleted, withdrew its <n> remote MACs` (NOTICE) ([macsync.cpp L330-L389](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L330-L389)).
  - If zebra withdraws a MAC over FPM before fpmsyncd reads the netdev delete, that key has `MacSync: removed remote MAC <key>` with no suffix instead, and the NOTICE counts one MAC less. The test accepts either line for a key, and checks that the NOTICE count is the number of `is gone` lines. When no key has an `is gone` line, there is no NOTICE ([L385-L388](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L385-L388)).
  - After step 3: `MacSync: added remote MAC Vlan2101:02:4c:45:b1:00:01 vtep 10.255.91.1 vni 12101`, and the row is back.
  - The VLAN 2100 rows do not change.

### 5. Resynchronization after a bgp restart

Module 3, on the rig. `master` only (N6). The case checks every APPL_DB row it reads at least every 1 s, so that a short withdraw and rewrite is seen. TC-5.1 was folded into TC-5.2 in rev 0.2: on the rig zebra sends the real rows again, so a row that it does not send again goes by the quiet path, and one bgp restart covers both outcomes. The path with no remote MAC from zebra, which waits for `STALE_SWEEP_MAX` (600 s), is covered by the fpmsyncd unit tests `SweepWaitsForARemoteMacFromZebra` ([macsync_ut.cpp L1488-L1503](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/fpmsyncd/macsync_ut.cpp#L1488-L1503)) and `SweepRunsByTheBoundOnABusyChannel` ([L1505-L1518](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/fpmsyncd/macsync_ut.cpp#L1505-L1518)).

#### TC-5.2 Rows that zebra sends again stay, a row that it does not send again is withdrawn

**Not pre-validated.** Rig (KVM and hardware). `master` only. bgp restarts: 1 (fpm to fpm). Needs about 4 minutes.

- **Precondition:** the bgp and system warm restart are disabled (`show warm_restart config`), so that the sweep is not on the warm restart timer.
- **Steps:**
  1. Running mode `fpm`, with the remote MACs of group 4 in APPL_DB. Let S be the `VXLAN_FDB_TABLE` keys.
  2. Apply `VXLAN_FDB_TABLE:Vlan2100:02:fe:00:00:00:05` (`remote_vtep` `192.0.2.1`, `type` `dynamic`, `vni` `12100`) with `swssconfig`. No leaf advertises this MAC, so zebra does not have it.
  3. Marker. bgp restart with the rig's `restart_bgp()` (it puts the rig's BGP config back). Let T be the syslog time of the fpmsyncd line `MacSync: <n> remote MACs wait for zebra to send them again`.
  4. Poll each row of S, its ASIC_DB entry, and the row of `02:fe:00:00:00:05` every 1 s until max(T+180 s, last `unchanged` line + 15 s).
  5. Teardown: delete the row of `02:fe:00:00:00:05` with `swssconfig` (`"OP": "DEL"`) if it is still there.
- **Expected:**
  - The line has n equal to |S| + 1, and no `, until the warm restart timer` suffix ([macsync.cpp L406-L462](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L406-L462)).
  - For each key of S: `MacSync: remote MAC <key> unchanged` (INFO, [macsync.cpp L1455-L1469](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L1455-L1469)). Each row of S and its ASIC_DB entry is there at every poll, and no `zebra no longer has it` line names a key of S.
  - The row of `02:fe:00:00:00:05` is there at every poll before T+120 s (`STALE_SWEEP_HOLD`), and is gone by T+180 s. Once zebra has sent a remote MAC (an `unchanged` line counts), fpmsyncd withdraws the stale rows at the first check after T+120 s at which no FPM message has come for 10 s (`STALE_SWEEP_QUIET`) ([macsync.h L82-L84](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.h#L82-L84), [macsync.cpp L476-L509](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L476-L509), [fpmsyncd.cpp L303-L306](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/fpmsyncd.cpp#L303-L306)); T+180 s leaves 50 s for the rig's routes to settle after that. The unit test `SweepWaitsForTheChannelToGoQuiet` ([macsync_ut.cpp L1449-L1467](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/tests/mock_tests/fpmsyncd/macsync_ut.cpp#L1449-L1467)) checks the same rule with a mocked channel.
  - With the withdraw: `MacSync: removed remote MAC Vlan2100:02:fe:00:00:00:05, zebra no longer has it` (INFO) and `MacSync: withdrew 1 remote MACs zebra did not send again` (NOTICE) ([macsync.cpp L524-L539](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L524-L539)).
  - There is no ASIC_DB FDB entry for `02:fe:00:00:00:05` at any time: no leaf has the VTEP `192.0.2.1`, so fdborch keeps the entry saved until a tunnel port to it is a VLAN member, and the withdraw removes it from the saved list ([fdborch.cpp L1992-L2017](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/fdborch.cpp#L1992-L2017), [L2470-L2477](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/orchagent/fdborch.cpp#L2470-L2477)).
  - Why the rows must stay: supervisord stops the programs in the reverse order of `priority`, so fpmsyncd (base + 2) stops before bgpd (base + 1) and zebra (base) ([supervisord.conf.common.j2 L92-L102](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/dockers/docker-fpm-frr/frr/supervisord/supervisord.conf.common.j2#L92-L102), [L149-L151](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/dockers/docker-fpm-frr/frr/supervisord/supervisord.conf.common.j2#L149-L151)). A withdraw that the old zebra sends while it stops reaches no fpmsyncd.

### 6. Mode switch with remote MACs

#### TC-6.1 `fpm` to `kernel`: fdbsyncd takes over the rows

**Not pre-validated.** Rig (KVM and hardware). `master`, `202611`. bgp restarts: 1. Last case of module 3.

- **Steps:**
  1. Running mode `fpm`, with remote MACs in APPL_DB. Let S be the `VXLAN_FDB_TABLE` keys.
  2. `HDEL` the field (or write `kernel`). Marker. bgp restart with `restart_bgp()`.
  3. Wait for the rig to converge. Read every row of S.
  4. Marker. l1 deletes `MAC_R1`.
- **Expected:**
  - After step 2: `FdbSync: mac_sync_mode is now kernel`, then `FdbSync: took over <N> remote MACs from APPL_DB, removed 0 on local Ethernet Segment ports` with N equal to |S| ([fdbsync.cpp L213-L303](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fdbsyncd/fdbsync.cpp#L213-L303)).
  - Every row of S is there after step 3.
  - After step 4: fdbsyncd `VXLAN_FDB_TABLE: DEL_KEY Vlan2100:02:4c:45:a1:00:01 vtep:10.255.91.1 type:dynamic vni:12100` (NOTICE, [fdbsync.cpp L1494-L1502](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fdbsyncd/fdbsync.cpp#L1494-L1502)). The row and the ASIC_DB entry go.
  - The `took over` line is the proof of the take-over. The `DEL_KEY` line alone is not, because zebra's kernel writes after the restart also fill fdbsyncd's table.

#### TC-6.2 `kernel` to `fpm`: fpmsyncd takes over the rows

**Not pre-validated.** Rig (KVM and hardware). `master`, `202611`. bgp restarts: 1. Runs after the kernel part of TC-4.1.

- **Steps:**
  1. Running mode `kernel`. `MAC_R1` from l1 is in APPL_DB after the kernel part of TC-4.1. l2 adds `MAC_R2` (`add_remote_macs()`). Both rows are written by fdbsyncd. Let S be the keys.
  2. `config fdb mac-sync-mode fpm`. Marker. bgp restart with `restart_bgp()`.
  3. Wait for the rig to converge (on `master`, also 15 s after the last `MacSync: remote MAC` line). Read every row of S and its ASIC_DB entry.
  4. `master`: marker, l2 deletes `MAC_R2`.
- **Expected:**
  - `FdbSync: mac_sync_mode is now fpm`. fdbsyncd clears its own list of remote MACs and leaves the rows to fpmsyncd ([fdbsync.cpp L164-L200](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fdbsyncd/fdbsync.cpp#L164-L200)).
  - Each row of S and its ASIC_DB entry is there after step 3.
  - `master`: for each key of S, either `MacSync: remote MAC <key> unchanged` (fpmsyncd found the row of fdbsyncd with the same fields) or `MacSync: added remote MAC <key> ...`. No `withdrew` line. After step 4: `MacSync: removed remote MAC Vlan2100:02:4c:45:a2:00:01`, and the row goes.
  - `202611`: `MacSync: added remote MAC <key> ...` for each key ([macsync.cpp at 202611 L474-L499](https://github.com/sonic-net/sonic-swss/blob/77f2a9c663ed60c3da00e71e604d0d211f56263d/fpmsyncd/macsync.cpp#L474-L499)).
  - The case does not require each row to stay at every poll, as TC-5.2 does. When the bgp container stops, bgpd stops before zebra. If bgpd has not told zebra that it does graceful restart, zebra then removes the remote EVPN MACs from the kernel ([zebra_vxlan.c L6574-L6616](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_vxlan.c#L6574-L6616)), and fdbsyncd, still in kernel mode, deletes the rows until fpmsyncd writes them again. In fpm mode (TC-5.2), fpmsyncd stops first, so these deletes reach no one. Whether this short gap is acceptable is Q7.

### 7. swss warm restart

Module 2, class B. Each case uses the rig's `swss_warm_restart(duthost, marker)` ([vxlan_swss_warm_restart_helpers.py L127-L207](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/vxlan_swss_warm_restart_helpers.py#L127-L207)). It enables the warm restart of swss, writes the marker to syslog itself (`logger -t vxlan_evpn_l2`), freezes orchagent, restarts swss, waits for `WARM_RESTART_TABLE|orchagent` and `WARM_RESTART_TABLE|fdbsyncd` `reconciled`, and disables the warm restart again. When the warm restart fails, it restarts swss cold. The log checks read syslog after that marker. The case checks the returned dict: `orch_reconciled` and `fdbsyncd_reconciled` are true, `cold` is false, and `error` is empty. The class also saves and restores `WARM_RESTART_ENABLE_TABLE|swss` (Safety rule 8).

#### TC-7.1 fpm mode keeps the remote rows

**Not pre-validated.** `t0` (KVM and hardware). `master`, `202611`. bgp restarts: 0 (1 for the mode).

- **Steps:**
  1. Running mode `fpm`. Apply `VXLAN_FDB_TABLE:Vlan1000:02:fe:00:00:00:06` (`remote_vtep` `192.0.2.1`, `type` `dynamic`, `vni` `11000`) with `swssconfig`. Read the fpmsyncd PID.
  2. `swss_warm_restart()`.
- **Expected:**
  - The returned dict is as in the group header.
  - fdbsyncd, after the marker: `FdbSync: mac_sync_mode is now fpm` (the constructor reads the mode before it creates the warm restart helper, [fdbsync.cpp L126-L129](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fdbsyncd/fdbsync.cpp#L126-L129)), `FdbSync: mac_sync_mode 'fpm' held until warm-restart reconciliation completes` (the first read of STATE_DB `FDB_SYNC` during the warm start), `FDB Replay Complete`, `VXLAN FDB VNI Reconcillation Complete` ([fdbsyncd.cpp L124-L164](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fdbsyncd/fdbsyncd.cpp#L124-L164)).
  - No `VXLAN_FDB_TABLE STALE/DELETE` line. The row of `02:fe:00:00:00:06` is there after the reconcile (fdbsyncd does not register the table in fpm mode, [fdbsync.cpp L132-L142](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fdbsyncd/fdbsync.cpp#L132-L142)).
  - The fpmsyncd PID is the same.
  - Teardown deletes the row.

#### TC-7.2 kernel mode reconciles the remote rows

**Not pre-validated.** `t0` (KVM and hardware). `master`, `202611`. bgp restarts: 0 (1 for the mode).

- **Steps:**
  1. Running mode `kernel`. Apply the row of `02:fe:00:00:00:06`.
  2. `swss_warm_restart()`.
- **Expected:**
  - The returned dict is as in the group header.
  - fdbsyncd: no `FdbSync: mac_sync_mode is now` line, `FdbSync: mac_sync_mode 'kernel' held until warm-restart reconciliation completes`.
  - `VXLAN_FDB_TABLE STALE/DELETE, key: Vlan1000:02:fe:00:00:00:06` (NOTICE, [warmRestartAssist.cpp L311-L366](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/warmrestart/warmRestartAssist.cpp#L311-L366)), and the row is gone. No kernel entry refreshed it.

### 8. EVPN multihoming over FPM

Module 4, on `dualtor-aa` hardware (Cisco-8000), with the setup of [sonic-mgmt#29641](https://github.com/sonic-net/sonic-mgmt/pull/29641) and the roles in [Testbed](#testbed). `master`, `202611`: both images have the give-back code of `dplane_fpm_sonic` ([`master` L1285-L1330](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L1285-L1330), [L1385-L1423](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L1385-L1423); [`202611` L1285-L1330](https://github.com/sonic-net/sonic-buildimage/blob/c0c54000eaa22a34fec9947ccd0539fce03592e2/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L1285-L1330), [L1385-L1423](https://github.com/sonic-net/sonic-buildimage/blob/c0c54000eaa22a34fec9947ccd0539fce03592e2/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L1385-L1423)). The module uses the [sonic-mgmt#29067](https://github.com/sonic-net/sonic-mgmt/pull/29067) fixtures `evpn_mh_duts`, `evpn_mh_ptf_ports` and `evpn_mh_mac_sync_mode`, and skips unless `--evpn-mh-mac-over-fpm` is given (`evpn_mh_mac_over_fpm`, [conftest.py L91-L94](https://github.com/sonic-net/sonic-mgmt/blob/a4a2fb65c8090507a6f00db95e6779fd59be998b/tests/evpn_mh/conftest.py#L91-L94), [L248-L259](https://github.com/sonic-net/sonic-mgmt/blob/a4a2fb65c8090507a6f00db95e6779fd59be998b/tests/evpn_mh/conftest.py#L248-L259)), so the mode is `fpm` on both ToRs (Safety rule 10). Safety rule 4 applies on both ToRs. bgp restarts: 0 in each case.

Each case has its own MAC M (see [Setup](#setup-configuration)). The PTF sends 3 frames with source M in VLAN 10, as H1's frames, on the PTF port of pair 0 (`h1_leg0`), of pair 27 (`h1_leg1`), or both ([topology.py L26-L32](https://github.com/sonic-net/sonic-mgmt/blob/a4a2fb65c8090507a6f00db95e6779fd59be998b/tests/evpn_mh/topology.py#L26-L32)), and sends them again before each check so that the ASIC keeps M. "zebra" below is `vtysh -c "show evpn mac vni 5010 mac <M> json"` on the ToR named. A field that is "absent" is not printed.

#### TC-8.1 A MAC that only the ES peer has

**Not pre-validated.** `dualtor-aa` (hardware). `master`, `202611`. HLD S1 L476-L477.

- **Steps:**
  1. Marker on both ToRs. M = `02:fe:00:00:01:01`. The PTF sends the frames on pair 0 only.
  2. Wait up to 30 s until zebra on PE2 has M.
- **Expected:**
  - PE1: STATE_DB `FDB_TABLE|Vlan10:<M>` with `port` `PortChannel105`. fpmsyncd: `MacSync: sent local MAC add Vlan10:<M> port PortChannel105 ifindex <n>`. zebra: `type` `local`, `intf` `PortChannel105`, `esi` present, `localInactive` absent.
  - PE2: zebra `type` `local`, `intf` `PortChannel105`, `esi` present, `peerActive` `true`, `localInactive` `true`: zebra has M from PE1's Type-2 route for the ES and holds it local-inactive on its own port of the ES ([zebra_evpn_mac.c L1700-L1715](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_evpn_mac.c#L1700-L1715), [L319-L334](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_evpn_mac.c#L319-L334), [L625-L638](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_evpn_mac.c#L625-L638), [L676-L691](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_evpn_mac.c#L676-L691)).
  - PE2: no APPL_DB row `VXLAN_FDB_TABLE:Vlan10:<M>`, and no `MacSync: added remote MAC Vlan10:<M>` line: `dplane_fpm_sonic` sends remote MACs only ([L3950-L3957](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L3950-L3957)). The case makes no claim on the ASIC_DB of PE2.

#### TC-8.2 Give-back while the ES peer keeps the MAC

**Not pre-validated.** `dualtor-aa` (hardware). `master`, `202611`. HLD S1 L489-L490 (R4).

- **Steps:**
  1. M = `02:fe:00:00:01:02`. The PTF sends the frames on pair 27, then on pair 0, so that each ASIC learns M before a route for it comes. Wait up to 30 s until zebra on each ToR shows `peerActive` `true` and `localInactive` absent; the case fails here if not.
  2. On PE2: `vtysh -c "configure" -c "router bgp <asn>" -c "address-family l2vpn evpn" -c "no advertise-all-vni"`. Wait until `show evpn vni 5010 json` is `{}`.
  3. Marker on PE2. The same command with `advertise-all-vni`. The PTF then sends the frames on pair 0 only, so that no new frame reaches PE2 during the check.
  4. Poll zebra on PE2 every 2 s for up to 60 s.
- **Expected:**
  - Within 60 s, zebra on PE2: `type` `local`, `intf` `PortChannel105`, `peerActive` `true`, `localInactive` absent. STATE_DB of PE2 still has `FDB_TABLE|Vlan10:<M>`, and fpmsyncd on PE2 logs no `MacSync: sent local MAC add Vlan10:<M>` after the marker: fpmsyncd did not report M again.
  - zebra gets M back from `dplane_fpm_sonic` in either order of events. If PE1's Type-2 route comes first, zebra makes M local-inactive and writes its kernel entry, and `fpm_hw_mac_recheck` gives M back ([L1285-L1330](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L1285-L1330)). If zebra's reread of the L2VNI comes first, `fpm_hw_macs_give_back` gives it ([L1385-L1423](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L1385-L1423)). The INFO line `fpm_hw_macs_give_back: gave zebra <n> MAC(s) the hardware has` is logged on the second path only, so the case does not require it; the per-MAC line is debug only.
  - Without the give-back, `localInactive` stays `true` while the ASIC has M, so this check fails.
  - PE1: zebra still has M `type` `local` with `localInactive` absent, as in step 1.
  - Teardown puts `advertise-all-vni` back on PE2 if a step failed, and waits until `show evpn vni 5010 json` is not `{}` (Safety rule 10).

#### TC-8.3 A BGP withdraw while the MAC is still local

**Not pre-validated.** `dualtor-aa` (hardware). `master`, `202611`. HLD S1 L487-L488.

- **Steps:**
  1. M = `02:fe:00:00:01:03`. The PTF sends the frames on pair 27, then on pair 0, so that each ASIC learns M before a route for it comes. Wait up to 30 s until zebra on each ToR shows `peerActive` `true` and `localInactive` absent; the case fails here if not.
  2. Marker on PE2. On PE1: `no advertise-all-vni`, as in TC-8.2. PE1 withdraws its Type-2 routes, its ES routes included.
  3. Poll zebra on PE2 every 2 s for up to 60 s; the PTF keeps sending on pair 27.
  4. Teardown: `advertise-all-vni` on PE1, then wait until `show evpn vni 5010 json` on PE1 is not `{}`.
- **Expected:**
  - Within 60 s, zebra on PE2: `type` `local`, `intf` `PortChannel105`, `localInactive` absent, `peerActive` `true`, and `peerActiveHold` present. On the withdraw zebra keeps M local and starts the hold timer, and only the timer's expiry clears `peerActive` ([zebra_evpn.c L1631-L1633](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_evpn.c#L1631-L1633), [zebra_evpn_mac.c L1592-L1612](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_evpn_mac.c#L1592-L1612), [L1519-L1558](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_evpn_mac.c#L1519-L1558)). In fpm mode zebra flushes the MAC at the withdraw only when it is local-inactive ([patch 0034 L110-L130](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/patch/0034-zebra-mac-sync-update-del-expiry-in-extern_learn-mod.patch#L110-L130)); M is active on PE2. At the expiry it keeps an active MAC and clears only `peerActive` ([patch 0127 L168-L182](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/patch/0127-zebra-let-a-dataplane-module-learn-local-MACs.patch#L168-L182)). The hold time is `macHoldtime`, 1080 s by default ([zebra_evpn_mh.c L3591](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_evpn_mh.c#L3591-L3591), [zebra_evpn_mh.h L276](https://github.com/FRRouting/frr/blob/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1/zebra/zebra_evpn_mh.h#L276-L276)), longer than the case.
  - PE2: `FDB_TABLE|Vlan10:<M>` in STATE_DB and the ASIC_DB entry of M are there at every poll (S1 L487-L488). No APPL_DB row `VXLAN_FDB_TABLE:Vlan10:<M>`, and no `MacSync: sent local MAC del Vlan10:<M>` line after the marker.
  - `dplane_fpm_sonic` keeps a MAC that the hardware has as hardware-owned; only when the hardware loses a MAC that BGP still owns does zebra keep it local-inactive ([L1044-L1049](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L1044-L1049), [L1093-L1125](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-frr/dplane_fpm_sonic/dplane_fpm_sonic.c#L1093-L1125)).
  - The trigger is BGP-level because PE1 has M local too: a withdraw of M alone from PE1 needs PE1 to lose M, and PE1 then sends a proxy route rather than a withdraw while PE2 advertises it.

## Requirements Traceability

R1 to R11 are the requirements of the HLD (S1 L110-L138). R12 to R15 come from its configuration and warm restart sections (S1 L355-L429). R16 is this plan's rule for a shared DUT.

| ID | Requirement | Test cases |
| -- | ----------- | ---------- |
| R1 | Local MAC add, move and age go from SONiC to zebra without the kernel FDB (S1 L114-L115) | TC-3.1, TC-3.3, TC-3.4, TC-3.7 (move), TC-3.8. Aging is not tested (N4) |
| R2 | Remote MAC add and withdraw go from zebra to SONiC without the kernel FDB (S1 L116-L117) | TC-4.1 to TC-4.3, TC-4.5 |
| R3 | zebra arbitrates between the local and the remote source (S1 L118-L119) | TC-4.4 (single-homed), TC-8.1 (a MAC that only the ES peer has), TC-8.3 (an ES peer's withdraw while the MAC is local). The other multihoming cases are out of scope (see [Scope](#scope)) |
| R4 | A MAC that zebra flushed, or keeps only because an ES peer advertises it, while the ASIC has it is given back to zebra (S1 L120-L122) | TC-3.6 (flush and reread on a single-homed port), TC-8.2 (the ES peer keeps the MAC, S1 L489-L490). TC-3.5 covers a static MAC that `dplane_fpm_sonic` holds while its port is down |
| R5 | A static MAC is advertised sticky, a learned MAC stays mobile (S1 L123-L124) | TC-3.1, TC-3.3, TC-4.2 |
| R6 | On `L3EvpnMH`, the static MAC that zebra pins for a synced neighbour goes to SONiC (S1 L125-L126) | None here. [sonic-mgmt#30185](https://github.com/sonic-net/sonic-mgmt/pull/30185) owns it: its rev 0.3 N5 makes the check of the pinned MAC pass/fail in fpm mode ([L252](https://github.com/sonic-net/sonic-mgmt/blob/25ab3c6d258c956950af4df0569059c9f0c8d323/docs/testplan/evpn/EVPN-L3MH-Neighbor-Sync-test-plan.md#L252-L252)) |
| R7 | The kernel FDB stays correct for local forwarding and ARP/ND (S1 L127) | TC-3.2 (kernel mode). In fpm mode the plan does not read the kernel FDB (N11) |
| R8 | Neither mode needs the `proto hw` kernel and iproute2 patches (S1 L128) | TC-3.2: the `bridge fdb replace` line has no `proto`. Both pinned images have [sonic-linux-kernel#619](https://github.com/sonic-net/sonic-linux-kernel/pull/619) (see [References](#references)) |
| R9 | MACs use the existing FPM channel (S1 L132-L133) | TC-3.1, TC-4.1 |
| R10 | `kernel` is the default and keeps the kernel path (S1 L134-L135, L364, L393) | TC-1.1, TC-2.2, TC-3.2, TC-4.1 (kernel), TC-7.2 |
| R11 | A bgp restart resynchronizes MACs in both directions (S1 L136-L137, L328-L331) | TC-3.8, TC-5.2 |
| R12 | One knob drives SONiC and zebra; CLI, YANG and a bgp restart apply it (S1 L357-L396, L403-L410) | TC-1.1 to TC-1.3, TC-1.5 to TC-1.7, TC-2.1, TC-2.2 |
| R13 | An `L3EvpnMH` device always runs fpm, and the CLI refuses `kernel` (S1 L398-L401) | TC-1.4, TC-2.4 |
| R14 | A swss warm restart keeps the MACs (S1 L427-L429) | TC-7.1, TC-7.2 |
| R15 | No state is carried across a mode change (S1 L412-L413) | TC-6.1, TC-6.2 (N10) |
| R16 | The DUT is left as it was found | Every case, Safety rules 3 to 8 and 10 |

Scale (S1 L138) is out of scope (see [Scope](#scope)).

## Topology Applicability Matrix

Y: runs. -: not run. "rig": needs the EVPN L2 rig (see [Testbed](#testbed)). TC-8.1 to TC-8.3 run only on `dualtor-aa` hardware (Cisco-8000), which has no column, on `master` and `202611`.

| Test cases | `t0` KVM | `t0` hardware | `t1-lag` | `t0-vpp`, `t1-lag-vpp` | `multi-asic-t1-lag` | `t2`, `lt2` | Branches |
| ---------- | -------- | ------------- | -------- | ---------------------- | ------------------- | ----------- | -------- |
| TC-1.1 to TC-1.6 | Y | Y | Y | Y | - | - | `master`, `202611` |
| TC-1.7 | - | - | - | - | Y | - | `master`, `202611` |
| TC-2.1, TC-2.2, TC-2.4 | Y | Y | Y | Y | - | - | `master`, `202611` |
| TC-3.1 to TC-3.6, TC-3.8 | Y | Y | - | - | - | - | `master`, `202611` |
| TC-3.7 | - | Y | - | - | - | - | `master`, `202611` |
| TC-4.1 to TC-4.3, TC-6.1, TC-6.2 | Y (rig) | Y (rig) | - | - | - | Y (rig) | `master`, `202611` |
| TC-4.4 | - | Y (rig) | - | - | - | Y (rig, hardware) | `master` |
| TC-4.5, TC-5.2 | Y (rig) | Y (rig) | - | - | - | Y (rig) | `master` |
| TC-7.1, TC-7.2 | Y | Y | - | - | - | - | `master`, `202611` |

## Automation Notes

- **Modules:**
  - Module 1, `tests/fdb/test_fdb_mac_sync_mode.py`, `pytest.mark.topology("t0", "t1")`: groups 1 and 2. TC-1.1 to TC-1.6 and group 2 skip in code on a multi-ASIC DUT (`duthost.is_multi_asic`, [sonic.py L129](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/common/devices/sonic.py#L129-L129)), and TC-1.7 skips on a single-ASIC DUT.
  - Module 2, `tests/fdb/test_fdb_mac_sync_fpm.py`, `pytest.mark.topology("t0")`: class `TestLocalMacsFpm` (class A, group 3) and class `TestRestartWithoutVxlan` (class B, group 7).
  - Module 3, `tests/vxlan/test_vxlan_evpn_mac_sync_fpm.py`, `pytest.mark.topology("t0", "t2", "lt2")` as the rig module ([L210-L212](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L210-L212)). The cases run in this order: TC-4.1 (kernel), TC-6.2, TC-4.1 (fpm), TC-4.2, TC-4.3, TC-4.5, TC-5.2, TC-6.1.
  - Module 4, `tests/evpn_mh/test_evpn_mh_mac_sync_fpm.py`, with the marks of the [sonic-mgmt#29067](https://github.com/sonic-net/sonic-mgmt/pull/29067) tests: `pytest.mark.topology("dualtor")`, `pytest.mark.asic("cisco-8000")` and `pytest.mark.dualtor_skip_setup_mux_ports` ([test_traffic.py L20-L24](https://github.com/sonic-net/sonic-mgmt/blob/a4a2fb65c8090507a6f00db95e6779fd59be998b/tests/evpn_mh/test_traffic.py#L20-L24)). It skips unless `evpn_mh_mac_over_fpm` is true, takes the mode from `evpn_mh_mac_sync_mode`, and adds no mode helper of its own. It merges after [sonic-mgmt#29067](https://github.com/sonic-net/sonic-mgmt/pull/29067). The cases run in this order: TC-8.1, TC-8.2, TC-8.3.
- **The rig:** `evpn_rig` is a fixture of the rig's test module ([L263-L333](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L263-L333)), and each module builds its own rig ([vxlan_evpn_l2_helpers.py L379-L381](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/vxlan_evpn_l2_helpers.py#L379-L381)). Module 3 builds it in the same way, from `rig_preflight()`, `resolve_leaf_image()`, `pick_rig_ports()`, `check_leaf_vteps_unrouted()`, `assert_clean_start()` and `check_ingress_once()` ([L385-L478](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/vxlan_evpn_l2_helpers.py#L385-L478)) and `RigBuild` ([L483](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/vxlan_evpn_l2_helpers.py#L483-L483)). It also reuses `access`, `arp_refresh_held`, `ignore_known_harmless`, `add_remote_macs()` and `leaf_mac()` of the rig module ([L257-L260](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L257-L260), [L336-L354](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L336-L354), [L408-L417](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L408-L417), [L721-L734](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L721-L734)), and `restart_bgp()`, `published_mac_sync_mode()`, `MAC_SYNC_KEY` and `ZEBRA_FPM_MAC_OPTION` of the helpers ([L334-L376](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/vxlan_evpn_l2_helpers.py#L334-L376)).
- **New helper** `tests/common/helpers/mac_sync_utils.py`: `ensure_running_mode()` (Safety rule 2), the syslog marker and the reader of the lines after it, the reader of `show evpn mac vni <vni> mac <mac> json`, and the module fixture that saves and restores the mode and the log levels (Safety rules 3 and 4).
- **Reused from sonic-mgmt:** `restart_service_with_startlimit_guard()` ([dut_utils.py L170-L215](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/common/helpers/dut_utils.py#L170-L215)), `backup_and_restore_config_db_module` ([duthost_utils.py L76-L82](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/common/fixtures/duthost_utils.py#L76-L82)), `wait_critical_processes()` ([processes_utils.py L110-L125](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/common/platform/processes_utils.py#L110-L125)).
- **Group 7 helper:** group 7 calls `swss_warm_restart()`, `has_gearbox()`, `SWSS_WARM_RESTART_LOG` and `GEARBOX_WARM_RESTART_LOG` of `tests/vxlan/vxlan_swss_warm_restart_helpers.py` ([L22-L55](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/vxlan_swss_warm_restart_helpers.py#L22-L55), [L127-L224](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/vxlan_swss_warm_restart_helpers.py#L127-L224)). That file imports `tests/vxlan/vxlan_l2_helpers.py`. No test module at the pinned sonic-mgmt master imports another feature folder (only `tests/common` and `tests/common2`), so module 2 would be the first to import `tests.vxlan`. The other choice is to move the two helper files to `tests/common/helpers/` after [sonic-mgmt#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) merges (Q5).
- **TC-4.4:** the checks go into the rig's `test_remote_mac_replaced_by_local` ([L869](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L869-L869)). Its `fpm_mac_sync` fixture yields without a change on a virtual switch, and on hardware runs the case in fpm mode and restores the mode afterwards ([L815-L866](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/test_vxlan_evpn_l2.py#L815-L866)). The added checks run only when `not r.vs` and `duthost.sonic_release` ([sonic.py L187-L196](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/common/devices/sonic.py#L187-L196)) is not `202611`. A conditional mark is not used, because it would also skip the rig's own checks of the test.
- **Loganalyzer:** no module disables it.
  - TC-1.6 ignores `.*ERR sonic_yang: Data Loading Failed.*`, `.*ERR sonic_yang: All Keys are not parsed in FDB_SYNC.*` and `.*ERR sonic_yang: exceptionList.*`. `config reload` loads the file with `quiet=False` ([config/main.py L1924-L1955](https://github.com/sonic-net/sonic-utilities/blob/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8/config/main.py#L1924-L1955)), so `sonic_yang` logs them at `ERR` ([sonic_yang.py L27](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-yang-mgmt/sonic_yang.py#L27-L27), [L202-L212](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-yang-mgmt/sonic_yang.py#L202-L212), [sonic_yang_ext.py L571-L578](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-yang-mgmt/sonic_yang_ext.py#L571-L578), [L997-L1002](https://github.com/sonic-net/sonic-buildimage/blob/07b0b1a0c25ee58a97959932c46ac11afcce4982/src/sonic-yang-mgmt/sonic_yang_ext.py#L997-L1002)). `test_add_rack.py` extends `ignore_regex` in the same way ([L38-L44](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/configlet/test_add_rack.py#L38-L44)).
  - Group 7 adds `SWSS_WARM_RESTART_LOG`, and `GEARBOX_WARM_RESTART_LOG` when `has_gearbox()` is true.
  - Module 3 uses `ignore_known_harmless`.
- **`pr_test_scripts.yaml`:** each list is sorted, so module 2 goes before module 1.
  - Module 1: `t0` and `t0-vpp` after `fdb/test_fdb_mac_move.py` ([L93](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/.azure-pipelines/pr_test_scripts.yaml#L93-L93), [L853](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/.azure-pipelines/pr_test_scripts.yaml#L853-L853)), `t1-lag` and `t1-lag-vpp` before `fib/test_fib.py` ([L440](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/.azure-pipelines/pr_test_scripts.yaml#L440-L440), [L715](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/.azure-pipelines/pr_test_scripts.yaml#L715-L715)), `multi-asic-t1-lag` before `gnmi/test_gnmi_cert_rotation.py` ([L949](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/.azure-pipelines/pr_test_scripts.yaml#L949-L949)).
  - Module 2: `t0` after `fdb/test_fdb_mac_move.py`.
  - Module 4 is not added. It needs `dualtor-aa` Cisco-8000 hardware and `--evpn-mh-mac-over-fpm`, and the [sonic-mgmt#29067](https://github.com/sonic-net/sonic-mgmt/pull/29067) fixtures skip on any other testbed.
  - Module 3 is not added. It needs the FRR leaf image on the test server, and the rig PR does not add its own module either. Impacted-area testing collects every `test_*.py` of a changed folder by its `topology` mark ([get_test_scripts.py L119-L179](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/.azure-pipelines/impacted_area_testing/get_test_scripts.py#L119-L179)), so module 3 can still run in a KVM `t0` job. There it skips when the test server has no leaf image ([L397-L403](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/vxlan_evpn_l2_helpers.py#L397-L403)).
- **`tests_mark_conditions.yaml`** (format: [README L40-L45](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/common/plugins/conditional_mark/README.md#L40-L45); the `fdb` entries: [L2446-L2477](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/common/plugins/conditional_mark/tests_mark_conditions.yaml#L2446-L2477)):
  - `fdb/test_fdb_mac_sync_fpm.py` and `vxlan/test_vxlan_evpn_mac_sync_fpm.py`: skip when `'dualtor' in topo_name`, as for the rig module. The skip is for these single-homed modules only. Module 4 must not get it, nor any entry that matches `evpn_mh/`: EVPN multihoming runs on `dualtor-aa` ([sonic-mgmt#29641](https://github.com/sonic-net/sonic-mgmt/pull/29641)), and the virtual dual-ToR of [sonic-mgmt#28213](https://github.com/sonic-net/sonic-mgmt/pull/28213) has a `dualtor` name too.
  - The TC-3.7 test of module 2: skip when `asic_type in ['vs']`, as at [L2467-L2471](https://github.com/sonic-net/sonic-mgmt/blob/10040841ff5f9580a1b11b919a347db09ec69c37/tests/common/plugins/conditional_mark/tests_mark_conditions.yaml#L2467-L2471).
  - The TC-4.5 and TC-5.2 tests of module 3: skip when `release in ['202611']`.
  - The conditions name no issue: the skips are a platform limit and a feature that `202611` does not have, not bugs. `.hooks/pre_commit_hooks/check_conditional_mark_sort.py` checks the order of the entries.
- **Run time** (this plan's estimate, mostly bgp restarts and their waits):

| Part | Estimate |
| ---- | -------- |
| Group 1 | About 8 minutes. TC-1.7 about 6 minutes on its own topology |
| Group 2 | About 12 minutes |
| Group 3 | About 12 minutes |
| Group 7 | About 15 minutes |
| Module 3 | About 10 minutes to build the rig, and about 35 minutes for the cases |
| Group 8 | About 8 minutes, after the [sonic-mgmt#29067](https://github.com/sonic-net/sonic-mgmt/pull/29067) setup |

## Pre-validation Summary

No step of this plan was run on a device. Each expected result comes from the code at the pinned SHAs (see [References](#references)).

| Test cases | Status | What was read |
| ---------- | ------ | ------------- |
| TC-1.1 to TC-1.7 | Not pre-validated | sonic-utilities `config/main.py`, `show/main.py`, `utilities_common/multi_asic.py`; `sonic-fdb-sync.yang`, `sonic_yang_ext.py` |
| TC-2.1, TC-2.2, TC-2.4 | Not pre-validated | The supervisord template and `docker_init.sh`; the mode code of fpmsyncd and fdbsyncd |
| TC-3.1 to TC-3.8 | Not pre-validated | fpmsyncd local MAC code, fdbsyncd, `dplane_fpm_sonic.c`, FRR patch 0127, zebra, the vs SAI FDB code |
| TC-4.1 to TC-4.5 | Not pre-validated | fpmsyncd remote MAC code, fdbsyncd, fdborch, the rig of [sonic-mgmt#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) |
| TC-5.2 | Not pre-validated | The stale sweep of fpmsyncd (`master`) and its unit tests, fdborch's saved entries, the supervisord priorities |
| TC-6.1, TC-6.2 | Not pre-validated | The mode switch and take-over of fdbsyncd, zebra's MAC removal when bgpd stops |
| TC-7.1, TC-7.2 | Not pre-validated | The warm start of fdbsyncd, `warmRestartAssist.cpp`, the rig's `swss_warm_restart()` |
| TC-8.1 to TC-8.3 | Not pre-validated | zebra's EVPN multihoming MAC code and FRR patches 0034 and 0127, the give-back of `dplane_fpm_sonic.c` on both branches, the fixtures of [sonic-mgmt#29067](https://github.com/sonic-net/sonic-mgmt/pull/29067) |

## Open Questions for Reviewers

1. **Q1 CLI name and output (N1, N2):** the HLD shows `show fdb mac-sync-mode` with a one-word output (S1 L377, L384-L391). The image has only `show mac sync-mode`, which prints `Configured` and `Running`. TC-1.1 and TC-1.2 expect the image's output. Should the HLD change, or should the image add `show fdb mac-sync-mode`?
2. **Q2 Neighbor resolve at age-out (N4):** in fpm mode fdborch still asks for a neighbor resolve when a MAC ages out. The HLD says that it does not (S1 L268-L269, L469-L470). Which is intended? The plan has no aging case until this is answered.
3. **Q3 Stale sweep (N6):** the HLD calls reconciliation after a restart future scope (S1 L333-L334), but master withdraws the remote rows that zebra does not send again ([sonic-swss#5112](https://github.com/sonic-net/sonic-swss/pull/5112)). Should the HLD describe it, and will it be backported to `202611`? TC-4.5 and TC-5.2 skip on `202611` until it is.
4. **Q4 A value other than `kernel` and `fpm` (N3):** fpmsyncd then runs kernel mode and logs only the NOTICE `MacSync: mac_sync_mode is kernel` ([macsync.cpp L279-L289](https://github.com/sonic-net/sonic-swss/blob/7bccf36f21bad27895f52c6872675f07a3640fb5/fpmsyncd/macsync.cpp#L279-L289)), and `show mac sync-mode` prints no note. Should fpmsyncd log a warning, or `show` flag the value? No case pins this behavior until this is answered.
5. **Q5 Dependency on [sonic-mgmt#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581) (open):** module 3, TC-4.4 and group 7 use its rig and helpers, so they merge after it. Should group 7 import `tests.vxlan`, or should the helpers move to `tests/common/helpers/`? Its `swss_warm_restart()` turns the swss warm restart off when it ends, whatever it was before ([L182](https://github.com/sonic-net/sonic-mgmt/blob/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e/tests/vxlan/vxlan_swss_warm_restart_helpers.py#L182-L182)), so Safety rule 8 writes the saved value back. Module 4 uses the fixtures of [sonic-mgmt#29067](https://github.com/sonic-net/sonic-mgmt/pull/29067) (open), so it merges after it.
6. **Q6 Platforms and jobs:** TC-3.7 and TC-4.4 can run on KVM once the image has [sonic-sairedis#2114](https://github.com/sonic-net/sonic-sairedis/pull/2114). Should module 2 and module 3 also run on VPP? Module 2 adds about 27 minutes to the `t0` job. Is that acceptable there?
7. **Q7 Short gap at a kernel to fpm switch (TC-6.2):** fdbsyncd can delete a remote row and fpmsyncd write it again during the bgp restart. Is that gap acceptable, or should the switch keep each row?
8. **Q8 Remote neighbors on `202611`:** [sonic-buildimage#30398](https://github.com/sonic-net/sonic-buildimage/pull/30398) is on master only. Without it, patch 0032 keeps zebra from installing remote EVPN neighbors in fpm mode on `202611`. Will it be backported? This plan does not test remote neighbors (see [Scope](#scope)).

## References

- [MAC Learning Synchronization over the FPM Channel HLD](https://github.com/sonic-net/SONiC/blob/692b056b438c6a474e25fa32a5eff260ea7b7a85/doc/mac/mac-over-fpm.md), from [SONiC#2533](https://github.com/sonic-net/SONiC/pull/2533)
- Pinned code (the links of this plan use these SHAs):

| Branch | sonic-buildimage | Submodules | Feature |
| ------ | ---------------- | ---------- | ------- |
| `master` | [07b0b1a0](https://github.com/sonic-net/sonic-buildimage/commit/07b0b1a0c25ee58a97959932c46ac11afcce4982) | sonic-swss [7bccf36f](https://github.com/sonic-net/sonic-swss/commit/7bccf36f21bad27895f52c6872675f07a3640fb5), sonic-utilities [52f86e86](https://github.com/sonic-net/sonic-utilities/commit/52f86e86565af4b5a2ad8a21f1b2a5a7d51bedd8), sonic-sairedis [72a1b69d](https://github.com/sonic-net/sonic-sairedis/commit/72a1b69deb871b7cedbd4c450cf5a7c457787904), sonic-swss-common [83af2430](https://github.com/sonic-net/sonic-swss-common/commit/83af2430bab45108cf60c29165bacb2d580bccbc), FRR 10.7.1 [f8c0b08d](https://github.com/FRRouting/frr/commit/f8c0b08dcb0c78f9e42b9b86ae70b049e4e617c1), sonic-linux-kernel [2d2023d6](https://github.com/sonic-net/sonic-linux-kernel/commit/2d2023d61328643314b6cfcc8ef34a0035ae1abb) | Yes. Has [sonic-swss#5112](https://github.com/sonic-net/sonic-swss/pull/5112), [sonic-swss#5129](https://github.com/sonic-net/sonic-swss/pull/5129), [sonic-swss#4967](https://github.com/sonic-net/sonic-swss/pull/4967) and [sonic-buildimage#30398](https://github.com/sonic-net/sonic-buildimage/pull/30398). The FRR patch series has 0127 and no 0032 |
| `202611` | [c0c54000](https://github.com/sonic-net/sonic-buildimage/commit/c0c54000eaa22a34fec9947ccd0539fce03592e2) | sonic-swss [77f2a9c6](https://github.com/sonic-net/sonic-swss/commit/77f2a9c663ed60c3da00e71e604d0d211f56263d), sonic-utilities [e01741e3](https://github.com/sonic-net/sonic-utilities/commit/e01741e3786770d35d4d98562f51cbf10896978c), sonic-sairedis [18d5724e](https://github.com/sonic-net/sonic-sairedis/commit/18d5724e4df8d18d38ad55f750a0e51ce08324e2), sonic-swss-common [4e6e5e1f](https://github.com/sonic-net/sonic-swss-common/commit/4e6e5e1f47314f82c5ab3fc52a19acb0a601fba2), FRR as on `master`, sonic-linux-kernel [709ef7ae](https://github.com/sonic-net/sonic-linux-kernel/commit/709ef7ae196622984cfdbe5f41ea2175f9dc27fb) | Yes. Has [sonic-swss#4857](https://github.com/sonic-net/sonic-swss/pull/4857), [sonic-swss#4951](https://github.com/sonic-net/sonic-swss/pull/4951), [sonic-swss#4985](https://github.com/sonic-net/sonic-swss/pull/4985), [sonic-swss#4992](https://github.com/sonic-net/sonic-swss/pull/4992), [sonic-buildimage#29312](https://github.com/sonic-net/sonic-buildimage/pull/29312) and [sonic-buildimage#30432](https://github.com/sonic-net/sonic-buildimage/pull/30432), but not [sonic-swss#5112](https://github.com/sonic-net/sonic-swss/pull/5112), [sonic-swss#5129](https://github.com/sonic-net/sonic-swss/pull/5129), [sonic-swss#4967](https://github.com/sonic-net/sonic-swss/pull/4967) or [sonic-buildimage#30398](https://github.com/sonic-net/sonic-buildimage/pull/30398). The FRR patch series has 0032 ([L24](https://github.com/sonic-net/sonic-buildimage/blob/c0c54000eaa22a34fec9947ccd0539fce03592e2/src/sonic-frr/patch/series#L24-L24)) and 0127 ([L50](https://github.com/sonic-net/sonic-buildimage/blob/c0c54000eaa22a34fec9947ccd0539fce03592e2/src/sonic-frr/patch/series#L50-L50)) |
| `202605` | [ba93c34e](https://github.com/sonic-net/sonic-buildimage/commit/ba93c34e15f23163390a338d0b6c088584cacc49) | sonic-swss [4adc1f71](https://github.com/sonic-net/sonic-swss/commit/4adc1f713fdcc57a9241a6786ad13c895f06f661), sonic-utilities [0767ce9c](https://github.com/sonic-net/sonic-utilities/commit/0767ce9cbdedc0369d6134dbeccb01160e519455) | No |
| `202511` | [55f3b56d](https://github.com/sonic-net/sonic-buildimage/commit/55f3b56dfbd1494d40085c954949607bdfeb2d24) | sonic-swss [177c7a00](https://github.com/sonic-net/sonic-swss/commit/177c7a009f5e91a74665c9059773a0d6eff210d0), sonic-utilities [61e324d0](https://github.com/sonic-net/sonic-utilities/commit/61e324d0fd6f8dfdfbe4729e51a5e4f5a4bf8eaa) | No |

- FRR links point at the frr submodule commit. The image applies the patch series of sonic-buildimage on top of it. Patches 0033, 0034, 0127, 0136 and 0137 change the cited files, but not the cited lines, with one exception: 0034 and 0127 change the end of `zebra_evpn_sync_mac_del()` and of `zebra_evpn_mac_hold_exp_cb()` in zebra_evpn_mac.c (after L1612 and L1546). Group 8 and the behavior table cite the patches for those.
- sonic-mgmt links point at master [10040841](https://github.com/sonic-net/sonic-mgmt/commit/10040841ff5f9580a1b11b919a347db09ec69c37), and the rig links at the head of [sonic-mgmt#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581), [ba13985d](https://github.com/sonic-net/sonic-mgmt/commit/ba13985d28ef2ec80a56b08fc0bb4faa3e2f940e).
- Feature code:
  - [sonic-swss#4857](https://github.com/sonic-net/sonic-swss/pull/4857): [fpmsyncd/fdbsyncd]: Sync EVPN MACs with FRR over the FPM channel (merged)
  - [sonic-swss#5112](https://github.com/sonic-net/sonic-swss/pull/5112): [fpmsyncd]: Withdraw stale remote MACs and write them on time in FPM MAC sync (merged)
  - [sonic-swss#5129](https://github.com/sonic-net/sonic-swss/pull/5129): [fdbsyncd]: Do not install or log an error for a learn on a port that left the VLAN (merged)
  - [sonic-swss#4967](https://github.com/sonic-net/sonic-swss/pull/4967): [fdbsyncd]: Replay the kernel's L2 next hop groups at startup (merged)
  - [sonic-swss#4985](https://github.com/sonic-net/sonic-swss/pull/4985): [fdbsyncd] Flush a port's local MACs in a VLAN it has left (merged)
  - [sonic-swss#4951](https://github.com/sonic-net/sonic-swss/pull/4951): [fdbsyncd]: Keep remote VNIs and MACs across a warm restart (merged)
  - [sonic-swss#4992](https://github.com/sonic-net/sonic-swss/pull/4992): [fdbsyncd]: Do not log an error for an FDB entry that is already gone (merged)
  - [sonic-buildimage#29312](https://github.com/sonic-net/sonic-buildimage/pull/29312): [sonic-frr]: Sync EVPN MACs between SONiC and FRR over the FPM channel (merged)
  - [sonic-buildimage#30365](https://github.com/sonic-net/sonic-buildimage/pull/30365): [sonic-yang-models]: Add the FDB_SYNC table and the L3EvpnMH device subtype (merged)
  - [sonic-buildimage#30432](https://github.com/sonic-net/sonic-buildimage/pull/30432): [dplane_fpm_sonic]: Send the bridge port messages and remote MACs again on every FPM connect (merged)
  - [sonic-buildimage#30398](https://github.com/sonic-net/sonic-buildimage/pull/30398): [sonic-frr]: Install remote EVPN neighbours with --kernel-mac-ext-learn (merged, `master` only)
  - [sonic-utilities#4833](https://github.com/sonic-net/sonic-utilities/pull/4833): [fdb]: Add CLI to select the MAC synchronization mode (merged)
  - [sonic-swss-common#1243](https://github.com/sonic-net/sonic-swss-common/pull/1243): [schema]: Add the FDB_SYNC CONFIG_DB table (closed, not merged)
  - [sonic-linux-kernel#619](https://github.com/sonic-net/sonic-linux-kernel/pull/619): [patches-sonic]: Drop the bridge FDB protocol field patch (merged, in both pinned images)
  - [sonic-sairedis#2114](https://github.com/sonic-net/sonic-sairedis/pull/2114): [vslib] Fix FDB learning, aging, MAC move, bridge port list and VXLAN tunnel oper status (merged, not in the pinned images)
- Open PRs that change the same code, and how they affect this plan:
  - [sonic-swss#5285](https://github.com/sonic-net/sonic-swss/pull/5285): [fpmsyncd] Replay local EVPN MACs after FPM reconnect (open). It changes N7, and limits the withdraw at a VXLAN netdev delete to the rows learned on that netdev. TC-3.8 and TC-4.5 expect the same lines with it.
  - [sonic-swss#5242](https://github.com/sonic-net/sonic-swss/pull/5242): [fpmsyncd]: Expire the cold start's EVPN DF keys at a fixed bound and delete their rows (open). It changes the multihoming DF keys only.
  - [sonic-swss#5128](https://github.com/sonic-net/sonic-swss/pull/5128): [fpmsyncd]: Fix accepted FPM socket leak on zebra reconnect (open). No expected result changes.
  - [sonic-swss#5070](https://github.com/sonic-net/sonic-swss/pull/5070): Add software-mode bridge-port protection orchestration (open). It changes fpmsyncd and fdbsyncd for `L3EvpnMH` bridge-port protection, which is out of scope, and has the change of [sonic-swss#5128](https://github.com/sonic-net/sonic-swss/pull/5128).
  - [sonic-buildimage#31284](https://github.com/sonic-net/sonic-buildimage/pull/31284): [sonic-frr]: Backport external MAC sync fixes (open). It changes the kernel FDB flags of zebra's entries (N11).
  - [sonic-buildimage#31201](https://github.com/sonic-net/sonic-buildimage/pull/31201): [sonic-frr] Backport FRR fixes for EVPN remote MAC delete and the AUTO MAC walk (open). It makes zebra send a remote MAC delete over FPM also when the kernel entry is already gone. With it, zebra's delete in TC-4.5 can reach fpmsyncd before the netdev delete does. TC-4.5 accepts either line for each key.
  - [sonic-buildimage#29593](https://github.com/sonic-net/sonic-buildimage/pull/29593): [sonic-frr]: Fix EVPN multihoming MACs that are never withdrawn after a host goes quiet (open), and [sonic-buildimage#30726](https://github.com/sonic-net/sonic-buildimage/pull/30726): [sonic-frr]: End a sync MAC's pin when its L2VNI is removed (open). They change how zebra and bgpd handle a multihoming MAC that goes local-inactive and its neighbours, and zebra's write for a sync MAC as its L2VNI goes away. Group 8 sends no ARP or ND for its MACs and does not age them, and TC-8.2 checks only the state after `advertise-all-vni` is set again.
- Related test plans and tests:
  - [sonic-mgmt#28581](https://github.com/sonic-net/sonic-mgmt/pull/28581): [vxlan] Add L2 VxLAN, L2 EVPN, warm reboot, churn and IRB test modules (open)
  - [sonic-mgmt#29641](https://github.com/sonic-net/sonic-mgmt/pull/29641): [docs/testplan] Add EVPN multihoming PTF test plan (open)
  - [sonic-mgmt#29067](https://github.com/sonic-net/sonic-mgmt/pull/29067): the EVPN multihoming tests and fixtures of [sonic-mgmt#29641](https://github.com/sonic-net/sonic-mgmt/pull/29641), with `--evpn-mh-mac-over-fpm` (open, head [a4a2fb65](https://github.com/sonic-net/sonic-mgmt/commit/a4a2fb65c8090507a6f00db95e6779fd59be998b))
  - [sonic-mgmt#28213](https://github.com/sonic-net/sonic-mgmt/pull/28213): a virtual EVPN multihoming dual-ToR testbed (open, head [55779078](https://github.com/sonic-net/sonic-mgmt/commit/55779078efccb43d4d74a83946dbb3e1c6c7ad5a))
  - [sonic-mgmt#30185](https://github.com/sonic-net/sonic-mgmt/pull/30185): [testplan] Add EVPN L3MH neighbor synchronization test plan (open)
