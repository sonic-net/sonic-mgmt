- [Overview](#overview)
   - [Scope](#scope)
   - [Testbed](#testbed)
   - [Setup Configuration](#setup-configuration)
      - [LogAnalyzer policy for breakout and reboot checks](#loganalyzer-policy-for-breakout-and-reboot-checks)
      - [Setup of DUT switch](#setup-of-dut-switch)
      - [Ping Validation for IPv4 and IPv6 on DUT](#ping-validation-for-ipv4-and-ipv6-on-dut)
      - [Note](#note)
      - [Polling for conditions instead of fixed sleeps](#polling-for-conditions-instead-of-fixed-sleeps)
      - [Live peer and fanout setup for breakout tests](#live-peer-and-fanout-setup-for-breakout-tests)
- [Test cases](#test-cases)
   - [Test case 1 - Verify 2x400G L3 Interfaces After Breakout (IPv4 and IPv6)](#test-case--1---verify-2x400g-l3-interfaces-after-breakout-ipv4-and-ipv6)
   - [Test case 2 - Verify 4x200G L3 Interfaces After Breakout (IPv4 and IPv6)](#test-case--2---verify-4x200g-l3-interfaces-after-breakout-ipv4-and-ipv6)
   - [Test case 3 - Verify 8x100G L3 Interfaces After Breakout (IPv4 and IPv6)](#test-case--3---verify-8x100g-l3-interfaces-after-breakout-ipv4-and-ipv6)
   - [Test case 4 - Verify 1x800G L3 Interface After Breakout (IPv4 and IPv6)](#test-case--4---verify-1x800g-l3-interface-after-breakout-ipv4-and-ipv6)
   - [Test case 5 - Breakout without `-f` is refused on a live PortChannel member (T0)](#test-case--5---breakout-without--f-is-refused-on-a-live-portchannel-member-t0)
   - [Test case 6 - Verify xcvrd health during normal interface breakout](#test-case--6---verify-xcvrd-health-during-normal-interface-breakout)
   - [Test case 7 - Traffic impact during port breakout](#test-case--7---traffic-impact-during-port-breakout)
   - [Test case 8 - Common child recreation and traffic recovery](#test-case--8---common-child-recreation-and-traffic-recovery)
   - [Test case 9 - Mixed Channelization on Single Port](#test-case--9---mixed-channelization-on-single-port)
   - [Test case 10 - Breakout interface flap with L3 configuration (2x400G) for IPv4 and IPv6](#test-case--10---breakout-interface-flap-with-l3-configuration-2x400g-for-ipv4-and-ipv6)
   - [Test case 11 - Breakout interface flap with L3 configuration (4x200G) for IPv4 and IPv6](#test-case--11---breakout-interface-flap-with-l3-configuration-4x200g-for-ipv4-and-ipv6)
   - [Test case 12 - Breakout interface flap with L3 configuration (8x100G) on Random Interface for IPv4 and IPv6](#test-case--12---breakout-interface-flap-with-l3-configuration-8x100g-on-random-interface-for-ipv4-and-ipv6)
   - [Test case 13 - Breakout Interface Flap with L3 Configuration (1x800G) on Random Interface for IPv4 and IPv6](#test-case--13---breakout-interface-flap-with-l3-configuration-1x800g-on-random-interface-for-ipv4-and-ipv6)
   - [Test case 14 - MTU change on breakout interface on Random Interface for IPv4 and IPv6](#test-case--14---mtu-change-on-breakout-interface-on-random-interface-for-ipv4-and-ipv6)
   - [Test case 15 - LLDP neighbors and restart recovery on T0 PortChannel breakout children](#test-case--15---lldp-neighbors-and-restart-recovery-on-t0-portchannel-breakout-children)
   - [Test case 16 - LLDP_ENTRY_TABLE keys and content after T1 routed breakout, flap, restart and reboot](#test-case--16---lldp_entry_table-keys-and-content-after-t1-routed-breakout-flap-restart-and-reboot)
   - [Test case 17 - SNMP interface, FDB, LLDP, queue and PFC objects after breakout (T0 PortChannel and T1 routed)](#test-case--17---snmp-interface-fdb-lldp-queue-and-pfc-objects-after-breakout-t0-portchannel-and-t1-routed)
   - [Test case 18 - gNMI telemetry for live T0 PortChannel and T1 routed breakout interfaces](#test-case--18---gnmi-telemetry-for-live-t0-portchannel-and-t1-routed-breakout-interfaces)
   - [Test case 19 - Breakout traffic forwarding after cold reboot (T0 PortChannel and T1 routed)](#test-case--19---breakout-traffic-forwarding-after-cold-reboot-t0-portchannel-and-t1-routed)
   - [Test case 20 - Breakout interface traffic forwarding after warm-reboot (IPv4 and IPv6)](#test-case--20---breakout-interface-traffic-forwarding-after-warm-reboot-ipv4-and-ipv6)
   - [Test case 21 - Breakout interface traffic forwarding after fast-reboot (IPv4 and IPv6)](#test-case--21---breakout-interface-traffic-forwarding-after-fast-reboot-ipv4-and-ipv6)
   - [Test case 22 - Breakout interface traffic forwarding after soft-reboot (IPv4 and IPv6)](#test-case--22---breakout-interface-traffic-forwarding-after-soft-reboot-ipv4-and-ipv6)
   - [Test case 23 - Interface counter validation on breakout ports](#test-case--23---interface-counter-validation-on-breakout-ports)
   - [Test case 24 - VLAN access port on individual breakout child (T0)](#test-case--24---vlan-access-port-on-individual-breakout-child-t0)
   - [Test case 25 - VLAN tagged port on individual breakout child (T0)](#test-case--25---vlan-tagged-port-on-individual-breakout-child-t0)
   - [Test case 26 - VLAN member removal before breakout T0](#test-case--26---vlan-member-removal-before-breakout-t0)
   - [Test case 27 - Ingress ACL on a PortChannel with a channelized member (T0)](#test-case--27---ingress-acl-on-a-portchannel-with-a-channelized-member-t0)
   - [Test case 28 - Ingress ACL on a channelized VLAN member (T0)](#test-case--28---ingress-acl-on-a-channelized-vlan-member-t0)
   - [Test case 29 - Ingress ACL on a channelized routed interface (T1)](#test-case--29---ingress-acl-on-a-channelized-routed-interface-t1)
   - [Test case 30 - Everflow ACL and mirror session dependency on T0 PortChannel breakout interface](#test-case--30---everflow-acl-and-mirror-session-dependency-on-t0-portchannel-breakout-interface)
   - [Test case 31 - Everflow ACL and mirror session dependency on a multi-member PortChannel (T0)](#test-case--31---everflow-acl-and-mirror-session-dependency-on-a-multi-member-portchannel-t0)
   - [Test case 32 - Everflow ACL and mirror session dependency on a T0 VLAN breakout interface](#test-case--32---everflow-acl-and-mirror-session-dependency-on-a-t0-vlan-breakout-interface)
   - [Test case 33 - Everflow ACL and mirror session dependency on a T1 routed breakout interface](#test-case--33---everflow-acl-and-mirror-session-dependency-on-a-t1-routed-breakout-interface)
   - [Test case 34 - CACL on T0 PortChannel breakout interface](#test-case--34---cacl-on-t0-portchannel-breakout-interface)
   - [Test case 35 - CACL on T0 VLAN breakout interface](#test-case--35---cacl-on-t0-vlan-breakout-interface)
   - [Test case 36 - CACL on T1 routed breakout interface](#test-case--36---cacl-on-t1-routed-breakout-interface)
   - [Test case 37 - BMP monitoring of BGP over a T0 PortChannel breakout member](#test-case--37---bmp-monitoring-of-bgp-over-a-t0-portchannel-breakout-member)
   - [Test case 38 - BMP monitoring of BGP over a T0 VLAN breakout member](#test-case--38---bmp-monitoring-of-bgp-over-a-t0-vlan-breakout-member)
   - [Test case 39 - BMP monitoring of BGP over a T1 routed breakout interface](#test-case--39---bmp-monitoring-of-bgp-over-a-t1-routed-breakout-interface)
   - [Test case 40 - BFD link recovery over a T1 routed breakout interface](#test-case--40---bfd-link-recovery-over-a-t1-routed-breakout-interface)
   - [Test case 41 - Service restart with existing L3 topology](#test-case--41---service-restart-with-existing-l3-topology)
   - [Test case 42 - Audit records for breakout configuration changes](#test-case--42---audit-records-for-breakout-configuration-changes)
   - [Test case 43 - ARP/NDP on live T0 PortChannel and T1 routed breakout interfaces](#test-case--43---arpndp-on-live-t0-portchannel-and-t1-routed-breakout-interfaces)
   - [Test case 44 - Time and event ordering during live PortChannel and routed breakout](#test-case--44---time-and-event-ordering-during-live-portchannel-and-routed-breakout)
   - [Test case 45 - GCU patch, rollback and member/IP removal on live breakout interfaces (T0 and T1)](#test-case--45---gcu-patch-rollback-and-memberip-removal-on-live-breakout-interfaces-t0-and-t1)
   - [Test case 46 - Packet and byte counters on live breakout interfaces (T0 and T1)](#test-case--46---packet-and-byte-counters-on-live-breakout-interfaces-t0-and-t1)
   - [Test case 47 - ConfigDB migration with live T0 PortChannel and T1 routed breakout (T0 and T1)](#test-case--47---configdb-migration-with-live-t0-portchannel-and-t1-routed-breakout-t0-and-t1)
   - [Test case 48 - Disk and memory health during live breakout cycles (T0 and T1)](#test-case--48---disk-and-memory-health-during-live-breakout-cycles-t0-and-t1)
   - [Test case 49 - FIPS, password hardening and container hardening with live breakout traffic (T0 and T1)](#test-case--49---fips-password-hardening-and-container-hardening-with-live-breakout-traffic-t0-and-t1)
   - [Test case 50 - SSH, SCP, HTTP and DNS with a filter ACL on a live breakout child (T0 and T1)](#test-case--50---ssh-scp-http-and-dns-with-a-filter-acl-on-a-live-breakout-child-t0-and-t1)
   - [Test case 51 - MAC learning, aging, move, flush and MAC metadata on breakout child (T0 and T1)](#test-case--51---mac-learning-aging-move-flush-and-mac-metadata-on-breakout-child-t0-and-t1)
   - [Test case 52 - Reload, reboot, upgrade, container restart and factory reset with breakout child (T0 and T1)](#test-case--52---reload-reboot-upgrade-container-restart-and-factory-reset-with-breakout-child-t0-and-t1)
   - [Test case 53 - VLAN sub-interface on breakout child, L3 forwarding and L2 isolation (T0 and T1)](#test-case--53---vlan-sub-interface-on-breakout-child-l3-forwarding-and-l2-isolation-t0-and-t1)
   - [Test case 54 - QoS/buffer on breakout child (T0 and T1)](#test-case--54---qosbuffer-on-breakout-child-t0-and-t1)
   - [Test case 55 - Service health (monit, containers, procdockerstatsd) during breakout child flap (T0 and T1)](#test-case--55---service-health-monit-containers-procdockerstatsd-during-breakout-child-flap-t0-and-t1)
   - [Test case 56 - SRv6 uN SID, static route and dataplane forwarding through a breakout child (T0 and T1)](#test-case--56---srv6-un-sid-static-route-and-dataplane-forwarding-through-a-breakout-child-t0-and-t1)
   - [Test case 57 - MPLS pop, swap and push through breakout children (T1 and T0 PortChannel)](#test-case--57---mpls-pop-swap-and-push-through-breakout-children-t1-and-t0-portchannel)
   - [Test case 58 - VRF create, bind, isolation, attributes and unbind on a breakout child T0](#test-case--58---vrf-create-bind-isolation-attributes-and-unbind-on-a-breakout-child-t0)
   - [Test case 59 - VXLAN tunnel, VLAN-VNI map and VNET decap over breakout (T0 and T1)](#test-case--59---vxlan-tunnel-vlan-vni-map-and-vnet-decap-over-breakout-t0-and-t1)
   - [Test case 60 - VXLAN overlay ECMP routes, underlay ECMP, BFD, CRM and route advertisement over breakout children (T1 and T0 PortChannel)](#test-case--60---vxlan-overlay-ecmp-routes-underlay-ecmp-bfd-crm-and-route-advertisement-over-breakout-children-t1-and-t0-portchannel)
   - [Test case 61 - T0 LAG/MCLAG hashing and failover over breakout children](#test-case--61---t0-lagmclag-hashing-and-failover-over-breakout-children)


### Note:
- 'Verify the optics support for channelization speeds (800G, 400G, 100G) and execute the breakout configuration accordingly'
- 'Breakout should be done for both Fanout and DUT'
- Interface names in this plan (for example `Ethernet0` and `PortChannel101`) are examples only. The automation selects the breakout-capable interface, its children, and the PortChannel randomly from the testbed at run time. Substitute the selected names wherever the examples appear.

## Overview
The Overview section provides a high-level understanding of what the document is about. It sets the context for breakout testing, configuration, and validation on the DUT (Device Under Test).

## Scope
The test targets a running SONiC system with basic network connectivity and supported breakout-capable interfaces.

The purpose of this test is to verify the port breakout (channelization) functionality on the SONiC device. This includes validating that high-speed physical ports can be split into multiple lower-speed logical interfaces and operate correctly under different configurations.

## Testbed
The supported base topologies for this plan are T0 and T1. Individual test cases may apply to only one topology or to a specific variant (for example, T0 PortChannel, T0 VLAN, or T1 routed); use each case's topology note to determine applicability. PTF is a traffic-generation dependency for cases that explicitly require PTF ports, not a separate base topology.

**Multi-ASIC is out of scope.** This plan runs on single-ASIC DUTs only (the test DUTs report `ASIC Count: 1`), and every command is written for the default namespace without `-n`. On a multi-ASIC DUT every `config interface` command would need `config interface -n <ns> ...` and every DB read `sudo sonic-db-cli -n <ns> ...`; these cases have not been written or verified for that, so mark the plan **NOT APPLICABLE** when `show platform summary` reports `ASIC Count` greater than `1`.

## Setup Configuration
This section defines the DUT, peer, and fanout roles used by the supported T0 and T1 test topologies. Follow the individual test case's topology note for its applicable path and any additional requirements.

#### LogAnalyzer policy for breakout and reboot checks

- For every DUT `-f` breakout command and each cold/warm/fast reboot, run LogAnalyzer from immediately before the operation through post-operation verification/recovery; an interrupted or missing capture is not a pass.
- Pass only with no new `orchagent`/`syncd`/`xcvrd` errors, crashes, or exceptions; the ignore list is empty unless exact approved exceptions are documented, and the analyzer output is recorded.

(?i)(orchagent|syncd|xcvrd).*(error|critical|fatal|exception|assert|crash|segmentation fault|core dump|abnormal exit)
(?i)(error|critical|fatal|exception|assert|crash|segmentation fault|core dump|abnormal exit).*(orchagent|syncd|xcvrd)

#### Setup of DUT switch
During testrun, Ansible will copy Breakout commands to DUT.

Breakout CLI COMMAND

`config interface breakout` accepts only a mode that is an exact key of the port's `breakout_modes` (`config/main.py:232`). The key differs per platform and per device, for example `2x400G[200G,100G,50G]` on the DUT and `2x400G[200G]` on the SONiC fanout, so never type the mode by hand. As in `tests/channelization/test_channelization_t1_t0_acl.py` (`get_breakout_info`, `_breakout_modes`, `get_common_breakout_modes`, `apply_channelization`), read the full key from `show interfaces breakout` on each device, matching only the part before `[`, and pass that key unchanged. The commands below are for a single-ASIC DUT (default namespace); multi-ASIC is out of scope (see "Testbed"):

```text
# Breakout mode key lookup. Run on the device that owns <PORT> (DUT or SONiC fanout).
# <BASE> is the part before '[': 2x400G, 4x200G, 8x100G or 1x800G.
show interfaces breakout | sed -n '/"<PORT>": {/,/^    }/p' | sed -n 's/^ *"\(<BASE>\[[^]]*\]\)": \[$/\1/p' | head -1

Example ( 800G port Ethernet0):
admin@crdc-garnet-sonic-ue:~$ show interfaces breakout | sed -n '/"Ethernet0": {/,/^    }/p' | sed -n 's/^ *"\(1x800G\[[^]]*\]\)": \[$/\1/p' | head -1
1x800G[400G]
admin@crdc-garnet-sonic-ue:~$ show interfaces breakout | sed -n '/"Ethernet0": {/,/^    }/p' | sed -n 's/^ *"\(2x400G\[[^]]*\]\)": \[$/\1/p' | head -1
2x400G[200G]
admin@crdc-garnet-sonic-ue:~$ show interfaces breakout | sed -n '/"Ethernet0": {/,/^    }/p' | sed -n 's/^ *"\(4x200G\[[^]]*\]\)": \[$/\1/p' | head -1
4x200G[100G]
admin@crdc-garnet-sonic-ue:~$ show interfaces breakout | sed -n '/"Ethernet0": {/,/^    }/p' | sed -n 's/^ *"\(8x100G\[[^]]*\]\)": \[$/\1/p' | head -1
8x100G[50G]

Source entry on the same DUT (breakout_modes keys are what the lookup returns):
show interfaces breakout | sed -n '/"Ethernet0": {/,/^    }/p'
    "Ethernet0": {
        "index": "0,0,0,0,0,0,0,0",
        "lanes": "25,26,27,28,29,30,31,32",
        "breakout_modes": {
            "1x800G[400G]": [
                "et-0/0/0"
            ],
            "2x400G[200G]": [
                "et-0/0/0:0",
                "et-0/0/0:1"
            ],
            "4x200G[100G]": [
                "et-0/0/0:0",
                "et-0/0/0:1",
                "et-0/0/0:2",
                "et-0/0/0:3"
            ],
            "8x100G[50G]": [
                "et-0/0/0:0",
                "et-0/0/0:1",
                "et-0/0/0:2",
                "et-0/0/0:3",
                "et-0/0/0:4",
                "et-0/0/0:5",
                "et-0/0/0:6",
                "et-0/0/0:7"
            ]
        }
    },
```

- Record the DUT result as `<DUT_KEY_<BASE>>` (for example `<DUT_KEY_2x400G>`) and the fanout result as `<FANOUT_KEY_<BASE>>`. Every breakout command in this plan uses these placeholders:

  ```text
  sudo config interface breakout InterfaceName "<DUT_KEY_2x400G>" -f -y          # DUT
  sudo config interface breakout <FANOUT_PORT> "<FANOUT_KEY_2x400G>" -f -y      # SONiC fanout
  ```

- If either lookup prints nothing, the mode is not advertised on that device: mark the test case **NOT APPLICABLE** and do not run the breakout command.
- Keep the double quotes; the key contains `[`, `]` and `,`.

Ping Validation for IPv4 and IPv6 on DUT.
### Ping Validation for IPv4 and IPv6 on DUT

- IPv4: `ping <IPv4-peer>`
- IPv6: `ping6 <IPv6-peer>`

### Polling for conditions instead of fixed sleeps

No assertion in this plan follows a fixed `sleep`. Each step waits on the named condition it is about to assert, with an upper bound, using this helper on the DUT shell (define it once per session):

```text
# wait_until <timeout_s> <interval_s> '<condition command>'
wait_until() {
  local timeout=$1 interval=$2; shift 2
  local deadline=$((SECONDS + timeout))
  until bash -c "$*" >/dev/null 2>&1; do
    if [ "$SECONDS" -ge "$deadline" ]; then echo "TIMEOUT after ${timeout}s: $*"; return 1; fi
    sleep "$interval"
  done
}

# rx_ok <interface>: RX_OK packet count from 'show interfaces counters', commas removed.
# Match the row by interface name rather than by line offset: after 'sonic-clear counters',
# portstat prints a 'Last cached time was ...' line before the header, so a fixed NR offset
# would return the '----' separator row and every poll would time out.
rx_ok() { show interfaces counters -i "$1" | tr -d ',' | awk -v i="$1" '$1==i {print $3; exit}'; }
export -f rx_ok

Example
show int coun -i Ethernet1
    IFACE    STATE    RX_OK    RX_BPS    RX_UTIL    RX_ERR    RX_DRP    RX_OVR    TX_OK     TX_BPS    TX_UTIL    TX_ERR    TX_DRP    TX_OVR
---------  -------  -------  --------  ---------  --------  --------  --------  -------  ---------  ---------  --------  --------  --------
Ethernet1        U    5,183  0.00 B/s      0.00%         0         0         0   90,293  46.17 B/s      0.00%         0         0         0

show interfaces counters -i Ethernet1 | tr -d ',' | awk -v i=Ethernet1 '$1==i {print $3; exit}'
5185
```

- The condition is a command that exits `0` when the awaited state is reached. The first argument is the upper bound, not a delay: the step continues as soon as the condition holds.
- A timeout is a test failure. Record the printed condition, stop the step, and do not run the assertions that follow.
- The condition runs in a child `bash`; `export` any shell variable it uses (for example `COMM`, `DUT_IP`, `T0_OID`, `T1_OID`).
- Counter conditions read `show interfaces counters`, which is refreshed by the flex-counter poll (default 10 seconds), so use an interval of `5` seconds or more.

### Live peer and fanout setup for breakout tests

Randomly select an operational, supported DUT interface that has a valid DUT-to-fanout connection and is not a management or reserved interface. Derive the matching fanout parent and fanout child ports from the topology connection graph or breakout mapping.

ARISTA PEER

The ARISTA peer configuration is deployment-provided. Do not create, modify, move, or remove any ARISTA VLAN, PortChannel, routed interface, IP address, or BGP neighbor during this test. T0 uses the existing live peer/PortChannel path, and T1 uses the existing live routed peer path.

**Peer IP resolution (IPv4 and IPv6):** Run these after the DUT address is re-added to the link under test. Use `<PEER_IPV4>` and `<PEER_IPV6>` for every ping. Do not ping a hardcoded or BGP-summary address: for example, `fc00::7a` (ARISTA03T1, `PortChannel103`) on T0 or `fc00::1a` (ARISTA07T2) on T1 is reached over another port.

**T0 PortChannel** (link = `PortChannel101`, DUT `10.0.0.56/31`, `fc00::71/126`):

```text
PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
echo "$PEER_IPV4 $PEER_IPV6"      # expect: 10.0.0.57 fc00::72

ping  -c 10 <PEER_IPV4>
ping6 -c 10 <PEER_IPV6>

Example
show ip interfaces | awk '$1=="PortChannel101" {print $NF}'
10.0.0.57
show ipv6 interfaces | awk '$1=="PortChannel101" {print $NF}'
fc00::72
```

**T1 routed** (link = the routed child under test `<childN>`, or `<InterfaceName>` when not broken out; DUT `10.0.0.0/31`, `fc00::1/126`):

```text
PEER_IPV4=$(show ip interfaces   | awk -v l=<childN> '$1==l {print $NF; exit}')
PEER_IPV6=$(show ipv6 interfaces | awk -v l=<childN> '$1==l {print $NF; exit}')
echo "$PEER_IPV4 $PEER_IPV6"      # expect: 10.0.0.1 fc00::2

ping  -c 10 <PEER_IPV4> -I <childN>
ping6 -c 10 <PEER_IPV6> -I <childN>
```

- Both commands read the `Neighbor IP` column, which comes from CONFIG_DB `BGP_NEIGHBOR|<peer>` whose `local_addr` is the DUT address on the link. This does not depend on the ARP/ND cache, so it resolves before the first ping.
- Fail the step if either value is empty or `N/A`, or is not the partner of the DUT address on the link (T0: `10.0.0.57` / `fc00::72`; T1: `10.0.0.1` / `fc00::2`).

DUT and FANOUT

The test records the DUT and mapped fanout breakout information, compares supported modes, and derives the DUT and fanout child interface names from the parent interface number and lane split.

Apply the breakout on both devices. Run the matching fanout breakout command on the SONiC fanout and start the derived fanout child interfaces. Start the DUT children after the DUT breakout and verify them in both `show interfaces status` and ConfigDB.

**T0 DUT and SONiC fanout**

The T0 verification uses the existing live T0 topology. It does not create or change a peer ARISTA VLAN, PortChannel, IP address, or BGP neighbor.

1. **Record and release DUT dependencies:** Record the DUT parent, its current breakout mode, live PortChannel and VLAN memberships, cable length, PortChannel IP prefix, and matching SONiC fanout parent. Before breakout, remove only the dependencies that prevent channelization:
   - For a PortChannel path, remove the existing DUT physical member and temporarily remove the existing IP address below `PortChannel`, while keeping the logical PortChannel itself available for restoration.
   - For a VLAN path, remove the DUT parent port from its VLAN member set. Preserve the VLAN, gateway/SVI, and peer VLAN configuration.
2. **Remove matching fanout VLAN dependency:** On the SONiC fanout, remove the current parent/fanout port from the matching VLAN when it is an existing VLAN member. This prevents the breakout and VLAN configuration from referencing the old parent port.
3. **Apply breakout to the DUT and fanout:** Apply the common channel count mode to the selected DUT parent and the corresponding SONiC fanout parent. Derive DUT and fanout child names from the parent number and lane step. Restore the recorded cable length to each DUT breakout child when it is available.
4. **Start and map both sides:** Start each DUT child and its corresponding SONiC fanout child. The mapping is one-to-one: each DUT child index is paired with the fanout child at the same index.
5. **VLAN path sequence:** For a T0 VLAN test, make only the matching SONiC fanout child an untagged member of the existing test VLAN. On the DUT, attach the corresponding DUT child to the VLAN as required by the T0 VLAN variant. Test one DUT-child/fanout-child pair at a time, remove that pair, then move to the next DUT/fanout child pair. The DUT VLAN and fanout VLAN must not keep two test paths active simultaneously when the test is sequential.
6. **PortChannel path sequence:** For a T0 PortChannel test, add only one DUT breakout child to the live PortChannel at a time. Keep the IPv4/IPv6 IP addresses on the logical PortChannel; do not assign those IPs to the physical child. Before testing the next child, remove the existing child member and repeat with the next DUT child. The matching SONiC fanout child is moved into the VLAN untagged member according to the topology connection.
7. **Traffic verification:** Ping IPv4/IPv6 through the live T0 path after each DUT/fanout child pair is active. Verify LACP/PortChannel state, VLAN membership, `ARP/NDP`, interface state, counters, and the existing BGP sessions. Each child test passes only after connectivity is established through that sequential child mapping.
8. **Cleanup:** Remove the temporary DUT VLAN or PortChannel member changes, restore the original DUT PortChannel IP/member or DUT VLAN parent membership, restore the SONiC fanout parent mode and original fanout VLAN member, and restore the DUT parent mode and cable length. The deployment-provided peer configuration is not changed.

**T0 BGP IPv4 and IPv6 output**
   ```text
    show ip bgp sum

    IPv4 Unicast Summary:
    BGP router identifier 10.1.0.32, local AS number 65100 vrf-id 0
    BGP table version 38412
    RIB entries 12807, using 1639296 bytes of memory
    Peers 4, using 96288 KiB of memory
    Peer groups 4, using 256 bytes of memory


    Neighbhor      V     AS    MsgRcvd    MsgSent    TblVer    InQ    OutQ  Up/Down      State/PfxRcd  NeighborName
    -----------  ---  -----  ---------  ---------  --------  -----  ------  ---------  --------------  --------------
    10.0.0.57      4  64600      45980      40137     38412      0       0  1d04h06m             6400  ARISTA01T1
    10.0.0.59      4  64600      46026      40146     38412      0       0  1d04h05m             6400  ARISTA02T1
    10.0.0.61      4  64600      46036      40147     38412      0       0  1d04h06m             6400  ARISTA03T1
    10.0.0.63      4  64600      46024      40137     38412      0       0  1d04h06m             6400  ARISTA04T1

    Total number of neighbors 4
   ```
   
   ```text
    show ipv6 bgp sum

    IPv6 Unicast Summary:
    BGP router identifier 10.1.0.32, local AS number 65100 vrf-id 0
    BGP table version 32013
    RIB entries 12807, using 1639296 bytes of memory
    Peers 4, using 96288 KiB of memory
    Peer groups 4, using 256 bytes of memory


    Neighbhor      V     AS    MsgRcvd    MsgSent    TblVer    InQ    OutQ  Up/Down      State/PfxRcd  NeighborName
    -----------  ---  -----  ---------  ---------  --------  -----  ------  ---------  --------------  --------------
    fc00::7a       4  64600      46019      40142     32013      0       0  1d04h06m             6400  ARISTA03T1
    fc00::7e       4  64600      46024      40139     32013      0       0  1d04h06m             6400  ARISTA04T1
    fc00::72       4  64600      46005      40140     32013      0       0  1d04h06m             6400  ARISTA01T1
    fc00::76       4  64600      46010      40137     32013      0       0  1d04h06m             6400  ARISTA02T1

    Total number of neighbors 4
   ```

   **T0 VLAN UNTAGGED**
  
  ```text
   
   show vlan brief
   +-----------+-----------------+-------------+----------------+-------------+-----------------------+
   |   VLAN ID | IP Address      | Ports       | Port Tagging   | Proxy ARP   | DHCP Helper Address   |
   +===========+=================+=============+================+=============+=======================+
   |      1000 | 192.168.0.1/21  | Ethernet8   | untagged       | disabled    | 192.0.0.1             |
   |           | fc02:1000::1/64 | Ethernet16  | untagged       |             | 192.0.0.2             |
   |           |                 | Ethernet24  | untagged       |             | 192.0.0.3             |
   |           |                 | Ethernet32  | untagged       |             | 192.0.0.4             |
   |           |                 | Ethernet40  | untagged       |             |                       |
   |           |                 | Ethernet48  | untagged       |             |                       |
   |           |                 | Ethernet56  | untagged       |             |                       |
   |           |                 | Ethernet64  | untagged       |             |                       |
   |           |                 | Ethernet72  | untagged       |             |                       |
   |           |                 | Ethernet80  | untagged       |             |                       |
   |           |                 | Ethernet88  | untagged       |             |                       |
   |           |                 | Ethernet96  | untagged       |             |                       |
   |           |                 | Ethernet104 | untagged       |             |                       |
   |           |                 | Ethernet112 | untagged       |             |                       |
   |           |                 | Ethernet120 | untagged       |             |                       |
   |           |                 | Ethernet128 | untagged       |             |                       |
   |           |                 | Ethernet136 | untagged       |             |                       |
   |           |                 | Ethernet144 | untagged       |             |                       |
   |           |                 | Ethernet152 | untagged       |             |                       |
   |           |                 | Ethernet160 | untagged       |             |                       |
   |           |                 | Ethernet168 | untagged       |             |                       |
   |           |                 | Ethernet176 | untagged       |             |                       |
   |           |                 | Ethernet184 | untagged       |             |                       |
   |           |                 | Ethernet192 | untagged       |             |                       |
   +-----------+-----------------+-------------+----------------+-------------+-----------------------+
   ```


**T1 DUT and SONiC fanout behavior**

1. **Record and release DUT dependencies:** Record the DUT routed parent, existing breakout mode, routed interface, existing IPv4/IPv6 address pair, peer addresses, cable length, and matching SONiC fanout parent. Remove only the old routed IP binding or dependencies that prevent channelization.
2. **Apply breakout to the DUT and fanout:** Apply the selected breakout mode to the DUT routed parent and the matching breakout mode to the SONiC fanout parent. Start the generated DUT children and the corresponding fanout child ports. Match the first DUT child with the first fanout child, the second DUT child with the second fanout child, and continue in the same order.
3. **Start and map both sides:** Start and verify the first DUT child and its matching SONiC fanout child port. Keep the DUT and fanout mapping one-to-one throughout the test.
4. **Conigure the fanout and routed path:** Apply the required fanout VLAN UNTAGGED MEMBER configuration to the currently selected fanout child port. Add the existing DUT IPv4/IPv6 address pair with `/31` addressing to the first DUT breakout child. The DUT address pair is not assigned to the SONiC fanout.
5. **Move the routed address pair sequentially:** Test one DUT/fanout pair at a time, and move the address pair only from the current DUT child to the next DUT child and also move the fanout VLAN MEMBER to Matching DUT child. Never keep the address pair active on two DUT children simultaneously.
6. **Traffic verification:** Ping IPv4/IPv6 through the selected DUT child and verify the matching fanout child port, ARP/NDP, routes, interface state, counters, and existing BGP sessions. Each child pair passes only after connectivity is established.
7. **Repeat for every child:** After the first pair passes, move the DUT address pair to the next DUT child and activate the matching fanout child port. Repeat until all mapped DUT/fanout child pairs are tested.
8. **Cleanup:** Remove the final child address binding and fanout VLAN or routed-path mapping, restore the existing IPv4/IPv6 address pair to the original DUT routed interface, restore the SONiC fanout parent and child configuration, and restore the DUT parent mode and cable length. The deployment-provided peer routed interface and BGP neighbors are not changed.

**T1 IPv4 and IPv6 BGP output**
   ```text
   show ip bgp summary

    IPv4 Unicast Summary:
    BGP router identifier 10.1.0.32, local AS number 65100 vrf-id 0
    BGP table version 257899
    RIB entries 12931, using 1655168 bytes of memory
    Peers 64, using 1540608 KiB of memory
    Peer groups 2, using 128 bytes of memory


    Neighbhor      V     AS    MsgRcvd    MsgSent    TblVer    InQ    OutQ  Up/Down      State/PfxRcd  NeighborName
    -----------  ---  -----  ---------  ---------  --------  -----  ------  ---------  --------------  --------------
    10.0.0.1       4  65200      20166      24611    257899      0       0  00:29:23             6370  ARISTA01T2
    10.0.0.3       4  65200       7426       7609    257899      0       0  00:44:00             6370  ARISTA02T2
    10.0.0.5       4  65200       7425       7150    257899      0       0  00:44:27             6370  ARISTA03T2
    10.0.0.7       4  65200       7424       7152    257899      0       0  00:44:25             6370  ARISTA04T2
    10.0.0.9       4  65200       7420       7609    257899      0       0  00:44:00             6370  ARISTA05T2
    10.0.0.11      4  65200       7424       7151    257899      0       0  00:44:24             6370  ARISTA06T2
    10.0.0.13      4  65200       7428       7152    257899      0       0  00:44:24             6370  ARISTA07T2
    10.0.0.15      4  65200       7428       7612    257899      0       0  00:44:01             6370  ARISTA08T2
    10.0.0.17      4  65200       7433       7154    257899      0       0  00:44:23             6370  ARISTA09T2
    10.0.0.19      4  65200       7430       7611    257899      0       0  00:44:02             6370  ARISTA10T2
    10.0.0.21      4  65200       7423       7613    257899      0       0  00:43:58             6370  ARISTA11T2
    10.0.0.23      4  65200       7431       7151    257899      0       0  00:44:23             6370  ARISTA12T2
    10.0.0.25      4  65200       7420       7270    257899      0       0  00:43:57             6370  ARISTA13T2
    10.0.0.27      4  65200       7431       7614    257899      0       0  00:44:04             6370  ARISTA14T2
    10.0.0.29      4  65200       7428       7151    257899      0       0  00:44:28             6370  ARISTA15T2
    10.0.0.31      4  65200      10619       7153    257899      0       0  00:44:27             6370  ARISTA16T2
    10.0.0.33      4  64001       1061       7612    257899      0       0  00:44:03                4  ARISTA01T0
    10.0.0.35      4  64002       1054       7610    257899      0       0  00:44:01                3  ARISTA02T0
    10.0.0.37      4  64003       1068       7150    257899      0       0  00:44:26                4  ARISTA03T0
    10.0.0.39      4  64004       1060       7154    257899      0       0  00:44:26                3  ARISTA04T0
    10.0.0.41      4  64005       1065       7611    257899      0       0  00:44:02                3  ARISTA05T0
    10.0.0.43      4  64006       1062       7610    257899      0       0  00:44:03                3  ARISTA06T0
    10.0.0.45      4  64007       1068       7152    257899      0       0  00:44:26                3  ARISTA07T0
    10.0.0.47      4  64008       1061       7150    257899      0       0  00:44:26                3  ARISTA08T0
    10.0.0.49      4  64009       1060       7612    257899      0       0  00:44:03                3  ARISTA09T0
    10.0.0.51      4  64010       1061       7152    257899      0       0  00:44:26                3  ARISTA10T0
   ```
   
   ```text
    show ipv6 bgp summary

    IPv6 Unicast Summary:
    BGP router identifier 10.1.0.32, local AS number 65100 vrf-id 0
    BGP table version 7322
    RIB entries 12929, using 1654912 bytes of memory
    Peers 64, using 1540608 KiB of memory
    Peer groups 3, using 192 bytes of memory


    Neighbhor      V     AS    MsgRcvd    MsgSent    TblVer    InQ    OutQ  Up/Down      State/PfxRcd  NeighborName
    -----------  ---  -----  ---------  ---------  --------  -----  ------  ---------  --------------  --------------
    fc00::1a       4  65200       3454       6217      7322      0       0  00:11:11             6370  ARISTA07T2
    fc00::1e       4  65200       3454       6217      7322      0       0  00:11:11             6370  ARISTA08T2
    fc00::2        4  65200       3452       6217      7322      0       0  00:11:11             6370  ARISTA01T2
    fc00::2a       4  65200       3454       6217      7322      0       0  00:11:11             6370  ARISTA11T2
    fc00::2e       4  65200       3450       6217      7322      0       0  00:11:11             6370  ARISTA12T2
    fc00::3a       4  65200       3451       6217      7322      0       0  00:11:11             6370  ARISTA15T2
    fc00::3e       4  65200       3455       6217      7322      0       0  00:11:11             6370  ARISTA16T2
    fc00::4a       4  64003        268       6217      7322      0       0  00:11:11                3  ARISTA03T0
    fc00::4e       4  64004        267       6217      7322      0       0  00:11:11                3  ARISTA04T0
    fc00::5a       4  64007        269       6217      7322      0       0  00:11:11                3  ARISTA07T0
    fc00::5e       4  64008        272       6217      7322      0       0  00:11:11                3  ARISTA08T0
    fc00::6        4  65200       3451       6217      7322      0       0  00:11:11             6370  ARISTA02T2
    fc00::6a       4  64011        269       6217      7322      0       0  00:11:11                3  ARISTA11T0
    fc00::6e       4  64012        269       6217      7322      0       0  00:11:11                3  ARISTA12T0
    fc00::7a       4  64015        267       6217      7322      0       0  00:11:11                3  ARISTA15T0
    fc00::7e       4  64016        267       6217      7322      0       0  00:11:11                3  ARISTA16T0
    fc00::8a       4  64019        268       6217      7322      0       0  00:11:11                1  ARISTA19T0
    fc00::8e       4  64020        270       6217      7322      0       0  00:11:11                1  ARISTA20T0
    fc00::9a       4  64023        268       6217      7322      0       0  00:11:11                1  ARISTA23T0
    fc00::9e       4  64024        265       6217      7322      0       0  00:11:11                1  ARISTA24T0
    fc00::12       4  65200       3450       6217      7322      0       0  00:11:11             6370  ARISTA05T2
    fc00::16       4  65200       3450       6217      7322      0       0  00:11:11             6370  ARISTA06T2
    fc00::22       4  65200       3451       6217      7322      0       0  00:11:11             6370  ARISTA09T2
    fc00::26       4  65200       3454       6217      7322      0       0  00:11:11             6370  ARISTA10T2
    fc00::32       4  65200       3449       6217      7322      0       0  00:11:11             6370  ARISTA13T2
    fc00::36       4  65200       3451       6217      7322      0       0  00:11:11             6370  ARISTA14T2
    fc00::42       4  64001        268       6217      7322      0       0  00:11:11                3  ARISTA01T0
    fc00::46       4  64002        268       6217      7322      0       0  00:11:11                3  ARISTA02T0
    fc00::52       4  64005        270       6217      7322      0       0  00:11:11                3  ARISTA05T0
   ```


## Test cases
### Test case # 1 - Verify 2x400G L3 Interfaces After Breakout (IPv4 and IPv6)

**Topology:** T0 and T1  
**Breakout mode:** `2x400G[200G]`  
**Purpose:** Verify that a randomly selected interface breaks into two 400G children, and that both IPv4 and IPv6 forwarding work through each child sequentially.

#### Prerequisites

- Select an operational, supported DUT interface with a valid DUT-to-fanout connection.
- The interface must not be a management or reserved port.
- Record the DUT parent, fanout parent, pre-breakout mode, and existing child ports.
- Remove any existing VLAN, PortChannel, or IP dependency from the selected child before breakout.

#### Test setup

- DUT parent: `<InterfaceName>`
- DUT children: `<child1>` and `<child2>`
- Fanout parent: `<FanoutInterface>`
- Fanout children: `<FanoutChild1>` and `<FanoutChild2>`
- T0 IPv4 address pair: `10.0.0.56/31` and `10.0.0.57`
- T0 IPv6 address pair: `fc00::71/126` and `fc00::72`
- T1 IPv4 address pair: `10.0.0.0/31` and `10.0.0.1`
- T1 IPv6 address pair: `fc00::1/126` and `fc00::2`

#### Test procedure

1. **Apply the breakout**

   ```text
   # Capability check before any change: read the exact breakout_modes key (see "Breakout CLI COMMAND").
   # If either lookup prints nothing, skip this test case (NOT APPLICABLE) and do not run the breakout command.
   
   # DUT: record the output as <DUT_KEY_2x400G> (for example 2x400G[200G,100G,50G]) and the default mode for restore.
   show interfaces breakout | sed -n '/"<InterfaceName>": {/,/^    }/p' | sed -n 's/^ *"\(2x400G\[[^]]*\]\)": \[$/\1/p' | head -1
   show interfaces breakout | sed -n '/"<InterfaceName>": {/,/^    }/p' | grep '"default_brkout_mode"'
   # SONiC fanout: record the output as <FANOUT_KEY_2x400G> (for example 2x400G[200G]).
   show interfaces breakout | sed -n '/"<FanoutInterface>": {/,/^    }/p' | sed -n 's/^ *"\(2x400G\[[^]]*\]\)": \[$/\1/p' | head -1
   show interfaces breakout | sed -n '/"<FanoutInterface>": {/,/^    }/p' | grep '"default_brkout_mode"'

   # Release the live L3 dependency on the parent before breakout. PortChannel101 is the
   # live T0 LAG and is kept; only its member and IP addresses are removed temporarily.
   # T0 PortChannel (DUT):
   
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config portchannel member del PortChannel101 <InterfaceName>
   
   # T1 routed (DUT):
   sudo config interface ip remove <InterfaceName> 10.0.0.0/31
   sudo config interface ip remove <InterfaceName> fc00::1/126
   
   # FANOUT: remove the parent from the test VLAN
   sudo config vlan member del <FanoutVlan> <FanoutInterface>

   sudo config interface breakout <InterfaceName> "<DUT_KEY_2x400G>" -f -y
   sudo config interface breakout <FanoutInterface> "<FANOUT_KEY_2x400G>" -f -y

   sudo config interface startup <child1>
   sudo config interface startup <child2>
   sudo config interface startup <FanoutChild1>
   sudo config interface startup <FanoutChild2>
   ```

2. **Verify breakout state**
   
   ```text
   # Must print "Current Breakout Mode": "2x400G[...]". Run the same on the fanout for <FanoutInterface>.
   show interfaces breakout | sed -n '/"<InterfaceName>": {/,/^    }/p' | grep -E '"Current Breakout Mode": "2x400G\['
   show interfaces breakout current-mode <InterfaceName>
   show interfaces status | grep -E "^ +(<child1>|<child2>) "

   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"
   redis-cli -n 4 HMGET "PORT|<child1>" alias lanes speed index admin_status
   redis-cli -n 4 HMGET "PORT|<child2>" alias lanes speed index admin_status
   ```

   Verify on the fanout that it is also in `2x400G[200G]` mode and that both fanout children are operational.

3. **Configure and test `<child1>`**

   **T0 PortChannel:**

   ```text
   **DUT**
   # PortChannel101 already exists (live T0 LAG, released in step 1); reattach it to the breakout child
   sudo config portchannel member add PortChannel101 <child1>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126
   
   **FANOUT**
   sudo config vlan member add -u <FanoutVlan> <Child1>
   
   Run:

   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show ip bgp summary
   show ipv6 bgp summary
 
   # child2
  
   **DUT**

   sudo config portchannel member del PortChannel101 <child1>
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126

   sudo config portchannel member add PortChannel101 <child2>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126

   **FANOUT**
   sudo config vlan member del <FanoutVlan> <Child1>
   sudo config vlan member add -u <FanoutVlan> <Child2>
   
   Run:

   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show ip bgp summary
   show ipv6 bgp summary

   ```

   **T1 routed:**

   ```text
   **DUT**
   sudo config interface ip add <child1> 10.0.0.0/31
   sudo config interface ip add <child1> fc00::1/126

   **FANOUT**
   sudo config vlan member add -u <FanoutVlan> <Child1>
  

   Run:

   # T1: resolve both peers from <child1> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child1> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child1> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child1>
   ping6 -c 10 <PEER_IPV6> -I <child1>
   show ip bgp summary
   show ipv6 bgp summary

    
    # child2

   **DUT**
   sudo config interface ip remove <child1> 10.0.0.0/31
   sudo config interface ip remove <child1> fc00::1/126

   sudo config interface ip add <child2> 10.0.0.0/31
   sudo config interface ip add <child2> fc00::1/126
   
   **FANOUT**
   sudo config vlan member del <FanoutVlan> <Child1>
   sudo config vlan member add -u <FanoutVlan> <Child2>

   Move the fanout vlan member from '<child1> to `<child2>`.
  
   Run:

   # T1: resolve both peers from <child2> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child2> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child2> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child2>
   ping6 -c 10 <PEER_IPV6> -I <child2>
   show ip bgp summary
   show ipv6 bgp summary
   ```
5. **Verify IPv4, IPv6, BGP, and routing**

   ```text
   show ip bgp summary
   show ipv6 bgp summary

   show ip interface
   show ipv6 interface
   show ip route
   show ipv6 route
   show interfaces status | grep -E "^ +(<child1>|<child2>) "
   ```

   For T0, also verify `show interfaces portchannel` and `PORTCHANNEL_MEMBER|PortChannel101|*`. For T1, also verify `INTERFACE|<child2>*`.

6. **Repeat breakout verification**

   ```text
   show interfaces breakout current-mode <InterfaceName>
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"
   redis-cli -n 4 HMGET "PORT|<child1>" alias lanes speed index
   redis-cli -n 4 HMGET "PORT|<child2>" alias lanes speed index

   ```text
   show interfaces breakout current-mode <PARENT>
   show interfaces status <PORT>
   show interfaces portchannel
   show vlan brief
   show ip interface
   show ip route
   show mac
   show acl table
   show acl rule
   show mirror_session
   show queue counters <PORT>

   sonic-db-cli CONFIG_DB HGETALL "PORT|<PORT>"
   sonic-db-cli CONFIG_DB KEYS "PORTCHANNEL_MEMBER|*"
   sonic-db-cli CONFIG_DB KEYS "VLAN_MEMBER|*"
   sonic-db-cli CONFIG_DB KEYS "INTERFACE|<PORT>*"
   sonic-db-cli APPL_DB KEYS "PORT_TABLE:*"
   sonic-db-cli ASIC_DB KEYS "ASIC_STATE:SAI_OBJECT_TYPE_PORT:*"
   sonic-db-cli ASIC_DB KEYS "ASIC_STATE:SAI_OBJECT_TYPE_HOSTIF:*"
   sonic-db-cli ASIC_DB KEYS "ASIC_STATE:SAI_OBJECT_TYPE_QUEUE:*"
   sonic-db-cli COUNTERS_DB HGET COUNTERS_PORT_NAME_MAP <PORT>
   sonic-db-cli FLEX_COUNTER_DB KEYS "*"
   ```
   Repeat the relevant checks on the fanout.

#### Expected result

- The DUT and fanout are in `2x400G[200G]` mode.
- `<child1>` and `<child2>` exist, are 400G, have the expected lane split, aliases, indexes, and `admin_status=up`.
- Old child ports are removed and no stale ConfigDB entries remain.
- IPv4 and IPv6 pings succeed for `<child1>` and later `<child2>` with no loss after the first packet (ARP/ND resolution).
- The IPv4 and IPv6 BGP sessions reach `Established` on the applicable topology.
- Only `<child2>` retains the final IP, PortChannel, or routed binding.
- The peer route is present in the IPv4 and IPv6 routing tables through `<child2>`.
- Breakout mode and port metadata remain unchanged after L3 traffic testing.

### Test case # 2 - Verify 4x200G L3 Interfaces After Breakout (IPv4 and IPv6)

**Topology:** T0 and T1  
**Breakout mode:** `4x200G[100G]`  
**Purpose:** Verify that a randomly selected interface breaks into four 200G children and that IPv4/IPv6 forwarding works on each child sequentially.

#### Prerequisites

- Select an operational, supported DUT interface with a valid DUT-to-fanout connection.
- The interface must not be a management or reserved port.
- Record the DUT parent, fanout parent, pre-breakout mode, and old child ports.
- Remove any existing VLAN, PortChannel, or IP dependency from the selected children before breakout.

#### Test setup

- DUT parent: `<InterfaceName>`
- DUT children: `<child1>`, `<child2>`, `<child3>`, and `<child4>`
- Fanout parent: `<FanoutInterface>`
- Fanout children: `<FanoutChild1>` through `<FanoutChild4>`
- T0 IPv4 address pair: `10.0.0.56/31` and `10.0.0.57`
- T0 IPv6 address pair: `fc00::71/126` and `fc00::72`
- T1 IPv4 address pair: `10.0.0.0/31` and `10.0.0.1/31`
- T1 IPv6 address pair: `fc00::1/126` and `fc00::2`

#### Test procedure

1. **Apply the breakout**
   
   ```text
   # Capability check before any change: read the exact breakout_modes key (see "Breakout CLI COMMAND").
   # If either lookup prints nothing, skip this test case (NOT APPLICABLE) and do not run the breakout command.
   # DUT: record the output as <DUT_KEY_4x200G> (for example 4x200G[100G,50G]) and the default mode for restore.
   show interfaces breakout | sed -n '/"<InterfaceName>": {/,/^    }/p' | sed -n 's/^ *"\(4x200G\[[^]]*\]\)": \[$/\1/p' | head -1
   show interfaces breakout | sed -n '/"<InterfaceName>": {/,/^    }/p' | grep '"default_brkout_mode"'
   # SONiC fanout: record the output as <FANOUT_KEY_4x200G> (for example 4x200G[100G]).
   show interfaces breakout | sed -n '/"<FanoutInterface>": {/,/^    }/p' | sed -n 's/^ *"\(4x200G\[[^]]*\]\)": \[$/\1/p' | head -1
   show interfaces breakout | sed -n '/"<FanoutInterface>": {/,/^    }/p' | grep '"default_brkout_mode"'

   # Release the live L3 dependency on the parent before breakout. PortChannel101 is the
   # live T0 LAG and is kept; only its member and IP addresses are removed temporarily.
   # T0 PortChannel (DUT):
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config portchannel member del PortChannel101 <InterfaceName>
   
   # T1 routed (DUT):
   sudo config interface ip remove <InterfaceName> 10.0.0.0/31
   sudo config interface ip remove <InterfaceName> fc00::1/126
   
   # FANOUT: remove the parent from the test VLAN
   sudo config vlan member del <FanoutVlan> <FanoutInterface>

   sudo config interface breakout <InterfaceName> "<DUT_KEY_4x200G>" -f -y
   sudo config interface breakout <FanoutInterface> "<FANOUT_KEY_4x200G>" -f -y

   sudo config interface startup <child1>
   sudo config interface startup <child2>
   sudo config interface startup <child3>
   sudo config interface startup <child4>

   sudo config interface startup <FanoutChild1>
   sudo config interface startup <FanoutChild2>
   sudo config interface startup <FanoutChild3>
   sudo config interface startup <FanoutChild4>
   ```


2. **Verify breakout state**

   ```text
   # Must print "Current Breakout Mode": "4x200G[...]". Run the same on the fanout for <FanoutInterface>.
   show interfaces breakout | sed -n '/"<InterfaceName>": {/,/^    }/p' | grep -E '"Current Breakout Mode": "4x200G\['
   show interfaces breakout current-mode <InterfaceName>
   show interfaces status | grep -E "^ +(<child1>|<child2>|<child3>|<child4>) "

   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"
   redis-cli -n 4 HMGET "PORT|<child1>" alias lanes index speed admin_status
   redis-cli -n 4 HMGET "PORT|<child2>" alias lanes index speed admin_status
   redis-cli -n 4 HMGET "PORT|<child3>" alias lanes index speed admin_status
   redis-cli -n 4 HMGET "PORT|<child4>" alias lanes index speed admin_status
   ```

   Verify on the fanout that it is in `4x200G[100G]` mode and all four fanout children are operational.

3. **Test each child sequentially**

   Use the same DUT/peer IPv4 and IPv6 pairs for every child. Never keep the pair active on more than one child at the same time.

   **T0 PortChannel:**

   `PortChannel101` already exists (live T0 LAG, released in step 1); do not re-create it. For each child, reattach it to the breakout child, move the peer link, and run:

   For each child, move the peer link and run:

   ```text
   
   # child1

   **DUT**
   sudo config portchannel member add PortChannel101 <child1>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126

   **FANOUT**
   sudo config vlan member add -u <FanoutVlan> <Child1>

   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary


   # child2

   **DUT**
   sudo config portchannel member del PortChannel101 <child1>
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126

   sudo config portchannel member add PortChannel101 <child2>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126

   **FANOUT**
   sudo config vlan member del <FanoutVlan> <Child1>
   sudo config vlan member add -u <FanoutVlan> <Child2>

   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   # child3

   **DUT**
   sudo config portchannel member del PortChannel101 <child2>
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126

   sudo config portchannel member add PortChannel101 <child3>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126

   **FANOUT**
   sudo config vlan member del <FanoutVlan> <Child2>
   sudo config vlan member add -u <FanoutVlan> <Child3>

   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   # child4

   **DUT**
   sudo config portchannel member del PortChannel101 <child3>
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126

   sudo config portchannel member add PortChannel101 <child4>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126

   **FANOUT**
   sudo config vlan member del <FanoutVlan> <Child3>
   sudo config vlan member add -u <FanoutVlan> <Child4>

   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   ```

   After the completion of breakout testing revert the DUT and FANOUT default configuraion

   **T1 routed:**

   For each child, run:

   ```text
   
   # Child1

   **DUT**

   sudo config interface ip add <Child1> 10.0.0.0/31
   sudo config interface ip add <Child1> fc00::1/126

   **FANOUT**

   sudo config vlan member add -u <FanoutVlan> <Child1>

   # T1: resolve both peers from <child1> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child1> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child1> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child1>
   ping6 -c 10 <PEER_IPV6> -I <child1>
   show ip bgp summary
   show ipv6 bgp summary


   #Child2

   **DUT**
   sudo config interface ip remove <Child1> 10.0.0.0/31
   sudo config interface ip remove <Child1> fc00::1/126
   
   sudo config interface ip add <Child2> 10.0.0.0/31
   sudo config interface ip add <Child2> fc00::1/126

   **FANOUT**
   sudo config vlan member del <FanoutVlan> <Child1>
   sudo config vlan member add -u <FanoutVlan> <Child2>

   # T1: resolve both peers from <child2> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child2> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child2> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child2>
   ping6 -c 10 <PEER_IPV6> -I <child2>
   show ip bgp summary
   show ipv6 bgp summary

   # Child3

   **DUT**
   sudo config interface ip remove <Child2>  10.0.0.0/31
   sudo config interface ip remove <Child2> fc00::1/126

   sudo config interface ip add <Child3> 10.0.0.0/31
   sudo config interface ip add <Child3> fc00::1/126

   **FANOUT**
   sudo config vlan member del <FanoutVlan> <Child2>
   sudo config vlan member add -u <FanoutVlan> <Child3>

   # T1: resolve both peers from <child3> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child3> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child3> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child3>
   ping6 -c 10 <PEER_IPV6> -I <child3>
   show ip bgp summary
   show ipv6 bgp summary

   # Child4

   **DUT**
   sudo config interface ip remove <Child3> 10.0.0.0/31
   sudo config interface ip remove <Child3> fc00::1/126

   sudo config interface ip add <Child4>  10.0.0.0/31
   sudo config interface ip add <Child4> fc00::1/126

   **FANOUT**
   sudo config vlan member del <FanoutVlan> <Child3>
   sudo config vlan member add -u <FanoutVlan> <Child4>

   # T1: resolve both peers from <child4> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child4> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child4> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child4>
   ping6 -c 10 <PEER_IPV6> -I <child4>
   show ip bgp summary
   show ipv6 bgp summary
   ```

4. **Verify final L3 and routing state**

   ```text
   show ip interface
   show ipv6 interface
   show ip route
   show ipv6 route
   show interfaces status | grep -E "^ +(<child1>|<child2>|<child3>|<child4>) "
   show interfaces portchannel
   show vlan brief
   ```

   For T0, verify `PORTCHANNEL_MEMBER|PortChannel101|*`. For T1, verify that no stale IP entry remains on `<child1>`, `<child2>`, or `<child3>` and only `<child4>` has the final binding.

5. **Repeat breakout verification**

   ```text
   show interfaces breakout current-mode <InterfaceName>
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"
   redis-cli -n 4 HMGET "PORT|<child1>" alias lanes index speed
   redis-cli -n 4 HMGET "PORT|<child2>" alias lanes index speed
   redis-cli -n 4 HMGET "PORT|<child3>" alias lanes index speed
   redis-cli -n 4 HMGET "PORT|<child4>" alias lanes index speed
   ```

   Repeat the relevant checks on the fanout.

#### Expected result

- The DUT and fanout are in `4x200G[100G]` mode.
- `<child1>` through `<child4>` exist, are 200G, and have one equal lane group each with no lane overlap.
- All child alias, lane, index, and speed values match the platform breakout data.
- Each child passes IPv4 ping and IPv6 ping during its turn.
- The applicable IPv4 and IPv6 BGP sessions reach `Established` before the child is released.
- The same DUT/peer IP pair is never active on multiple children simultaneously.
- `<child4>` remains the final active child for T0 or T1.
- `<child1>`, `<child2>`, and `<child3>` have no stale IP or PortChannel/VLAN binding unless the topology intentionally requires it.
- The breakout mode and child metadata remain unchanged after L3 traffic testing.

### Test case # 3 - Verify 8x100G L3 Interfaces After Breakout (IPv4 and IPv6)

**Topology:** T0 and T1  
**Breakout mode:** `8x100G[50G]`  
**Purpose:** Verify that a randomly selected interface breaks into eight 100G children and that IPv4/IPv6 forwarding works through each child sequentially.

#### Prerequisites

- Select an operational, supported DUT interface with a valid DUT-to-fanout connection.
- The interface must not be a management or reserved port.
- Record the DUT parent, fanout parent, pre-breakout mode, and old child ports.
- Remove any existing VLAN, PortChannel, or IP dependency from the selected children before breakout.
- Minimum links: 8, one cabled DUT-to-fanout link per child (`<child1>`-`<FanoutChild1>` through `<child8>`-`<FanoutChild8>`), because each child is tested in turn. Both the DUT and fanout parents must list `8x100G[50G]` in `breakout_modes`. Otherwise skip this test case (NOT APPLICABLE); do not run it on a subset of the children.

#### Test setup

- DUT parent: `<InterfaceName>`
- DUT children: `<child1>` through `<child8>`
- Fanout parent: `<FanoutInterface>`
- Fanout children: `<FanoutChild1>` through `<FanoutChild8>`
- T0 IPv4 address pair: `10.0.0.56/31` and `10.0.0.57`
- T0 IPv6 address pair: `fc00::71/126` and `fc00::72`
- T1 IPv4 address pair: `10.0.0.0/31` and `10.0.0.1/31`
- T1 IPv6 address pair: `fc00::1/126` and `fc00::2`

#### Test procedure

1. **Apply the breakout**

   ```text
   # Capability check before any change: read the exact breakout_modes key (see "Breakout CLI COMMAND").
   # If either lookup prints nothing, skip this test case (NOT APPLICABLE) and do not run the breakout command.
   # DUT: record the output as <DUT_KEY_8x100G> (for example 8x100G[50G]) and the default mode for restore.
   show interfaces breakout | sed -n '/"<InterfaceName>": {/,/^    }/p' | sed -n 's/^ *"\(8x100G\[[^]]*\]\)": \[$/\1/p' | head -1
   show interfaces breakout | sed -n '/"<InterfaceName>": {/,/^    }/p' | grep '"default_brkout_mode"'
   # SONiC fanout: record the output as <FANOUT_KEY_8x100G>.
   show interfaces breakout | sed -n '/"<FanoutInterface>": {/,/^    }/p' | sed -n 's/^ *"\(8x100G\[[^]]*\]\)": \[$/\1/p' | head -1
   show interfaces breakout | sed -n '/"<FanoutInterface>": {/,/^    }/p' | grep '"default_brkout_mode"'

   # Release the live L3 dependency on the parent before breakout. PortChannel101 is the
   # live T0 LAG and is kept; only its member and IP addresses are removed temporarily.
   
   # T0 PortChannel (DUT):
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config portchannel member del PortChannel101 <InterfaceName>
   
   # T1 routed (DUT):
   sudo config interface ip remove <InterfaceName> 10.0.0.0/31
   sudo config interface ip remove <InterfaceName> fc00::1/126
   
   # FANOUT: remove the parent from the test VLAN
   sudo config vlan member del <FanoutVlan> <FanoutInterface>

   sudo config interface breakout <InterfaceName> "<DUT_KEY_8x100G>" -f -y
   sudo config interface breakout <FanoutInterface> "<FANOUT_KEY_8x100G>" -f -y

   sudo config interface startup <child1>
   sudo config interface startup <child2>
   sudo config interface startup <child3>
   sudo config interface startup <child4>
   sudo config interface startup <child5>
   sudo config interface startup <child6>
   sudo config interface startup <child7>
   sudo config interface startup <child8>

   sudo config interface startup <FanoutChild1>
   sudo config interface startup <FanoutChild2>
   sudo config interface startup <FanoutChild3>
   sudo config interface startup <FanoutChild4>
   sudo config interface startup <FanoutChild5>
   sudo config interface startup <FanoutChild6>
   sudo config interface startup <FanoutChild7>
   sudo config interface startup <FanoutChild8>
   ```

2. **Verify breakout state**

   ```text
   # Must print "Current Breakout Mode": "8x100G[...]". Run the same on the fanout for <FanoutInterface>.
   show interfaces breakout | sed -n '/"<InterfaceName>": {/,/^    }/p' | grep -E '"Current Breakout Mode": "8x100G\['
   show interfaces breakout current-mode <InterfaceName>
   show interfaces status | grep -E "^ +(<child1>|<child2>|<child3>|<child4>|<child5>|<child6>|<child7>|<child8>) "

   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"
   redis-cli -n 4 KEYS "PORT|Ethernet*"
   ```

   Also verify all four port properties for each child:

   ```text
   for p in <child1> <child2> <child3> <child4> <child5> <child6> <child7> <child8>; do
     echo "== $p"
     redis-cli -n 4 HMGET "PORT|$p" alias lanes index speed admin_status
   done
   ```

   Verify on the fanout that it is in `8x100G[50G]` mode and all eight fanout children are operational.

3. **Test each child sequentially**

   Use the same DUT/peer IPv4 and IPv6 pairs for every child. Never keep the pair active on more than one child at the same time.

   **T0 PortChannel:**

   `PortChannel101` already exists (live T0 LAG, released in step 1); do not re-create it. Reattach it to each breakout child in turn:

   ```text
   # child1

   **DUT**
   sudo config portchannel member add PortChannel101 <child1>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126

   **FANOUT**
   sudo config vlan member add -u <FanoutVlan> <Child1>

   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   **DUT**
   sudo config portchannel member del PortChannel101 <child1>
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101  fc00::71/126
 
   sudo config portchannel member add PortChannel101 <child2>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126

   **FANOUT**
   sudo config vlan member del <FanoutVlan> <Child1>
   sudo config vlan member add -u <FanoutVlan> <Child2>

   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   # child3

   **DUT**
   sudo config portchannel member del PortChannel101 <child2>
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126

   sudo config portchannel member add PortChannel101 <child3>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126

   **FANOUT**
   sudo config vlan member del <FanoutVlan> <Child2>
   sudo config vlan member add -u <FanoutVlan> <Child3>

   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   # child4

   **DUT**
   sudo config portchannel member del PortChannel101 <child3>
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126

   sudo config portchannel member add PortChannel101 <child4>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126

   **FANOUT**
   sudo config vlan member del <FanoutVlan> <Child3>
   sudo config vlan member add -u <FanoutVlan> <Child4>

   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary
  
   ```

   Repeat this block for `<child5>` `<child6>` `<child7>` and `<child8>`. Leave `<child8>` attached as the final active child.

   **T1 routed:**

   For each child, run:

   ```text
   **DUT**

   sudo config interface ip add <Child1> 10.0.0.0/31
   sudo config interface ip add <Child1> fc00::1/126

   **FANOUT**

   sudo config vlan member add -u <FanoutVlan> <Child1>

   # T1: resolve both peers from <child1> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child1> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child1> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child1>
   ping6 -c 10 <PEER_IPV6> -I <child1>
   show ip bgp summary
   show ipv6 bgp summary


   #Child2

   **DUT**
   sudo config interface ip remove <Child1> 10.0.0.0/31
   sudo config interface ip remove <Child1> fc00::1/126

   sudo config interface ip add <Child2> 10.0.0.0/31
   sudo config interface ip add <Child2> fc00::1/126

   **FANOUT**
   sudo config vlan member del <FanoutVlan> <Child1>
   sudo config vlan member add -u <FanoutVlan> <Child2>

   # T1: resolve both peers from <child2> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child2> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child2> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child2>
   ping6 -c 10 <PEER_IPV6> -I <child2>
   show ip bgp summary
   show ipv6 bgp summary

   # Child3

   **DUT**
   sudo config interface ip remove <Child2> 10.0.0.0/31
   sudo config interface ip remove <Child2> fc00::1/126

   sudo config interface ip add <Child3> 10.0.0.0/31
   sudo config interface ip add <Child3> fc00::1/126

   **FANOUT**
   sudo config vlan member del <FanoutVlan> <Child2>
   sudo config vlan member add -u <FanoutVlan> <Child3>

   # T1: resolve both peers from <child3> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child3> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child3> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child3>
   ping6 -c 10 <PEER_IPV6> -I <child3>
   show ip bgp summary
   show ipv6 bgp summary

   # Child4

   **DUT**
   sudo config interface ip remove <Child3> 10.0.0.0/31
   sudo config interface ip remove <Child3> fc00::1/126

   sudo config interface ip add <Child4> 10.0.0.0/31
   sudo config interface ip add <Child4> fc00::1/126

   **FANOUT**
   sudo config vlan member del <FanoutVlan> <Child3>
   sudo config vlan member add -u <FanoutVlan> <Child4>

   # T1: resolve both peers from <child4> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child4> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child4> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child4>
   ping6 -c 10 <PEER_IPV6> -I <child4>
   show ip bgp summary
   show ipv6 bgp summary
   ```

   Repeat this block for `<child5>` `<child6>` `<child7>` and `<child8>`. Leave `<child8>` attached as the final active child.

4. **Verify final L3 and routing state**

   ```text
   show ip interface
   show ipv6 interface
   show ip route
   show ipv6 route
   show interfaces status | grep -E "^ +(<child1>|<child2>|<child3>|<child4>|<child5>|<child6>|<child7>|<child8>) "
   show interfaces portchannel
   show vlan brief
   ```

   For T0, verify `PORTCHANNEL_MEMBER|PortChannel101|*`. For T1, verify that no stale IP entry remains on `<child1>` through `<child7>` and only `<child8>` has the final binding.

5. **Repeat breakout verification**

   ```text
   show interfaces breakout current-mode <InterfaceName>
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"

   for p in <child1> <child2> <child3> <child4> <child5> <child6> <child7> <child8>; do
     redis-cli -n 4 HMGET "PORT|$p" alias lanes index speed
   done
   ```

   Repeat the relevant checks on the fanout.

#### Expected result

- The DUT and fanout are in `8x100G[50G]` mode.
- `<child1>` through `<child8>` exist, are 100G, and have one equal lane group each with no lane overlap.
- All child aliases, lanes, indexes, speeds, and admin states match the platform breakout data.
- Removed old child ports are not present and no stale ConfigDB entry remains.
- Each child passes IPv4 ping and IPv6 ping during its turn.
- The applicable IPv4 and IPv6 BGP sessions reach `Established` before the child is released.
- The same DUT/peer IP pair is never active on multiple children simultaneously.
- `<child8>` remains the final active child for T0 or T1.
- `<child1>` through `<child7>` have no stale IP or PortChannel/VLAN binding unless the topology intentionally requires it.
- The peer routes are present in the IPv4 and IPv6 routing tables through `<child8>`.
- The breakout mode and child metadata remain unchanged after L3 traffic testing.

### Test case # 4 - Verify 1x800G L3 Interface After Breakout (IPv4 and IPv6)

**Topology:** T0 and T1  
**Breakout mode:** `1x800G[400G]`  
**Purpose:** Verify that a randomly selected interface is configured as one 800G logical child and that IPv4/IPv6 forwarding and BGP work on it.

#### Prerequisites

- Select an operational, supported DUT interface with a valid DUT-to-fanout connection.
- The interface must not be a management or reserved port.
- Record the DUT parent, fanout parent, pre-breakout mode, and existing child ports.
- Remove any existing VLAN, PortChannel, or IP dependency from the selected interface before breakout.

#### Test setup

- DUT parent and breakout child: `<InterfaceName>`
- Fanout parent and breakout child: `<FanoutInterface>`
- T0 IPv4 address pair: `10.0.0.56/31` and `10.0.0.57`
- T0 IPv6 address pair: `fc00::71/126` and `fc00::72`
- T1 IPv4 address pair: `10.0.0.0/31` and `10.0.0.1/31`
- T1 IPv6 address pair: `fc00::1/126` and `fc00::2`

#### Test procedure

1. **Apply the breakout**

   ```text
   # Capability check before any change: read the exact breakout_modes key (see "Breakout CLI COMMAND").
   # If either lookup prints nothing, skip this test case (NOT APPLICABLE) and do not run the breakout command.
   # DUT: record the output as <DUT_KEY_1x800G> (for example 1x800G[400G,200G,100G]) and the default mode for restore.
   show interfaces breakout | sed -n '/"<InterfaceName>": {/,/^    }/p' | sed -n 's/^ *"\(1x800G\[[^]]*\]\)": \[$/\1/p' | head -1
   show interfaces breakout | sed -n '/"<InterfaceName>": {/,/^    }/p' | grep '"default_brkout_mode"'
   # SONiC fanout: record the output as <FANOUT_KEY_1x800G>.
   show interfaces breakout | sed -n '/"<FanoutInterface>": {/,/^    }/p' | sed -n 's/^ *"\(1x800G\[[^]]*\]\)": \[$/\1/p' | head -1
   show interfaces breakout | sed -n '/"<FanoutInterface>": {/,/^    }/p' | grep '"default_brkout_mode"'

   # Release the live L3 dependency on the parent before breakout. PortChannel101 is the
   # live T0 LAG and is kept; only its member and IP addresses are removed temporarily.
   # T0 PortChannel (DUT):
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config portchannel member del PortChannel101 <InterfaceName>
   
   # T1 routed (DUT):
   sudo config interface ip remove <InterfaceName> 10.0.0.0/31
   sudo config interface ip remove <InterfaceName> fc00::1/126
   
   # FANOUT: remove the parent from the test VLAN
   sudo config vlan member del <FanoutVlan> <FanoutInterface>

   sudo config interface breakout <InterfaceName> "<DUT_KEY_1x800G>" -f -y
   sudo config interface breakout <FanoutInterface> "<FANOUT_KEY_1x800G>" -f -y

   sudo config interface startup <InterfaceName>
   sudo config interface startup <FanoutInterface>
   ```

   Start the matching fanout child corresponding to `<InterfaceName>`.

2. **Verify breakout state**

   ```text
   # Must print "Current Breakout Mode": "1x800G[...]". Run the same on the fanout for <FanoutInterface>.
   show interfaces breakout | sed -n '/"<InterfaceName>": {/,/^    }/p' | grep -E '"Current Breakout Mode": "1x800G\['
   show interfaces breakout current-mode <InterfaceName>
   show interfaces status | grep -E "^ +<InterfaceName> "

   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"
   redis-cli -n 4 HMGET "PORT|<InterfaceName>" alias lanes index speed admin_status
   redis-cli -n 4 KEYS "PORT|Ethernet*"
   ```

   Verify on the fanout that it is in `1x800G[400G]` mode and the logical 800G child is operational.

3. **Configure and verify IPv4/IPv6 forwarding**

   **T0 PortChannel:**

   ```text
   # PortChannel101 already exists (live T0 LAG, released in step 1); reattach it to the recreated interface
   sudo config portchannel member add PortChannel101 <InterfaceName>
   sudo config interface startup PortChannel101
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126
   
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show ip bgp summary
   show ipv6 bgp summary

   show ip interface
   show ipv6 interface
   show ip route
   show ipv6 route
   ```

   **T1 routed:**

   ```text
   sudo config interface ip add <InterfaceName> 10.0.0.0/31
   sudo config interface ip add <InterfaceName> fc00::1/126
   ```

4. **Verify traffic and routing**

   ```text
   # T1: resolve both peers from <InterfaceName> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<InterfaceName> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<InterfaceName> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <InterfaceName>
   ping6 -c 10 <PEER_IPV6> -I <InterfaceName>
   show ip bgp summary
   show ipv6 bgp summary

   show ip interface
   show ipv6 interface
   show ip route
   show ipv6 route
   show interfaces status | grep -E "^ +<InterfaceName> "
   ```

   For T0, also verify `show interfaces portchannel` and `PORTCHANNEL_MEMBER|PortChannel101|*`. For T1, verify `INTERFACE|<InterfaceName>*`.

5. **Repeat breakout verification**

   ```text
   show interfaces breakout current-mode <InterfaceName>
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"
   redis-cli -n 4 HMGET "PORT|<InterfaceName>" alias lanes index speed
   ```

   Repeat the relevant checks on the fanout.

#### Expected result

- The DUT and fanout are in `1x800G[400G]` mode.
- `<InterfaceName>` exists as the 800G logical interface and is operational.
- The alias, lane, index, and speed values match the platform breakout data.
- Old child ports are removed and no stale ConfigDB entry remains.
- IPv4 and IPv6 ping succeed through the configured L3 interface.
- The applicable IPv4 and IPv6 BGP sessions reach `Established`.
- The peer networks are present in the IPv4 and IPv6 routing tables.
- T0 keeps the IP address on `PortChannel101`, while T1 keeps the IP address directly on `<InterfaceName>`.
- Breakout mode and port metadata remain unchanged after L3 traffic testing.

### Test case # 5 - Breakout without `-f` is refused on a live PortChannel member (T0)

**Topology:** T0  
**Breakout mode:** `<DUT_KEY_2x400G>` (any advertised mode other than the current one)  
**Purpose:** Verify on the DUT that `config interface breakout` without `-f` refuses to break out a parent that is a member of the live `PortChannel101`, prints the dependency, and leaves the breakout mode, the PortChannel membership, the PORT table, and peer traffic unchanged. Also verify that invalid input is rejected during validation, before any change.

DPB CLI planning, child metadata, speed parsing and `platform.json` error handling with mocked ConfigDB belong to the sonic-utilities unit tests (`tests/config_dpb_test.py`) and are not part of this plan.

#### Prerequisites

- `<PARENT>` is the live member of `PortChannel101` (for example `Ethernet48'), and `PortChannel101` is `LACP(A)(Up)` with BGP to ARISTA01T1 `Established`.
- `BREAKOUT_CFG|<PARENT>` exists in CONFIG_DB. If it does not, `config interface breakout` aborts with `BREAKOUT_CFG table is NOT present` / `interface is NOT present in BREAKOUT_CFG table` before the dependency check; mark the case **NOT APPLICABLE**.
- `<DUT_KEY_2x400G>` is read with the lookup in "Breakout CLI COMMAND" and differs from the current mode. If the lookup prints nothing, use another advertised key that differs from the current mode.
- No `-f` is used anywhere in this test case.

#### Test setup

- DUT parent: `<PARENT>` (member of `PortChannel101`, DUT `10.0.0.56/31`, `fc00::71/126`).
- Target mode: `<DUT_KEY_2x400G>`; original mode: `<ORIGINAL_MODE>` from `BREAKOUT_CFG|<PARENT>`.
- Peer: `<PEER_IPV4>` / `<PEER_IPV6>` from `PortChannel101` (see "Peer IP resolution").

#### Test procedure

1. **Record the baseline**

   ```text
   redis-cli -n 4 EXISTS "BREAKOUT_CFG|<PARENT>"                 # must be 1
   redis-cli -n 4 HGET "BREAKOUT_CFG|<PARENT>" brkout_mode       # record as <ORIGINAL_MODE>
   show interfaces breakout | sed -n '/"<PARENT>": {/,/^    }/p' | sed -n 's/^ *"\(2x400G\[[^]]*\]\)": \[$/\1/p' | head -1   # <DUT_KEY_2x400G>

   show interfaces portchannel | grep -w PortChannel101          # LACP(A)(Up) <PARENT>(S)
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   redis-cli -n 0 KEYS "LAG_MEMBER_TABLE:PortChannel101:*"
   redis-cli -n 4 KEYS "PORT|*" | sort > /tmp/tc5_ports_before.txt
   redis-cli -n 4 HGETALL "PORT|<PARENT>" > /tmp/tc5_parent_before.txt

   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 5 <PEER_IPV4>
   ping6 -c 5 <PEER_IPV6>
   show ip bgp summary | grep -w ARISTA01T1
   ```

2. **Breakout without `-f` on the PortChannel member**

   ```text
   sudo config interface breakout <PARENT> "<DUT_KEY_2x400G>" -y; echo "rc=$?"
   ```

   The command must exit with `rc=1` and print `Dependencies Exist. No further action will be taken`, followed by `*** Printing dependencies ***` and a dependency that names `PORTCHANNEL_MEMBER|PortChannel101|<PARENT>`. If it exits `0`, the test fails; go straight to the cleanup in step 5.

3. **Verify nothing changed**

   ```text
   redis-cli -n 4 HGET "BREAKOUT_CFG|<PARENT>" brkout_mode       # still <ORIGINAL_MODE>
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"     # same as step 1
   redis-cli -n 0 KEYS "LAG_MEMBER_TABLE:PortChannel101:*"       # same as step 1
   redis-cli -n 4 KEYS "PORT|*" | sort | diff /tmp/tc5_ports_before.txt -              # no output
   redis-cli -n 4 HGETALL "PORT|<PARENT>" | diff /tmp/tc5_parent_before.txt -         # no output

   wait_until 60 5 'show interfaces portchannel | grep -w PortChannel101 | grep -q "LACP(A)(Up)"'
   ping -c 5 <PEER_IPV4>
   ping6 -c 5 <PEER_IPV6>
   show ip bgp summary | grep -w ARISTA01T1                      # Established, uptime not reset
   ```

4. **Invalid input is rejected during validation (no change)**

   Each command must exit non-zero with the error shown, and the step 3 checks must still match the baseline:

   ```text
   # Port that is not in BREAKOUT_CFG -> "[ERROR] Ethernet999 interface is NOT present in BREAKOUT_CFG table of CONFIG DB"
   sudo config interface breakout Ethernet999 "<DUT_KEY_2x400G>" -y; echo "rc=$?"

   # Malformed key -> "[ERROR] Target mode 2x400G[200G is not available for the port <PARENT>"
   sudo config interface breakout <PARENT> '2x400G[200G' -y; echo "rc=$?"

   # Well-formed but not an exact breakout_modes key (for example only part of a multi-speed key)
   # -> "[ERROR] Target mode <UNSUPPORTED_MODE> is not available for the port <PARENT>"
   sudo config interface breakout <PARENT> '<UNSUPPORTED_MODE>' -y; echo "rc=$?"

   # Unknown option -> click usage error "No such option: --invalid-option"
   sudo config interface breakout <PARENT> "<DUT_KEY_2x400G>" -y --invalid-option; echo "rc=$?"
   ```

5. **Cleanup**

   No configuration is changed when the test passes; confirm the step 3 checks match the baseline and remove `/tmp/tc5_*`. If step 2 unexpectedly broke the port out, restore it: `sudo config interface breakout <PARENT> "<ORIGINAL_MODE>" -f -y`, then `sudo config portchannel member add PortChannel101 <PARENT>`, re-add `10.0.0.56/31` and `fc00::71/126` to `PortChannel101` if they were removed, and repeat step 3.

#### Expected result

- Without `-f`, the breakout of a `PortChannel101` member is refused with `Dependencies Exist. No further action will be taken`, exit code `1`, and the `PORTCHANNEL_MEMBER` dependency listed.
- `BREAKOUT_CFG|<PARENT>`, `PORTCHANNEL_MEMBER`, `LAG_MEMBER_TABLE`, and the PORT table are unchanged; `PortChannel101` stays `LACP(A)(Up)`, the peer stays reachable over IPv4 and IPv6, and the ARISTA01T1 BGP session is not reset.
- A port not in `BREAKOUT_CFG`, a malformed key, a key that is not an exact `breakout_modes` key, and an unknown option are each rejected with a non-zero exit code and no change.

### Test case # 6 - Verify xcvrd health during normal interface breakout

**Topology:** Isolated T0 or T1 lab DUT with a supported breakout-capable port.  
**Breakout mode:** A supported non-default mode listed by `show interfaces breakout` for `<PARENT>`.  
**Purpose:** Verify that the transceiver management daemon (`xcvrd`) remains operational and responsive during and after a normal interface breakout operation, and that transceiver information is accessible after breakout completion. This case does not expect or test a CMIS-specific CLI rejection.

#### Prerequisites

- Run on a dedicated lab port during an approved maintenance window.
- Confirm that the selected parent interface supports the requested breakout mode. If no supported non-default mode is listed, mark the case **SKIPPED: no supported breakout mode available**; do not issue a deliberately unsupported request.
- Confirm that the selected port has no VLAN, PortChannel, IP, ACL, QoS, or other dependencies.
- Record the original breakout mode and prepare a recovery plan.
- Confirm that the transceiver is detected and record its module identification and CMIS revision, if applicable.
- Do not stop or restart `xcvrd` during the test.

#### Test setup

- DUT parent: `<PARENT>`
- Planned breakout mode: `<MODE>`, the exact `breakout_modes` key returned by the lookup in "Breakout CLI COMMAND" (for example `2x400G[200G]`)
- Original breakout mode: `<ORIGINAL_MODE>`

#### Test procedure

1. **Verify transceiver and xcvrd baseline health**

   ```text
   show platform summary
   show interfaces breakout | sed -n '/"<PARENT>": {/,/^    }/p'
   show interfaces breakout current-mode <PARENT>
   show interface transceiver info <PARENT>
   docker exec pmon supervisorctl status xcvrd
   ```

   Confirm that the transceiver is detected, transceiver information is available, and `xcvrd` is in the `RUNNING` state. Record the baseline output.

2. **Perform a normal supported breakout operation**

   Start a timestamped `xcvrd` health log so that the state during the operation is recorded:

   ```text
   (while true; do date -Is; docker exec pmon supervisorctl status xcvrd; sleep 2; done) > /tmp/dpb_xcvrd_health.log 2>&1 &
   echo $! > /tmp/dpb_xcvrd_health.pid
   ```

   Apply the supported mode:

   ```text
   sudo config interface breakout <PARENT> "<MODE>" -f -y
   ```

   Verify that the breakout command completes successfully (exit code `0`). Then poll each condition with `wait_until` (see "Polling for conditions instead of fixed sleeps"); a timeout fails the step:

   ```text
   # Child names of <MODE> on <PARENT>, derived from the lane step (for example "Ethernet0 Ethernet4" for 2x400G on Ethernet0).
   export CHILDREN="<child1> <child2> ..."

   # 1. The new mode is committed to CONFIG_DB.
   wait_until 60 5 'redis-cli -n 4 HGET "BREAKOUT_CFG|<PARENT>" brkout_mode | grep -qxF "<MODE>"'
   # 2. Every child exists in APPL_DB.
   wait_until 120 5 'for p in $CHILDREN; do redis-cli -n 0 EXISTS "PORT_TABLE:$p" | grep -qx 1 || exit 1; done'
   # 3. xcvrd has republished transceiver information for the port.
   wait_until 120 5 'redis-cli -n 6 EXISTS "TRANSCEIVER_INFO|<PARENT>" | grep -qx 1'
   # 4. xcvrd is still RUNNING.
   wait_until 60 5 'docker exec pmon supervisorctl status xcvrd | grep -q RUNNING'
   # 5. Every child is oper up (only when the fanout/link partner children are connected and started).
   wait_until 120 5 'for p in $CHILDREN; do redis-cli -n 0 HGET "PORT_TABLE:$p" oper_status | grep -qx up || exit 1; done'
   ```

3. **Verify breakout configuration and interface recovery**

   ```text
   show interfaces breakout current-mode <PARENT>
   show interfaces status
   ```

   Confirm that the requested breakout mode is applied and the expected child interfaces are created. Verify that the child interfaces reach their expected operational states.

4. **Verify xcvrd health after breakout**

   ```text
   docker exec pmon supervisorctl status xcvrd
   show interface transceiver info <PARENT>
   show interfaces transceiver presence
   show interfaces transceiver status
   kill -INT "$(cat /tmp/dpb_xcvrd_health.pid)"
   cat /tmp/dpb_xcvrd_health.log
   ```

   Confirm that `xcvrd` remains `RUNNING` and transceiver queries complete successfully after breakout. Review the health log and confirm that every sample reports `RUNNING`.

5. **Verify daemon responsiveness and logs**

   Collect relevant `xcvrd` and system logs for the breakout test window using the platform's standard log-collection procedure.

   Confirm that there are no unexpected daemon crashes, hangs, or FSM processing failures associated with the breakout operation.

6. **Restore the original mode**

   ```text
   sudo config interface breakout <PARENT> '<ORIGINAL_MODE>' -f -y
   show interfaces breakout current-mode <PARENT>
   docker exec pmon supervisorctl status xcvrd
   ```

   Confirm that the original breakout mode is restored and `xcvrd` remains `RUNNING`.

#### Expected result

- The supported breakout operation completes successfully.
- The requested breakout configuration is applied, and the expected child interfaces are created.
- Child interfaces recover to their expected operational states.
- `xcvrd` remains in the `RUNNING` state before, during, and after breakout.
- Transceiver information and presence/status queries complete successfully after breakout.
- No unexpected `xcvrd` crash, hang, or transceiver-management failure is observed.
- The original breakout mode is restored at cleanup.

### Test case # 7 - Traffic impact during port breakout

**Topology:** Isolated T1 routed lab path with a controlled peer, a dedicated DUT/fanout breakout link, and an independent unaffected traffic path outside the breakout group.  
**Breakout mode:** A supported mode change for the selected DUT parent and matching fanout parent.  
**Purpose:** Measure traffic loss and recovery while a live test flow traverses the port being broken out; compare the observed interruption with the approved convergence/loss limit for the platform.

#### Prerequisites

- Use only a dedicated lab path with no production traffic. Confirm the selected DUT and fanout parents support the same target mode and record their original modes and cable lengths.
- Use a controlled T1 peer and a test IPv4 address/prefix on the selected routed path. Record the address and the child that will receive it after breakout.
- Select a separate operational DUT port and peer path outside the breakout group. Start a second continuous flow over this path; this is the HLD's no-impact control flow.
- Confirm the parent has no unrelated VLAN, PortChannel, ACL, QoS, or other configuration dependency. Record a recovery plan.
- Set both pass/fail limits as numeric values before starting: the maximum interruption `<MAX_INTERRUPTION_S>` in seconds (it must be larger than the `0.2` second probe interval, which is the measurement resolution) and the maximum packet loss `<MAX_LOSS_PCT>` in percent. Record them with the results. If either limit is not defined, the test is **BLOCKED**; do not run it and do not report a result, because without a limit it cannot fail.
- Ensure the peer supports continuous ICMP probes and preserve its ping output for the whole change window.

#### Test setup

- DUT parent / target child: `<DUT_PARENT>` / `<DUT_CHILD>`
- Fanout parent / matching child: `<FANOUT_PARENT>` / `<FANOUT_CHILD>`
- DUT test address: `<DUT_TEST_CIDR>` (address without prefix length: `<DUT_TEST_IP>`); peer address: `<PEER_TEST_IP>`
- Unaffected port / peer: `<OUTSIDE_PORT>` / `<OUTSIDE_PEER_IP>`; record its baseline speed, lanes, admin/oper state, and counters.
- Target breakout mode: `<MODE>`; DUT/fanout original modes: `<DUT_ORIGINAL_MODE>` / `<FANOUT_ORIGINAL_MODE>`
- Approved maximum interruption: `<MAX_INTERRUPTION_S>` seconds; approved maximum packet loss: `<MAX_LOSS_PCT>` percent; the outside-group flow must show `0%` loss

#### Test procedure

1. **Capture baseline state and prove the test flow**

   ```text
   show interfaces breakout current-mode <DUT_PARENT>
   show interfaces status | grep -E "^ +(<DUT_PARENT>|<DUT_CHILD>) "
   show ip interfaces
   show interfaces counters -i <DUT_PARENT>
   ```

   Record the corresponding fanout parent status/mode and confirm the test peer can reach `<DUT_TEST_IP>` with a short baseline ping. Confirm `<OUTSIDE_PORT>` is outside the physical port group being changed and its separate peer is reachable. Start both timestamped probes from their respective peers and leave them running through the entire breakout and recovery window:

   ```text
   # Run on the peer connected to the breakout test path.
   nohup ping -D -i 0.2 <DUT_TEST_IP> > /tmp/dpb_traffic_impact_ping.log 2>&1 &
   echo $! > /tmp/dpb_traffic_impact_ping.pid
   # Run on the peer/traffic host connected through <OUTSIDE_PORT>.
   nohup ping -D -i 0.2 <OUTSIDE_PEER_IP> > /tmp/dpb_outside_group_ping.log 2>&1 &
   echo $! > /tmp/dpb_outside_group_ping.pid
   ```

2. **Change breakout while the probe is active**

   Record a timestamp, remove the test IP binding from the parent, and apply the target mode on both ends. Start the mapped child interfaces and bind the test IP to the selected DUT child:

   ```text
   date -Is
   sudo config interface ip remove <DUT_PARENT> <DUT_TEST_CIDR>
   sudo config interface breakout <DUT_PARENT> '<MODE>' -f -y
   sudo config interface breakout <FANOUT_PARENT> '<MODE>' -f -y
   sudo config interface startup <DUT_CHILD>
   sudo config interface startup <FANOUT_CHILD>
   sudo config interface ip add <DUT_CHILD> <DUT_TEST_CIDR>
   show interfaces breakout current-mode <DUT_PARENT>
   show interfaces status | grep -E "^ +(<DUT_CHILD>|<FANOUT_CHILD>) "
   ```

   Record timestamps for command start, child link-up, and first successful post-change probe. Do not change any peer configuration outside the test-owned path.

3. **Measure recovery and clean up**

   After breakout traffic recovers and both paths remain stable for at least 60 seconds, stop both peer probes and preserve their logs and summaries:

   ```text
   kill -INT "$(cat /tmp/dpb_traffic_impact_ping.pid)"
   cat /tmp/dpb_traffic_impact_ping.log
   kill -INT "$(cat /tmp/dpb_outside_group_ping.pid)"
   cat /tmp/dpb_outside_group_ping.log
   ping -c 10 <DUT_TEST_IP>
   ping -c 10 <OUTSIDE_PEER_IP>
   ```

   Wait for each ping to print its summary (timeout 10 seconds), then assert the limits. Each command exits non-zero, which fails the test, when the limit is exceeded or the summary is missing:

   ```text
   # Breakout path: longest gap between replies <= <MAX_INTERRUPTION_S> and loss <= <MAX_LOSS_PCT>
   timeout 10 sh -c 'until grep -q "packet loss" /tmp/dpb_traffic_impact_ping.log; do sleep 1; done'
   awk -v max_gap=<MAX_INTERRUPTION_S> -v max_loss=<MAX_LOSS_PCT> '
     /^\[[0-9.]+\]/ { t = substr($1, 2, length($1) - 2) + 0; if (prev && t - prev > gap) gap = t - prev; prev = t }
     /packet loss/ { for (i = 1; i <= NF; i++) if ($i ~ /%$/) loss = $i + 0 }
     END { printf "max_gap=%.2fs loss=%s%%\n", gap, loss; exit !(loss != "" && gap <= max_gap && loss <= max_loss) }
   ' /tmp/dpb_traffic_impact_ping.log

   # Outside-group path: no loss
   timeout 10 sh -c 'until grep -q "packet loss" /tmp/dpb_outside_group_ping.log; do sleep 1; done'
   grep -q " 0% packet loss" /tmp/dpb_outside_group_ping.log
   ```

   Record the interruption duration, total packet loss, and post-recovery loss. Restore the original DUT/fanout modes, cable lengths, and address binding using the saved baseline and approved recovery procedure; verify the original test path is restored.

#### Expected result

- The breakout reaches the requested mode on DUT and fanout, and the test flow recovers through the mapped child.
- The measured interruption (longest gap between replies) is at most `<MAX_INTERRUPTION_S>` seconds and packet loss is at most `<MAX_LOSS_PCT>` percent, as asserted by the check in step 3; any excess fails the test. Connectivity is stable for at least 60 seconds after recovery.
- The independent flow outside the breakout group has zero packet loss during the breakout operation; its port remains up with unchanged speed and lanes.
- No unrelated peer configuration is changed, and cleanup restores the recorded baseline state.

### Test case # 8 - Common child recreation and traffic recovery

**Topology:** Isolated T0 or T1 lab DUT with PTF traffic paths and a breakout-capable parent.  
**Breakout mode:** A supported transition where a child has the same name, lanes, and speed in both modes while another child changes.  
**Purpose:** Verify the common child is included in the delete/add plan and that its target-mode configuration and PTF forwarding recover after the disruptive transition. [sonic-utilities PR #2463](https://github.com/sonic-net/sonic-utilities/pull/2463) removed the optimization that skipped deleting such ports; neither continuous link-up nor zero transition loss is required.

#### Prerequisites

- Use a dedicated test-owned lab path, never production traffic. Record the DUT image/utility revision, platform, ASIC namespace, original DUT/fanout modes, child mappings, dependencies, and recovery plan. Confirm the tested image includes the cited change; otherwise mark this case **NOT APPLICABLE**.
- Select two modes advertised for the parent whose platform data identifies the same common-child name, lane set, and speed and at least one changed sibling. If unavailable, mark **NOT APPLICABLE**. Do not infer identity from the name alone.
- Connect PTF ingress to a routed DUT port outside the breakout group and PTF egress to the common child, directly or through a transparently configured fanout. Verify the egress path works in both modes. Use test-owned IP addresses and dependencies only; record any fanout configuration that must be restored.
- Define an approved maximum end-to-end recovery time and transition loss budget before testing. Measure from immediately before removing the common-child test dependency through successful forwarding after it is restored; include DUT and fanout changes. If limits are unavailable, report the measurements as **INFORMATIONAL**, not a pass.

#### Test setup

- DUT/fanout parents: `<BREAKOUT_PARENT>` / `<FANOUT_PARENT>`; original and target modes: `<ORIGINAL_MODE>` / `<TARGET_MODE>` and the corresponding supported fanout modes.
- Common child: `<COMMON_PORT>`, expected `<COMMON_LANES>` and `<COMMON_SPEED>`; changed sibling: `<CHANGED_CHILD>`; mapped fanout child: `<FANOUT_COMMON_CHILD>`.
- PTF ingress and egress interfaces: `<PTF_IN>` / `<PTF_OUT>`; independent DUT ingress: `<DUT_INGRESS>`; common-child test address: `<COMMON_CIDR>`; PTF egress next-hop address: `<PTF_OUT_IP>`.
- Configure the routed test path and PTF addressing/neighbor resolution so PTF sends identifiable, sequence-numbered IPv4 packets via `<DUT_INGRESS>` and receives them through `<COMMON_PORT>` on `<PTF_OUT>`. Use the DUT ingress MAC as destination and verify expected egress MAC rewrite and TTL decrement. The PTF sender and receiver must remain running during the entire measurement; save sequence numbers, send/receive timestamps, and counts. Use the same clock for PTF send and receive timestamps.

#### Test procedure

1. **Record baseline and start PTF traffic**

   Run on the DUT:

   ```text
   show interfaces breakout | sed -n '/"<BREAKOUT_PARENT>": {/,/^    }/p'
   show interfaces breakout current-mode <BREAKOUT_PARENT>
   show interfaces status | grep -E "(^|[[:space:]])<COMMON_PORT>([[:space:]]|$)"
   redis-cli -n 4 HMGET "PORT|<COMMON_PORT>" alias lanes speed index admin_status
   show interfaces counters -i <COMMON_PORT>
   show ip interfaces
   ```

   Compare the current mapping and target platform data. Start the PTF sequence-numbered flow and verify successful matching reception for at least 60 seconds before changing anything. Record baseline loss and counters; abort if the path is not healthy. Record the PTF timestamp just before the dependency removal in step 2.

2. **Change the mode and restore test-owned forwarding**

   Remove the common-child IP and any other dependencies on affected children using the approved test-owned procedure; `-f` can remove dependencies, so record them first. Keep PTF traffic running. On the DUT:

   ```text
   sudo config interface ip remove <COMMON_PORT> <COMMON_CIDR>
   sudo config interface breakout <BREAKOUT_PARENT> '<TARGET_MODE>' -f -y
   ```

   Capture the complete CLI output and exit status. A successful response should list `<COMMON_PORT>` in both the ports-to-delete and ports-to-add plans; the plan is not by itself proof of runtime object recreation. For example, names and speeds depend on the platform:

   ```text
   Ports to be deleted : {"<COMMON_PORT>": "<COMMON_SPEED>"}
   Ports to be added : {"<COMMON_PORT>": "<COMMON_SPEED>"}
   Breakout process got successfully completed.
   ```

   The actual lists also include the other affected children. If the matching fanout needs a mode change, perform it on the **fanout**, restoring its test-owned configuration and starting `<FANOUT_COMMON_CHILD>`. On the DUT, wait for the target common child to exist, then explicitly restore the test IP and admin state; restore any other test-owned configuration needed for forwarding:

   ```text
   sudo config interface startup <COMMON_PORT>
   sudo config interface ip add <COMMON_PORT> <COMMON_CIDR>
   show interfaces breakout current-mode <BREAKOUT_PARENT>
   show interfaces status | grep -E "(^|[[:space:]])<COMMON_PORT>([[:space:]]|$)"
   redis-cli -n 4 HMGET "PORT|<COMMON_PORT>" alias lanes speed index admin_status
   show ip interfaces
   show interfaces counters -i <COMMON_PORT>
   ```

   Poll for the child to become operational and for PTF forwarding to resume, bounded by the approved recovery limit. Collect supported DB/backend event or test-harness operation traces if actual delete/add execution is to be asserted; report runtime recreation as **NOT VERIFIED** if only the CLI plan is available. Delete/add call ordering for a common child is covered by the sonic-utilities unit tests (`tests/config_dpb_test.py`), not by this plan.

3. **Measure recovery and restore baseline**

   Continue PTF traffic for at least 60 seconds after recovery. Compare transmitted and matched received sequences to calculate transition loss and time from the recorded start to the first correctly forwarded packet, then verify no loss during the post-recovery interval. Account for duplicates and out-of-order packets. Take fresh post-recreation counters and verify they increase during the stable interval; counters may reset on recreation and must not be compared as a continuous series across the change. Restore original DUT/fanout modes and all recorded test-owned dependencies, then verify baseline connectivity and configuration.

#### Expected result

- The CLI succeeds and its delete and add plans both include `<COMMON_PORT>`. Runtime deletion and recreation are confirmed only when corresponding execution evidence is collected.
- The target-mode common child has the expected name, lanes, speed, configured admin state and operational link; the requested breakout mode and test-owned IP configuration are present.
- PTF forwarding recovers within the approved end-to-end time and transition loss budget, with zero loss over the 60-second stable interval. Loss or a link flap during the transition is permitted; report actual measurements even if zero.
- The changed siblings match target platform data, and cleanup restores the original DUT/fanout modes and dependencies.

### Test case # 9 - Mixed Channelization on Single Port

**Topology:** T0 and T1  
**Breakout modes:** `2x400G[200G]` → `4x200G[100G]` → `8x100G[50G]` → `1x800G[400G]`  
**Purpose:** Verify that one DUT port and its matching fanout port can transition through multiple breakout modes without reboot, with correct child metadata, IPv4/IPv6 forwarding, and no stale interfaces or L3 bindings.

#### Prerequisites

- Select a DUT parent and matching fanout parent that support all four breakout modes and have compatible optics and cabling.
- The selected ports must not be management or reserved ports.
- Confirm the DUT and fanout parents are initially in `1x800G[400G]`. Record their child mappings, lane/speed metadata, and existing VLAN, PortChannel, IP, and BGP dependencies.
- Confirm the test link is operational before making changes.
- Remove or save any configuration that conflicts with the test. Do not change unrelated live links or BGP neighbors.
- Use one IPv4/IPv6 peer pair throughout the test, and ensure the same address pair is active on only one child at a time.

#### Test setup

- DUT parent: `<InterfaceName>`
- DUT children in `2x400G[200G]`: `<2xChild1>` and `<2xChild2>`
- DUT children in `4x200G[100G]`: `<4xChild1>` through `<4xChild4>`
- DUT children in `8x100G[50G]`: `<8xChild1>` through `<8xChild8>`
- DUT child in `1x800G[400G]`: `<InterfaceName>`
- Fanout parent: `<FanoutInterface>`; record the corresponding child names for each mode.
- T0 IPv4 address pair: `10.0.0.56/31` and `10.0.0.57`
- T0 IPv6 address pair: `fc00::71/126` and `fc00::72`
- T1 IPv4 address pair: `10.0.0.0/31` and `10.0.0.1/31`
- T1 IPv6 address pair: `fc00::1/126` and `fc00::2`
- Record whether the test is T0 PortChannel or T1 routed so the matching L3 configuration is used for every mode.

#### Test procedure

1. **Record the baseline**

   ```text
   show interfaces breakout current-mode <InterfaceName>
   show interfaces status | grep -E "^ +<InterfaceName> "
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"
   redis-cli -n 4 HMGET "PORT|<InterfaceName>" alias lanes index speed admin_status
   show ip interface
   show ipv6 interface
   show interfaces portchannel
   ```

   Record the equivalent breakout mode and port metadata on `<FanoutInterface>`. Save the original configuration for restoration after the test.

2. **Apply and verify `2x400G[200G]`**

   ```text
   sudo config interface breakout <InterfaceName> "<DUT_KEY_2x400G>" -f -y
   sudo config interface breakout <FanoutInterface> "<FANOUT_KEY_2x400G>" -f -y
   sudo config interface startup <2xChild1>
   sudo config interface startup <2xChild2>
   ```

   Start the corresponding fanout children. Verify the mode, child status, and metadata on both devices:

   ```text
   show interfaces breakout current-mode <InterfaceName>
   show interfaces status | grep -E "^ +(<2xChild1>|<2xChild2>) "
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"
   redis-cli -n 4 HMGET "PORT|<2xChild1>" alias lanes index speed admin_status
   redis-cli -n 4 HMGET "PORT|<2xChild2>" alias lanes index speed admin_status
   ```

   Verify that the former child entries are removed. Test IPv4 and IPv6 forwarding through `<2xChild1>` and then `<2xChild2>`, moving the peer link as needed and never leaving the address pair active on both children simultaneously. For T0, use the PortChannel member procedure in Test Case # 2; for T1, add the addresses directly to the selected routed child. Verify:

   ```text
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show ip bgp summary
   show ipv6 bgp summary
   ```

3. **Transition to and verify `4x200G[100G]`**

   Remove the active test IP/PortChannel binding and detach the current DUT and peer child before changing modes. Reconfigure both parents without rebooting:

   ```text
   sudo config interface breakout <InterfaceName> "<DUT_KEY_4x200G>" -f -y
   sudo config interface breakout <FanoutInterface> "<FANOUT_KEY_4x200G>" -f -y
   sudo config interface startup <4xChild1>
   sudo config interface startup <4xChild2>
   sudo config interface startup <4xChild3>
   sudo config interface startup <4xChild4>
   ```

   Start the matching fanout children. Verify all four children are operational and their aliases, lanes, indexes, and speeds match the platform breakout data. Confirm the `2x400G[200G]` child entries and their old L3 bindings are absent. Test IPv4/IPv6 forwarding sequentially through `<4xChild1>` to `<4xChild4>` using the same T0 PortChannel or T1 routed procedure and the ping/BGP checks from step 2. Keep the peer link aligned with the active child.

4. **Transition to and verify `8x100G[50G]`**

   Remove the active test IP/PortChannel binding and detach the current DUT and peer child before changing modes. Reconfigure both parents without rebooting:

   ```text
   sudo config interface breakout <InterfaceName> "<DUT_KEY_8x100G>" -f -y
   sudo config interface breakout <FanoutInterface> "<FANOUT_KEY_8x100G>" -f -y
   ```

   Start all eight DUT children and their matching fanout children. Verify the breakout mode, operational state, and alias/lane/index/speed metadata for every child. Confirm the `4x200G[100G]` child entries and their old L3 bindings are absent. Test IPv4/IPv6 forwarding sequentially through `<8xChild1>` to `<8xChild8>` using the same T0 PortChannel or T1 routed procedure and the ping/BGP checks from step 2. Keep the peer link aligned with the active child and the address pair on only that child.

5. **Restore and verify `1x800G[400G]`**

   Remove the active test IP/PortChannel binding and detach the current child. Restore both parents to the recorded baseline mode, `1x800G[400G]`, and start the DUT and fanout interfaces:

   ```text
   sudo config interface breakout <InterfaceName> "<DUT_KEY_1x800G>" -f -y
   sudo config interface breakout <FanoutInterface> "<FANOUT_KEY_1x800G>" -f -y
   sudo config interface startup <InterfaceName>
   sudo config interface startup <FanoutInterface>
   ```

   Verify the final mode and metadata, confirm no `2x400G`, `4x200G`, or `8x100G` child or stale L3 binding remains, and restore the saved baseline configuration. Verify IPv4/IPv6 connectivity and applicable BGP state after restoration.

#### Expected result

- The DUT and matching fanout transition through all requested modes without a reboot.
- Each mode creates only its expected children; every child is operational and has the platform-expected alias, lane allocation, index, and speed.
- Removed children and stale VLAN, PortChannel, IP, and ConfigDB bindings are absent after every transition.
- IPv4 and IPv6 forwarding succeeds through each child during its assigned turn, and applicable BGP sessions recover to `Established`.
- The same DUT/peer address pair is never active on multiple children simultaneously.
- The DUT, fanout, and saved baseline configuration are restored to `1x800G[400G]` at test completion.

**Expected result:** Every mode transition completes successfully, interfaces are operational, traffic recovers, and no old child or stale L3 binding remains.

### Test case # 10 - Breakout interface flap with L3 configuration (2x400G) for IPv4 and IPv6

**Topology:** T0 and T1  
**Breakout mode:** `2x400G[200G]`  
**Purpose:** Verify IPv4/IPv6 forwarding and interface recovery after flapping each of the two recreated DUT children sequentially.

#### Prerequisites

- Select a supported DUT interface and matching fanout interface with a valid connection and support for `2x400G[200G]`.
- The selected interfaces must not be management or reserved ports.
- Record the original DUT and fanout breakout modes and any existing VLAN, PortChannel, or IP configuration needed for restoration.
- Remove existing VLAN, PortChannel, and IP dependencies from the selected test children before starting.

#### Test setup

- DUT parent: `<InterfaceName>`
- DUT children: `<child1>` and `<child2>`
- Fanout parent: `<FanoutInterface>`
- Fanout children: `<FanoutChild1>` and `<FanoutChild2>`
- T0 IPv4 address pair: `10.0.0.56/31` and `10.0.0.57`
- T0 IPv6 address pair: `fc00::71/126` and `fc00::72`
- T1 IPv4 address pair: `10.0.0.0/31` and `10.0.0.1`
- T1 IPv6 address pair: `fc00::1/126` and `fc00::2`
- Select T0 PortChannel or T1 routed configuration as appropriate. The fanout uses Layer-2 VLAN membership only; do not configure IP addresses on it.

#### Test procedure

1. **Apply breakout on the DUT and fanout**

   ```text
   # Release the live L3 dependency on the parent before breakout. PortChannel101 is the
   # live T0 LAG and is kept; only its member and IP addresses are removed temporarily.
   
   # T0 PortChannel (DUT):
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config portchannel member del PortChannel101 <InterfaceName>
   
   # T1 routed (DUT):
   sudo config interface ip remove <InterfaceName> 10.0.0.0/31
   sudo config interface ip remove <InterfaceName> fc00::1/126
   
   # FANOUT: remove the parent from the test VLAN
   sudo config vlan member del <FanoutVlan> <FanoutInterface>

   sudo config interface breakout <InterfaceName> "<DUT_KEY_2x400G>" -f -y
   sudo config interface breakout <FanoutInterface> "<FANOUT_KEY_2x400G>" -f -y
   sudo config interface startup <child1>
   sudo config interface startup <child2>
   sudo config interface startup <FanoutChild1>
   sudo config interface startup <FanoutChild2>
   ```

2. **Verify breakout state**

   ```text
   show interfaces breakout current-mode <InterfaceName>
   show interfaces status | grep -E "^ +(<child1>|<child2>) "
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"
   redis-cli -n 4 HMGET "PORT|<child1>" alias lanes index speed admin_status
   redis-cli -n 4 HMGET "PORT|<child2>" alias lanes index speed admin_status
   ```

   Verify on the fanout that it is also in `2x400G[200G]` mode and both fanout children are operational.

3. **Configure, flap, and verify both children sequentially**

   Use the same IPv4/IPv6 address pair for both children, but never leave the pair active on both children simultaneously. Apply the DUT IP configuration to the PortChannel for T0 or directly to the routed DUT child for T1. Add/remove the matching fanout VLAN member as each child is tested.

   **T0 PortChannel:**

   ```text
   # PortChannel101 already exists (live T0 LAG, released in step 1); do not re-create it.
   # Reattach it to each breakout child in turn.
   
   # child1
   sudo config portchannel member add PortChannel101 <child1>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild1>
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface shutdown <child1>
   show interfaces status | grep -E "^ +<child1> "
   show interfaces portchannel
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface startup <child1>
   show interfaces status | grep -E "^ +<child1> "
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   sudo config portchannel member del PortChannel101 <child1>
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config vlan member del <FanoutVlan> <FanoutChild1>

   # child2
   sudo config portchannel member add PortChannel101 <child2>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild2>
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface shutdown <child2>
   show interfaces status | grep -E "^ +<child2> "
   show interfaces portchannel
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface startup <child2>
   show interfaces status | grep -E "^ +<child2> "
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary
   ```

   **T1 routed:**

   ```text
   # child1
   sudo config interface ip add <child1> 10.0.0.0/31
   sudo config interface ip add <child1> fc00::1/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild1>
   # T1: resolve both peers from <child1> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child1> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child1> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child1>
   ping6 -c 10 <PEER_IPV6> -I <child1>
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface shutdown <child1>
   show interfaces status | grep -E "^ +<child1> "
   show ip interface
   show ipv6 interface
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface startup <child1>
   show interfaces status | grep -E "^ +<child1> "
   # T1: resolve both peers from <child1> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child1> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child1> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child1>
   ping6 -c 10 <PEER_IPV6> -I <child1>
   show ip bgp summary
   show ipv6 bgp summary

   # child2
   sudo config interface ip remove <child1> 10.0.0.0/31
   sudo config interface ip remove <child1> fc00::1/126
   sudo config vlan member del <FanoutVlan> <FanoutChild1>

   sudo config interface ip add <child2> 10.0.0.0/31
   sudo config interface ip add <child2> fc00::1/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild2>
   # T1: resolve both peers from <child2> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child2> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child2> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child2>
   ping6 -c 10 <PEER_IPV6> -I <child2>
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface shutdown <child2>
   show interfaces status | grep -E "^ +<child2> "
   show ip interface
   show ipv6 interface
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface startup <child2>
   show interfaces status | grep -E "^ +<child2> "
   # T1: resolve both peers from <child2> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child2> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child2> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child2>
   ping6 -c 10 <PEER_IPV6> -I <child2>
   show ip bgp summary
   show ipv6 bgp summary
   ```

4. **Verify final L3 and routing state**

   ```text
   show ip interface
   show ipv6 interface
   show ip route
   show ipv6 route
   show interfaces status | grep -E "^ +(<child1>|<child2>) "
   show interfaces portchannel
   show vlan brief
   ```

   For T0, verify that `<child2>` is the only member of `PortChannel101` and has the final PortChannel IP configuration. For T1, verify the test IP addresses remain only on `<child2>` and have been removed from `<child1>`.

5. **Restore the original configuration**

   Remove the final test IP/PortChannel configuration and fanout VLAN membership as applicable. Restore the recorded DUT and fanout breakout modes, then reapply the saved baseline configuration and verify the restored interface state.

#### Expected result

- The DUT and fanout enter `2x400G[200G]` mode, and both recreated children have the expected lane, alias, index, speed, and operational state.
- IPv4/IPv6 traffic succeeds through `<child1>` and then `<child2>` during their respective turns, with applicable BGP sessions reaching `Established`.
- Both `<child1>` and `<child2>` are independently shut down and started; each returns to the expected operational state.
- For each child, IPv4/IPv6 forwarding and applicable BGP connectivity recover after startup without stale interface or L3 state.
- The same DUT IPv4/IPv6 address pair is configured on only one child at a time; `<child2>` is the final active child before cleanup.
- The original breakout mode and saved configuration are restored when the test completes.
- The child returns up and IPv4/IPv6 forwarding and BGP recover without stale state.

### Test case # 11 - Breakout interface flap with L3 configuration (4x200G) for IPv4 and IPv6

**Topology:** T0 and T1  
**Breakout mode:** `4x200G[100G]`  
**Purpose:** Verify IPv4/IPv6 forwarding and interface recovery after flapping each of the four recreated DUT children sequentially.

#### Prerequisites

- Select an operational, supported DUT interface with a valid DUT-to-fanout connection.
- The interface must not be a management or reserved port.
- Record the DUT parent, fanout parent, pre-breakout mode, and old child ports.
- Remove any existing VLAN, PortChannel, or IP dependency from the selected children before breakout.

#### Test setup

- DUT parent: `<InterfaceName>`
- DUT children: `<child1>`, `<child2>`, `<child3>`, and `<child4>`
- Fanout parent: `<FanoutInterface>`
- Fanout children: `<FanoutChild1>` through `<FanoutChild4>`
- T0 IPv4 address pair: `10.0.0.56/31` and `10.0.0.57`
- T0 IPv6 address pair: `fc00::71/126` and `fc00::72`
- T1 IPv4 address pair: `10.0.0.0/31` and `10.0.0.1`
- T1 IPv6 address pair: `fc00::1/126` and `fc00::2`
- Select T0 PortChannel or T1 routed configuration as appropriate. The fanout uses Layer-2 VLAN membership only; do not configure IP addresses on it.

#### Test procedure

1. **Apply the breakout**

   ```text
   # Release the live L3 dependency on the parent before breakout. PortChannel101 is the
   # live T0 LAG and is kept; only its member and IP addresses are removed temporarily.
   # T0 PortChannel (DUT):
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config portchannel member del PortChannel101 <InterfaceName>
   
   # T1 routed (DUT):
   sudo config interface ip remove <InterfaceName> 10.0.0.0/31
   sudo config interface ip remove <InterfaceName> fc00::1/126
   # FANOUT: remove the parent from the test VLAN
   sudo config vlan member del <FanoutVlan> <FanoutInterface>

   sudo config interface breakout <InterfaceName> "<DUT_KEY_4x200G>" -f -y
   sudo config interface breakout <FanoutInterface> "<FANOUT_KEY_4x200G>" -f -y

   sudo config interface startup <child1>
   sudo config interface startup <child2>
   sudo config interface startup <child3>
   sudo config interface startup <child4>

   sudo config interface startup <FanoutChild1>
   sudo config interface startup <FanoutChild2>
   sudo config interface startup <FanoutChild3>
   sudo config interface startup <FanoutChild4>
   ```

2. **Verify breakout state**

   ```text
   show interfaces breakout current-mode <InterfaceName>
   show interfaces status | grep -E "^ +(<child1>|<child2>|<child3>|<child4>) "

   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"
   redis-cli -n 4 HMGET "PORT|<child1>" alias lanes index speed admin_status
   redis-cli -n 4 HMGET "PORT|<child2>" alias lanes index speed admin_status
   redis-cli -n 4 HMGET "PORT|<child3>" alias lanes index speed admin_status
   redis-cli -n 4 HMGET "PORT|<child4>" alias lanes index speed admin_status
   ```

   Verify on the fanout that it is also in `4x200G[100G]` mode and all four fanout children are operational.

3. **Configure, flap, and verify each child sequentially**

   Use the same IPv4/IPv6 address pair for all four children, but never leave the pair active on more than one child at the same time. Apply the DUT IP configuration to the PortChannel for T0 or directly to the routed DUT child for T1. Add/remove the corresponding fanout VLAN membership as each child is tested.

   **T0 PortChannel:**

   ```text

   # PortChannel101 already exists (live T0 LAG, released in step 1); do not re-create it.
   # Reattach it to each breakout child in turn.

   # child1
   sudo config portchannel member add PortChannel101 <child1>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild1>

   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface shutdown <child1>
   show interfaces status | grep -E "^ +<child1> "
   show interfaces portchannel
   show ip bgp summary
   show ipv6 bgp summary
   
   sudo config interface startup <child1>
   show interfaces status | grep -E "^ +<child1> "
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   sudo config portchannel member del PortChannel101 <child1>
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config vlan member del <FanoutVlan> <FanoutChild1>

   # child2
   sudo config portchannel member add PortChannel101 <child2>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126
   
   sudo config vlan member add -u <FanoutVlan> <FanoutChild2>

   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface shutdown <child2>
   show interfaces status | grep -E "^ +<child2> "
   show interfaces portchannel
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface startup <child2>
   show interfaces status | grep -E "^ +<child2> "
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   sudo config portchannel member del PortChannel101 <child2>
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126

   sudo config vlan member del <FanoutVlan> <FanoutChild2>

   # child3
   sudo config portchannel member add PortChannel101 <child3>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild3>
  
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface shutdown <child3>
   show interfaces status | grep -E "^ +<child3> "
   show interfaces portchannel
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface startup <child3>
   show interfaces status | grep -E "^ +<child3> "
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   sudo config portchannel member del PortChannel101 <child3>
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config vlan member del <FanoutVlan> <FanoutChild3>

   # child4
   sudo config portchannel member add PortChannel101 <child4>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild4>

   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface shutdown <child4>
   show interfaces status | grep -E "^ +<child4> "
   show interfaces portchannel
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface startup <child4>
   show interfaces status | grep -E "^ +<child4> "
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary
   ```

   Leave `<child4>` attached as the final active T0 child.

   **T1 routed:**

   ```text
   # child1

   sudo config interface ip add <child1> 10.0.0.0/31
   sudo config interface ip add <child1> fc00::1/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild1>

   # T1: resolve both peers from <child1> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child1> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child1> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child1>
   ping6 -c 10 <PEER_IPV6> -I <child1>
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface shutdown <child1>
   show interfaces status | grep -E "^ +<child1> "
   show ip interface
   show ipv6 interface
   show ip bgp summary
   show ipv6 bgp summary
   
   sudo config interface startup <child1>
   show interfaces status | grep -E "^ +<child1> "
   # T1: resolve both peers from <child1> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child1> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child1> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child1>
   ping6 -c 10 <PEER_IPV6> -I <child1>
   show ip bgp summary
   show ipv6 bgp summary

   # child2

   sudo config interface ip remove <child1> 10.0.0.0/31
   sudo config interface ip remove <child1> fc00::1/126
   sudo config vlan member del <FanoutVlan> <FanoutChild1>

   sudo config interface ip add <child2> 10.0.0.0/31
   sudo config interface ip add <child2> fc00::1/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild2>

   # T1: resolve both peers from <child2> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child2> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child2> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child2>
   ping6 -c 10 <PEER_IPV6> -I <child2>

   show ip bgp summary
   show ipv6 bgp summary
   
   sudo config interface shutdown <child2>
   show interfaces status | grep -E "^ +<child2> "
   show ip interface
   show ipv6 interface
   show ip bgp summary
   show ipv6 bgp summary
   
   sudo config interface startup <child2>
   show interfaces status | grep -E "^ +<child2> "
   # T1: resolve both peers from <child2> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child2> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child2> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child2>
   ping6 -c 10 <PEER_IPV6> -I <child2>
   show ip bgp summary
   show ipv6 bgp summary

   # child3

   sudo config interface ip remove <child2> 10.0.0.0/31
   sudo config interface ip remove <child2> fc00::1/126
   sudo config vlan member del <FanoutVlan> <FanoutChild2>

   sudo config interface ip add <child3> 10.0.0.0/31
   sudo config interface ip add <child3> fc00::1/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild3>

   # T1: resolve both peers from <child3> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child3> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child3> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child3>
   ping6 -c 10 <PEER_IPV6> -I <child3>

   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface shutdown <child3>
   show interfaces status | grep -E "^ +<child3> "
   show ip interface
   show ipv6 interface
   show ip bgp summary
   show ipv6 bgp summary
   
   sudo config interface startup <child3>
   show interfaces status | grep -E "^ +<child3> "
   # T1: resolve both peers from <child3> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child3> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child3> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child3>
   ping6 -c 10 <PEER_IPV6> -I <child3>
   show ip bgp summary
   show ipv6 bgp summary

   # child4

   sudo config interface ip remove <child3> 10.0.0.0/31
   sudo config interface ip remove <child3> fc00::1/126
   sudo config vlan member del <FanoutVlan> <FanoutChild3>
   
   sudo config interface ip add <child4> 10.0.0.0/31
   sudo config interface ip add <child4> fc00::1/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild4>

   # T1: resolve both peers from <child4> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child4> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child4> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child4>
   ping6 -c 10 <PEER_IPV6> -I <child4>
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface shutdown <child4>
   show interfaces status | grep -E "^ +<child4> "
   show ip interface
   show ipv6 interface
   show ip bgp summary
   show ipv6 bgp summary
   
   sudo config interface startup <child4>
   show interfaces status | grep -E "^ +<child4> "
   # T1: resolve both peers from <child4> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child4> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child4> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child4>
   ping6 -c 10 <PEER_IPV6> -I <child4>
   show ip bgp summary
   show ipv6 bgp summary
   ```

   Leave `<child4>` configured as the final active T1 child.

4. **Verify final L3 and routing state**

   ```text
   show ip interface
   show ipv6 interface
   show ip route
   show ipv6 route
   show interfaces status | grep -E "^ +(<child1>|<child2>|<child3>|<child4>) "
   show interfaces portchannel
   show vlan brief
   ```

   For T0, verify that `<child4>` is the only member of `PortChannel101` and has the final PortChannel IP configuration. For T1, verify the test IP addresses remain only on `<child4>` and have been removed from `<child1>`, `<child2>`, and `<child3>`.

5. **Repeat breakout verification**

   ```text
   show interfaces breakout current-mode <InterfaceName>
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"
   redis-cli -n 4 HMGET "PORT|<child1>" alias lanes index speed
   redis-cli -n 4 HMGET "PORT|<child2>" alias lanes index speed
   redis-cli -n 4 HMGET "PORT|<child3>" alias lanes index speed
   redis-cli -n 4 HMGET "PORT|<child4>" alias lanes index speed
   ```

   Repeat the relevant checks on the fanout.

6. **Restore the original configuration**

   Remove the final test IP/PortChannel configuration and fanout VLAN membership as applicable. Restore the recorded DUT and fanout breakout modes, then reapply the saved baseline configuration and verify the restored interface state.

#### Expected result

- The DUT and fanout are in `4x200G[100G]` mode, and all four children have the expected lane, alias, index, speed, and operational state.
- IPv4/IPv6 traffic succeeds through `<child1>` to `<child4>` sequentially, with applicable BGP sessions reaching `Established`.
- Each of the four children is shut down and started independently and returns to the expected operational state.
- IPv4/IPv6 forwarding and applicable BGP connectivity recover after each child startup without stale interface or L3 state.
- The same DUT IPv4/IPv6 address pair is configured on only one child at a time; `<child4>` is the final active child before cleanup.
- The original breakout mode and saved configuration are restored when the test completes.

### Test case # 12 - Breakout interface flap with L3 configuration (8x100G) on Random Interface for IPv4 and IPv6

**Topology:** T0 and T1  
**Breakout mode:** `8x100G[50G]`  
**Purpose:** Verify IPv4/IPv6 forwarding and interface recovery after flapping each of the eight recreated DUT children sequentially.

#### Prerequisites

- Select an operational, supported DUT interface with a valid DUT-to-fanout connection.
- The interface must not be a management or reserved port.
- Record the DUT parent, fanout parent, pre-breakout mode, and old child ports.
- Remove any existing VLAN, PortChannel, or IP dependency from the selected children before breakout.

#### Test setup

- DUT parent: `<InterfaceName>`
- DUT children: `<child1>` through `<child8>`
- Fanout parent: `<FanoutInterface>`
- Fanout children: `<FanoutChild1>` through `<FanoutChild8>`
- T0 IPv4 address pair: `10.0.0.56/31` and `10.0.0.57`
- T0 IPv6 address pair: `fc00::71/126` and `fc00::72`
- T1 IPv4 address pair: `10.0.0.0/31` and `10.0.0.1`
- T1 IPv6 address pair: `fc00::1/126` and `fc00::2`
- Select T0 PortChannel or T1 routed configuration as appropriate. The fanout uses Layer-2 VLAN membership only; do not configure IP addresses on it.

#### Test procedure

1. **Apply the breakout**

   ```text
   # Release the live L3 dependency on the parent before breakout. PortChannel101 is the
   # live T0 LAG and is kept; only its member and IP addresses are removed temporarily.
   
   # T0 PortChannel (DUT):
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config portchannel member del PortChannel101 <InterfaceName>
   
   # T1 routed (DUT):
   sudo config interface ip remove <InterfaceName> 10.0.0.0/31
   sudo config interface ip remove <InterfaceName> fc00::1/126

   # FANOUT: remove the parent from the test VLAN
   sudo config vlan member del <FanoutVlan> <FanoutInterface>

   sudo config interface breakout <InterfaceName> "<DUT_KEY_8x100G>" -f -y
   sudo config interface breakout <FanoutInterface> "<FANOUT_KEY_8x100G>" -f -y

   sudo config interface startup <child1>
   sudo config interface startup <child2>
   sudo config interface startup <child3>
   sudo config interface startup <child4>
   sudo config interface startup <child5>
   sudo config interface startup <child6>
   sudo config interface startup <child7>
   sudo config interface startup <child8>

   sudo config interface startup <FanoutChild1>
   sudo config interface startup <FanoutChild2>
   sudo config interface startup <FanoutChild3>
   sudo config interface startup <FanoutChild4>
   sudo config interface startup <FanoutChild5>
   sudo config interface startup <FanoutChild6>
   sudo config interface startup <FanoutChild7>
   sudo config interface startup <FanoutChild8>
   ```

2. **Verify breakout state**

   ```text
   show interfaces breakout current-mode <InterfaceName>
   show interfaces status | grep -E "^ +(<child1>|<child2>|<child3>|<child4>|<child5>|<child6>|<child7>|<child8>) "
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"

   for p in <child1> <child2> <child3> <child4> <child5> <child6> <child7> <child8>; do
     echo "== $p"
     redis-cli -n 4 HMGET "PORT|$p" alias lanes index speed admin_status
   done
   ```

   Verify on the fanout that it is also in `8x100G[50G]` mode and all eight fanout children are operational.

3. **Configure, flap, and verify each child sequentially**

   Use the same IPv4/IPv6 address pair for all eight children, but never leave the pair active on more than one child at the same time. Follow the order `<child1>`/`<FanoutChild1>` through `<child8>`/`<FanoutChild8>`. The fanout is Layer 2 only: add and remove untagged VLAN membership for the matching child; do not configure fanout IP addresses or add peer deployment commands. For every child, first verify traffic, flap only that DUT child, then verify the interface, traffic, and applicable BGP sessions recover before moving on.

   **T0 PortChannel:**

   ```text
   # PortChannel101 already exists (live T0 LAG, released in step 1); do not re-create it.
   # Reattach it to each breakout child in turn.

   # child1 — DUT
   
   sudo config portchannel member add PortChannel101 <child1>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126
   
   # child1 — FANOUT
   
   sudo config vlan member add -u <FanoutVlan> <FanoutChild1>
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show ip bgp summary
   show ipv6 bgp summary
   
   # Flap child1 — DUT
   sudo config interface shutdown <child1>
   show interfaces status | grep -E "^ +<child1> "
   show interfaces portchannel
   
   sudo config interface startup <child1>
   show interfaces status | grep -E "^ +<child1> "
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show ip bgp summary
   show ipv6 bgp summary

   # Move DUT and FANOUT from child1 to child2
   
   sudo config portchannel member del PortChannel101 <child1>
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config vlan member del <FanoutVlan> <FanoutChild1>

   # child2 — DUT and FANOUT
   
   sudo config portchannel member add PortChannel101 <child2>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild2>
   
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary
   
   sudo config interface shutdown <child2>
   show interfaces status | grep -E "^ +<child2> "
   show interfaces portchannel

   sudo config interface startup <child2>
   show interfaces status | grep -E "^ +<child2> "
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   # Move DUT and FANOUT from child2 to child3
   
   sudo config portchannel member del PortChannel101 <child2>
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config vlan member del <FanoutVlan> <FanoutChild2>
   
   # child3 — DUT and FANOUT
   
   sudo config portchannel member add PortChannel101 <child3>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild3>
   
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary
   
   sudo config interface shutdown <child3>
   show interfaces status | grep -E "^ +<child3> "
   show interfaces portchannel

   sudo config interface startup <child3>
   show interfaces status | grep -E "^ +<child3> "
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   # Move DUT and FANOUT from child3 to child4
   
   sudo config portchannel member del PortChannel101 <child3>
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config vlan member del <FanoutVlan> <FanoutChild3>
   
   # child4 — DUT and FANOUT
   
   sudo config portchannel member add PortChannel101 <child4>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild4>
   
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface shutdown <child4>
   show interfaces status | grep -E "^ +<child4> "
   show interfaces portchannel
   
   sudo config interface startup <child4>
   show interfaces status | grep -E "^ +<child4> "
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   # Move DUT and FANOUT from child4 to child5
   
   sudo config portchannel member del PortChannel101 <child4>
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config vlan member del <FanoutVlan> <FanoutChild4>
   
   # child5 — DUT and FANOUT
   
   sudo config portchannel member add PortChannel101 <child5>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild5>

   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary
   
   sudo config interface shutdown <child5>
   show interfaces status | grep -E "^ +<child5> "
   show interfaces portchannel

   sudo config interface startup <child5>
   show interfaces status | grep -E "^ +<child5> "
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   # Move DUT and FANOUT from child5 to child6
   
   sudo config portchannel member del PortChannel101 <child5>
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config vlan member del <FanoutVlan> <FanoutChild5>
   
   # child6 — DUT and FANOUT
   
   sudo config portchannel member add PortChannel101 <child6>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild6>
   
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface shutdown <child6>
   show interfaces status | grep -E "^ +<child6> "
   show interfaces portchannel

   sudo config interface startup <child6>
   show interfaces status | grep -E "^ +<child6> "
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   # Move DUT and FANOUT from child6 to child7
   
   sudo config portchannel member del PortChannel101 <child6>
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config vlan member del <FanoutVlan> <FanoutChild6>
   
   # child7 — DUT and FANOUT
   
   sudo config portchannel member add PortChannel101 <child7>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild7>

   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary
   
   sudo config interface shutdown <child7>
   show interfaces status | grep -E "^ +<child7> "
   show interfaces portchannel

   sudo config interface startup <child7>
   show interfaces status | grep -E "^ +<child7> "
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show ip bgp summary
   show ipv6 bgp summary

   # Move DUT and FANOUT from child7 to child8
   
   sudo config portchannel member del PortChannel101 <child7>
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config vlan member del <FanoutVlan> <FanoutChild7>
   
   # child8 — DUT and FANOUT
   
   sudo config portchannel member add PortChannel101 <child8>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild8>

   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface shutdown <child8>
   show interfaces status | grep -E "^ +<child8> "
   show interfaces portchannel

   sudo config interface startup <child8>
   show interfaces status | grep -E "^ +<child8> "
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show ip bgp summary
   show ipv6 bgp summary
   ```

   Leave `<child8>` attached as the final active T0 child. Do not remove its PortChannel configuration or fanout VLAN membership until cleanup.

   **T1 routed:**

   For each child below, configure the DUT routed interface and the matching fanout VLAN member, verify traffic/BGP, flap that child, and repeat the recovery checks. Before configuring the next child, remove the current DUT IP addresses and fanout VLAN membership. Do not assign IP addresses to the fanout.

   ```text
   # child1 — DUT and FANOUT
   
   sudo config interface ip add <child1> 10.0.0.0/31
   sudo config interface ip add <child1> fc00::1/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild1>

   # T1: resolve both peers from <child1> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child1> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child1> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child1>
   ping6 -c 10 <PEER_IPV6> -I <child1>
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface shutdown <child1>
   show interfaces status | grep -E "^ +<child1> "
   show ip interface
   show ipv6 interface
   
   sudo config interface startup <child1>
   show interfaces status | grep -E "^ +<child1> "
   # T1: resolve both peers from <child1> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child1> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child1> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child1>
   ping6 -c 10 <PEER_IPV6> -I <child1>
   show ip bgp summary
   show ipv6 bgp summary

   # Move DUT and FANOUT from child1 to child2
   
   sudo config interface ip remove <child1> 10.0.0.0/31
   sudo config interface ip remove <child1> fc00::1/126
   sudo config vlan member del <FanoutVlan> <FanoutChild1>
   
   # child2 — DUT and FANOUT
   
   sudo config interface ip add <child2> 10.0.0.0/31
   sudo config interface ip add <child2> fc00::1/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild2>

   # T1: resolve both peers from <child2> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child2> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child2> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child2>
   ping6 -c 10 <PEER_IPV6> -I <child2>
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface shutdown <child2>
   show interfaces status | grep -E "^ +<child2> "
   show ip interface
   show ipv6 interface
   
   sudo config interface startup <child2>
   show interfaces status | grep -E "^ +<child2> "
   # T1: resolve both peers from <child2> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child2> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child2> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child2>
   ping6 -c 10 <PEER_IPV6> -I <child2>
   show ip bgp summary
   show ipv6 bgp summary

   # Move DUT and FANOUT from child2 to child3
   
   sudo config interface ip remove <child2> 10.0.0.0/31
   sudo config interface ip remove <child2> fc00::1/126
   sudo config vlan member del <FanoutVlan> <FanoutChild2>
   
   # child3 — DUT and FANOUT
   
   sudo config interface ip add <child3> 10.0.0.0/31
   sudo config interface ip add <child3> fc00::1/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild3>

   # T1: resolve both peers from <child3> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child3> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child3> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child3>
   ping6 -c 10 <PEER_IPV6> -I <child3>
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface shutdown <child3>
   show interfaces status | grep -E "^ +<child3> "
   show ip interface
   show ipv6 interface
   
   sudo config interface startup <child3>
   show interfaces status | grep -E "^ +<child3> "
   # T1: resolve both peers from <child3> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child3> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child3> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child3>
   ping6 -c 10 <PEER_IPV6> -I <child3>
   show ip bgp summary
   show ipv6 bgp summary

   # Move DUT and FANOUT from child3 to child4
   
   sudo config interface ip remove <child3> 10.0.0.0/31
   sudo config interface ip remove <child3> fc00::1/126
   sudo config vlan member del <FanoutVlan> <FanoutChild3>
   
   # child4 — DUT and FANOUT
   
   sudo config interface ip add <child4> 10.0.0.0/31
   sudo config interface ip add <child4> fc00::1/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild4>

   # T1: resolve both peers from <child4> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child4> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child4> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child4>
   ping6 -c 10 <PEER_IPV6> -I <child4>
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface shutdown <child4>
   show interfaces status | grep -E "^ +<child4> "
   show ip interface
   show ipv6 interface
   
   sudo config interface startup <child4>
   show interfaces status | grep -E "^ +<child4> "
   # T1: resolve both peers from <child4> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child4> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child4> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child4>
   ping6 -c 10 <PEER_IPV6> -I <child4>
   show ip bgp summary
   show ipv6 bgp summary

   # Move DUT and FANOUT from child4 to child5
   
   sudo config interface ip remove <child4> 10.0.0.0/31
   sudo config interface ip remove <child4> fc00::1/126
   sudo config vlan member del <FanoutVlan> <FanoutChild4>
   
   # child5 — DUT and FANOUT
   
   sudo config interface ip add <child5> 10.0.0.0/31
   sudo config interface ip add <child5> fc00::1/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild5>

   # T1: resolve both peers from <child5> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child5> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child5> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child5>
   ping6 -c 10 <PEER_IPV6> -I <child5>
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface shutdown <child5>
   show interfaces status | grep -E "^ +<child5> "
   show ip interface
   show ipv6 interface
   
   sudo config interface startup <child5>
   show interfaces status | grep -E "^ +<child5> "
   # T1: resolve both peers from <child5> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child5> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child5> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child5>
   ping6 -c 10 <PEER_IPV6> -I <child5>
   show ip bgp summary
   show ipv6 bgp summary

   # Move DUT and FANOUT from child5 to child6
   
   sudo config interface ip remove <child5> 10.0.0.0/31
   sudo config interface ip remove <child5> fc00::1/126
   sudo config vlan member del <FanoutVlan> <FanoutChild5>
   
   # child6 — DUT and FANOUT
   
   sudo config interface ip add <child6> 10.0.0.0/31
   sudo config interface ip add <child6> fc00::1/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild6>

   # T1: resolve both peers from <child6> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child6> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child6> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child6>
   ping6 -c 10 <PEER_IPV6> -I <child6>
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface shutdown <child6>
   show interfaces status | grep -E "^ +<child6> "
   show ip interface
   show ipv6 interface
   
   sudo config interface startup <child6>
   show interfaces status | grep -E "^ +<child6> "
   # T1: resolve both peers from <child6> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child6> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child6> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child6>
   ping6 -c 10 <PEER_IPV6> -I <child6>
   show ip bgp summary
   show ipv6 bgp summary

   # Move DUT and FANOUT from child6 to child7
   
   sudo config interface ip remove <child6> 10.0.0.0/31
   sudo config interface ip remove <child6> fc00::1/126
   sudo config vlan member del <FanoutVlan> <FanoutChild6>
   
   # child7 — DUT and FANOUT
   
   sudo config interface ip add <child7> 10.0.0.0/31
   sudo config interface ip add <child7> fc00::1/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild7>

   # T1: resolve both peers from <child7> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child7> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child7> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child7>
   ping6 -c 10 <PEER_IPV6> -I <child7>
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface shutdown <child7>
   show interfaces status | grep -E "^ +<child7> "
   show ip interface
   show ipv6 interface
   
   sudo config interface startup <child7>
   show interfaces status | grep -E "^ +<child7> "
   # T1: resolve both peers from <child7> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child7> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child7> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child7>
   ping6 -c 10 <PEER_IPV6> -I <child7>
   show ip bgp summary
   show ipv6 bgp summary

   # Move DUT and FANOUT from child7 to child8
   sudo config interface ip remove <child7> 10.0.0.0/31
   sudo config interface ip remove <child7> fc00::1/126
   sudo config vlan member del <FanoutVlan> <FanoutChild7>

   # child8 — DUT and FANOUT
   sudo config interface ip add <child8> 10.0.0.0/31
   sudo config interface ip add <child8> fc00::1/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild8>
   
   # T1: resolve both peers from <child8> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child8> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child8> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child8>
   ping6 -c 10 <PEER_IPV6> -I <child8>
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface shutdown <child8>
   show interfaces status | grep -E "^ +<child8> "
   show ip interface
   show ipv6 interface
   
   sudo config interface startup <child8>
   show interfaces status | grep -E "^ +<child8> "
   # T1: resolve both peers from <child8> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child8> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child8> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <child8>
   ping6 -c 10 <PEER_IPV6> -I <child8>
   show ip bgp summary
   show ipv6 bgp summary
   ```

   Leave `<child8>` configured as the final active T1 child. Do not remove its DUT addresses or fanout VLAN membership until cleanup.

4. **Verify final L3 and routing state**

   ```text
   show ip interface
   show ipv6 interface
   show ip route
   show ipv6 route
   show interfaces status | grep -E "^ +(<child1>|<child2>|<child3>|<child4>|<child5>|<child6>|<child7>|<child8>) "
   show interfaces portchannel
   show vlan brief
   ```

   For T0, verify that `<child8>` is the only member of `PortChannel101` and has the final PortChannel IP configuration. For T1, verify the test IP addresses remain only on `<child8>` and have been removed from `<child1>` through `<child7>`.

5. **Repeat breakout verification**

   ```text
   show interfaces breakout current-mode <InterfaceName>
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"

   for p in <child1> <child2> <child3> <child4> <child5> <child6> <child7> <child8>; do
     redis-cli -n 4 HMGET "PORT|$p" alias lanes index speed
   done
   ```

   Repeat the relevant checks on the fanout.

6. **Restore the original configuration**

   Remove the final test IP/PortChannel configuration and fanout VLAN membership as applicable. Restore the recorded DUT and fanout breakout modes, then reapply the saved baseline configuration and verify the restored interface state.

#### Expected result

- The DUT and fanout are in `8x100G[50G]` mode, and all eight children have the expected lane, alias, index, speed, and operational state.
- IPv4/IPv6 traffic succeeds through `<child1>` to `<child8>` sequentially, with applicable BGP sessions reaching `Established`.
- Each of the eight children is shut down and started independently and returns to the expected operational state.
- IPv4/IPv6 forwarding and applicable BGP connectivity recover after each child startup without stale interface or L3 state.
- The same DUT IPv4/IPv6 address pair is configured on only one child at a time; `<child8>` is the final active child before cleanup.
- The original breakout mode and saved configuration are restored when the test completes.
- The interface returns up and L3 connectivity, traffic, and applicable BGP recover successfully.

### Test case # 13 - Breakout Interface Flap with L3 Configuration (1x800G) on Random Interface for IPv4 and IPv6

**Topology:** T0 and T1  
**Breakout mode:** `1x800G[400G]`  
**Purpose:** Verify IPv4/IPv6 forwarding and L3/BGP recovery after flapping the recreated 800G DUT interface.

#### Prerequisites

- Select an operational, supported DUT parent and matching fanout parent with a valid connection and support for `1x800G[400G]`.
- The selected interfaces must not be management or reserved ports.
- Record the original DUT and fanout breakout modes, child mappings, and any VLAN, PortChannel, or IP configuration needed for restoration.
- Remove existing VLAN, PortChannel, and IP dependencies from the selected test interfaces before starting.

#### Test setup

- DUT parent and `1x800G[400G]` child: `<InterfaceName>`
- Fanout parent and corresponding child: `<FanoutInterface>`
- T0 IPv4 address pair: `10.0.0.56/31` and `10.0.0.57`
- T0 IPv6 address pair: `fc00::71/126` and `fc00::72`
- T1 IPv4 address pair: `10.0.0.0/31` and `10.0.0.1`
- T1 IPv6 address pair: `fc00::1/126` and `fc00::2`
- Select T0 PortChannel or T1 routed configuration as appropriate. The fanout uses Layer-2 VLAN membership only; do not configure IP addresses on it or add peer deployment configuration.

#### Test procedure

1. **Apply the breakout**

   ```text
   # Release the live L3 dependency on the parent before breakout. PortChannel101 is the
   # live T0 LAG and is kept; only its member and IP addresses are removed temporarily.
   
   # T0 PortChannel (DUT):
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config portchannel member del PortChannel101 <InterfaceName>
   
   # T1 routed (DUT):
   sudo config interface ip remove <InterfaceName> 10.0.0.0/31
   sudo config interface ip remove <InterfaceName> fc00::1/126

   # FANOUT: remove the parent from the test VLAN
   sudo config vlan member del <FanoutVlan> <FanoutInterface>

   sudo config interface breakout <InterfaceName> "<DUT_KEY_1x800G>" -f -y
   sudo config interface breakout <FanoutInterface> "<FANOUT_KEY_1x800G>" -f -y

   sudo config interface startup <InterfaceName>
   sudo config interface startup <FanoutInterface>
   ```

2. **Verify breakout state**

   ```text
   show interfaces breakout current-mode <InterfaceName>
   show interfaces status | grep -E "^ +<InterfaceName> "
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"
   redis-cli -n 4 HMGET "PORT|<InterfaceName>" alias lanes index speed admin_status
   redis-cli -n 4 KEYS "PORT|Ethernet*"
   ```

   Verify on the fanout that it is also in `1x800G[400G]` mode and that `<FanoutInterface>` is operational.

3. **Configure IPv4/IPv6 and verify initial forwarding**

   **T0 PortChannel:**

   ```text
   # PortChannel101 already exists (live T0 LAG, released in step 1); reattach it to the recreated interface
   sudo config portchannel member add PortChannel101 <InterfaceName>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126
   sudo config vlan member add -u <FanoutVlan> <FanoutInterface>
   
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary
   show ip interface
   show ipv6 interface
   show ip route
   show ipv6 route

   ```

   **T1 routed:**

   ```text
   sudo config interface ip add <InterfaceName> 10.0.0.0/31
   sudo config interface ip add <InterfaceName> fc00::1/126
   sudo config vlan member add -u <FanoutVlan> <FanoutInterface>

   # T1: resolve both peers from <InterfaceName> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<InterfaceName> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<InterfaceName> '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4> -I <InterfaceName>
   ping6 -c 10 <PEER_IPV6> -I <InterfaceName>
   show ip bgp summary
   show ipv6 bgp summary
   show ip interface
   show ipv6 interface
   show ip route
   show ipv6 route
   ```

   For T1, use `ping -c 10 <PEER_IPV4> -I <InterfaceName>` and `ping6 -c 10 <PEER_IPV6> -I <InterfaceName>`. Verify applicable BGP sessions are `Established` before the flap.

4. **Flap the 800G DUT interface and verify recovery**

   ```text
   sudo config interface shutdown <InterfaceName>
   show interfaces status | grep -E "^ +<InterfaceName> "
   show interfaces portchannel
   show ip interface
   show ipv6 interface
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface startup <InterfaceName>
   show interfaces status | grep -E "^ +<InterfaceName> "
   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 10 <PEER_IPV4>
   ping6 -c 10 <PEER_IPV6>
   show ip bgp summary
   show ipv6 bgp summary
   show ip route
   show ipv6 route
   ```

   For T1, bind both post-startup pings to `<InterfaceName>`. Confirm the interface returns to the expected operational state and applicable IPv4/IPv6 BGP sessions recover to `Established`.

5. **Repeat breakout and L3 verification**

   ```text
   show interfaces breakout current-mode <InterfaceName>
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"
   redis-cli -n 4 HMGET "PORT|<InterfaceName>" alias lanes index speed admin_status
   show interfaces status | grep -E "^ +<InterfaceName> "
   show ip interface
   show ipv6 interface
   show ip route
   show ipv6 route
   ```

   Repeat the relevant breakout and operational-state checks on the fanout.

6. **Restore the original configuration**

   Remove the test IP addresses, PortChannel membership/configuration, and fanout VLAN membership as applicable. Restore the recorded DUT and fanout breakout modes, reapply the saved baseline configuration, and verify the restored interface and traffic state.

#### Expected result

- The DUT and fanout are in `1x800G[400G]` mode and the logical interface has the expected alias, lanes, index, speed, and operational state.
- IPv4/IPv6 traffic and applicable BGP sessions are healthy before the flap.
- The DUT interface transitions down and returns to the expected operational state after startup.
- IPv4/IPv6 forwarding and applicable BGP sessions recover after the flap without stale interface or L3 state.
- T0 retains the test IP configuration on `PortChannel101`; T1 retains it directly on `<InterfaceName>` until cleanup.
- The original breakout modes and saved configuration are restored when the test completes.`

### Test case # 14 - MTU change on breakout interface on Random Interface for IPv4 and IPv6

**Topology:** T0 and T1  
**Breakout mode:** `2x400G[200G]`  
**Purpose:** Verify MTU enforcement and jumbo-packet recovery on both `2x400G[200G]` children by moving the same IPv4/IPv6 address pair sequentially from `<child1>` to `<child2>`.

#### Prerequisites

- Select an operational, supported DUT parent and matching SONiC fanout parent with a valid connection and support for `2x400G[200G]`.
- The selected interfaces must not be management or reserved ports.
- Record the original DUT/fanout breakout modes, selected child names, configured MTUs, IP bindings, VLAN or PortChannel memberships, and any dependencies needed for restoration.
- Confirm the deployment-provided peer path is operational for IPv4 and IPv6 before the test. Do not create, modify, move, or remove peer VLAN, PortChannel, routed-interface, IP, or BGP configuration.
- Ensure the mapped fanout path supports the jumbo test packet size, and do not assign IP addresses to the fanout.
- Use one address pair at a time; remove it from `<child1>` before applying it to `<child2>`.

#### Test setup

- DUT parent: `<InterfaceName>`
- DUT children: `<child1>` and `<child2>`
- Fanout parent: `<FanoutInterface>`
- Matching fanout children: `<FanoutChild1>` and `<FanoutChild2>`
- T0 IPv4 address pair: `10.0.0.56/31` and `10.0.0.57`
- T0 IPv6 address pair: `fc00::71/126` and `fc00::72`
- T1 IPv4 address pair: `10.0.0.0/31` and `10.0.0.1/31`
- T1 IPv6 address pair: `fc00::1/126` and `fc00::2`
- Baseline DUT MTU: `9100`
- Test DUT MTU: `1500`
- Use the existing T0 PortChannel or T1 routed path. For T0, keep the addresses on the logical PortChannel and move its DUT member between children; for T1, move the addresses directly between routed children.
- For T0, change the LAG MTU by writing the `mtu` field of CONFIG_DB `PORTCHANNEL|PortChannel101` and verify it in APPL_DB `LAG_TABLE:PortChannel101`; `config interface mtu` rejects PortChannels and `PORT_TABLE` holds only physical port MTU.
- Configure only the matching untagged VLAN membership on the SONiC fanout child currently under test.

#### Test procedure

1. **Apply the breakout and start the children**

   ```text
   # Release the live L3 dependency on the parent before breakout. PortChannel101 is the
   # live T0 LAG and is kept; only its member and IP addresses are removed temporarily.
   # T0 PortChannel (DUT):
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config portchannel member del PortChannel101 <InterfaceName>

   # T1 routed (DUT):
   sudo config interface ip remove <InterfaceName> 10.0.0.0/31
   sudo config interface ip remove <InterfaceName> fc00::1/126
   
   # FANOUT: remove the parent from the test VLAN
   sudo config vlan member del <FanoutVlan> <FanoutInterface>

   sudo config interface breakout <InterfaceName> "<DUT_KEY_2x400G>" -f -y
   sudo config interface breakout <FanoutInterface> "<FANOUT_KEY_2x400G>" -f -y

   sudo config interface startup <child1>
   sudo config interface startup <child2>
   sudo config interface startup <FanoutChild1>
   sudo config interface startup <FanoutChild2>
   ```

   Verify both DUT children and the mapped fanout children are operational. Keep the existing deployment-provided peer configuration unchanged.

2. **Verify breakout state and record baseline MTUs**

   ```text
   show interfaces breakout current-mode <InterfaceName>
   show interfaces status | grep -E "^ +(<child1>|<child2>) "
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"
   redis-cli -n 4 HMGET "PORT|<child1>" alias lanes index speed admin_status mtu
   redis-cli -n 4 HMGET "PORT|<child2>" alias lanes index speed admin_status mtu
   redis-cli -n 0 HGET "PORT_TABLE:<child1>" mtu
   redis-cli -n 0 HGET "PORT_TABLE:<child2>" mtu
   ```

   Verify on the fanout that it is also in `2x400G[200G]` mode and both fanout children are operational. Record their MTUs and confirm the mapped paths support the jumbo test size.

3. **Configure and test `<child1>`**

   **T0 PortChannel:**

   ```text
   # PortChannel101 already exists (live T0 LAG, released in step 1); reattach it to the breakout child
   sudo config portchannel member add PortChannel101 <child1>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild1>

   # T0: resolve both peers from PortChannel101 live config (expect 10.0.0.57 / fc00::72)
   PEER_IPV4=$(show ip interfaces   | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=PortChannel101 '$1==l {print $NF; exit}')
   ping -c 5 <PEER_IPV4>
   ping6 -c 5 <PEER_IPV6>
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   ```

   `config interface mtu` accepts physical ports only and rejects `PortChannel101` with `Invalid port`. Set the LAG MTU directly in CONFIG_DB `PORTCHANNEL|PortChannel101`; teammgrd applies it to the LAG netdev and publishes it in APPL_DB `LAG_TABLE`. Read back from `LAG_TABLE`, not `PORT_TABLE`:

   ```text
   sudo sonic-db-cli CONFIG_DB HSET "PORTCHANNEL|PortChannel101" mtu 1500
   redis-cli -n 4 HGET "PORTCHANNEL|PortChannel101" mtu
   redis-cli -n 0 HGET "LAG_TABLE:PortChannel101" mtu
   ip link show PortChannel101 | grep -o "mtu [0-9]*"
   ping <PEER_IPV4> -s 1472 -M do -c 5
   ping <PEER_IPV4> -s 1473 -M do -c 5
   ping6 <PEER_IPV6> -s 1452 -c 5
   ping6 <PEER_IPV6> -s 1453 -c 5
   show interfaces status | grep -E "^ +PortChannel101 "
   show int po
   show ip bgp summary
   show ipv6 bgp summary

   sudo sonic-db-cli CONFIG_DB HSET "PORTCHANNEL|PortChannel101" mtu 9100
   redis-cli -n 4 HGET "PORTCHANNEL|PortChannel101" mtu
   redis-cli -n 0 HGET "LAG_TABLE:PortChannel101" mtu
   ip link show PortChannel101 | grep -o "mtu [0-9]*"
   ping <PEER_IPV4> -s 8972 -M do -c 5
   ping6 <PEER_IPV6> -s 8952 -c 5
   ```

   **T1 routed:**

   ```text
   sudo config interface ip add <child1> 10.0.0.0/31
   sudo config interface ip add <child1> fc00::1/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild1>

   Run ordinary traffic and verify applicable BGP sessions are `Established`. For T1, bind the probes to `<child1>`:

   # T1: resolve both peers from <child1> live config (expect 10.0.0.1 / fc00::2)
   PEER_IPV4=$(show ip interfaces   | awk -v l=<child1> '$1==l {print $NF; exit}')
   PEER_IPV6=$(show ipv6 interfaces | awk -v l=<child1> '$1==l {print $NF; exit}')
   ping -c 5 <PEER_IPV4> -I <child1>
   ping6 -c 5 <PEER_IPV6> -I <child1>
   show ip bgp summary
   show ipv6 bgp summary
   ```

   Change the MTU on `<child1>` and verify the boundary and recovery:

   ```text
   sudo config interface mtu <child1> 1500
   redis-cli -n 0 HGET "PORT_TABLE:<child1>" mtu
   ping <PEER_IPV4> -s 1472 -M do -c 5 -I <child1>
   ping <PEER_IPV4> -s 1473 -M do -c 5 -I <child1>
   ping6 <PEER_IPV6> -s 1452 -c 5 -I <child1>
   ping6 <PEER_IPV6> -s 1453 -c 5 -I <child1>
   show interfaces status | grep -E "^ +<child1> "
   show ip bgp summary
   show ipv6 bgp summary

   sudo config interface mtu <child1> 9100
   redis-cli -n 0 HGET "PORT_TABLE:<child1>" mtu
   ping <PEER_IPV4> -s 8972 -M do -c 5 -I <child1>
   ping6 <PEER_IPV6> -s 8952 -c 5 -I <child1>
   ```

   For T0, run traffic over `PortChannel101` and verify `<child1>` is its only active member.

4. **Move the same address pair to `<child2>` and repeat the MTU test**

   **T0 PortChannel:**

   ```text
   sudo config portchannel member del PortChannel101 <child1>
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config vlan member del <FanoutVlan> <FanoutChild1>

   sudo config portchannel member add PortChannel101 <child2>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild2>
   ```

   **T1 routed:**

   ```text
   sudo config interface ip remove <child1> 10.0.0.0/31
   sudo config interface ip remove <child1> fc00::1/126
   sudo config vlan member del <FanoutVlan> <FanoutChild1>

   sudo config interface ip add <child2> 10.0.0.0/31
   sudo config interface ip add <child2> fc00::1/126
   sudo config vlan member add -u <FanoutVlan> <FanoutChild2>
   ```
   Verify `<child1>` no longer has the test IP binding (T1), or is no longer a PortChannel member (T0). Verify `<FanoutChild1>` is no longer a member of the test VLAN. Then run the same baseline traffic, MTU-1500 boundary checks, MTU-9100 jumbo checks, and applicable BGP checks from step 3 using `<child2>` and `<FanoutChild2>`. For T0, repeat the CONFIG_DB `PORTCHANNEL|PortChannel101` MTU writes and `LAG_TABLE:PortChannel101` readbacks from step 3.

   For T1, use `ping -I <child2>` and `ping6 -I <child2>`. For T0, verify `<child2>` is the active PortChannel member and run traffic over `PortChannel101`. Do not keep the same DUT address pair active on `<child1>` and `<child2>` simultaneously.

5. **Verify final L3, MTU, and breakout state**

   ```text
   show ip interface
   show ipv6 interface
   show ip route
   show ipv6 route
   show ip bgp summary
   show ipv6 bgp summary
   show interfaces status | grep -E "^ +(<child1>|<child2>) "
   show interfaces portchannel
   show vlan brief
   show interfaces breakout current-mode <InterfaceName>
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"
   redis-cli -n 0 HGET "PORT_TABLE:<child1>" mtu
   redis-cli -n 0 HGET "PORT_TABLE:<child2>" mtu
   redis-cli -n 4 HGET "PORTCHANNEL|PortChannel101" mtu
   redis-cli -n 0 HGET "LAG_TABLE:PortChannel101" mtu
   ```

   Verify both children report their recorded baseline MTU (normally `9100`). For T0, verify `PortChannel101` reports the baseline MTU in both CONFIG_DB and `LAG_TABLE`, `<child2>` is the only `PortChannel101` member, and the IP addresses remain on `PortChannel101`. For T1, verify the IP addresses remain only on `<child2>` and are absent from `<child1>`. Applicable BGP sessions must be `Established`.

6. **Restore the original topology configuration**

   Remove the final test IP/PortChannel configuration and fanout VLAN membership as applicable. Restore the recorded DUT and fanout breakout modes, MTUs, memberships, and saved baseline configuration. Verify the restored interface state and ordinary IPv4/IPv6 connectivity. Do not modify the deployment-provided peer configuration.

#### Expected result

- The DUT and fanout are in the matching `2x400G[200G]` mode, with the selected child operational and carrying the expected platform metadata.
- `<child1>` and `<child2>` are each tested independently with the same IPv4/IPv6 address pair, and the pair is never active on both children simultaneously.
- For each child, MTU `1500` permits IPv4 payload 1472 and IPv6 payload 1452; the corresponding one-byte-larger test packets fail at the DUT MTU boundary.
- For each child, restoring MTU `9100` restores IPv4 jumbo payload 8972 and IPv6 jumbo payload 8952 forwarding, along with ordinary IPv4/IPv6 connectivity.
- Applicable IPv4/IPv6 BGP sessions remain `Established` throughout the MTU change and recovery.
- The final test binding is on `<child2>` before cleanup. The original breakout mode, MTUs, memberships, and saved DUT/fanout configuration are restored; the peer configuration remains unchanged.

### Test case # 15 - LLDP neighbors and restart recovery on T0 PortChannel breakout children

**Topology:** T0 PortChannel only  
**Breakout mode:** `4x200G[100G]` with a temporary `2x400G[200G]` transition  
**Purpose:** Verify LLDP neighbor discovery, advertised child alias/description, child flap recovery, LLDP restart recovery, orchagent/SWSS recovery, and stale-entry cleanup while the live T0 `PortChannel101` is recreated over a breakout child.

#### Prerequisites

- Confirm the live T0 PortChannel path is operational and that `InterfaceName` is its live member before testing.
- Select and record the physical DUT parent of `InterfaceName` and the matching SONiC fanout parent.
- Confirm the selected DUT/fanout parents support `4x200G[100G]` and `2x400G[200G]`; neither may be a management or reserved port.
- Confirm LLDP is running and the fanout sends LLDP on each child expected to have a neighbor entry.
- Save the original breakout modes, PortChannel membership/IP state, fanout VLAN membership, child metadata, and LLDP key list for restoration and comparison.
- Keep `PortChannel101`, peer `10.0.0.57`, and the DUT AS unchanged. Do not modify deployment-provided peer configuration.

#### Test setup

- Topology: T0 PortChannel only.
- Live DUT AS: `65100`.
- Live peer: `10.0.0.57`, AS `64600`, name `ARISTA01T1`.
- Live PortChannel: `PortChannel101`.
- Live PortChannel member: `InterfaceName`.
- Physical DUT parent: `<T0_PORTCHANNEL_PARENT>` — the parent of `InterfaceName`.
- Fanout parent: `<T0_FANOUT_PARENT>`.
- Breakout test mode: `4x200G[100G]`.
- Original/restored mode: `1x800G[400G]`.
- Recreated children: `<T0_CHILD1>`–`<T0_CHILD4>`.
- Tested member child: `<T0_CHILD1>`.
- Keep `PortChannel101`, peer `10.0.0.57`, and the DUT AS unchanged throughout the test.

#### Test procedure

##### 1. Record the live baseline
1. Confirm the live PortChannel and breakout state:

   ```text
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface
   show ip bgp summary | grep 10.0.0.57
   ping -c 5 10.0.0.57
   show interfaces breakout current-mode
   ```

2. Confirm that `DUT_INTERFACE` is the live PortChannel member and identify its physical parent:

   ```text
   redis-cli -n 4 HGETALL "PORTCHANNEL_MEMBER|PortChannel101|InterfaceName"
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces status
   ```

   `<T0_PORTCHANNEL_PARENT>` must be the physical parent of `InterfaceName`. Do not break out `PortChannel101` itself.

3. Save LLDP and port metadata:

   ```text
   show lldp table | tee /tmp/lldp_before.txt
   docker exec lldp lldpctl -f json > /tmp/lldpctl_before.json
   redis-cli -n 0 KEYS "LLDP_ENTRY_TABLE:*" | sort | tee /tmp/lldp_keys_before.txt
   redis-cli -n 4 HMGET "PORT|InterfaceName" alias description mtu
   docker exec lldp lldpcli show chassis
   docker exec lldp supervisorctl status
   docker exec lldp lldpcli show running-configuration | head -30
   ls /var/core
   ```

4. On the fanout or peer, record the neighbor associated with the live parent and verify that LLDP is enabled:

   ```text
   show lldp table
   show lldp neighbors
   ```

   At least one fanout port must send LLDP for each child whose LLDP entry is expected.

##### 2. Prepare the live PortChannel breakout
1. Remove the live member before breaking out its parent:

   ```text
   sudo config portchannel member del PortChannel101 <InterfaceName>
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show interfaces portchannel
   ```

   `InterfaceName` must have no stale PortChannel membership before breakout.

2. Break out `<T0_PORTCHANNEL_PARENT>` and start all recreated DUT children:
   
   Before the DUT change, capture `show interfaces breakout` and filter it to the `<T0_PORTCHANNEL_PARENT>` entry (`sed -n '/"<T0_PORTCHANNEL_PARENT>": {/,/^    }/p'`). Assert `4x200G[100G]` appears in the parent's `breakout_modes`, verify `default_brkout_mode` against platform capability data, and cross-check the reported `brkout_mode` with current-mode and `BREAKOUT_CFG`. If the target mode is absent or these state values disagree, stop before the breakout command and record a failure/NOT APPLICABLE result as appropriate.

   ```text
   show interfaces breakout
   show interfaces breakout | sed -n '/"<T0_PORTCHANNEL_PARENT>": {/,/^    }/p'
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   ```

3. Configure the matching fanout parent and start the fanout children:

   On the fanout, before its change, capture `show interfaces breakout` and filter it to the `<T0_FANOUT_PARENT>` entry (`sed -n '/"<T0_FANOUT_PARENT>": {/,/^    }/p'`). Assert `4x200G[100G]` appears in its `breakout_modes` and verify its default/current mode against platform data and ConfigDB. Do not issue the fanout change if the mode is not advertised.

   ```text
   show interfaces breakout
   show interfaces breakout | sed -n '/"<T0_FANOUT_PARENT>": {/,/^    }/p'
   sudo config interface breakout <T0_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   ```

   On the fanout, start the four ports corresponding to `<T0_CHILD1>`–`<T0_CHILD4>`.

4. Attach one recreated child to the live PortChannel:

   ```text
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface startup PortChannel101
   ```

5. Verify breakout and live traffic:

   ```text
   show interfaces breakout | sed -n '/"<T0_PORTCHANNEL_PARENT>": {/,/^    }/p'
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces status | grep -E "^ +(<T0_CHILD1>|<T0_CHILD2>|<T0_CHILD3>|<T0_CHILD4>) "
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

   `PortChannel101` must be `LACP(A)(Up)`, `<T0_CHILD1>` must be selected, and peer `10.0.0.57` must remain `Established`.

##### 3. Verify LLDP entries for all breakout children
Poll until the `LLDP_ENTRY_TABLE` key set equals the baseline in `/tmp/lldp_keys_before.txt` (timeout 90 seconds):

```text
wait_until 90 5 'redis-cli -n 0 KEYS "LLDP_ENTRY_TABLE:*" | sort | diff -q /tmp/lldp_keys_before.txt -'
```

1. Compare LLDP database keys with the baseline:

   ```text
   show lldp table
   redis-cli -n 0 KEYS "LLDP_ENTRY_TABLE:*" | sort
   redis-cli -n 0 KEYS "LLDP_ENTRY_TABLE:*" | sort | diff /tmp/lldp_keys_before.txt -
   ```

2. Check every recreated child:

   ```text
   for p in <T0_CHILD1> <T0_CHILD2> <T0_CHILD3> <T0_CHILD4>; do
     echo "== $p"
     show lldp neighbors $p
     redis-cli -n 0 HGETALL "LLDP_ENTRY_TABLE:$p" | paste - -
     docker exec lldp lldpcli show neighbors ports $p details
   done
   ```

   A child has an LLDP entry only if its fanout peer sends LLDP. The `LLDP_ENTRY_TABLE` key count must match the entries displayed by `show lldp table`.

##### 4. Verify DUT neighbors and advertised child metadata
1. Read DUT-side LLDP identity and each child’s advertised fields:

   ```text
   ip link show eth0 | grep ether
   docker exec -i lldp lldpcli show chassis | grep SysDescr

   for p in <T0_CHILD1> <T0_CHILD2> <T0_CHILD3> <T0_CHILD4>; do
     echo "== $p"
     redis-cli -n 4 HMGET "PORT|$p" alias description mtu speed
     redis-cli -n 0 HGETALL "LLDP_ENTRY_TABLE:$p" | paste - -
   done
   ```

   Confirm:
   - `lldp_rem_chassis_id` matches the DUT management MAC or DUT chassis identity.
   - `lldp_rem_sys_name` matches the peer name in `DEVICE_NEIGHBOR` or `show lldp table`.
   - `lldp_rem_port_id` is the peer physical port for a physical neighbor.
   - `lldp_rem_port_desc`, system description, management address, and capabilities match `lldpctl`.

2. Verify the neighbor data received on the fanout or peer:

   ```text
   show lldp table
   show lldp neighbors
   ```

   On the peer, confirm that:
   - The DUT chassis ID is the DUT MAC.
   - The DUT system description is the SONiC `SysDescr`.
   - The port ID is the recreated child alias.
   - The port description is the recreated child `description`.
   - Each child advertises only its own alias and description.

##### 5. Verify child description propagation
1. Record the original description of `<T0_CHILD1>`:

   ```text
   redis-cli -n 4 HGET "PORT|<T0_CHILD1>" description
   ```

2. Change and verify the description:
  
   ```text
   sudo config interface description <T0_CHILD1> breakout-child-1
   wait_until 60 5 'redis-cli -n 4 HGET "PORT|<T0_CHILD1>" description | grep -qx breakout-child-1'
   redis-cli -n 4 HGET "PORT|<T0_CHILD1>" description
   show interfaces description <T0_CHILD1>
   ```

   Poll the fanout/peer until `show lldp neighbors <FANOUT_CHILD1> | grep -q breakout-child-1` succeeds (timeout 60 seconds), then check its LLDP view. It must show `breakout-child-1` only for `<T0_CHILD1>`; sibling children must keep their original descriptions.

3. Restore the original description using the value recorded before the test:

   ```text
   sudo config interface description <T0_CHILD1> <ORIGINAL_DESCRIPTION>
   ```

##### 6. Verify LLDP recovery after child flap
1. Shut down `<T0_CHILD1>`:

   ```text
   sudo config interface shutdown <T0_CHILD1>
   wait_until 30 5 'redis-cli -n 0 EXISTS "LLDP_ENTRY_TABLE:<T0_CHILD1>" | grep -qx 0'
   redis-cli -n 0 EXISTS "LLDP_ENTRY_TABLE:<T0_CHILD1>"
   show lldp table
   show interfaces portchannel
   ```

   The LLDP entry for `<T0_CHILD1>` must disappear, but sibling LLDP entries must remain.

2. Restore `<T0_CHILD1>`:

   ```text
   sudo config interface startup <T0_CHILD1>
   wait_until 90 5 'redis-cli -n 0 EXISTS "LLDP_ENTRY_TABLE:<T0_CHILD1>" | grep -qx 1'
   redis-cli -n 0 EXISTS "LLDP_ENTRY_TABLE:<T0_CHILD1>"
   redis-cli -n 0 HGETALL "LLDP_ENTRY_TABLE:<T0_CHILD1>" | paste - -
   show lldp table
   show interfaces portchannel
   ping -c 5 10.0.0.57
   ```

   The `<T0_CHILD1>` LLDP entry must return with the same fields as before the flap. `PortChannel101` must recover and ping must succeed.

##### 7. Restart LLDP
1. Restart and verify the LLDP service:
   
   ```text
   sudo systemctl restart lldp
   wait_until 60 5 'sudo systemctl is-active --quiet lldp && redis-cli -n 0 KEYS "LLDP_ENTRY_TABLE:*" | sort | diff -q /tmp/lldp_keys_before.txt -'
   sudo systemctl status lldp | grep "active (running)"
   docker exec lldp supervisorctl status
   show lldp table
   redis-cli -n 0 KEYS "LLDP_ENTRY_TABLE:*" | sort
   docker exec lldp lldpcli show running-configuration | head -30
   ```

2. Compare the LLDP key list with the baseline:

   ```text
   redis-cli -n 0 KEYS "LLDP_ENTRY_TABLE:*" | sort | diff /tmp/lldp_keys_before.txt -
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces portchannel
   ping -c 5 10.0.0.57
   ```

   LLDP must learn all expected child entries again without changing breakout or PortChannel state.

##### 8. Restart orchagent/SWSS
1. Disable SWSS autorestart, stop orchagent, and restart it:

   ```text
   sudo config feature autorestart swss disabled
   PID=$(docker exec swss supervisorctl pid orchagent)
   echo "orchagent_pid=$PID"
   docker exec swss kill -9 $PID
   docker exec swss supervisorctl start orchagent
   ```

2. Poll until orchagent is `RUNNING` and the `LLDP_ENTRY_TABLE` key set equals the baseline (timeout 300 seconds), then verify LLDP recovery:

   ```text
   wait_until 300 10 'docker exec swss supervisorctl status orchagent | grep -q RUNNING && redis-cli -n 0 KEYS "LLDP_ENTRY_TABLE:*" | sort | diff -q /tmp/lldp_keys_before.txt -'
   show lldp table
   redis-cli -n 0 KEYS "LLDP_ENTRY_TABLE:*" | sort
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces status | grep -E "^ +(<T0_CHILD1>|<T0_CHILD2>|<T0_CHILD3>|<T0_CHILD4>) "
   show interfaces portchannel
   ping -c 5 10.0.0.57
   ```

   Re-enable SWSS autorestart:

   ```text
   sudo config feature autorestart swss enabled
   ```

   For a VOQ chassis, use `sudo systemctl reset-failed; sudo systemctl restart swss` and wait up to 600 seconds until `show system-health summary` is OK.

##### 9. Verify LLDP cleanup after breakout mode change
1. Change the live parent to `2x400G[200G]` and remove only the temporary PortChannel member first:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_2x400G>" -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD4>
   wait_until 90 5 'for p in <T0_CHILD1> <T0_CHILD4>; do redis-cli -n 0 HGET "PORT_TABLE:$p" oper_status | grep -qx up || exit 1; done'
   ```

2. Verify stale LLDP entries:

   ```text
   redis-cli -n 0 KEYS "LLDP_ENTRY_TABLE:*" | sort
   show lldp table
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces status | grep -E "^ +(InterfaceName|Ethernet4) "
   ```

   Entries for removed children must not remain. Only recreated `400G` children may have entries.

3. Restore `4x200G[100G]`:

   ```text
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   wait_until 90 5 'redis-cli -n 0 KEYS "LLDP_ENTRY_TABLE:*" | sort | diff -q /tmp/lldp_keys_before.txt -'
   ```

   LLDP keys must return for children that have live fanout peers.

##### 10. Restore the original live topology

Remove the temporary `<T0_CHILD1>` PortChannel membership, restore the DUT and fanout parents to the recorded original mode (`1x800G[400G]` when that was the baseline), and start the original mapped DUT/fanout interfaces. Reattach the recorded original DUT member (initially `InterfaceName`) to `PortChannel101`, restore any saved DUT membership or MTU state, and verify:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T0_FANOUT_PARENT>
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show lldp table
   ping -c 5 10.0.0.57
   show ip bgp summary | grep 10.0.0.57
   ```

The original `PortChannel101` member and live peer session must be restored. Do not change any peer-side configuration.

#### Expected result

- The DUT and fanout operate in `4x200G[100G]` mode during the test, with four operational children and correct child metadata.
- LLDP database entries, `show lldp table`, and `lldpctl` agree for the expected fanout-connected children.
- Each child advertises its own alias and description; changing `<T0_CHILD1>` description updates only that child's LLDP advertisement and is restored afterward.
- The `<T0_CHILD1>` LLDP entry disappears during shutdown and is relearned after startup with the expected fields.
- LLDP service restart and orchagent/SWSS recovery restore expected LLDP entries without changing the breakout or PortChannel state.
- Removed children from the temporary `2x400G[200G]` transition do not retain stale LLDP entries; expected entries return after restoring `4x200G[100G]`.
- The original breakout mode, fanout state, `PortChannel101` membership, LLDP operation, and peer reachability are restored at cleanup; deployment-provided peer configuration remains unchanged.

### Test Case # 16 - LLDP_ENTRY_TABLE keys and content after T1 routed breakout, flap, restart and reboot

**Topology:** T1 routed only  
**Breakout mode:** `4x200G[100G]`  
**Purpose:** Verify that APPL_DB `LLDP_ENTRY_TABLE` content matches `show lldp table` and `lldpctl` for every breakout child while the live T1 routed interface and all `64` BGP sessions are preserved.

#### Prerequisites

- Confirm the live T1 routed path to peer `10.0.0.1` is operational before testing.
- Confirm all `64` T1 BGP sessions are `Established` and record their baseline state.
- Record the existing routed interface, its physical parent, the matching fanout parent, original IPv4/IPv6 addresses, and original breakout mode.
- Confirm the DUT and fanout parents support `4x200G[100G]` and the selected interfaces are not management or reserved ports.
- Confirm LLDP is running on both the DUT and SONiC fanout, and that each connected fanout child sends LLDP.
- Save the current `LLDP_ENTRY_TABLE` keys and LLDP neighbor views on both devices for comparison.
- Preserve the deployment-provided peer interface, IP, and BGP configuration; do not create synthetic addresses or change peer-side configuration.

#### Test setup

- Topology: T1 routed only.
- DUT AS: `65100`.
- Live reference peer: `10.0.0.1`, AS `65200`.
- T2 peers: `10.0.0.1`–`10.0.0.31`, AS `65200`.
- T0 peers: `10.0.0.33`–`10.0.0.127`, AS `64001`–`64048`.
- Live routed interface: `<T1_ROUTED_INTERFACE>` for peer `10.0.0.1`.
- Physical DUT parent: `<T1_ROUTED_PARENT>`, derived from `<T1_ROUTED_INTERFACE>`.
- Matching fanout parent: `<T1_FANOUT_PARENT>`.
- One-to-one child mapping: `<T1_CHILD1>` ↔ `<T1_FANOUT_CHILD1>` through `<T1_CHILD4>` ↔ `<T1_FANOUT_CHILD4>`.
- Existing fanout VLAN for the live routed path: `<T1_FANOUT_VLAN>`.
- Breakout test mode: `4x200G[100G]`.
- Restored mode: `1x800G[400G]`.
- Recreated children: `<T1_CHILD1>`–`<T1_CHILD4>`.
- All `64` T1 BGP sessions must remain or return to `Established`.

#### Test procedure

##### 1. Record the original T1 state
1. Save the routed, BGP, LLDP, and breakout baseline:

   ```text
   show ip route 10.0.0.1/32
   show ip interface
   show ipv6 interface
   show ip bgp summary
   show ip bgp neighbors 10.0.0.1
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces status
   show lldp table
   redis-cli -n 4 KEYS "INTERFACE|<T1_ROUTED_INTERFACE>*"
   ls /var/core
   ```

2. Record the live routed parent and original interface metadata:

   ```text
   redis-cli -n 4 HMGET "PORT|<T1_ROUTED_PARENT>" alias description mtu speed
   redis-cli -n 4 HMGET "PORT|<T1_ROUTED_INTERFACE>" alias description mtu speed
   show runningconfiguration all | grep -E "<T1_ROUTED_INTERFACE>|10.0.0.1"
   ```

3. Create the three-view LLDP helper:

   ```text
   cat > /tmp/lldp_t1_views.sh <<'EOF'
   redis-cli -n 0 KEYS "LLDP_ENTRY_TABLE:*" | sed 's/LLDP_ENTRY_TABLE://' | sort > /tmp/lldp_t1_db.txt
   show lldp table | tail -n +4 | head -n -2 | awk '{print $1}' | sort > /tmp/lldp_t1_show.txt
   docker exec lldp /usr/sbin/lldpctl -f json | python3 -c 'import sys,json; d=json.load(sys.stdin)["lldp"]["interface"]; l=d if isinstance(d,list) else [d]; print("\n".join(sorted(k for i in l for k in i)))' > /tmp/lldp_t1_ctl.txt
   diff /tmp/lldp_t1_db.txt /tmp/lldp_t1_show.txt && echo "OK db=show"
   diff /tmp/lldp_t1_db.txt /tmp/lldp_t1_ctl.txt && echo "OK db=lldpctl"
   EOF
   chmod +x /tmp/lldp_t1_views.sh
   /tmp/lldp_t1_views.sh
   cp /tmp/lldp_t1_db.txt /tmp/lldp_t1_db_before.txt
   ```

##### 2. Break out the live T1 routed parent
1. Apply the same breakout mode to the DUT and matching fanout parents, then start the corresponding children on both devices:

   ```text
   **DUT**
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>

   **FANOUT**
   sudo config interface breakout <T1_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   sudo config interface startup <T1_FANOUT_CHILD1>
   sudo config interface startup <T1_FANOUT_CHILD2>
   sudo config interface startup <T1_FANOUT_CHILD3>
   sudo config interface startup <T1_FANOUT_CHILD4>
   ```

   Keep the child mapping one-to-one by index: DUT child 1 connects to fanout child 1, and so on. Verify that all four DUT and fanout children are present and operational before continuing.

2. Configure the live routed path on the first mapped child pair using only the recorded DUT address values. Add the fanout VLAN untagged membership to the matching fanout child, following the topology configuration:

   ```text
   **DUT**
   sudo config interface ip add <T1_CHILD1> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_CHILD1> <T1_IPV6_ADDRESS>/<PREFIX>

   **FANOUT**
   sudo config vlan member add -u <T1_FANOUT_VLAN> <T1_FANOUT_CHILD1>
   ```

   Do not create synthetic T1 addresses, assign the DUT address pair to the fanout, or remove/change live BGP neighbors. Do not add the remaining fanout children to the routed VLAN unless the deployment topology requires it; LLDP discovery itself is checked on every connected child pair.

3. Verify breakout state and child metadata on both devices:

   ```text
   **DUT**
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces status | grep -E "^ +(<T1_CHILD1>|<T1_CHILD2>|<T1_CHILD3>|<T1_CHILD4>) "
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<T1_ROUTED_PARENT>"
   redis-cli -n 4 HMGET "PORT|<T1_CHILD1>" alias lanes index speed admin_status
   redis-cli -n 4 HMGET "PORT|<T1_CHILD2>" alias lanes index speed admin_status
   redis-cli -n 4 HMGET "PORT|<T1_CHILD3>" alias lanes index speed admin_status
   redis-cli -n 4 HMGET "PORT|<T1_CHILD4>" alias lanes index speed admin_status

   **FANOUT**
   show interfaces breakout current-mode <T1_FANOUT_PARENT>
   show interfaces status | grep -E "^ +(<T1_FANOUT_CHILD1>|<T1_FANOUT_CHILD2>|<T1_FANOUT_CHILD3>|<T1_FANOUT_CHILD4>) "
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<T1_FANOUT_PARENT>"
   redis-cli -n 4 HMGET "PORT|<T1_FANOUT_CHILD1>" alias lanes index speed admin_status
   redis-cli -n 4 HMGET "PORT|<T1_FANOUT_CHILD2>" alias lanes index speed admin_status
   redis-cli -n 4 HMGET "PORT|<T1_FANOUT_CHILD3>" alias lanes index speed admin_status
   redis-cli -n 4 HMGET "PORT|<T1_FANOUT_CHILD4>" alias lanes index speed admin_status
   ```

4. Verify the live routed path and BGP state on the DUT:

   ```text
   show ip interface
   show ipv6 interface
   show ip route 10.0.0.1/32
   show ip bgp summary
   ping -c 5 10.0.0.1
   ```

   All `64` T1 neighbors must remain `Established`.

##### 3. Compare LLDP database, show command and lldpctl
   
   Poll until every recreated T1 child has an `LLDP_ENTRY_TABLE` entry (timeout 90 seconds), then run the saved comparison helper and compare its live results:

   ```text
   wait_until 90 5 'for p in <T1_CHILD1> <T1_CHILD2> <T1_CHILD3> <T1_CHILD4>; do redis-cli -n 0 EXISTS "LLDP_ENTRY_TABLE:$p" | grep -qx 1 || exit 1; done'
   /tmp/lldp_t1_views.sh
   diff /tmp/lldp_t1_db_before.txt /tmp/lldp_t1_db.txt
   show lldp table
   redis-cli -n 0 KEYS "LLDP_ENTRY_TABLE:*" | sort
   ``` 

   For every mapped child pair, compare the DUT-side and fanout-side neighbor entries in APPL_DB and `lldpctl`:

   ```text
    **DUT**
    for p in <T1_CHILD1> <T1_CHILD2> <T1_CHILD3> <T1_CHILD4>; do
     echo "== $p"
       show lldp neighbors "$p"
     redis-cli -n 0 HGETALL "LLDP_ENTRY_TABLE:$p" | paste - -
     docker exec lldp lldpcli show neighbors ports "$p" details
   done

    **FANOUT**
    for p in <T1_FANOUT_CHILD1> <T1_FANOUT_CHILD2> <T1_FANOUT_CHILD3> <T1_FANOUT_CHILD4>; do
       echo "== $p"
       show lldp neighbors "$p"
       redis-cli -n 0 HGETALL "LLDP_ENTRY_TABLE:$p" | paste - -
       docker exec lldp lldpcli show neighbors ports "$p" details
    done
   ```

Run the fanout checks on the SONiC fanout itself. Also compare its complete LLDP views:

    ```text
    **FANOUT**
    show lldp table
    redis-cli -n 0 KEYS "LLDP_ENTRY_TABLE:*" | sort
    docker exec lldp lldpctl -f json
    show vlan brief
    redis-cli -n 4 HGETALL "VLAN_MEMBER|<T1_FANOUT_VLAN>|<T1_FANOUT_CHILD1>"
    ```

Only expect an LLDP neighbor entry on a connected child whose peer sends LLDP. Verify the DUT child and its mapped fanout child each report the other endpoint consistently in their respective `LLDP_ENTRY_TABLE`, `show lldp table`, and `lldpctl` output.

#### Expected result

- The DUT and matching fanout are in `4x200G[100G]` mode; all four DUT/fanout child pairs are started, mapped one-to-one, and have the expected operational state and metadata.
- The live T1 routed interface retains its recorded IPv4/IPv6 configuration, and all `64` T1 BGP sessions remain `Established`.
- For every connected child pair expected to have LLDP, both endpoints report consistent neighbor entries and fields in `LLDP_ENTRY_TABLE`, `show lldp table`, and `lldpctl`.
- No stale LLDP entry remains for a removed or non-existent child.
- The deployment-provided peer configuration is unchanged.

### Test Case # 17 - SNMP interface, FDB, LLDP, queue and PFC objects after breakout (T0 PortChannel and T1 routed)

**Topology:** T0 PortChannel and T1 routed  
**Breakout mode:** `4x200G[100G]`  
**Purpose:** Verify SNMP interface, counter, FDB, LLDP, queue, and PFC objects after breakout. This case covers T0 with live `PortChannel101` and T1 with the live routed interface carrying peer `10.0.0.1`.

#### Prerequisites

- Confirm the live T0 `PortChannel101` path and T1 routed path to peer `10.0.0.1` are operational before testing.
- Confirm all `64` T1 BGP sessions are `Established` and record their baseline state.
- Record the original DUT/fanout breakout modes, live memberships, routed IP configuration, interface metadata, and peer reachability for restoration.
- Confirm the selected DUT and fanout parents support `4x200G[100G]` and are not management or reserved ports.
- Confirm SNMP is operational and record the baseline SNMP MIB output before changing breakout configuration.
- Preserve the deployment-provided peer configuration; do not modify peer-side VLAN, PortChannel, routed interface, IP, or BGP configuration.

#### Test setup

- DUT breakout test mode: `4x200G[100G]`.
- Final restoration mode: `1x800G[400G]`.
- SNMP community: `<COMMUNITY>`.
- DUT management IP: `<DUT_IP>`.
- T0 live values:
  - Live PortChannel: `PortChannel101`.
  - Live member: `InterfaceName`.
  - Live peers: `10.0.0.57`, `10.0.0.59`, `10.0.0.61`, `10.0.0.63`.
  - Reference peer: `10.0.0.57`, AS `64600`.
  - Physical parent: `<T0_PORTCHANNEL_PARENT>` — parent of `InterfaceName`.
  - Fanout parent: `<T0_FANOUT_PARENT>`.
  - Recreated children: `<T0_CHILD1>`–`<T0_CHILD4>`.
- T1 live values:
  - Live routed interface: `<T1_ROUTED_INTERFACE>` carrying peer `10.0.0.1`.
  - Physical parent: `<T1_ROUTED_PARENT>`, derived from `<T1_ROUTED_INTERFACE>`.
  - Fanout parent: `<T1_FANOUT_PARENT>`.
  - Recreated children: `<T1_CHILD1>`–`<T1_CHILD4>`.
  - T2 peers: `10.0.0.1`–`10.0.0.31`, AS `65200`.
  - T0 peers: `10.0.0.33`–`10.0.0.127`, AS `64001`–`64048`.
- All `64` T1 BGP sessions must remain `Established`.

#### Test procedure

**1. Record the original baseline**
1. Set SNMP variables and verify the SNMP containers:

   ```text
   export COMM=<COMMUNITY> DUT_IP=<DUT_IP>
   sudo docker exec snmp supervisorctl status
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.1 | tee /tmp/snmp_ifname_before.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.2 | tee /tmp/snmp_ifdescr_before.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.18 | tee /tmp/snmp_ifalias_before.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.4 | tee /tmp/snmp_ifmtu_before.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.15 | tee /tmp/snmp_ifhighspeed_before.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.7 | tee /tmp/snmp_ifadmin_before.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.8 | tee /tmp/snmp_ifoper_before.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.17.1.4.1.2 | tee /tmp/snmp_baseport_before.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.0.8802.1.1.2.1.3.7 | tee /tmp/snmp_lldploc_before.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.0.8802.1.1.2.1.4.1 | tee /tmp/snmp_lldprem_before.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.4.1.9.9.813 | tee /tmp/snmp_pfc_before.txt
   ```

2. Record live T0 state:

   ```text
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface
   show ip bgp summary | grep 10.0.0.57
   ping -c 5 10.0.0.57
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   ```

   `InterfaceName` must be a live `PortChannel101` member.

3. Record live T1 state:

   ```text
   show ip route 10.0.0.1/32
   show ip interface
   show ipv6 interface
   show ip bgp summary
   show ip bgp neighbors 10.0.0.1
   ping -c 5 10.0.0.1
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   ```

   All `64` T1 sessions must be `Established`.

4. Record original parent metadata:

   ```text
   sonic-db-cli CONFIG_DB HMGET "PORT|<T0_PORTCHANNEL_PARENT>" alias speed admin_status description mtu index
   sonic-db-cli CONFIG_DB HMGET "PORT|<T1_ROUTED_INTERFACE>" alias speed admin_status description mtu index
   show interfaces breakout
   ls /var/core
   ```

**2. Prepare the live T0 PortChannel breakout**
1. Remove only live member `InterfaceName`:

   ```text
   sudo config portchannel member del PortChannel101 InterfaceName
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   ```

2. Break out `<T0_PORTCHANNEL_PARENT>` and start the recreated children:

   ```text
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config interface breakout <T0_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   ```

   On the fanout, configure and start the matching `<T0_CHILD1>`–`<T0_CHILD4>` peer ports.

3. Reattach one recreated child to the live PortChannel:

   ```text
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface startup PortChannel101
   ```

4. Verify live T0 state:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

   `PortChannel101` must remain `LACP(A)(Up)` and `<T0_CHILD1>` must be selected.

**3. Prepare the live T1 routed breakout**
1. Break out the live routed parent and start the recreated children:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   ```

2. Reapply the exact routed IP values recorded in step 1:

   ```text
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

3. Verify live T1 state:

   ```text
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces status | grep -E "^ +(<T1_CHILD1>|<T1_CHILD2>|<T1_CHILD3>|<T1_CHILD4>) "
   show ip interface
   show ipv6 interface
   show ip route 10.0.0.1/32
   show ip bgp summary
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   All `64` T1 sessions must remain `Established`.

**4. Verify SNMP interface MIBs**
1. Poll until the SNMP agent has refreshed its interface list, that is, the `ifName` walk lists the alias of every recreated child (timeout 90 seconds):

   ```text
   export COMM DUT_IP
   wait_until 90 5 'for p in <T0_CHILD1> <T0_CHILD2> <T0_CHILD3> <T0_CHILD4> <T1_CHILD1> <T1_CHILD2> <T1_CHILD3> <T1_CHILD4>; do a=$(redis-cli -n 4 HGET "PORT|$p" alias); snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.1 | grep -qw "$a" || exit 1; done'
   ```

2. Read every recreated child from CONFIG_DB, APPL_DB, and the kernel:

   ```text
   for p in <T0_CHILD1> <T0_CHILD2> <T0_CHILD3> <T0_CHILD4> <T1_CHILD1> <T1_CHILD2> <T1_CHILD3> <T1_CHILD4>; do
     echo "== $p"
     sonic-db-cli CONFIG_DB HMGET "PORT|$p" alias speed admin_status description mtu index
     sonic-db-cli APPL_DB HGET "PORT_TABLE:$p" oper_status
     ip link show $p | grep -E "ether|mtu"
   done
   ```

3. Repeat the SNMP interface walk and compare with the baseline:

   ```text
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.1 | tee /tmp/snmp_ifname_after.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.2 | tee /tmp/snmp_ifdescr_after.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.18 | tee /tmp/snmp_ifalias_after.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.4 | tee /tmp/snmp_ifmtu_after.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.15 | tee /tmp/snmp_ifhighspeed_after.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.7 | tee /tmp/snmp_ifadmin_after.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.8 | tee /tmp/snmp_ifoper_after.txt
   ```

For every child, verify:
- `ifName` equals the `PORT|<child>` alias.
- `ifDescr` or platform description matches the child.
- `ifAlias` equals the child description.
- `ifType` is `6` for an Ethernet child.
- `ifMtu` equals `ip link show` MTU.
- `ifHighSpeed` equals speed in Mbps, for example `100000`.
- `ifSpeed` is the 32-bit SNMP value, capped at `4294967295` for 100G.
- `ifAdminStatus` is `1` for up and `2` for down.
- `ifOperStatus` is `1` for up and `2` for down.
- Every child has a unique `ifIndex`.
- No old parent alias is duplicated.

**5. Verify interface counters and errors**
1. Stop the port counter polling and clear the local counter cache:

   ```text
   sudo counterpoll port disable
   rm -rf /tmp/cache/intfstat /tmp/cache/portstat
   ```

2. Inject an error/discard value for one T0 child and one T1 child:

   ```text
   T0_OID=$(redis-cli -n 2 HGET COUNTERS_PORT_NAME_MAP <T0_CHILD1>)
   T1_OID=$(redis-cli -n 2 HGET COUNTERS_PORT_NAME_MAP <T1_CHILD1>)

   for c in SAI_PORT_STAT_IF_IN_ERRORS SAI_PORT_STAT_IF_IN_DISCARDS SAI_PORT_STAT_IF_OUT_ERRORS SAI_PORT_STAT_IF_OUT_DISCARDS; do
     redis-cli -n 2 HSET COUNTERS:$T0_OID $c 5
     redis-cli -n 2 HSET COUNTERS:$T1_OID $c 5
   done

   T1_RIF=$(redis-cli -n 2 HGET COUNTERS_RIF_NAME_MAP <T1_ROUTED_INTERFACE>)
   redis-cli -n 2 HSET COUNTERS:$T1_RIF SAI_ROUTER_INTERFACE_STAT_IN_ERROR_PACKETS 5
   redis-cli -n 2 HSET COUNTERS:$T1_RIF SAI_ROUTER_INTERFACE_STAT_OUT_ERROR_PACKETS 5
   ```

3. Verify DUT counters and SNMP MIB values:

   ```text
   show interfaces counters -i <T0_CHILD1>
   show interfaces counters -i <T1_CHILD1>
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.14
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.20
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.13
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.19
   ```

4. Send 2000 packets and verify only the selected child counters increase. Port counter polling must be enabled for the counters to update, so enable it before sending, and poll until the first sampled counters reflect the traffic:

   ```text
   sudo counterpoll port enable
   ping -f -c 2000 10.0.0.57
   ping -f -c 2000 10.0.0.1
   wait_until 30 5 '[ "$(rx_ok <T0_CHILD1>)" -ge 2000 ]'
   wait_until 30 5 '[ "$(rx_ok <T1_CHILD1>)" -ge 2000 ]'
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.6
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.10
   show interfaces counters -i <T0_CHILD1>
   show interfaces counters -i <T1_CHILD1>
   ```

5. Restore polling and clear test values:

   ```text
   sudo counterpoll port enable
   redis-cli -n 2 HDEL COUNTERS:$T0_OID SAI_PORT_STAT_IF_IN_ERRORS SAI_PORT_STAT_IF_IN_DISCARDS SAI_PORT_STAT_IF_OUT_ERRORS SAI_PORT_STAT_IF_OUT_DISCARDS
   redis-cli -n 2 HDEL COUNTERS:$T1_OID SAI_PORT_STAT_IF_IN_ERRORS SAI_PORT_STAT_IF_IN_DISCARDS SAI_PORT_STAT_IF_OUT_ERRORS SAI_PORT_STAT_IF_OUT_DISCARDS
   ```

**6. Verify FDB objects**
Run the FDB part only for T0 PortChannel.

1. Generate traffic from the T0 peer or PTF behind `PortChannel101`:

   ```text
   ping -c 5 10.0.0.57
   wait_until 30 5 'show mac | grep -qE "PortChannel101|<T0_CHILD1>"'
   show mac | grep -E "PortChannel101|<T0_CHILD1>"
   ```

2. Walk the bridge FDB MIBs:

   ```text
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.17.7.1.2.2.1.2
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.17.4.3.1.2
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.17.1.4.1.2
   ```

   The peer MAC bridge port must map to `PortChannel101` or its active breakout member `ifIndex`.

3. Clear FDB and verify removal:

   ```text
   sudo sonic-clear fdb all
   wait_until 15 3 'show mac | grep -q "Total number of entries 0"'
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.17.7.1.2.2.1.2
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.17.4.3.1.2
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.17.1.4.1.2
   ```

   T1 routed interfaces do not use FDB learning for routed peers.

**7. Verify LLDP MIB objects**
```text
snmpwalk -v2c -c $COMM $DUT_IP 1.0.8802.1.1.2.1.3.7 | tee /tmp/snmp_lldploc_after.txt
snmpwalk -v2c -c $COMM $DUT_IP 1.0.8802.1.1.2.1.4.1 | tee /tmp/snmp_lldprem_after.txt
diff /tmp/snmp_lldploc_before.txt /tmp/snmp_lldploc_after.txt
show lldp table
```

For every fanout-connected child:
- `lldpLocPortId` equals the child alias.
- `lldpLocPortDesc` equals the child description.
- `lldpRemTable` remote port and system name match `show lldp table`.

**8. Verify queue MIB objects**
1. Check ConfigDB and DUT queue counters:

   ```text
   redis-cli -n 4 KEYS "QUEUE|<T0_CHILD1>|*"
   redis-cli -n 4 KEYS "QUEUE|<T1_CHILD1>|*"
   show queue counters <T0_CHILD1>
   show queue counters <T1_CHILD1>
   ```

   Generate default queue entries if needed:

   ```text
   sudo config qos reload --ports <T0_CHILD1>,<T1_CHILD1>
   sudo config save -y
   ```

2. Verify the SNMP queue OIDs:

   ```text
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.4.1.9.9.580.1.5.5.1.4.<IFINDEX_OF_T0_CHILD1>
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.4.1.9.9.580.1.5.5.1.4.<IFINDEX_OF_T1_CHILD1>
   ```

   The number of egress queue indexes must equal the number of unicast queues in `show queue counters`. Repeat for every recreated child.

**9. Verify PFC MIB objects**
```text
snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.4.1.9.9.813 | tee /tmp/snmp_pfc_after.txt
diff /tmp/snmp_pfc_before.txt /tmp/snmp_pfc_after.txt
```

Verify `cpfcIfRequests`, `cpfcIfIndications`, `requestsPerPriority`, and `indicationsPerPriority` for every recreated child `ifIndex`.

**10. Flap one child**
For T0, flap `<T0_CHILD1>` while it is a `PortChannel101` member. For T1, flap `<T1_CHILD1>` while it carries `<T1_ROUTED_INTERFACE>`.

```text
sudo config interface shutdown <TEST_CHILD>
wait_until 30 5 'redis-cli -n 0 HGET "PORT_TABLE:<TEST_CHILD>" oper_status | grep -qx down'
snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.7
snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.2.2.1.8
sudo config interface startup <TEST_CHILD>
wait_until 60 5 'redis-cli -n 0 HGET "PORT_TABLE:<TEST_CHILD>" oper_status | grep -qx up'
ping -c 5 <PEER_IP>
```

Only the flapped child must change admin and oper status. Its `ifIndex` must remain unchanged.

**11. Restart SNMP**
```text
sudo systemctl restart snmp
wait_until 60 5 'sudo docker exec snmp supervisorctl status | grep -qw RUNNING && snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.1 | grep -q STRING'
sudo docker exec snmp supervisorctl status
snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.1
```

Compare interface names and indexes with the step 4 baseline. Counter and uptime differences are acceptable.

**12. Change breakout mode with SNMP objects present**
1. Change to `2x400G[200G]`:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_2x400G>" -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD4>
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_2x400G>" -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD4>
   wait_until 90 5 'for p in <T0_CHILD1> <T0_CHILD4> <T1_CHILD1> <T1_CHILD4>; do redis-cli -n 0 HGET "PORT_TABLE:$p" oper_status | grep -qx up || exit 1; done; [ "$(snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.15 | grep -c "Gauge32: 400000")" -ge 4 ]'
   ```

2. Verify no removed-child SNMP entry remains:

   ```text
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.1
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.15
   ```

   Removed child aliases must not appear. Recreated `400G` children must report `ifHighSpeed=400000`.

3. Restore `4x200G[100G]`:

   ```text
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   wait_until 90 5 'for p in <T0_CHILD1> <T0_CHILD2> <T0_CHILD3> <T0_CHILD4> <T1_CHILD1> <T1_CHILD2> <T1_CHILD3> <T1_CHILD4>; do redis-cli -n 0 HGET "PORT_TABLE:$p" oper_status | grep -qx up || exit 1; done; [ "$(snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.15 | grep -c "Gauge32: 200000")" -ge 8 ]'
   ```

**13. Run repository SNMP tests**
Run the original mode baseline, then rerun the breakout state:

```text
./run_tests.sh -n <TESTBED> -d <DUT> -f testbed.yaml -i ../ansible/veos -u -c snmp/test_snmp_interfaces.py
./run_tests.sh -n <TESTBED> -d <DUT> -f testbed.yaml -i ../ansible/veos -u -c snmp/test_snmp_fdb.py
./run_tests.sh -n <TESTBED> -d <DUT> -f testbed.yaml -i ../ansible/veos -u -c snmp/test_snmp_lldp.py
./run_tests.sh -n <TESTBED> -d <DUT> -f testbed.yaml -i ../ansible/veos -u -c snmp/test_snmp_queue.py
./run_tests.sh -n <TESTBED> -d <DUT> -f testbed.yaml -i ../ansible/veos -u -c snmp/test_snmp_queue_counters.py
./run_tests.sh -n <TESTBED> -d <DUT> -f testbed.yaml -i ../ansible/veos -u -c snmp/test_snmp_pfc_counters.py
```

The FDB test is required only for T0 PortChannel; T1 routed FDB is skipped.

**14. Cleanup and restore live topology**
1. Restore T0 live `InterfaceName` and `PortChannel101`:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_1x800G>" -f -y
   sudo config interface startup InterfaceName
   sudo config portchannel member add PortChannel101 InterfaceName
   sudo config interface breakout <T0_FANOUT_PARENT> "<FANOUT_KEY_1x800G>" -f -y
   ```

2. Restore T1 live routed interface and parent:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_1x800G>" -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config interface breakout <T1_FANOUT_PARENT> "<FANOUT_KEY_1x800G>" -f -y
   ```

   Reapply the original T1 IPv4/IPv6/BGP configuration if needed.

3. Final SNMP verification:

   ```text
   sudo config save -y
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.1 | tee /tmp/snmp_if_end.txt
   snmpwalk -v2c -c $COMM $DUT_IP 1.3.6.1.2.1.31.1.1.1.15
   show interfaces breakout current-mode
   show interfaces portchannel
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.1
   sudo counterpoll port enable
   rm -f /tmp/snmp_*.txt
   ```

#### Expected result

- Every breakout child has a valid SNMP interface entry with alias, type, MTU, speed, status, description, and unique `ifIndex`.
- T0 `PortChannel101` remains operational and T1 routed peers remain reachable.
- T1 preserves all `64` established BGP sessions.
- Port and RIF error/discard values follow `COUNTERS_DB`, and traffic counters increase only on the selected child paths.
- T0 FDB entries map to the active PortChannel/child `ifIndex`; T1 routed peers do not appear as FDB entries.
- LLDP local and remote MIBs match `show lldp table` and the peer fanout state.
- Queue OIDs and PFC counters exist for every recreated child.
- Child flap changes only the selected child status and restores its `ifIndex` and traffic.
- SNMP restart leaves interface names and indexes unchanged.
- Removed `100G`/`200G` children have no stale SNMP entries after mode change.
- Cleanup restores `InterfaceName`, `<T1_ROUTED_INTERFACE>`, both physical parents, and both fanout parents to `1x800G[400G]`.

### Test Case # 18 - gNMI telemetry for live T0 PortChannel and T1 routed breakout interfaces

**Topology:** T0 PortChannel and T1 routed  
**Breakout mode:** `4x200G[100G]`  
**Purpose:** Verify gNMI capability, Get, and Subscribe operations for breakout interface configuration, status, and counters. The test preserves the live T0 `PortChannel101` uplink and the live T1 routed interface carrying peer `10.0.0.1`.

#### Prerequisites

- Confirm the live T0 `PortChannel101` path and T1 routed path to peer `10.0.0.1` are operational.
- Confirm all `64` T1 BGP sessions are `Established` and record their baseline state.
- Confirm the DUT and matching fanout parents support `4x200G[100G]` and are not management or reserved ports.
- Confirm gNMI/telemetry is available and the required client certificates and repository helpers are accessible.
- Record the original DUT/fanout breakout modes, PortChannel membership, routed IP configuration, and interface metadata for restoration.
- Preserve deployment-provided peer configuration; do not change peer-side VLAN, PortChannel, routed-interface, IP, or BGP settings.

#### Test setup

- Breakout test mode: `4x200G[100G]`.
- Restoration mode: `1x800G[400G]`.
- gNMI server IP: `<DUT_MGMT_IP>`.
- gNMI/telemetry service: `<GNMI_CONTAINER>` (`gnmi` or `telemetry`, depending on the image).
- gNMI client certificates: use the certificate setup from `tests/gnmi/conftest.py`.
- T0 live values:
  - PortChannel: `PortChannel101`.
  - Live member: `InterfaceName`.
  - Physical parent: `<T0_PORTCHANNEL_PARENT>` — parent of `InterfaceName`.
  - Fanout parent: `<T0_FANOUT_PARENT>`.
  - Recreated children: `<T0_CHILD1>`–`<T0_CHILD4>`.
  - Live peers: `10.0.0.57`, `10.0.0.59`, `10.0.0.61`, `10.0.0.63`.
- T1 live values:
  - Routed interface: `<T1_ROUTED_INTERFACE>` — interface carrying peer `10.0.0.1`.
  - Physical parent: `<T1_ROUTED_PARENT>`.
  - Fanout parent: `<T1_FANOUT_PARENT>`.
  - Recreated children: `<T1_CHILD1>`–`<T1_CHILD4>`.
  - Live peers: `10.0.0.1`–`10.0.0.127`.
  - All `64` T1 BGP sessions must remain `Established`.

#### Test procedure

**1. Record the live baseline**
1. Verify gNMI feature and container state:

   ```text
   show feature status | grep -iE "gnmi|telemetry"
   show feature status
   docker ps | grep -iE "gnmi|telemetry"
   sudo docker exec <GNMI_CONTAINER> supervisorctl status
   ```

   Enable telemetry only if it is disabled on the test image:

   ```text
   sudo config feature state telemetry enabled
   sudo config save -y
   wait_until 60 5 'docker ps --format "{{.Names}}" | grep -qx <GNMI_CONTAINER> && sudo docker exec <GNMI_CONTAINER> supervisorctl status | grep -qw RUNNING'
   docker ps | grep <GNMI_CONTAINER>
   ```

   Use `gnmi` instead of `telemetry` if that is the container name on the installed image.

2. Record live T0 state:

   ```text
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface
   show ip bgp summary | grep 10.0.0.57
   ping -c 5 10.0.0.57
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   ```

   `InterfaceName` must be a live `PortChannel101` member.

3. Record live T1 state:

   ```text
   show ip route 10.0.0.1/32
   show ip interface
   show ipv6 interface
   show ip bgp summary
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   ```

   All `64` T1 sessions must be `Established` before breakout.

4. Save baseline SONiC data used by gNMI:

   ```text
   redis-cli -n 4 HMGET "PORT|InterfaceName" alias speed mtu admin_status description
   redis-cli -n 4 KEYS "BREAKOUT_CFG|*"
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   redis-cli -n 4 KEYS "INTERFACE|<T1_ROUTED_INTERFACE>*"
   redis-cli -n 2 HGET COUNTERS_PORT_NAME_MAP InterfaceName
   ls /var/core
   ```

**2. Prepare live T0 breakout for gNMI**
1. Remove live member `InterfaceName` before changing breakout:

   ```text
   sudo config portchannel member del PortChannel101 InterfaceName
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   ```

2. Break out the physical parent and start recreated DUT children:

   ```text
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   ```

3. Configure and start matching fanout children:

   ```text
   sudo config interface breakout <T0_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   ```

   On the fanout, start the ports corresponding to `<T0_CHILD1>`–`<T0_CHILD4>`.

4. Attach one recreated child to live `PortChannel101`:

   ```text
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface startup PortChannel101
   ```

5. Verify T0 state:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces status | grep -E "^ +(<T0_CHILD1>|<T0_CHILD2>|<T0_CHILD3>|<T0_CHILD4>) "
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

**3. Prepare live T1 breakout for gNMI**
1. Break out the live routed parent and start recreated children:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   ```

2. Reapply the original routed IP configuration of `<T1_ROUTED_INTERFACE>`:

   ```text
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

   Use the addresses recorded in step 1. Do not create synthetic T1 peer addresses.

3. Verify T1 state:

   ```text
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces status | grep -E "^ +(<T1_CHILD1>|<T1_CHILD2>|<T1_CHILD3>|<T1_CHILD4>) "
   show ip interface
   show ipv6 interface
   show ip route 10.0.0.1/32
   show ip bgp summary
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   All `64` T1 neighbors must remain `Established`.

**4. Verify gNMI capabilities and configuration**
1. From the sonic-mgmt controller, run the repository gNMI capability test:

   ```text
   ./run_tests.sh -n <TESTBED> -d <DUT> -f testbed.yaml -i ../ansible/veos -u -c gnmi/test_gnmi.py
   ```

2. Verify breakout values through native SONiC DB gNMI paths:

   ```text
   /sonic-db:CONFIG_DB/localhost/BREAKOUT_CFG/<T0_PORTCHANNEL_PARENT>
   /sonic-db:CONFIG_DB/localhost/BREAKOUT_CFG/<T1_ROUTED_PARENT>
   /sonic-db:CONFIG_DB/localhost/PORT/<T0_CHILD1>/speed
   /sonic-db:CONFIG_DB/localhost/PORT/<T0_CHILD1>/admin_status
   /sonic-db:CONFIG_DB/localhost/PORT/<T0_CHILD1>/description
   /sonic-db:CONFIG_DB/localhost/PORT/<T1_CHILD1>/speed
   /sonic-db:CONFIG_DB/localhost/PORT/<T1_CHILD1>/admin_status
   /sonic-db:CONFIG_DB/localhost/PORT/<T1_CHILD1>/description
   ```

   Read these paths using `gnmi_get` or the sonic-mgmt gNMI helper. Compare the values against:

   ```text
   redis-cli -n 4 HMGET "BREAKOUT_CFG|<T0_PORTCHANNEL_PARENT>" brkout_mode
   redis-cli -n 4 HMGET "BREAKOUT_CFG|<T1_ROUTED_PARENT>" brkout_mode
   redis-cli -n 4 HMGET "PORT|<T0_CHILD1>" speed admin_status description
   redis-cli -n 4 HMGET "PORT|<T1_CHILD1>" speed admin_status description
   ```

   For `4x200G[100G]`, recreated children must report `speed=200000`. The admin state must match `show interfaces status`.

**5. Verify gNMI APPL_DB and STATE_DB status**
1. Subscribe to or Get the child status from APPL_DB:

   ```text
   /sonic-db:APPL_DB/localhost/PORT_TABLE/<T0_CHILD1>/oper_status
   /sonic-db:APPL_DB/localhost/PORT_TABLE/<T1_CHILD1>/oper_status
   ```

2. Compare against SONiC state:

   ```text
   redis-cli -n 0 HMGET "PORT_TABLE:<T0_CHILD1>" oper_status
   redis-cli -n 0 HMGET "PORT_TABLE:<T1_CHILD1>" oper_status
   show interfaces status <T0_CHILD1>
   show interfaces status <T1_CHILD1>
   ```

   The gNMI value must match the APPL_DB `oper_status` and the DUT operational state.

3. Verify all recreated children, not only `<T0_CHILD1>` and `<T1_CHILD1>`:

   ```text
   for p in <T0_CHILD1> <T0_CHILD2> <T0_CHILD3> <T0_CHILD4> <T1_CHILD1> <T1_CHILD2> <T1_CHILD3> <T1_CHILD4>; do
     echo "== $p"
     redis-cli -n 4 HMGET "PORT|$p" alias speed mtu admin_status description
     redis-cli -n 0 HMGET "PORT_TABLE:$p" oper_status
   done
   ```

   Every gNMI result must correspond to an existing child and must not return a removed parent or sibling entry.

**6. Verify gNMI counter subscription**
1. Get the recreated-child port OIDs:

   ```text
   T0_OID=$(redis-cli -n 2 HGET COUNTERS_PORT_NAME_MAP <T0_CHILD1>)
   T1_OID=$(redis-cli -n 2 HGET COUNTERS_PORT_NAME_MAP <T1_CHILD1>)
   echo "T0_OID=$T0_OID"
   echo "T1_OID=$T1_OID"
   ```

2. Subscribe to these native DB paths:

   ```text
   /sonic-db:COUNTERS_DB/localhost/COUNTERS_PORT_NAME_MAP/<T0_CHILD1>
   /sonic-db:COUNTERS_DB/localhost/COUNTERS_PORT_NAME_MAP/<T1_CHILD1>
   /sonic-db:COUNTERS_DB/localhost/COUNTERS/<T0_OID>/SAI_PORT_STAT_IF_IN_OCTETS
   /sonic-db:COUNTERS_DB/localhost/COUNTERS/<T0_OID>/SAI_PORT_STAT_IF_OUT_OCTETS
   /sonic-db:COUNTERS_DB/localhost/COUNTERS/<T1_OID>/SAI_PORT_STAT_IF_IN_OCTETS
   /sonic-db:COUNTERS_DB/localhost/COUNTERS/<T1_OID>/SAI_PORT_STAT_IF_OUT_OCTETS
   ```

   Run repository CounterDB polling or streaming checks:

   ```text
   ./run_tests.sh -n <TESTBED> -d <DUT> -f testbed.yaml -i ../ansible/veos -u -c gnmi/test_gnmi_countersdb.py
   ```

3. Clear counters and send real traffic:

   ```text
   sonic-clear counters
   ping -c 1000 -s 972 -i 0.01 10.0.0.57
   ping -c 1000 -s 972 -i 0.01 10.0.0.1
   wait_until 30 5 '[ "$(rx_ok <T0_CHILD1>)" -ge 1000 ] && [ "$(rx_ok <T1_CHILD1>)" -ge 1000 ]'
   ```

4. Verify counters in CLI and gNMI:

   ```text
   show interfaces counters -i <T0_CHILD1>
   show interfaces counters -i <T1_CHILD1>
   redis-cli -n 2 HGETALL "COUNTERS:$T0_OID"
   redis-cli -n 2 HGETALL "COUNTERS:$T1_OID"
   ```

   RX/TX byte and packet counters must increase for the selected physical child paths. Counters on sibling children must remain near zero except for control traffic.

**7. Verify gNMI subscription modes**
Use `gnmi_subscribe_polling`, `gnmi_subscribe_streaming_sample`, and `gnmi_subscribe_streaming_onchange` from `tests/gnmi/helper.py`.

1. Polling subscription:

   ```text
   /sonic-db:CONFIG_DB/localhost/PORT/<T0_CHILD1>/speed
   /sonic-db:COUNTERS_DB/localhost/COUNTERS/<T0_OID>/SAI_PORT_STAT_IF_IN_OCTETS
   ```

2. Streaming sample subscription:

   ```text
   /sonic-db:COUNTERS_DB/localhost/COUNTERS/<T1_OID>/SAI_PORT_STAT_IF_OUT_OCTETS
   ```

   A sample update must arrive at the requested sample interval and the counter value must match COUNTERS_DB.

3. Streaming on-change subscription:

   ```text
   /sonic-db:CONFIG_DB/localhost/PORT/<T0_CHILD1>/admin_status
   /sonic-db:APPL_DB/localhost/PORT_TABLE/<T0_CHILD1>/oper_status
   ```

   The subscription must report only meaningful state changes, not repeated unchanged values.

**8. Verify flap updates**
1. Shut down `<T0_CHILD1>` while it is a `PortChannel101` member:

   ```text
   sudo config interface shutdown <T0_CHILD1>
   wait_until 30 5 'redis-cli -n 0 HGET "PORT_TABLE:<T0_CHILD1>" oper_status | grep -qx down'
   show interfaces status <T0_CHILD1>
   show interfaces portchannel
   ```

2. Confirm gNMI reports `admin_status=down` and `oper_status=down`.

3. Restore `<T0_CHILD1>`:

   ```text
   sudo config interface startup <T0_CHILD1>
   wait_until 60 5 'redis-cli -n 0 HGET "PORT_TABLE:<T0_CHILD1>" oper_status | grep -qx up && show interfaces portchannel | grep -q "LACP(A)(Up)" && ping -c 1 -W 1 10.0.0.57'
   show interfaces status
   show interfaces portchannel
   ping -c 5 10.0.0.57
   ```

   gNMI must return `admin_status=up`, `oper_status=up`, and unchanged counter OIDs.

4. Repeat with `<T1_CHILD1>` without removing its routed IP configuration:

   ```text
   sudo config interface shutdown <T1_CHILD1>
   wait_until 30 5 '! show ip bgp neighbors 10.0.0.1 | grep -q "BGP state = Established"'
   show ip bgp summary
   sudo config interface startup <T1_CHILD1>
   wait_until 60 5 '[ "$(show ip bgp summary | grep -c Established)" -ge 64 ] && ping -c 1 -W 1 10.0.0.1'
   ping -c 5 10.0.0.1
   show ip bgp summary
   ```

   All `64` T1 sessions must recover.

**9. Restart telemetry/gNMI**
1. Restart the image-specific service:

   ```text
   sudo systemctl restart telemetry
   ```

   If the DUT uses the `gnmi` container, use:

   ```text
   docker exec <GNMI_CONTAINER> supervisorctl restart <GNMI_PROGRAM>
   ```
2. Poll until the container is running and its programs are `RUNNING` (timeout 60 seconds), then verify the container and subscriptions:

   ```text
   wait_until 60 5 'docker ps --format "{{.Names}}" | grep -qx <GNMI_CONTAINER> && sudo docker exec <GNMI_CONTAINER> supervisorctl status | grep -qw RUNNING'
   docker ps | grep -iE "gnmi|telemetry"
   sudo docker exec <GNMI_CONTAINER> supervisorctl status
   show interfaces status
   show ip bgp summary
   ```
   
   gNMI Get and Subscribe must work again without stale child names or changed counter OIDs.

#### Expected result

- gNMI capability, Get, and Subscribe operations succeed for the selected breakout configuration, status, and counter paths.
- gNMI values match the corresponding CONFIG_DB, APPL_DB, STATE_DB, and COUNTERS_DB values and the SONiC CLI state.
- The recreated T0 and T1 children are represented correctly; removed parents or stale child entries are not returned.
- Traffic increments counters on the selected child paths, while sibling counters remain unchanged except for control traffic.
- Child flap updates are reported as expected, the interfaces recover, counter OIDs remain stable, and all `64` T1 BGP sessions recover to `Established`.
- After telemetry/gNMI restart, Get and Subscribe work again without stale child names or changed counter OIDs.
- Deployment-provided peer configuration remains unchanged.

### Test Case # 19 - Breakout traffic forwarding after cold reboot (T0 PortChannel and T1 routed)

**Topology:** T0 PortChannel and T1 routed  
**Breakout mode:** `4x200G[100G]`  
**Purpose:** Verify that the saved `4x200G[100G]` breakout configuration, breakout children, IPv4/IPv6 forwarding, live T0 `PortChannel101`, and live T1 routed/BGP state are restored after a cold reboot.

#### Prerequisites

- Confirm the live T0 `PortChannel101` path and T1 routed path to peer `10.0.0.1` are operational.
- Confirm all `64` T1 BGP sessions are `Established` and record their baseline state.
- Confirm the DUT and matching fanout parents support `4x200G[100G]` and are not management or reserved ports.
- Record the original breakout modes, PortChannel membership, routed IPv4/IPv6 configuration, peer reachability, and interface metadata for restoration.
- Arrange serial-console or KVM access and verify that management access is available for post-reboot recovery checks.
- Preserve deployment-provided peer configuration; do not change peer-side VLAN, PortChannel, routed-interface, IP, or BGP settings.

#### Test setup

- Breakout test mode: `4x200G[100G]`.
- Final restoration mode: `1x800G[400G]`.
- T0 live values:
  - PortChannel: `PortChannel101`.
  - Live member: `InterfaceName`.
  - Physical DUT parent: `<T0_PORTCHANNEL_PARENT>` — parent of `InterfaceName`.
  - Matching fanout parent: `<T0_FANOUT_PARENT>`.
  - Recreated children: `<T0_CHILD1>`–`<T0_CHILD4>`.
  - Peer addresses: `10.0.0.57`, `10.0.0.59`, `10.0.0.61`, `10.0.0.63`.
  - IPv6 peer: `<T0_PEER_IPV6_57>`.
  - Reference T0 peer: `10.0.0.57`, AS `64600`.
- T1 live values:
  - Routed interface: `<T1_ROUTED_INTERFACE>` for peer `10.0.0.1`.
  - Physical DUT parent: `<T1_ROUTED_PARENT>`.
  - Matching fanout parent: `<T1_FANOUT_PARENT>`.
  - Recreated children: `<T1_CHILD1>`–`<T1_CHILD4>`.
  - Reference IPv4 peer: `10.0.0.1`.
  - IPv6 peer: `<T1_PEER_IPV6_1>`.
  - T2 peers: `10.0.0.1`–`10.0.0.31`, AS `65200`.
  - T0 peers: `10.0.0.33`–`10.0.0.127`, AS `64001`–`64048`.
  - All `64` T1 BGP sessions must be `Established`.

#### Test procedure

**1. Record the live baseline**
1. Record T0 live state:

   ```text
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface
   show ipv6 interface
   show ip bgp summary | grep 10.0.0.57
   ping -c 5 10.0.0.57
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   ```

   `InterfaceName` must be a member of `PortChannel101` before the test.

2. Record T1 live state:

   ```text
   show ip route 10.0.0.1/32
   show ip interface
   show ipv6 interface
   show ip bgp summary
   show ip bgp neighbors 10.0.0.1
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   ```

   All `64` T1 sessions must be `Established`.

3. Record original interface and route values:

   ```text
   redis-cli -n 4 HMGET "PORT|<T0_PORTCHANNEL_PARENT>" alias speed admin_status description mtu
   redis-cli -n 4 HMGET "PORT|<T1_ROUTED_INTERFACE>" alias speed admin_status description mtu
   show runningconfiguration all | grep -E "PortChannel101|InterfaceName|<T1_ROUTED_INTERFACE>|10.0.0.1"
   ls /var/core
   ```

**2. Prepare live T0 breakout state**
1. Remove live member `InterfaceName`:

   ```text
   sudo config portchannel member del PortChannel101 InterfaceName
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   ```

2. Break out `<T0_PORTCHANNEL_PARENT>` and start all recreated DUT children:

   ```text
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   ```

3. Break out the matching fanout parent and start matching fanout children:

   ```text
   sudo config interface breakout <T0_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   ```

4. Attach `<T0_CHILD1>` to live `PortChannel101`:

   ```text
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface startup PortChannel101
   ```

5. Verify T0 breakout and L3 traffic before reboot:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces status | grep -E "^ +(<T0_CHILD1>|<T0_CHILD2>|<T0_CHILD3>|<T0_CHILD4>) "
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface
   show ipv6 interface
   show ip bgp summary
   ping -c 10 10.0.0.57
   ping6 -c 10 <T0_PEER_IPV6_57>
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   sonic-clear counters
   ping -c 1000 -i 0.01 10.0.0.57
   show interfaces counters -i <T0_CHILD1>
   ```

   `PortChannel101` must remain `LACP(A)(Up)` and `<T0_CHILD1>` must be selected.

**3. Prepare live T1 breakout state**
1. Break out `<T1_ROUTED_PARENT>` and start recreated children:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   ```

2. Reapply the original routed IPv4/IPv6 configuration:

   ```text
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

   Use the exact addresses and prefix lengths recorded in step 1. Do not create synthetic routed addresses.

3. Verify T1 breakout and L3 traffic before reboot:

   ```text
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces status | grep -E "^ +(<T1_CHILD1>|<T1_CHILD2>|<T1_CHILD3>|<T1_CHILD4>) "
   show ip interface
   show ipv6 interface
   show ip route 10.0.0.1/32
   show ip bgp summary
   ping -c 10 10.0.0.1
   ping6 -c 10 <T1_PEER_IPV6_1>
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   sonic-clear counters
   ping -c 1000 -i 0.01 10.0.0.1
   show interfaces counters -i <T1_CHILD1>
   ```

   All `64` T1 sessions must remain `Established`.

**4. Save the reboot baseline**
1. Save the complete breakout and live L3 state:

   ```text
   sudo config save -y
   ```

2. Record baseline files and state on the DUT:

   ```text
   show interfaces breakout current-mode | tee /tmp/breakout_before_reboot.txt
   show interfaces portchannel | tee /tmp/pc_before_reboot.txt
   show ip interface | tee /tmp/ip_before_reboot.txt
   show ipv6 interface | tee /tmp/ipv6_before_reboot.txt
   show ip bgp summary | tee /tmp/bgp_before_reboot.txt
   cp /etc/sonic/config_db.json /home/admin/config_db_before_reboot.json
   ```

3. Start continuous traffic monitors:

   ```text
   nohup ping -i 0.2 10.0.0.57 > /tmp/ping_t0_reboot.txt 2>&1 &
   nohup ping -i 0.2 10.0.0.1 > /tmp/ping_t1_reboot.txt 2>&1 &
   ```

   Reboot traffic loss is allowed for the reboot interval; each monitor must recover afterward.

**5. Execute the cold reboot**
Start the DUT LogAnalyzer window before reboot and keep collection active across reboot and log rotation. After all services, interfaces, and traffic have recovered, analyze the complete window using the shared LogAnalyzer policy; no unapproved `orchagent`, `syncd`, or `xcvrd` errors are allowed.

1. Open serial-console or KVM access before reboot.

2. Reboot the DUT:

   ```text
   sudo reboot
   ```

3. Wait for SSH, management, and containers to return. Do not continue while only the management interface is available.

   ```text
   docker ps
   show system-health summary
   ```

   The required containers and system-health state must be healthy before forwarding verification.

**6. Verify breakout state after reboot**
1. Verify both physical parents:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces breakout
   redis-cli -n 4 HMGET "BREAKOUT_CFG|<T0_PORTCHANNEL_PARENT>" brkout_mode
   redis-cli -n 4 HMGET "BREAKOUT_CFG|<T1_ROUTED_PARENT>" brkout_mode
   show interfaces status | grep -E "^ +(<T0_CHILD1>|<T0_CHILD2>|<T0_CHILD3>|<T0_CHILD4>|<T1_CHILD1>|<T1_CHILD2>|<T1_CHILD3>|<T1_CHILD4>) "
   ```

   Both parents must return to `4x200G[100G]` and all recreated children must exist.

2. Verify CONFIG_DB and persisted configuration:

   ```text
   cmp /home/admin/config_db_before_reboot.json /etc/sonic/config_db.json
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   redis-cli -n 4 KEYS "INTERFACE|<T1_ROUTED_INTERFACE>*"
   redis-cli -n 4 KEYS "BGP_NEIGHBOR|*"
   ```

   Reboot may update runtime-only values, but breakout, PortChannel membership, routed IP, and live BGP entries must persist.

**7. Verify live T0 state after reboot**
```text
show interfaces portchannel
redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
show ip interface
show ipv6 interface
show ip bgp summary
ping -c 10 10.0.0.57
ping6 -c 10 <T0_PEER_IPV6_57>
ping -c 5 10.0.0.59
ping -c 5 10.0.0.61
ping -c 5 10.0.0.63
show interfaces counters -i <T0_CHILD1>
```

`PortChannel101` must be `LACP(A)(Up)`, `<T0_CHILD1>` must be selected, and live T0 peers must remain established.

**8. Verify live T1 state after reboot**
```text
show ip interface
show ipv6 interface
show ip route 10.0.0.1/32
show ip bgp summary
show ip bgp neighbors 10.0.0.1
ping -c 10 10.0.0.1
ping6 -c 10 <T1_PEER_IPV6_1>
ping -c 5 10.0.0.33
ping -c 5 10.0.0.127
show interfaces counters -i <T1_CHILD1>
```

All `64` T1 BGP sessions must return to `Established`.

**9. Verify traffic monitors and counters**
```text
pkill -SIGINT ping
wait_until 15 1 '! pgrep -x ping && grep -q "packet loss" /tmp/ping_t0_reboot.txt && grep -q "packet loss" /tmp/ping_t1_reboot.txt'
tail -20 /tmp/ping_t0_reboot.txt
tail -20 /tmp/ping_t1_reboot.txt
ping -c 1000 -i 0.01 10.0.0.57
ping -c 1000 -i 0.01 10.0.0.1
show interfaces counters -i <T0_CHILD1>
show interfaces counters -i <T1_CHILD1>
```

Packet loss must be limited to the reboot interval. After system recovery, every monitor must show successful ping replies and the selected children must show incrementing counters.

**10. Optional IPv4/IPv6 forwarding validation**
If PTF traffic is available, run test traffic through both live paths:

```text
# T0: send traffic through PortChannel101 and verify <T0_CHILD1> or selected LAG member.
# T1: send traffic through <T1_ROUTED_INTERFACE> and verify <T1_CHILD1> or actual routed child.
```

Verify the traffic reaches the peer and counters increase only on the active T0/T1 data path.

**11. Cleanup and restore live topology**
1. Restore T0 live `InterfaceName`:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_1x800G>" -f -y
   sudo config interface startup InterfaceName
   sudo config portchannel member add PortChannel101 InterfaceName
   sudo config interface breakout <T0_FANOUT_PARENT> "<FANOUT_KEY_1x800G>" -f -y
   ```

2. Restore T1 live routed interface:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_1x800G>" -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config interface breakout <T1_FANOUT_PARENT> "<FANOUT_KEY_1x800G>" -f -y
   ```

   Reapply the original T1 IPv4/IPv6/BGP configuration if it is not restored automatically.

3. Save and verify final live state:

   ```text
   sudo config save -y
   show interfaces breakout current-mode
   show interfaces portchannel
   show ip interface
   show ipv6 interface
   show ip bgp summary
   ping -c 10 10.0.0.57
   ping6 -c 10 <T0_PEER_IPV6_57>
   ping -c 10 10.0.0.1
   ping6 -c 10 <T1_PEER_IPV6_1>
   rm -f /tmp/breakout_before_reboot.txt /tmp/pc_before_reboot.txt /tmp/ip_before_reboot.txt /tmp/ipv6_before_reboot.txt /tmp/bgp_before_reboot.txt /tmp/ping_t0_reboot.txt /tmp/ping_t1_reboot.txt
   ```

#### Expected result

- The cold reboot returns the DUT to `4x200G[100G]` on both live physical parents.
- T0 recreates `<T0_CHILD1>`–`<T0_CHILD4>`, restores `PortChannel101`, and restores IPv4/IPv6 forwarding through the selected child.
- T1 recreates `<T1_CHILD1>`–`<T1_CHILD4>`, restores `<T1_ROUTED_INTERFACE>`, and returns all `64` BGP sessions to `Established`.
- Temporary reboot traffic loss is allowed; forwarding and continuous ping must recover after containers and system health are healthy.
- No removed `100G` child remains stale after reboot.
- Cleanup restores live `InterfaceName`, `<T1_ROUTED_INTERFACE>`, both physical parents, and both fanout parents to `1x800G[400G]`.

### Test case # 20 - Breakout interface traffic forwarding after warm-reboot (IPv4 and IPv6)

**Topology:** T0 or T1, according to the selected live path  
**Purpose:** Verify that breakout configuration and IPv4/IPv6 forwarding survive a warm reboot.

#### Prerequisites

- Select a supported operational DUT interface and its matching fanout path; exclude management and reserved interfaces.
- Confirm the selected live IPv4/IPv6 peer path is operational before testing.
- Record the original DUT/fanout breakout modes, interface/IP configuration, routes, memberships, and peer reachability for restoration.
- Confirm warm-reboot is supported on the test image and retain console or management access for recovery checks.
- Select a forwarded flow that the DUT routes or switches rather than terminates: a source peer `<FLOW_SRC>` on the selected breakout path and a destination `<FLOW_DST_IPV4>` / `<FLOW_DST_IPV6>` on a peer reached through a different DUT port outside the breakout group. A ping to the DUT itself is control-plane traffic and may drop during a warm reboot, so it cannot show data-plane loss.
- Pass/fail limit, as in `tests/ptftests/py3/advanced-reboot.py` and `tests/common/fixtures/advanced_reboot.py`: the warm-reboot data-plane disruption limit is `0` seconds (the fixture default `reboot_limit_in_seconds=0`), so any lost packet on the forwarded flow fails the test. Recovery of management, services, and health must complete within the `240` second graceful limit.
- Preserve deployment-provided peer configuration; do not modify peer-side interfaces, addresses, VLANs, PortChannels, or BGP.

#### Test setup

- Topology: T0 or T1, according to the selected live path.
- DUT parent: `<DUT_PARENT>`.
- DUT breakout children: `<DUT_CHILDREN>`.
- Matching fanout parent and children: `<FANOUT_PARENT>` and `<FANOUT_CHILDREN>`.
- Breakout mode: `<SUPPORTED_BREAKOUT_MODE>`.
- Original/restored mode: `<ORIGINAL_BREAKOUT_MODE>`.
- Use the existing IPv4/IPv6 DUT and peer addresses and the applicable routed or PortChannel configuration.

#### Test procedure

1. **Prepare the breakout path**
   Apply the selected breakout mode to the DUT and matching fanout, start the recreated children, and configure the existing IPv4/IPv6 path as applicable. Verify initial IPv4/IPv6 ping, routes, and L3 traffic.

2. **Save the pre-reboot state**
   Save the configuration and record the breakout mode, interface state, routes, and IPv4/IPv6 connectivity. Keep the deployment-provided peer configuration unchanged.

3. **Warm-reboot the DUT under traffic and measure loss**
   Start the DUT LogAnalyzer window immediately before the warm reboot. Keep collection active through service recovery, then analyze it after forwarding checks; require no unapproved `orchagent`, `syncd`, or `xcvrd` errors.

   On `<FLOW_SRC>`, start timestamped IPv4 and IPv6 probes through the DUT and confirm replies are arriving before the reboot:

   ```text
   nohup ping -D -i 0.2 <FLOW_DST_IPV4> > /tmp/dpb_warm_flow_v4.log 2>&1 &
   echo $! > /tmp/dpb_warm_flow_v4.pid
   nohup ping -6 -D -i 0.2 <FLOW_DST_IPV6> > /tmp/dpb_warm_flow_v6.log 2>&1 &
   echo $! > /tmp/dpb_warm_flow_v6.pid
   ```

   Reboot the DUT using the supported warm-reboot procedure with the flows running. Poll until management, required services, and system health recover (timeout 240 seconds, the graceful limit), then stop the probes and assert zero loss on both flows. Each command exits non-zero, which fails the test, when any packet was lost or the summary is missing:

   ```text
   kill -INT "$(cat /tmp/dpb_warm_flow_v4.pid)" "$(cat /tmp/dpb_warm_flow_v6.pid)"
   timeout 10 sh -c 'until grep -q "packet loss" /tmp/dpb_warm_flow_v4.log && grep -q "packet loss" /tmp/dpb_warm_flow_v6.log; do sleep 1; done'
   grep -q " 0% packet loss" /tmp/dpb_warm_flow_v4.log
   grep -q " 0% packet loss" /tmp/dpb_warm_flow_v6.log
   ```

4. **Verify forwarding after recovery**
   Verify the breakout mode, child interface state, routes, and IPv4/IPv6 traffic. Confirm the applicable peer connectivity recovers.

5. **Restore the original topology**
   Restore the recorded DUT and fanout breakout modes, memberships, and interface configuration, then verify the original IPv4/IPv6 path. Do not modify the peer configuration.

#### Expected result

- The DUT and fanout return to the selected supported breakout mode after warm reboot, with the expected children and operational state.
- The forwarded IPv4 and IPv6 flows through the breakout path show `0%` packet loss across the warm reboot; any loss fails the test.
- Routes and IPv4/IPv6 forwarding recover after the DUT and required services become healthy.
- The recorded original DUT/fanout configuration and live connectivity are restored during cleanup.
- Deployment-provided peer configuration remains unchanged.

### Test case # 21 - Breakout interface traffic forwarding after fast-reboot (IPv4 and IPv6)

**Topology:** T0 or T1, according to the selected live path  
**Purpose:** Verify that breakout configuration and IPv4/IPv6 forwarding survive a fast reboot.

#### Prerequisites

- Select a supported operational DUT interface and its matching fanout path; exclude management and reserved interfaces.
- Confirm the selected live IPv4/IPv6 peer path is operational before testing.
- Record the original DUT/fanout breakout modes, interface/IP configuration, routes, memberships, and peer reachability for restoration.
- Confirm fast-reboot is supported on the test image and retain console or management access for recovery checks.
- Select a forwarded flow that the DUT routes or switches rather than terminates: a source peer `<FLOW_SRC>` on the selected breakout path and a destination `<FLOW_DST_IPV4>` / `<FLOW_DST_IPV6>` on a peer reached through a different DUT port outside the breakout group. A ping to the DUT itself is control-plane traffic and cannot show data-plane loss.
- Pass/fail limit, as in `tests/ptftests/py3/advanced-reboot.py` and `tests/common/fixtures/advanced_reboot.py`: the fast-reboot data-plane disruption limit is `<FAST_REBOOT_LIMIT_S>` seconds, default `30` for physical devices (the fixture default for `reboot_limit_in_seconds`; override only with the same value passed to `--reboot_limit`). Both the longest single disruption and the total disruption must stay within it. Recovery of management, services, and health must complete within the `240` second graceful limit.
- Preserve deployment-provided peer configuration; do not modify peer-side interfaces, addresses, VLANs, PortChannels, or BGP.

#### Test setup

- Topology: T0 or T1, according to the selected live path.
- DUT parent: `<DUT_PARENT>`.
- DUT breakout children: `<DUT_CHILDREN>`.
- Matching fanout parent and children: `<FANOUT_PARENT>` and `<FANOUT_CHILDREN>`.
- Breakout mode: `<SUPPORTED_BREAKOUT_MODE>`.
- Original/restored mode: `<ORIGINAL_BREAKOUT_MODE>`.
- Use the existing IPv4/IPv6 DUT and peer addresses and the applicable routed or PortChannel configuration.

#### Test procedure

1. **Prepare the breakout path**
   Apply the selected breakout mode to the DUT and matching fanout, start the recreated children, and configure the existing IPv4/IPv6 path as applicable. Verify initial IPv4/IPv6 ping, routes, and L3 traffic.

2. **Save the pre-reboot state**
   Save the configuration and record the breakout mode, interface state, routes, and IPv4/IPv6 connectivity. Keep the deployment-provided peer configuration unchanged.

3. **Fast-reboot the DUT under traffic and measure loss**
   Start the DUT LogAnalyzer window immediately before the fast reboot. Keep collection active through service recovery, then analyze it after forwarding checks; require no unapproved `orchagent`, `syncd`, or `xcvrd` errors.

   On `<FLOW_SRC>`, start timestamped IPv4 and IPv6 probes through the DUT and confirm replies are arriving before the reboot:

   ```text
   nohup ping -D -i 0.2 <FLOW_DST_IPV4> > /tmp/dpb_fast_flow_v4.log 2>&1 &
   echo $! > /tmp/dpb_fast_flow_v4.pid
   nohup ping -6 -D -i 0.2 <FLOW_DST_IPV6> > /tmp/dpb_fast_flow_v6.log 2>&1 &
   echo $! > /tmp/dpb_fast_flow_v6.pid
   ```

   Reboot the DUT using the supported fast-reboot procedure with the flows running. Poll until management, required services, and system health recover (timeout 240 seconds, the graceful limit), then stop the probes and assert the disruption limit on both flows. A disruption is a gap between consecutive replies of more than two probe intervals. The check prints `FAIL: <log>` for a flow, which fails the test, when the longest disruption or the total disruption exceeds `<FAST_REBOOT_LIMIT_S>`, or when the summary is missing:

   ```text
   kill -INT "$(cat /tmp/dpb_fast_flow_v4.pid)" "$(cat /tmp/dpb_fast_flow_v6.pid)"
   timeout 10 sh -c 'until grep -q "packet loss" /tmp/dpb_fast_flow_v4.log && grep -q "packet loss" /tmp/dpb_fast_flow_v6.log; do sleep 1; done'
   for f in /tmp/dpb_fast_flow_v4.log /tmp/dpb_fast_flow_v6.log; do
     awk -v max=<FAST_REBOOT_LIMIT_S> -v iv=0.2 '
       /^\[[0-9.]+\]/ { t = substr($1, 2, length($1) - 2) + 0; if (prev) { d = t - prev; if (d > 2 * iv) { total += d; if (d > longest) longest = d } } prev = t }
       /packet loss/ { seen = 1 }
       END { printf "longest=%.2fs total=%.2fs\n", longest, total; exit !(seen && longest <= max && total <= max) }
     ' "$f" || echo "FAIL: $f"
   done
   ```

4. **Verify forwarding after recovery**
   Verify the breakout mode, child interface state, routes, and IPv4/IPv6 traffic. Confirm the applicable peer connectivity recovers.

5. **Restore the original topology**
   Restore the recorded DUT and fanout breakout modes, memberships, and interface configuration, then verify the original IPv4/IPv6 path. Do not modify the peer configuration.

#### Expected result

- The DUT and fanout return to the selected supported breakout mode after fast reboot, with the expected children and operational state.
- On both forwarded flows, the longest and the total data-plane disruption across the fast reboot are within `<FAST_REBOOT_LIMIT_S>` seconds (default `30`); exceeding it fails the test.
- Routes and IPv4/IPv6 forwarding recover after the DUT and required services become healthy.
- The recorded original DUT/fanout configuration and live connectivity are restored during cleanup.
- Deployment-provided peer configuration remains unchanged.

### Test case # 22 - Breakout interface traffic forwarding after soft-reboot (IPv4 and IPv6)

**Topology:** T0 or T1, according to the selected live path  
**Purpose:** Verify that breakout configuration and IPv4/IPv6 forwarding survive a soft reboot.

#### Prerequisites

- Select a supported operational DUT interface and its matching fanout path; exclude management and reserved interfaces.
- Confirm the selected live IPv4/IPv6 peer path is operational before testing.
- Record the original DUT/fanout breakout modes, interface/IP configuration, routes, memberships, and peer reachability for restoration.
- Confirm soft-reboot is supported on the test image and retain console or management access for recovery checks.
- Preserve deployment-provided peer configuration; do not modify peer-side interfaces, addresses, VLANs, PortChannels, or BGP.

#### Test setup

- Topology: T0 or T1, according to the selected live path.
- DUT parent: `<DUT_PARENT>`.
- DUT breakout children: `<DUT_CHILDREN>`.
- Matching fanout parent and children: `<FANOUT_PARENT>` and `<FANOUT_CHILDREN>`.
- Breakout mode: `<SUPPORTED_BREAKOUT_MODE>`.
- Original/restored mode: `<ORIGINAL_BREAKOUT_MODE>`.
- Use the existing IPv4/IPv6 DUT and peer addresses and the applicable routed or PortChannel configuration.

#### Test procedure

1. **Prepare the breakout path**
   Apply the selected breakout mode to the DUT and matching fanout, start the recreated children, and configure the existing IPv4/IPv6 path as applicable. Verify initial IPv4/IPv6 ping, routes, and L3 traffic.

2. **Save the pre-reboot state**
   Save the configuration and record the breakout mode, interface state, routes, and IPv4/IPv6 connectivity. Keep the deployment-provided peer configuration unchanged.

3. **Soft-reboot the DUT**
   Reboot the DUT using the supported soft-reboot procedure. Wait for management, required services, and system health to recover before checking forwarding.

4. **Verify forwarding after recovery**
   Verify the breakout mode, child interface state, routes, and IPv4/IPv6 traffic. Confirm the applicable peer connectivity recovers.

5. **Restore the original topology**
   Restore the recorded DUT and fanout breakout modes, memberships, and interface configuration, then verify the original IPv4/IPv6 path. Do not modify the peer configuration.

#### Expected result

- The DUT and fanout return to the selected supported breakout mode after soft reboot, with the expected children and operational state.
- Routes and IPv4/IPv6 forwarding recover after the DUT and required services become healthy.
- The recorded original DUT/fanout configuration and live connectivity are restored during cleanup.
- Deployment-provided peer configuration remains unchanged.

### Test case # 23 - Interface counter validation on breakout ports

**Topology:** T0 or T1, according to the selected live path  
**Breakout mode:** `<SUPPORTED_BREAKOUT_MODE>`  
**Purpose:** Verify packet and byte counters on breakout interfaces while forwarding IPv4/IPv6 traffic.

#### Prerequisites

- Select a supported operational DUT parent and matching fanout path; exclude management and reserved interfaces.
- Confirm the selected IPv4/IPv6 peer path is operational before testing.
- Record the original DUT/fanout breakout modes, interface configuration, routes, memberships, and peer reachability for restoration.
- Ensure the selected traffic path can be attributed to one breakout child at a time. For a PortChannel, use the testbed's supported single-active-member setup without changing peer configuration.
- Preserve deployment-provided peer configuration; do not change peer-side interfaces, addresses, VLANs, PortChannels, or BGP.

#### Test setup

- Topology: T0 or T1, according to the selected live path.
- DUT parent: `<DUT_PARENT>`.
- DUT breakout children: `<DUT_CHILDREN>`.
- Matching fanout parent and children: `<FANOUT_PARENT>` and `<FANOUT_CHILDREN>`.
- Breakout mode: `<SUPPORTED_BREAKOUT_MODE>`.
- Original/restored mode: `<ORIGINAL_BREAKOUT_MODE>`.
- Use the existing IPv4/IPv6 DUT and peer addresses and the applicable routed or PortChannel configuration.
- Use a fixed traffic count and packet size for each child so counter deltas can be compared consistently.

#### Test procedure

1. **Record the baseline**
   Record the DUT and fanout breakout modes, child interface states, live L3 configuration, and peer reachability. Capture counters for the parent and all existing candidate child interfaces using `show interfaces counters`.

2. **Apply breakout and verify the children**
   Apply the selected breakout mode to the DUT and matching fanout parents. Start the recreated DUT and fanout children, preserve their one-to-one mapping, and verify that the expected children exist and are operational.

3. **Verify baseline counters after breakout**
   Capture a fresh counter baseline for every recreated DUT child with `show interfaces counters`. Record RX/TX packets and bytes; do not clear global counters if doing so could affect other live traffic.

4. **Send traffic through each child sequentially**
   For each mapped DUT/fanout child pair, configure or select the existing IPv4/IPv6 path according to the topology. Send the same fixed-count IPv4 and IPv6 traffic, verify peer reachability, and record counters immediately before and after the traffic. Move the test path to the next child only after removing the temporary selection from the previous child.

5. **Compare counter deltas**
   Run `show interfaces counters` and inspect the selected child and its siblings. Compare RX/TX packet and byte deltas against the recorded baseline. Repeat the check for every child tested and confirm the deltas correspond to the traffic sent on that path.

6. **Restore the original topology**
   Restore the recorded DUT and fanout breakout modes, memberships, and interface configuration. Verify the original IPv4/IPv6 path and peer reachability, then capture final counters for reference.

#### Expected result

- The DUT and fanout operate in the selected supported breakout mode during testing, with the expected children and operational state.
- IPv4/IPv6 traffic succeeds for each tested child using the existing peer configuration.
- RX/TX packet and byte counters increase on the selected child in accordance with the generated traffic.
- Sibling-child counters do not show corresponding test-traffic increases, except for expected control-plane or background traffic.
- The original DUT/fanout configuration and live connectivity are restored, and deployment-provided peer configuration remains unchanged.

### Test Case # 24 - VLAN access port on individual breakout child (T0)

**Topology:** T0  
**Breakout mode:** `4x200G[100G]`  
**Purpose:** Verify IPv4/IPv6 forwarding on an individual breakout child configured as an untagged VLAN access port.

#### Prerequisites

- Confirm the selected DUT parent and matching fanout path are operational and support `4x200G[100G]`; exclude management and reserved interfaces.
- Record the original DUT/fanout breakout modes, child names, VLAN memberships, interface addresses, and live PortChannel state for restoration.
- Preserve the live `Vlan1000` SVI, DHCP helper addresses (`192.0.0.1`–`192.0.0.4`), all listed VLAN members, and any live PortChannels. Do not select a live VLAN member as the breakout parent.
- Use the existing `Vlan1000` only after confirming the selected peer is an approved, reachable endpoint in its existing IPv4/IPv6 subnets and its deployed L2 path traverses the matching fanout child. Do not create a VLAN or change the SVI, DHCP helpers, or peer-side configuration.
- Confirm the selected DUT parent and matching fanout path can be channelized without removing or interrupting any of the existing `Vlan1000` members or live PortChannels.
- Do not configure or change the ARISTA VM or deployment-provided peer configuration.

#### Test setup

- DUT parent: `<PARENT>`; example `InterfaceName`.
- Breakout children: `<CHILD1>`–`<CHILD4>`; example `InterfaceName`, `Ethernet2`, `Ethernet4`, `Ethernet6`.
- Tested child: `<TEST_CHILD>`.
- Fanout parent: `<FANOUT_PARENT>`.
- Original/restored breakout mode: `1x800G[400G]`.
- Existing VLAN: `Vlan1000` (VLAN ID `1000`), untagged access membership.
- Existing DUT SVI: IPv4 `192.168.0.1/21`; IPv6 `fc02:1000::1/64`.
- Test peer: `<PEER_IPV4_IN_VLAN1000>` and `<PEER_IPV6_IN_VLAN1000>`; use an existing reachable peer and do not assign or change peer addresses.
- Existing DHCP helpers: `192.0.0.1`, `192.0.0.2`, `192.0.0.3`, and `192.0.0.4` (leave unchanged).

#### Test procedure

1. **Record the baseline**

   ```text
   show interfaces breakout current-mode
   show interfaces status
   show vlan brief
   show ip interface
   show ipv6 interface
   show interfaces portchannel
   ```

   Record the parent, child names, existing VLAN memberships, live PortChannels, and the complete `Vlan1000` state shown above. Confirm neither the selected parent nor any active path being modified is one of the live `Vlan1000` member ports.

2. **Apply breakout on the DUT and fanout**

   ```text
   sudo config interface breakout <PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <CHILD1>
   sudo config interface startup <CHILD2>
   sudo config interface startup <CHILD3>
   sudo config interface startup <CHILD4>
   sudo config interface breakout <FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   ```

   Start the matching fanout ports and verify:

   ```text
   show interfaces breakout current-mode <PARENT>
   show interfaces status | grep -E "<(CHILD1|CHILD2|CHILD3|CHILD4)>"
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<PARENT>"
   ```

   The DUT and fanout must be in `4x200G[100G]` mode; all four recreated children must exist and be `up/up`.

3. **Prepare the selected child**

   ```text
   show ip interface
   show ipv6 interface
   redis-cli -n 4 KEYS "INTERFACE|<TEST_CHILD>*"
   ```

   Remove a direct test IP only if it is not a live topology binding.

4. **Add the breakout child to the existing VLAN 1000**

   ```text
   sudo config vlan member add -u 1000 <TEST_CHILD>
   ```

   Verify:

   ```text
   show vlan brief
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan1000|<TEST_CHILD>"
   show ip interface
   show ipv6 interface
   ```

   `<TEST_CHILD>` must be an `untagged` member of the existing `Vlan1000`. The SVI addresses, DHCP helpers, all pre-existing members, and live PortChannels must remain unchanged. Do not add a second IP address to the SVI.

5. **Verify forwarding, neighbors, and counters**

   ```text
   show interfaces counters -i <TEST_CHILD>
   ping -c 10 <PEER_IPV4_IN_VLAN1000>
   ping6 -c 10 <PEER_IPV6_IN_VLAN1000>
   ping -c 10 -s 1400 <PEER_IPV4_IN_VLAN1000>
   show mac
   show arp
   show ndp
   show interfaces counters -i <TEST_CHILD>
   ```

   Compare counters with the baseline rather than clearing device-wide counters. The peer MAC must be learned dynamically on `<TEST_CHILD>` in `Vlan1000`; ARP/NDP must resolve the existing peer addresses through the `Vlan1000` SVI. Account for background traffic on this live VLAN and verify that the generated test-traffic delta appears on the selected child.

6. **Verify FDB learning and re-learning**

   ```text
   show mac | grep -i <PEER_MAC>
   # Wait for the test peer entry to age out, or use a supported targeted clear for this entry only.
   show mac | grep -i <PEER_MAC>
   ping -c 10 <PEER_IPV4_IN_VLAN1000>
   show mac
   ```

   Verify that the test peer entry is absent after the targeted clear or natural aging, then is learned dynamically on `<TEST_CHILD>` in `Vlan1000` after traffic resumes. Do not clear the device-wide FDB. Confirm all pre-existing `Vlan1000` entries remain intact.

7. **Clean up and restore the original topology**

   Remove only the temporary membership from the existing VLAN:

   ```text
   sudo config vlan member del 1000 <TEST_CHILD>
   ```

   Restore the recorded DUT and fanout modes:

   ```text
   sudo config interface breakout <PARENT> "<DUT_KEY_1x800G>" -f -y
   sudo config interface startup <PARENT>
   sudo config interface breakout <FANOUT_PARENT> "<FANOUT_KEY_1x800G>" -f -y
   sudo config save -y
   ```

   Verify cleanup and peer reachability:

   ```text
   show interfaces breakout current-mode <PARENT>
   show interfaces status
   show vlan brief
   show ip interface
   show ipv6 interface
   show interfaces portchannel
   ```

   Confirm `Vlan1000` still has SVI addresses `192.168.0.1/21` and `fc02:1000::1/64`, its original untagged members and DHCP helper addresses, and that the temporary `<TEST_CHILD>` membership is gone. Verify live PortChannel state matches the baseline.

   #### Companion dependency CLI/DB checks (isolated lab DUT only)

   These commands are system-level checks for an isolated lab DUT; they do not exercise mocked fixtures or prove atomic rollback. Use the test parent and test VLAN from this case, first confirm they are unused, and record the complete baseline. Do not run on a production or live-traffic port.

   Inspect the current dependencies before testing:

   ```text
   show interfaces breakout current-mode InterfaceName
   show interfaces status
   show vlan brief
   show interfaces portchannel
   show ip interface
   show acl table
   show acl rule
   show mirror_session
   show queue counters InterfaceName

   sonic-db-cli CONFIG_DB KEYS "VLAN_MEMBER|*|InterfaceName"
   sonic-db-cli CONFIG_DB KEYS "PORTCHANNEL_MEMBER|*|InterfaceName"
   sonic-db-cli CONFIG_DB KEYS "INTERFACE|InterfaceName*"
   sonic-db-cli CONFIG_DB KEYS "ACL_TABLE|*"
   sonic-db-cli CONFIG_DB KEYS "MIRROR_SESSION|*"
   sonic-db-cli CONFIG_DB KEYS "PORT_QOS_MAP|InterfaceName"
   sonic-db-cli CONFIG_DB KEYS "BUFFER_PG|InterfaceName|*"
   sonic-db-cli CONFIG_DB KEYS "BUFFER_QUEUE|InterfaceName|*"
   ```

   For the T0 VLAN dependency, add only the isolated test dependency, then attempt the mode change without force:

  ```text
  sudo config vlan add 100
  sudo config vlan member add -u 100 InterfaceName
  show vlan brief
  sonic-db-cli CONFIG_DB HGETALL "VLAN_MEMBER|Vlan100|InterfaceName"

  sudo config interface breakout InterfaceName "<DUT_KEY_2x400G>" -y
  show interfaces breakout current-mode InterfaceName
  show interfaces status
  sonic-db-cli CONFIG_DB HGETALL "VLAN_MEMBER|Vlan100|InterfaceName"
  ```

  The no-force request must be refused; verify the breakout mode and dependency remain unchanged. Remove only the test member and retry without force:

  ```text
  sudo config vlan member del 100 InterfaceName
  sonic-db-cli CONFIG_DB KEYS "VLAN_MEMBER|Vlan100|*"
  sudo config interface breakout InterfaceName "<DUT_KEY_2x400G>" -y
  show interfaces breakout current-mode InterfaceName
  show interfaces status
  ```

Use the T1 routed-interface procedure above for an IP dependency. A `-f` breakout command is an optional force-path check only when the target image documents `-f` as removing these dependencies; verify all unrelated VLAN, LAG, IP, ACL/mirror, and QoS/buffer state against the recorded baseline afterward. Restore the original DUT/fanout mode and remove only test-created state using the cleanup procedure in this case.

CLI/DB inspection cannot inject a dependency-validation failure or establish atomic rollback. Those assertions, along with isolated fixture/mock coverage and exact runner/test IDs, require the owning DPB unit-test harness.

#### Expected result

- The DUT and fanout are in `4x200G[100G]` during the test and `1x800G[400G]` after cleanup.
- `<TEST_CHILD>` is temporarily added as an untagged member of existing `Vlan1000`, then removed during cleanup.
- IPv4/IPv6 ping to the selected existing VLAN 1000 peer succeeds, including 1400-byte IPv4 packets.
- ARP/NDP resolve the existing peer addresses and its MAC is learned or re-learned on `<TEST_CHILD>` after a targeted entry flush or natural FDB aging.
- Counter deltas show the generated test traffic on `<TEST_CHILD>`, accounting for background traffic on the live VLAN.
- `Vlan1000` retains SVI addresses `192.168.0.1/21` and `fc02:1000::1/64`, its original untagged members and DHCP helper addresses; live PortChannel configuration remains unchanged.

### Test Case # 25 - VLAN tagged port on individual breakout child (T0)

**Topology:** T0
**Breakout mode:** `4x200G[100G]`
**Purpose:** Verify tagged VLAN forwarding for an individual breakout child using the T0 PTF VLAN test method.

#### Prerequisites

- Confirm the selected DUT parent and matching fanout path are operational and support `4x200G[100G]`; exclude management, reserved, and live PortChannel interfaces.
- Record the original DUT/fanout breakout modes, VLAN memberships, SVI addresses, and live PortChannel state for restoration.
- Confirm `Vlan100` is not present in the live topology and that its IPv4/IPv6 test subnet is available before creating it.
- Preserve the existing `Vlan1000` SVI (`192.168.0.1/21`, `fc02:1000::1/64`), DHCP helpers, untagged members, live PortChannels, and deployment-provided peer configuration.
- Confirm PTF ports are available for the tagged VLAN test. Do not configure or change the ARISTA VM; use the existing T0 PTF/fanout setup.

#### Test setup

- DUT parent: `InterfaceName`.
- Breakout children: `InterfaceName`, `Ethernet2`, `Ethernet4`, `Ethernet6`.
- Original/restored DUT and fanout mode: `1x800G[400G]`.
- Tested tagged VLAN: `Vlan100`.
- DUT SVI: `192.168.100.1/24` and `2001:db8:100::1/64`.
- Test PTF VLAN ports: at least two ports connected to tagged VLAN 100 members.
- Invalid VLAN ID: `4095`.
- Existing live VLAN and PortChannel configuration must remain unchanged.

#### Test procedure

1. **Record the baseline**

   ```text
   show interfaces breakout current-mode InterfaceName
   show interfaces status
   show vlan brief
   show ip interface
   show ipv6 interface
   redis-cli -n 4 KEYS "VLAN_MEMBER|*"
   ```

   Record the existing VLAN memberships and live PortChannels.

2. **Apply breakout on the DUT and fanout**

   ```text
   sudo config interface breakout InterfaceName "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup InterfaceName
   sudo config interface startup Ethernet2
   sudo config interface startup Ethernet4
   sudo config interface startup Ethernet6
   sudo config interface breakout <FANOUT_PORT> "<FANOUT_KEY_4x200G>" -f -y
   ```

   Verify:

   ```text
   show interfaces breakout current-mode InterfaceName
   show interfaces status | grep -E "Ethernet(0|2|4|6)"
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|InterfaceName"
   ```

   The DUT and fanout must be in `4x200G[100G]` mode.

3. **Configure InterfaceName as a tagged VLAN member**

   ```text
   sudo config vlan add 100
   sudo config vlan member add 100 InterfaceName
   sudo config interface ip add Vlan100 192.168.100.1/24
   sudo config interface ip add Vlan100 2001:db8:100::1/64
   ```

   Verify:

   ```text
   show vlan brief
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan100|InterfaceName"
   show ip interface
   show ipv6 interface
   ```

   `InterfaceName` must be shown as a `tagged` member of VLAN 100.

4. **Prepare PTF tagged traffic**

   Run the repository VLAN test reference after configuring the PTF ports for VLAN 100:

   ```text
   ./run_tests.sh -n <TESTBED> -d <DUT> -f testbed.yaml -i ../ansible/veos -u -c vlan/test_vlan.py
   ```

   Relevant test cases in `test_vlan.py`:

   - `test_vlan_tc2_send_tagged`: sends tagged packets from each VLAN port.
   - `test_vlan_tc3_send_invalid_vid`: sends VLAN ID `4095` and verifies no packet is forwarded.
   - `test_vlan_tc4_tagged_unicast`: verifies bidirectional unicast forwarding between two tagged ports.
   - `test_vlan_tc6_tagged_untagged_unicast`: verifies forwarding between tagged and untagged ports in the same VLAN.

   For a manual PTF check, create an ICMP packet with VLAN 100 and send it from the PTF source port connected to `InterfaceName`.

5. **Verify tagged forwarding**

   ```text
   show interfaces counters -i InterfaceName
   show mac | grep -i <PEER_MAC>
   show interfaces counters -i InterfaceName
   ```

   Replace `<PEER_MAC>` with the MAC learned from the tagged peer traffic.

   Verify the counter delta against the recorded baseline. Expected forwarding:

   - Tagged VLAN 100 frames are accepted on `InterfaceName`.
   - Frames egress as tagged on another port that permits VLAN 100.
   - Frames egress without a tag on a port whose PVID is VLAN 100.
   - Bidirectional traffic works between two tagged ports.
   - Invalid VLAN ID `4095` is not forwarded.

6. **Verify MAC/FDB learning**

   ```text
   show mac | grep -i <PEER_MAC>
   # Wait for the test peer entry to age out, or use a supported targeted clear for this entry only.
   show mac | grep -i <PEER_MAC>
   ```

   After the peer entry is absent, repeat tagged PTF traffic, then verify:

   ```text
   show mac
   ```

   The peer MAC must be learned on `InterfaceName` in `Vlan100` as a dynamic entry. Do not clear the device-wide FDB; confirm live `Vlan1000` entries remain intact.

7. **Clean up and restore the original topology**

   Remove the tagged VLAN member and test SVI:

   ```text
   sudo config vlan member del 100 InterfaceName
   sudo config interface ip remove Vlan100 192.168.0.1/21
   sudo config interface ip remove Vlan100 fc02:1000::1/64
   sudo config vlan del 100
   ```

   Restore the recorded breakout and fanout modes:

   ```text
   sudo config interface breakout InterfaceName "<DUT_KEY_1x800G>" -f -y
   sudo config interface startup InterfaceName
   sudo config interface breakout <FANOUT_PORT> "<FANOUT_KEY_1x800G>" -f -y
   sudo config save -y
   ```

   Verify cleanup and confirm the live VLAN/PortChannel state matches the baseline:

   ```text
   show interfaces breakout current-mode InterfaceName
   show interfaces status | grep -E "Ethernet(0|2|4|6)"
   show vlan brief
   redis-cli -n 4 KEYS "VLAN_MEMBER|Vlan100|*"
   show interfaces portchannel
   ```

   Confirm `Vlan100` and its test membership are removed, the original breakout modes are restored, and `Vlan1000` and live PortChannels are unchanged.

#### Expected result

- `InterfaceName` is a tagged member of `Vlan100`.
- Tagged frames with VLAN 100 are forwarded correctly.
- Untagged egress is used for ports whose PVID is VLAN 100.
- Tagged egress is used for ports that permit VLAN 100 but use a different PVID.
- Invalid VLAN ID `4095` traffic is dropped.
- Bidirectional tagged traffic works between the tagged PTF ports.
- The peer MAC is learned dynamically on `InterfaceName` in `Vlan100`.
- Counter deltas on `InterfaceName` reflect the generated test traffic, compared with the recorded baseline.
- Cleanup removes `Vlan100` and restores the DUT and fanout to `1x800G[400G]`.

### Test Case # 26 - VLAN member removal before breakout T0
**Topology:** T0 VLAN-member variant and T1 routed-interface variant  
**Initial breakout mode:** `4x200G[100G]`  
**Target breakout mode:** `2x400G[200G]`  
**Purpose:** Verify that a VLAN-member dependency on T0 or an IP-interface dependency on T1 blocks a breakout mode change without `-f`, and that the mode change succeeds after the relevant dependency is removed.

#### Prerequisites

- Use a supported DUT parent and matching fanout path that can be isolated for this test; do not use management, reserved, or live PortChannel interfaces.
- Record the original DUT/fanout breakout modes, VLAN memberships, interface addresses, and peer reachability for restoration.
- Confirm the T0 test VLAN and peer address are isolated and available. Preserve live `Vlan1000` (`192.168.0.1/21`, `fc02:1000::1/64`), its DHCP helpers and existing members; do not use a live member as the test parent.
- For T1, use only a test routed interface and the existing peer configuration; do not alter deployment-provided peer-side settings.
- Confirm the selected parent supports both `4x200G[100G]` and `2x400G[200G]` breakout modes.

#### Test setup

- DUT parent: `InterfaceName` (or another approved, supported test parent).
- Initial DUT/fanout mode: `4x200G[100G]`.
- Target mode: `2x400G[200G]`.
- Initial children: `InterfaceName`, `Ethernet2`, `Ethernet4`, and `Ethernet6`.
- Target children: `InterfaceName` and `Ethernet4`.
- T0 VLAN dependency: `Vlan100`, with DUT SVI `<T0_VLAN_SVI_IP>/<PREFIX>` and reachable peer `<T0_PEER_IP>`.
- T1 routed dependency: `InterfaceName` with DUT address `10.0.0.0/31` and the deployment-provided live peer `10.0.0.1` (or the approved testbed values). The peer is never configured.
- Original/restored breakout mode: `<ORIGINAL_BREAKOUT_MODE>`; use the recorded value during cleanup.

#### Test procedure

1. **Record baseline and apply the initial breakout**

   ```text
   show interfaces breakout current-mode InterfaceName
   show interfaces status
   show vlan brief
   show ip interface
   show ipv6 interface
   show interfaces portchannel
   ```

   Record the original mode and live state. Apply `4x200G[100G]` to the DUT parent and matching fanout parent, then start the four DUT children and matching fanout ports:

   ```text
   sudo config interface breakout InterfaceName "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup InterfaceName
   sudo config interface startup Ethernet2
   sudo config interface startup Ethernet4
   sudo config interface startup Ethernet6
   sudo config interface breakout <FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   show interfaces breakout current-mode InterfaceName
   ```

   Verify that the initial mode and children are present before adding the test dependency.

2. **Add the dependency for the selected topology**

   **T0 VLAN-member variant:**

   ```text
   sudo config vlan add 100
   sudo config vlan member add -u 100 InterfaceName
   sudo config interface ip add Vlan100 <T0_VLAN_SVI_IP>/<PREFIX>
   show vlan brief
   redis-cli -n 4 KEYS "VLAN_MEMBER|*"
   ping -c 5 <T0_PEER_IP>
   ```

   Confirm `InterfaceName` is an untagged member of the test VLAN and that live `Vlan1000` and PortChannel configuration remain unchanged.

   **T1 routed-interface variant:**

   ```text
   sudo config interface ip add InterfaceName 10.0.0.0/31
   show ip interface
   redis-cli -n 4 KEYS "INTERFACE|InterfaceName*"
   ping -I InterfaceName -c 5 10.0.0.1
   ```

   Use the approved existing testbed IP values if they differ; do not change the peer-side configuration.

3. **Attempt the mode change with the dependency present**

   Run without `-f`:

   ```text
   sudo config interface breakout InterfaceName "<DUT_KEY_2x400G>" -y
   ```

   Verify the command is refused with a dependency message. Check the mode, child state, dependency, and peer reachability:

   ```text
   show interfaces breakout current-mode InterfaceName
   show interfaces status
   show vlan brief
   show ip interfaces | grep -E "^InterfaceName "
   ping -c 5 <PEER_IP>
   ```

   Run the topology-relevant checks: VLAN membership and `Vlan100` SVI for T0; interface address and `INTERFACE` entry for T1.

4. **Remove only the dependency and retry**

   For T0, remove the test VLAN member while retaining the VLAN and its SVI:

   ```text
   sudo config vlan member del 100 InterfaceName
   redis-cli -n 4 KEYS "VLAN_MEMBER|*"
   ```

   For T1, remove the test IP binding:

   ```text
   sudo config interface ip remove InterfaceName 10.0.0.0/31
   redis-cli -n 4 KEYS "INTERFACE|InterfaceName*"
   ```

   Retry the mode change without force and verify the resulting mode and child set:

   ```text
   sudo config interface breakout InterfaceName "<DUT_KEY_2x400G>" -y
   show interfaces breakout current-mode InterfaceName
   show interfaces status | grep -E "Ethernet(0|4) "
   ```

5. **Verify the recreated children and dependency state**

   ```text
   sudo config interface startup InterfaceName
   sudo config interface startup Ethernet4
   show interfaces breakout current-mode InterfaceName
   show interfaces status | grep -E "Ethernet(0|4) "
   redis-cli -n 4 KEYS "VLAN_MEMBER|*"
   redis-cli -n 4 KEYS "INTERFACE|Ethernet*"
   ```

   For T0, verify the VLAN member was removed before the mode change and add it back only if needed for the post-change reachability check. For T1, reapply the recorded test IP to `InterfaceName` only after confirming the `2x400G[200G]` children exist, then verify peer reachability.

6. **Clean up and restore the original topology**

   Remove only test-created dependencies:

   ```text
   # T0, if the temporary member was re-added:
   sudo config vlan member del 100 InterfaceName
   sudo config interface ip remove Vlan100 <T0_VLAN_SVI_IP>/<PREFIX>
   sudo config vlan del 100

   # T1, if the test IP was reapplied:
   sudo config interface ip remove InterfaceName 10.0.0.0/31
   ```

   Restore the DUT and fanout to the recorded original mode and save the configuration:

   ```text
   sudo config interface breakout InterfaceName '<ORIGINAL_BREAKOUT_MODE>' -f -y
   sudo config interface breakout <FANOUT_PARENT> '<ORIGINAL_BREAKOUT_MODE>' -f -y
   sudo config save -y
   show interfaces breakout current-mode InterfaceName
   show vlan brief
   show ip interface
   show ipv6 interface
   show interfaces portchannel
   ```

   Verify the original peer reachability, VLAN/PortChannel state, and absence of stale child `VLAN_MEMBER` or `INTERFACE` entries.

#### Expected result

- With the dependency present, the no-force `2x400G[200G]` breakout attempt is refused and the mode remains `4x200G[100G]`.
- After removing only the applicable dependency, the same no-force command succeeds and the mode becomes `2x400G[200G]`.
- `InterfaceName` and `Ethernet4` exist as the expected 400G children; `Ethernet2` and `Ethernet6` are removed without stale database entries.
- For T0, the VLAN 100 test dependency is removed and can be restored on the recreated child for reachability verification; live `Vlan1000` and PortChannel configuration remain unchanged.
- For T1, the routed test IP is removed before breakout and can be restored on the recreated interface for peer-reachability verification.
- Cleanup removes test-created state and restores the DUT/fanout breakout mode and live connectivity to the recorded baseline.

### Test Case # 27 - Ingress ACL on a PortChannel with a channelized member (T0)

**Topology:** T0  
**Breakout mode:** `2x400G[200G]`  
**Purpose:** Verify that an ingress ACL on `PortChannel101` continues to drop matching UDP traffic and forward ICMP traffic after its member interface is channelized. The IP address remains on the PortChannel; the Ethernet child has no direct IP.

#### Prerequisites

- Confirm `PortChannel101` and its peer path are operational; record the original member, PortChannel IP, breakout mode, fanout mode, and peer reachability.
- Confirm `InterfaceName` has a valid cable-length entry before modifying it. Do not continue if the value is missing or does not match `[0-9]+m`.
- Confirm the selected DUT parent and matching fanout path support `2x400G[200G]` and are not management, reserved, or otherwise live interfaces that would interrupt production traffic.
- Confirm the ACL table name `DATA_INGRESS_IPV4_BREAKOUT_TEST` is not already in use, and that the PTF downlink/uplink ports are available for this test.
- Preserve live `Vlan1000`, its SVI, DHCP helpers, existing members, and peer-side configuration; do not make peer-side changes.

#### Test setup

- Parent port: `InterfaceName`.
- Breakout mode: `2x400G[200G]`.
- Channelized children: `InterfaceName` and `Ethernet4`.
- Matching fanout parent/child ports: `<FANOUT_PARENT>` and `<FANOUT_CHILDREN>`.
- PortChannel: `PortChannel101`.
- PortChannel IP: `<PC_IP>/<PREFIX>`.
- BGP neighbor: `<BGP_NEIGHBOR_IP>`.
- Downstream VLAN gateway: `<VLAN_GATEWAY_IP>`.
- Downstream host: `<DST_IP>`.
- Downlink PTF port: a PTF port connected to the DUT VLAN.
- Uplink PTF port: the PTF port connected to the parent channelized path.
- DUT ACL table: `DATA_INGRESS_IPV4_BREAKOUT_TEST`.
- Original/restored breakout mode and cable length: record before the test; expected baseline mode is `1x800G[400G]`.

#### Test procedure

1. **Validate cable length and record the baseline**

   ```text
   sonic-db-cli CONFIG_DB HGET "CABLE_LENGTH|AZURE" InterfaceName
   show interfaces portchannel
   show ip interfaces
   show interfaces breakout current-mode InterfaceName
   ```

   Record the returned cable length as `<length>` and the original DUT/fanout breakout modes. The cable-length value must match `[0-9]+m`; do not continue if it is `None` or invalid.

2. **Remove the member and PortChannel IP before breakout**

   ```text
   sudo config portchannel member del PortChannel101 InterfaceName
   sudo config interface ip remove PortChannel101 <PC_IP>/<PREFIX>
   ```

   Check that `PortChannel101` has no member and no IP.

3. **Break out the DUT and matching fanout path**

   ```text
   sudo config interface breakout InterfaceName "<DUT_KEY_2x400G>" -f -y
   ```

   Configure the matching fanout parent/sub-ports in `2x400G[200G]` mode. Start `InterfaceName` and `Ethernet4`:

   ```text
   sudo config interface startup InterfaceName
   sudo config interface startup Ethernet4
   ```

   Copy the original cable length to both children:

   ```text
   sonic-db-cli CONFIG_DB HSET "CABLE_LENGTH|AZURE" InterfaceName <length>
   sonic-db-cli CONFIG_DB HSET "CABLE_LENGTH|AZURE" Ethernet4 <length>
   ```

   Verify:

   ```text
   show interfaces breakout current-mode InterfaceName
   show interfaces status | grep -E "Ethernet(0|4)"
   ```

   The mode must be `2x400G[200G]`, and both children must have valid cable lengths.

4. **Reattach the child and restore the PortChannel IP**

   ```text
   sudo config portchannel member add PortChannel101 InterfaceName
   sudo config interface ip add PortChannel101 <PC_IP>/<PREFIX>
   ```

   Poll until `PortChannel101` shows `LACP(A)(Up)` (timeout 30 seconds), then verify:

   ```text
   wait_until 30 5 'show interfaces portchannel | grep "PortChannel101 " | grep -q "LACP(A)(Up)"'
   show interfaces portchannel
   ping -c 5 <BGP_NEIGHBOR_IP> -I PortChannel101
   ```   

   `InterfaceName` must be the PortChannel member and the IP must be on `PortChannel101` only.

5. **Create and verify the ingress ACL**

   Create `/tmp/bind_acl_rules.json` with these rules:

   ```json
   {"ACL_RULE": {
     "DATA_INGRESS_IPV4_BREAKOUT_TEST|RULE_1": {"PRIORITY": "9999", "PACKET_ACTION": "DROP", "IP_PROTOCOL": "17", "L4_DST_PORT": "9999"},
     "DATA_INGRESS_IPV4_BREAKOUT_TEST|RULE_2": {"PRIORITY": "9000", "PACKET_ACTION": "FORWARD", "IP_PROTOCOL": "1"}
   }}
   ```

   Create the PortChannel ACL:

   ```text
   sudo config acl add table DATA_INGRESS_IPV4_BREAKOUT_TEST L3 -s ingress -p PortChannel101
   sonic-cfggen -j /tmp/bind_acl_rules.json --write-to-db
   ```

   Verify the ACL:

   ```text
   show acl table DATA_INGRESS_IPV4_BREAKOUT_TEST
   show acl rule DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   The table must be bound only to `PortChannel101` and contain `RULE_1` and `RULE_2`.

6. **Populate the downstream neighbor entry**

   From the downlink PTF port, send an ARP request and reply for `<DST_IP>` using source MAC `00:06:07:08:09:0a` and `<VLAN_GATEWAY_IP>` as the ARP target IP. Send the ARP reply to the DUT router MAC.

   Verify on the DUT:

   ```text
   ip -4 neigh show <DST_IP>
   ```

   The result must show MAC `00:06:07:08:09:0a` and must not show `FAILED` or `INCOMPLETE`.

7. **Record starting ACL counters**

   ```text
   aclshow -a | grep DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

8. **Verify the UDP drop rule**

   Send 10 UDP packets from the uplink PTF port with source IP `192.0.2.100`, destination IP `<DST_IP>`, destination MAC set to the DUT router MAC, and destination port `9999`.

   The packets must not appear on the downlink PTF port.

   Wait up to 30 seconds and verify:

   ```text
   aclshow -a | grep DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   The `RULE_1` counter must increase.

9. **Verify the ICMP forwarding rule**

   Send 10 ICMP echo packets from the uplink PTF port using the same source and destination IP addresses. The packets must be received on the downlink PTF port. Ethernet addresses, TTL, and checksum differences may be ignored.

   Wait up to 30 seconds and verify:

   ```text
   aclshow -a | grep DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   The `RULE_2` counter must increase.

10. **Check breakout with the PortChannel ACL still bound**

   Keep `DATA_INGRESS_IPV4_BREAKOUT_TEST` bound to `PortChannel101`. Remove only the test member and test IP; do not remove or unbind the ACL table:

   ```text
   sudo config portchannel member del PortChannel101 InterfaceName
   sudo config interface ip remove PortChannel101 <PC_IP>/<PREFIX>
   show acl table DATA_INGRESS_IPV4_BREAKOUT_TEST
   show acl rule DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   Record the ASIC ACL table, entry, counter, table-group, table-group-member, and relevant port-object keys and attributes. Attempt the mode change without force while the ACL remains bound to the PortChannel:

   ```text
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_TABLE*"
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_ENTRY*"
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_COUNTER*"
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_TABLE_GROUP*"
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_TABLE_GROUP_MEMBER*"
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_PORT*"
   sudo config interface breakout InterfaceName '<ORIGINAL_BREAKOUT_MODE>' -y
   show interfaces breakout current-mode InterfaceName
   show acl table DATA_INGRESS_IPV4_BREAKOUT_TEST
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_TABLE_GROUP_MEMBER*"
   ```

   Inspect the relevant ASIC attributes before and after the attempt. The platform may reject the transition or complete it, but the ACL binding must remain valid on `PortChannel101`; no ACL table-group member, port ACL association, or ACL entry may refer to a removed/nonexistent Ethernet child. If the transition is rejected, verify the mode and PortChannel ACL state remain unchanged. Keep this table until the test ACL cleanup step.

11. **Clean up and restore the original topology**

   Always perform cleanup after the traffic checks. Remove any temporary fanout VLAN child membership and the ACL configuration:

   ```text
   for key in $(redis-cli -n 4 KEYS 'ACL_RULE|DATA_INGRESS_IPV4_BREAKOUT_TEST|*'); do redis-cli -n 4 DEL "$key"; done
   sudo config acl remove table DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   If the ACL table remains, remove it manually:

   ```text
   redis-cli -n 4 DEL "ACL_TABLE|DATA_INGRESS_IPV4_BREAKOUT_TEST"
   ```

   Clear the counters:

   ```text
   aclshow -c
   ```

   Remove the PortChannel IP and member only if they are still present (step 10 may already have removed them):

   ```text
   # Run each command only if the corresponding IP/member still exists.
   sudo config interface ip remove PortChannel101 <PC_IP>/<PREFIX>
   sudo config portchannel member del PortChannel101 InterfaceName
   ```

   Verify:

   ```text
   show acl table DATA_INGRESS_IPV4_BREAKOUT_TEST
   show interfaces portchannel
   ```

   The ACL table must not exist and `InterfaceName` must not be a member.

   Restore the original mode on the DUT and fanout, and restore the recorded cable length:

   ```text
   sudo config interface breakout InterfaceName '<ORIGINAL_BREAKOUT_MODE>' -f -y
   sudo config interface startup InterfaceName
   sonic-db-cli CONFIG_DB HSET "CABLE_LENGTH|AZURE" InterfaceName <length>
   sudo config interface breakout <FANOUT_PARENT> '<ORIGINAL_FANOUT_MODE>' -f -y
   ```

   Restore the PortChannel:

   ```text
   sudo config interface ip add PortChannel101 <PC_IP>/<PREFIX>
   sudo config portchannel member add PortChannel101 InterfaceName
   sudo config save -y
   ```

   Verify the original mode and configuration:

   ```text
   show interfaces breakout current-mode InterfaceName
   show interfaces portchannel
   show ip interfaces
   ```

#### Expected result

- `PortChannel101` is operational with its recorded IP restored, and `InterfaceName` is its member with no direct IP address.
- The no-match UDP traffic to destination port `9999` is dropped by `RULE_1` and does not reach the downlink; the `RULE_1` counter increases.
- ICMP traffic is forwarded by `RULE_2` to the downlink, and the `RULE_2` counter increases.
- A no-force mode-change attempt is made while the ACL remains bound to `PortChannel101`; ASIC ACL group-member and port associations do not reference removed/nonexistent breakout children.
- The ACL table and rules and any temporary fanout VLAN child membership are removed during cleanup.
- The DUT and fanout return to their recorded breakout modes with the original cable length and PortChannel configuration restored.

### Test Case # 28 - Ingress ACL on a channelized VLAN member (T0)

**Topology:** T0  
**Breakout mode:** `2x400G[200G]`  
**Purpose:** Verify that an ingress ACL on each channelized `Vlan1000` member drops matching UDP traffic and forwards ICMP traffic from the VLAN side toward the uplinks.

#### Prerequisites

- The supplied live state shows `Ethernet8` as an untagged member of `Vlan1000`; removing it and channelizing it interrupts that VLAN path. Obtain an approved maintenance window or use an isolated equivalent parent. Do not proceed on a production path without authorization.
- Confirm `Vlan1000` is present with gateway `192.168.0.1/21` and record its full membership, DHCP helpers, and current state. Preserve all members other than the temporary test changes and do not alter the SVI or peer configuration.
- Record the original DUT/fanout breakout modes, `Ethernet8` VLAN tagging mode, fanout VLAN/port state, cable length, and peer reachability for restoration.
- Confirm `Ethernet8` supports `2x400G[200G]`, the matching fanout path can be changed, and PTF downlink/uplink ports are available.
- Confirm `<DST_IP>` is an unused host address in `192.168.0.0/21`, and that `DATA_INGRESS_IPV4_BREAKOUT_TEST` is not already in use.
- Do not configure or change the ARISTA VM or deployment-provided peer configuration.

#### Test setup

- DUT parent: `Ethernet8`.
- Test VLAN: `Vlan1000` (VLAN ID `1000`), with gateway `192.168.0.1/21`.
- Original VLAN tagging: record whether `Ethernet8` is tagged or untagged; supplied output shows it as untagged.
- Breakout mode: `2x400G[200G]`.
- Breakout children: `Ethernet8` and `Ethernet12`.
- Matching fanout parent and children: `<FANOUT_PARENT>` and `<FANOUT_CHILDREN>`.
- Downlink PTF ports: PTF ports connected to `Vlan1000`.
- Uplink PTF ports: PTF ports connected to T1/PT0 uplinks.
- Downstream host: unused `<DST_IP>` in `192.168.0.0/21` (for example `192.168.0.123` only if verified unused).
- ACL table: `DATA_INGRESS_IPV4_BREAKOUT_TEST`.
- Traffic direction: downlink PTF port → DUT VLAN → uplink PTF port.

#### Test procedure

1. **Verify and record the live VLAN and breakout state**

   ```text
   show vlan brief
   show interfaces status
   show interfaces breakout current-mode Ethernet8
   show interfaces portchannel
   sonic-db-cli CONFIG_DB HGET "CABLE_LENGTH|AZURE" Ethernet8
   ```

   Record the exact original VLAN tagging and parent/fanout modes. `Ethernet8` must be a member of `Vlan1000`; supplied output shows untagged membership.

2. **Remove the parent from VLAN 1000 before breakout**

   ```text
   sudo config vlan member del 1000 Ethernet8
   ```

   On the SONiC or Junos fanout, remove the matching fanout port from VLAN 1000. Verify the DUT and fanout no longer reference the old parent as a VLAN member. Do not remove any other `Vlan1000` member or change its SVI, DHCP helpers, or peer configuration.

3. **Break out the DUT and matching fanout parent**

   ```text
   sudo config interface breakout Ethernet8 "<DUT_KEY_2x400G>" -f -y
   ```

   Configure the matching fanout parent in `2x400G[200G]` mode, then start both DUT children:

   ```text
   sudo config interface startup Ethernet8
   sudo config interface startup Ethernet12
   ```

   Verify:

   ```text
   show interfaces breakout current-mode Ethernet8
   show interfaces status | grep -E "Ethernet(8|12)"
   ```

   The mode must be `2x400G[200G]` and both children must exist.

4. **Add the first child to VLAN 1000**

   ```text
   sudo config vlan member add -u 1000 Ethernet8
   ```

   Use `sudo config vlan member add 1000 Ethernet8` instead if VLAN 1000 is tagged.

   Add the matching fanout sub-port to VLAN 1000 using the same tagged/untagged mode recorded from the baseline, then verify:

   ```text
   show vlan brief
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan1000|Ethernet8"
   ```

5. **Create and verify the ingress ACL on the child**

   Create `/tmp/bind_acl_rules.json`:

   ```json
   {"ACL_RULE": {
     "DATA_INGRESS_IPV4_BREAKOUT_TEST|RULE_1": {"PRIORITY": "9999", "PACKET_ACTION": "DROP", "IP_PROTOCOL": "17", "L4_DST_PORT": "9999"},
     "DATA_INGRESS_IPV4_BREAKOUT_TEST|RULE_2": {"PRIORITY": "9000", "PACKET_ACTION": "FORWARD", "IP_PROTOCOL": "1"}
   }}
   ```

   Bind the ACL directly to the VLAN breakout child:

   ```text
   sudo config acl add table DATA_INGRESS_IPV4_BREAKOUT_TEST L3 -s ingress -p Ethernet8
   sonic-cfggen -j /tmp/bind_acl_rules.json --write-to-db
   ```

   Verify:

   ```text
   show acl table DATA_INGRESS_IPV4_BREAKOUT_TEST
   show acl rule DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   The table must contain `RULE_1` and `RULE_2` and be bound only to `Ethernet8`.

6. **Learn the downstream host**

   From a downlink PTF port, send ARP traffic for `<DST_IP>` using source MAC `00:06:07:08:09:0a`.

   Verify:

   ```text
   ip -4 neigh show <DST_IP>
   show mac
   ```

   The host must be learned as reachable through VLAN 1000.

7. **Record starting ACL counters**

   ```text
   aclshow -a | grep DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

8. **Verify the UDP drop rule**

   Send 10 UDP packets from the downlink PTF port with source IP `192.168.0.50` (or another test host in VLAN 1000), destination IP `<DST_IP>`, destination MAC set to the DUT router MAC, and destination port `9999`.

   The packet must be dropped and must not appear on an uplink PTF port.

   Wait up to 30 seconds:

   ```text
   aclshow -a | grep DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   `RULE_1` must increment.

9. **Verify the ICMP forwarding rule**

   Send 10 ICMP echo packets from the downlink PTF port using the same source and destination IP addresses.

   The packet must be received on an uplink PTF port.

   Wait up to 30 seconds:

   ```text
   aclshow -a | grep DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   `RULE_2` must increment.

10. **Repeat the validation on `Ethernet12`**

   Remove `Ethernet8` from VLAN 1000 and remove/unbind the ACL table from `Ethernet8`. Add `Ethernet12` to VLAN 1000 using the recorded tagging mode, rebind the same ACL rules to `Ethernet12`, and repeat neighbor learning, starting-counter capture, UDP drop, and ICMP forwarding checks. Do not leave both test children attached to VLAN 1000 simultaneously unless the baseline topology explicitly requires it.

11. **Verify breakout rejection when an ACL dependency exists**

   Keep `DATA_INGRESS_IPV4_BREAKOUT_TEST` bound to `Ethernet12`. Remove only the test VLAN membership from `Ethernet12` and its matching fanout child; do not remove or unbind the ACL table. Preserve all other `Vlan1000` members and the SVI/DHCP configuration:

   ```text
   sudo config vlan member del 1000 Ethernet12
   show acl table DATA_INGRESS_IPV4_BREAKOUT_TEST
   show acl rule DATA_INGRESS_IPV4_BREAKOUT_TEST
   show vlan brief
   ```

   Confirm the ACL remains bound to `Ethernet12`. Record the ACL table, entry, counter, table-group, table-group-member, and port ACL association keys and attributes in ASIC_DB, mapping the group member and port ACL association to `Ethernet12`:

   ```text
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_TABLE*"
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_ENTRY*"
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_COUNTER*"
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_TABLE_GROUP*"
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_TABLE_GROUP_MEMBER*"
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_PORT*"
   ```

   Attempt the original breakout mode without force while the ACL remains bound, capturing the complete output and return code:

   ```text
   sudo config interface breakout Ethernet8 '<ORIGINAL_BREAKOUT_MODE>' -y
   echo "breakout_rc=$?"
   ```

   The command must be rejected with the `Dependencies Exist` error and a non-zero return code. A successful breakout fails this test; do not accept it as an alternative outcome. Then verify:

   ```text
   show interfaces breakout current-mode Ethernet8
   show acl table DATA_INGRESS_IPV4_BREAKOUT_TEST
   show acl rule DATA_INGRESS_IPV4_BREAKOUT_TEST
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_TABLE_GROUP_MEMBER*"
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_PORT*"
   ```

   Confirm that:

   - The original `2x400G[200G]` mode is unchanged and `Ethernet8` and `Ethernet12` still exist.
   - The ACL table and rules remain configured and bound to `Ethernet12`.
   - The ASIC ACL table-group member and port ACL association keys and attributes match the values recorded before the attempt, with no stale or unexpected ACL references.
   - No unexpected configuration change was introduced by the rejected command.

   After the rejection checks, remove only the test ACL table and rules:

   ```text
   for key in $(redis-cli -n 4 KEYS 'ACL_RULE|DATA_INGRESS_IPV4_BREAKOUT_TEST|*'); do redis-cli -n 4 DEL "$key"; done
   sudo config acl remove table DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   Retry the same no-force breakout only after the ACL dependency is removed, and verify it now succeeds and no stale ACL references remain:

   ```text
   sudo config interface breakout Ethernet8 '<ORIGINAL_BREAKOUT_MODE>' -y
   show interfaces breakout current-mode Ethernet8
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_TABLE_GROUP_MEMBER*"
   ```

12. **Clean up and restore the original topology**

   Remove test child VLAN memberships only if those child ports still exist; remove the matching fanout test membership as applicable:

   ```text
   # Run each command only if that child port and its membership still exist.
   sudo config vlan member del 1000 Ethernet8
   sudo config vlan member del 1000 Ethernet12
   ```

   Remove the matching fanout sub-ports from VLAN 1000.

   Remove the ACL rules and table:

   ```text
   for key in $(redis-cli -n 4 KEYS 'ACL_RULE|DATA_INGRESS_IPV4_BREAKOUT_TEST|*'); do redis-cli -n 4 DEL "$key"; done
   sudo config acl remove table DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   If the table remains:

   ```text
   redis-cli -n 4 DEL "ACL_TABLE|DATA_INGRESS_IPV4_BREAKOUT_TEST"
   aclshow -c
   ```

   Restore the original DUT and fanout breakout modes:

   ```text
   sudo config interface breakout Ethernet8 '<ORIGINAL_BREAKOUT_MODE>' -f -y
   sudo config interface startup Ethernet8
   sonic-db-cli CONFIG_DB HSET "CABLE_LENGTH|AZURE" Ethernet8 <ORIGINAL_LENGTH>
   sudo config interface breakout <FANOUT_PARENT> '<ORIGINAL_FANOUT_MODE>' -f -y
   ```

   Restore `Ethernet8` to VLAN 1000 with its original tagging mode:

   ```text
   sudo config vlan member add -u 1000 Ethernet8
   sudo config save -y
   ```

   If the baseline showed tagged membership, use the tagged member command instead. Restore the fanout VLAN membership, cable length, and other recorded state. Verify `Vlan1000`, its SVI/DHCP helpers, all original members, PortChannels, and peer reachability match the baseline.

#### Expected result

- `Ethernet8` and `Ethernet12` are created by the `2x400G[200G]` breakout.
- Each channelized VLAN child receives the ingress ACL for its own traffic check.
- UDP port `9999` traffic is dropped on the downlink-to-uplink path and `RULE_1` increments.
- ICMP traffic is forwarded to an uplink PTF port and `RULE_2` increments.
- A no-force breakout mode-change attempt with the ingress ACL still bound to the child interface is rejected with the expected `Dependencies Exist` error.
- The original breakout mode and ACL configuration remain unchanged after the rejection.
- Existing ACL table-group members and port ACL associations remain valid, with no unexpected stale ASIC references.
- After removing the test ACL dependency, the same no-force breakout operation succeeds.
- All test ACL and VLAN configurations are removed during cleanup.
- The DUT and fanout return to their recorded breakout modes; `Ethernet8` is restored to its original VLAN 1000 tagging mode and peer connectivity.
- The original `Vlan1000` SVI, DHCP helpers, other VLAN members, and live PortChannel configuration remain unchanged.

### Test Case # 29 - Ingress ACL on a channelized routed interface (T1)

**Topology:** T1
**Breakout mode:** `2x400G[200G]`
**Purpose:** Verify that an ingress ACL on each routed breakout child drops matching UDP traffic and forwards ICMP traffic from the downlink toward the uplink.

#### Prerequisites

- Confirm the selected T1 routed parent and matching fanout path are operational, support `2x400G[200G]`, and are not management, reserved, or otherwise live paths that cannot be interrupted.
- Record the original DUT/fanout breakout modes, routed interface addresses, routes, peer reachability, and relevant BGP state for restoration.
- Confirm the parent has no VLAN or PortChannel dependency and that the PTF downlink/uplink ports are available.
- Confirm the test destination is reachable through the uplink and the `DATA_INGRESS_IPV4_BREAKOUT_TEST` ACL table is not already in use.
- Identify a distinct, operational `<ACL_REFERENCE_PORT>` with an independent PTF traffic path. Confirm it is not a child or dependency of the `Ethernet8` breakout parent and that its ACL binding can be safely observed. The reference ACL table `DATA_INGRESS_IPV4_BREAKOUT_REFERENCE` must not already exist.
- Do not configure or change the peer-side configuration; preserve deployment-provided T1 routing and BGP settings.

#### Test setup

- Parent port: `Ethernet0`.
- Breakout mode: `2x400G[200G]`.
- Channelized children: `Ethernet0` and `Ethernet4`.
- Downlink PTF port: PTF port connected to the routed breakout child.
- Uplink PTF port: PTF port connected to the remote T1/PT0 uplink.
- Test destination: `<DST_IP>` (for example `192.0.2.100` if verified reachable through the uplink).
- ACL table: `DATA_INGRESS_IPV4_BREAKOUT_TEST`.
- Unrelated reference port: `<ACL_REFERENCE_PORT>`; reference table: `DATA_INGRESS_IPV4_BREAKOUT_REFERENCE`.
- Traffic direction: downlink PTF port → DUT routed breakout child → uplink PTF port.
- Original/restored breakout modes and routed configuration: record before the test.

#### Test procedure

1. **Verify and record the routed interface baseline**

   ```text
   show ip interface
   show interfaces status
   show interfaces breakout current-mode Ethernet0
   show interfaces portchannel
   ```

   Record the original DUT/fanout modes and IP configuration. `Ethernet0` must be routed and must not have any VLAN or PortChannel dependency.

2. **Remove the test IP binding before breakout**

   ```text
   sudo config interface ip remove Ethernet0 10.0.0.56/31
   ```

   Remove only the recorded test binding; preserve any unrelated live address or route configuration.

3. **Break out the DUT and matching fanout parent**

   ```text
   sudo config interface breakout Ethernet0 "<DUT_KEY_2x400G>" -f -y
   ```

   Configure the matching fanout parent in `2x400G[200G]` mode, then start both children:

   ```text
   sudo config interface startup Ethernet0
   sudo config interface startup Ethernet4
   ```

   Verify:

   ```text
   show interfaces breakout current-mode Ethernet4
   show interfaces status | grep -E "Ethernet(0|4)"
   ```

   The mode must be `2x400G[200G]` and both routed children must exist.

4. **Configure the first child as a routed interface**

   ```text
   sudo config interface ip add Ethernet0 10.0.0.0/31
   ```

   Verify connectivity:

   ```text
   show ip interface
   ping -c 5 -I Ethernet0 10.0.0.1
   ```

5. **Create and verify the ingress ACL**

   Create `/tmp/bind_acl_rules.json`:

   ```json
   {"ACL_RULE": {
     "DATA_INGRESS_IPV4_BREAKOUT_TEST|RULE_1": {"PRIORITY": "9999", "PACKET_ACTION": "DROP", "IP_PROTOCOL": "17", "L4_DST_PORT": "9999"},
     "DATA_INGRESS_IPV4_BREAKOUT_TEST|RULE_2": {"PRIORITY": "9000", "PACKET_ACTION": "FORWARD", "IP_PROTOCOL": "1"}
   }}
   ```

   Bind the ACL directly to the routed breakout child:

   ```text
   sudo config acl add table DATA_INGRESS_IPV4_BREAKOUT_TEST L3 -s ingress -p Ethernet8
   sonic-cfggen -j /tmp/bind_acl_rules.json --write-to-db
   ```

   Verify:

   ```text
   show acl table DATA_INGRESS_IPV4_BREAKOUT_TEST
   show acl rule DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   The table must contain `RULE_1` and `RULE_2` and be bound only to `Ethernet8`.

6. **Record starting ACL counters**

   ```text
   aclshow -a | grep DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

7. **Verify the UDP drop rule**

   Send 10 UDP packets from the downlink PTF port with source IP `192.0.2.100`, destination IP `<DST_IP>`, destination MAC set to the DUT router MAC, and destination port `9999`.

   The packet must be dropped and must not appear on the uplink PTF port.

   Wait up to 30 seconds:

   ```text
   aclshow -a | grep DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   `RULE_1` must increment.

8. **Verify the ICMP forwarding rule**

   Send 10 ICMP echo packets from the downlink PTF port using the same source and destination IP addresses.

   The packet must be received on the uplink PTF port.

   Wait up to 30 seconds:

   ```text
   aclshow -a | grep DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   `RULE_2` must increment.

9. **Repeat the validation on `Ethernet12`**

   Remove `Ethernet8`'s ACL table/rules and routed test IP before configuring the same routed address on `Ethernet12`. Recreate the ACL table bound only to `Ethernet12`, reload the same rules, capture fresh starting counters, and repeat the UDP drop and ICMP forwarding checks. Do not configure the same routed address on both children simultaneously.

10. **Check ACL binding across mode change and preserve unrelated ACL state**

   Keep `DATA_INGRESS_IPV4_BREAKOUT_TEST` bound to `Ethernet4` for the first check. Create a separate ingress ACL table on `<ACL_REFERENCE_PORT>` with a unique ICMP `FORWARD` rule, using a distinct rule name and a test-owned ACL configuration:

   ```text
   sudo config acl add table DATA_INGRESS_IPV4_BREAKOUT_REFERENCE L3 -s ingress -p <ACL_REFERENCE_PORT>
   ```

   Create `/tmp/acl_reference_rule.json` and load a unique rule into the reference table:

   ```json
   {"ACL_RULE": {
     "DATA_INGRESS_IPV4_BREAKOUT_REFERENCE|REFERENCE_ICMP": {"PRIORITY": "1000", "PACKET_ACTION": "FORWARD", "ETHER_TYPE": "2048", "IP_PROTOCOL": "1"}
   }}
   ```

   ```text
   sonic-cfggen -j /tmp/acl_reference_rule.json --write-to-db
   ```

   Verify both tables and bindings:

   ```text
   show acl table DATA_INGRESS_IPV4_BREAKOUT_TEST
   show acl rule DATA_INGRESS_IPV4_BREAKOUT_TEST
   show acl table DATA_INGRESS_IPV4_BREAKOUT_REFERENCE
   show acl rule DATA_INGRESS_IPV4_BREAKOUT_REFERENCE
   ```

   Send a fixed packet count matching each table's rule; verify the corresponding counters increase and traffic behaves as expected. Stop traffic and wait for the reference counter to remain stable during a quiet interval. Record ASIC object keys and attributes for ACL tables, entries, counters, table groups, table-group members, and the reference port's ACL association. Map object IDs to the reference ACL and `<ACL_REFERENCE_PORT>` and record the reference rule counter:

   ```text
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_TABLE*"
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_ENTRY*"
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_COUNTER*"
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_TABLE_GROUP*"
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_TABLE_GROUP_MEMBER*"
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_PORT*"
   sonic-db-cli COUNTERS_DB KEYS "*ACL*"
   ```

   For each matching object key, record its `HGETALL` attributes and the counter values. Use `sonic-db-cli ASIC_DB HGETALL "<ASIC_OBJECT_KEY>"` and the applicable `sonic-db-cli COUNTERS_DB HGETALL "<ACL_COUNTER_KEY>"`; save the complete reference-object key/attribute/counter snapshot as `/tmp/acl_reference_before.txt`. Do not clear device-wide counters. Keep `<ACL_REFERENCE_PORT>` idle during the before/after comparison.

   Remove only the routed test address from `Ethernet12` so the ACL is the only remaining dependency; do not remove or unbind `DATA_INGRESS_IPV4_BREAKOUT_TEST`:

   ```text
   sudo config interface ip remove Ethernet4 10.0.0.0/31
   show ip interface
   show acl table DATA_INGRESS_IPV4_BREAKOUT_TEST
   show acl rule DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   Confirm the ACL remains bound to `Ethernet12`. While it is bound, attempt the mode change without force, capturing the complete output and return code:

   ```text
   sudo config interface breakout Ethernet0 "<DUT_KEY_1x800G>" -y
   echo "breakout_rc=$?"
   ```

   The command must be rejected with the `Dependencies Exist` error and a non-zero return code. A successful breakout fails this test; do not accept it as an alternative outcome. Then verify:

   ```text
   show interfaces breakout current-mode Ethernet8
   show acl table DATA_INGRESS_IPV4_BREAKOUT_TEST
   show acl rule DATA_INGRESS_IPV4_BREAKOUT_TEST
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_TABLE_GROUP_MEMBER*"
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_PORT*"
   ```

   Confirm the original `2x400G[200G]` mode is unchanged, the ACL table and rules remain bound to `Ethernet4`, and the ASIC table-group member and port ACL association objects are intact with no stale or unexpected ACL references. Capture the reference ACL object's keys, attributes, group membership, port association, and quiet-period rule counter again as `/tmp/acl_reference_after_attempt.txt`. These must match `/tmp/acl_reference_before.txt`.

   After the rejection checks, remove only `DATA_INGRESS_IPV4_BREAKOUT_TEST` and its rules:

   ```text
   for key in $(redis-cli -n 4 KEYS 'ACL_RULE|DATA_INGRESS_IPV4_BREAKOUT_TEST|*'); do redis-cli -n 4 DEL "$key"; done
   sudo config acl remove table DATA_INGRESS_IPV4_BREAKOUT_TEST
   ```

   Retry the same no-force change of `Ethernet8` to `1x800G[400G]` only after the ACL dependency is removed, and verify it now succeeds. Do not remove `DATA_INGRESS_IPV4_BREAKOUT_REFERENCE`. Configure the matching fanout mode as required and capture the reference ACL ASIC snapshot and quiet-period counter as `/tmp/acl_reference_after_breakout.txt`. Compare with `/tmp/acl_reference_before.txt`: the reference table/entry/counter objects, attributes, table-group membership, and association with `<ACL_REFERENCE_PORT>` must remain unchanged, and no stale ACL group-member association may reference a removed breakout child.

   Send the same fixed packet count through `<ACL_REFERENCE_PORT>` after the breakout. Its rule counter must increase by the expected amount and the reference traffic behavior must remain correct. This functional counter increase is separate from the requirement that the counter remain stable during the quiet-period comparison.

11. **Clean up and restore the original topology**

   Remove the ACL rules and both test tables if present:

   ```text
   for key in $(redis-cli -n 4 KEYS 'ACL_RULE|DATA_INGRESS_IPV4_BREAKOUT_TEST|*'); do redis-cli -n 4 DEL "$key"; done
   for key in $(redis-cli -n 4 KEYS 'ACL_RULE|DATA_INGRESS_IPV4_BREAKOUT_REFERENCE|*'); do redis-cli -n 4 DEL "$key"; done
   sudo config acl remove table DATA_INGRESS_IPV4_BREAKOUT_TEST
   sudo config acl remove table DATA_INGRESS_IPV4_BREAKOUT_REFERENCE
   ```

   If the lifecycle table remains:

   ```text
   redis-cli -n 4 DEL "ACL_TABLE|DATA_INGRESS_IPV4_BREAKOUT_TEST"
   ```

   If the reference ACL table remains, remove only its test-created ConfigDB table key after confirming the table is no longer bound:

   ```text
   redis-cli -n 4 DEL "ACL_TABLE|DATA_INGRESS_IPV4_BREAKOUT_REFERENCE"
   rm -f /tmp/acl_reference_rule.json
   ```

   Remove routed test IP addresses only when the corresponding breakout child still exists and the test address is present:

   ```text
   sudo config interface ip remove Ethernet4 10.0.0.0/31
   ```

   If breakout already returned to the original parent mode, skip child-specific IP removal and verify no stale child binding remains. Remove temporary snapshots after recording/comparing them:

   ```text
   rm -f /tmp/acl_reference_before.txt /tmp/acl_reference_after_attempt.txt /tmp/acl_reference_after_breakout.txt
   ```

   Restore the original DUT and fanout breakout modes:

   ```text
   sudo config interface breakout Ethernet0 '<ORIGINAL_BREAKOUT_MODE>' -f -y
   sudo config interface startup Ethernet0
   sudo config interface breakout <FANOUT_PARENT> '<ORIGINAL_FANOUT_MODE>' -f -y
   sudo config save -y
   ```

   If `10.0.0.0/31` was part of the recorded original configuration, restore it (and any other recorded address) after returning to the original mode:

   ```text
   sudo config interface ip add Ethernet8 <ORIGINAL_IPV4>/<PREFIX>
   ```

   Do not add a test-only address if it was absent in the baseline. Verify the original routed/fanout state, relevant BGP state, routes, and peer reachability.

#### Expected result

- `Ethernet8` and `Ethernet12` are created by the `2x400G[200G]` breakout.
- Each routed breakout child can receive the ingress ACL.
- UDP port `9999` traffic is dropped and `RULE_1` increments.
- ICMP traffic is forwarded to the uplink PTF port and `RULE_2` increments.
- A no-force breakout mode-change attempt with the ingress ACL still bound to the child interface is rejected with the expected `Dependencies Exist` error.
- The original breakout mode and ACL configuration remain unchanged after the rejection, with existing ACL table-group members and port ACL associations intact and no stale ASIC references.
- After removing the test ACL dependency, the same no-force breakout operation succeeds.
- Breaking out `Ethernet8` does not change the unrelated reference ACL table's ASIC objects, attributes, table-group membership, port association, or quiet-period counters; the reference ACL continues to match traffic afterward.
- The ACL and routed IP settings are removed during cleanup.
- The DUT and fanout return to their recorded breakout modes and the original routed configuration and peer reachability are restored.

### Test Case # 30 - Everflow ACL and mirror session dependency on T0 PortChannel breakout interface

**Topology:** T0  
**Breakout mode:** `2x400G[200G]`  
**Purpose:** Verify mirror-session behavior when the mirror destination is a breakout child that is the only member of a separate PortChannel. Keep the IPv4/IPv6 and BGP binding on the active L3 PortChannel path and on only one breakout member at a time.

#### Prerequisites

- Confirm the selected DUT parent and matching fanout path are available, support `2x400G[200G]`, and are not management or reserved interfaces.
- Record the original DUT/fanout breakout modes, PortChannel membership/IP configuration, fanout VLAN membership, BGP state, mirror state, and peer reachability for restoration.
- Confirm the test PortChannels, mirror session, ACL state, and route are not already in use. Do not remove existing configuration to make room for the test.
- Confirm the PTF source/monitor ports and monitor next hop are available. Preserve deployment-provided peer configuration; do not make peer-side changes unless the testbed owner explicitly requires them.
- Ensure the ASIC supports the requested mirror destination/PortChannel combination before interpreting platform rejection as a test result.

#### Test setup

- DUT parent: `InterfaceName`.
- Breakout mode: `2x400G[200G]`; children: `InterfaceName` and `Ethernet4`.
- Matching fanout parent and children: `<FANOUT_PARENT>` and `<FANOUT_CHILDREN>`.
- Active L3 PortChannel: `PortChannel101`.
- T0 IPv4 address pair: `10.0.0.56/31` and `10.0.0.57`
- T0 IPv6 address pair: `fc00::71/126` and `fc00::72`
- Monitor PortChannel: `PortChannel20`.
- Mirror source: `InterfaceName`; mirror destination: `Ethernet4`.
- Mirror session: `test_session_1`.
- ERSPAN endpoints: source `1.1.1.1`, destination `2.2.2.2`, DSCP `8`, TTL `4`, GRE type `35006`.
- Monitor route: `2.2.2.0/24` via `<MONITOR_NEXTHOP_IP>`.
- The IP and BGP configuration belongs only to `PortChannel101`; neither breakout child has a direct IP or BGP neighbor.
- PTF source port: `<PTF_SOURCE_PORT>`; monitor PTF port: `<PTF_MONITOR_PORT>`; monitor peer interface: `<MONITOR_PEER_INTERFACE>`.
- Record original DUT/fanout modes and restore those exact values during cleanup.

#### Test procedure

1. **Break out the DUT and fanout**

   ```text
   # Release the live LAG dependency on the parent before breakout. PortChannel101 is the
   # live T0 LAG and is kept; only its member and IP addresses are removed temporarily.
  
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config portchannel member del PortChannel101 InterfaceName

   sudo config interface breakout InterfaceName "<DUT_KEY_2x400G>" -f -y
   sudo config interface breakout <FANOUT_PARENT> "<FANOUT_KEY_2x400G>" -f -y
   sudo config interface startup InterfaceName
   sudo config interface startup Ethernet4
   ```

2. **Verify breakout state**

   ```text
   show interfaces breakout current-mode InterfaceName
   show interfaces status | grep -E "Ethernet(0|4)"
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|InterfaceName"
   ```

3. **Configure and verify the active L3 PortChannel**
  
   ```text
   # PortChannel101 already exists (live T0 LAG, released in step 1); reattach it to the breakout child
   
   sudo config portchannel member add PortChannel101 InterfaceName
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126
   ```

   ```text
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   redis-cli -n 4 KEYS "INTERFACE|InterfaceName*"
   ping -c 10 -I PortChannel101 10.0.0.57
   ping6 -c 10 -I PortChannel101 fc00::72
   show ip bgp summary
   show ipv6 bgp summary
   ```

   `InterfaceName` must be the only physical L3 member. `Ethernet4` must have no direct IP or BGP binding.

4. **Create the monitor PortChannel**

   ```text
   sudo config portchannel add PortChannel20
   sudo config portchannel member add PortChannel20 Ethernet4
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel20|*"
   ```

   Do not assign an IP address directly to `Ethernet4` or `PortChannel20`.

5. **Configure the Everflow mirror session and route**

   Configure the mirror session using the IPv4 ERSPAN format shown in the 5120 T0 log:

   ```text
   config mirror_session add test_session_1 1.1.1.1 2.2.2.2 8 4 35006
   ```

   Add and verify the route to the mirror destination:

   ```text
   vtysh -c "configure terminal" -c "no ip nht resolve-via-default"
   vtysh -c "configure terminal" -c "ip route 2.2.2.0/24 <MONITOR_NEXTHOP_IP> tag 1"
   show ip route 2.2.2.2
   ```

   Load the EVERFLOW ACL rules and bind them to `test_session_1`:

   ```text
   acl-loader update full /tmp/everflow/acl-erspan.json --table_name EVERFLOW --session_name test_session_1
   ```

   This test uses the same mirror-session/ACL/ASIC method as `test_everflow_basic_forwarding`.

6. **Verify mirror session, ACL, route, and dependencies**

   ```text
   show mirror_session
   show acl table EVERFLOW
   show acl rule EVERFLOW
   sonic-db-cli CONFIG_DB KEYS "*ACL_RULE*"
   sonic-db-cli STATE_DB HGETALL "MIRROR_SESSION_TABLE|test_session_1"
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_ENTRY*"
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel20|*"
   redis-cli -n 6 KEYS "MIRROR_SESSION_TABLE*"
   ```

   Confirm:
   - `PortChannel20` has exactly one member, `Ethernet4`.
   - `test_session_1` is active.
   - The `EVERFLOW` table has mirror ACL rules bound to `test_session_1`.
   - ASIC ACL entries contain `SAI_ACL_ENTRY_ATTR_ACTION_MIRROR_INGRESS` and point to the mirror-session OID.
   - The 2.2.2.0/24 route resolves to the monitor nexthop/PortChannel20 path.
   - There is no stale PortChannel, VLAN, or IP mirror reference.

7. **Generate traffic and verify ERSPAN packets**

   ```text
   ping -c 20 -I PortChannel101 10.0.0.57
   show interfaces counters -i Ethernet4
   tcpdump -i <monitor-peer-interface> -n -e 'proto 47'
   ```

   Run Everflow PTF traffic using the parameters observed in the 5120 T0 log:

   ```text
   /root/env-python3/bin/ptf --test-dir acstests everflow_tb_test.EverflowTest \
     --platform-dir ptftests --qlen=15000 --platform remote \
     -t "hwsku='<HWSKU>';asic_type='broadcom';router_mac='<ROUTER_MAC>';session_src_ip='1.1.1.1';session_dst_ip='2.2.2.2';session_ttl='4';session_dscp='8';acl_stage='ingress';mirror_stage='ingress';expect_received=True;src_port='<PTF_SOURCE_PORT>';dst_ports='<PTF_MONITOR_PORT>'" \
     --relax --debug info
   ```

   PASS evidence:
   - PTF captures `Ether / IP / GRE / ERSPAN_I / Ether / IP / TCP`.
   - The outer IP source/destination is 1.1.1.1/2.2.2.2.
   - DSCP is 8, TTL is 4, and GRE/ERSPAN type is 35006.
   - The inner packet matches the PTF probe payload.

8. **Move the active L3 member from `InterfaceName` to `<child2>`**

   ```text
   sudo config portchannel member del PortChannel101 <child1>
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126

   sudo config portchannel member add PortChannel101 <child2>
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126

   sudo config vlan member del <FanoutVlan> <FanoutChild1>
   sudo config vlan member add -u <FanoutVlan> <FanoutChild2>
   ```

   Never keep the same IP pair active on both breakout children.

9. **Verify IPv4, IPv6, BGP, and routing after the move**

   ```text
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   ping -c 10 -I PortChannel101 10.0.0.57
   ping6 -c 10 -I PortChannel101 fc00::72
   show ip bgp summary
   show ipv6 bgp summary
   show ip route
   show ipv6 route
   show interfaces status | grep -E "Ethernet(0|4)"
   ```

10. **Check mirror behavior when removing the monitor member**

   ```text
   sudo config portchannel member del PortChannel20 <child2>
   show interfaces portchannel
   show mirror_session
   redis-cli -n 6 KEYS "MIRROR_SESSION_TABLE*"
   ```

   The platform must reject the member removal, or remove/reconfigure `test_session_1`, with no stale mirror reference.

11. **Clean up and restore the original topology**

   Remove `test_session_1`:

   ```text
   sudo config mirror_session remove test_session_1
   ```

   Remove test PortChannel members and IPs:

   ```text
   sudo config portchannel member del PortChannel101 <child2>
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   # Keep PortChannel101; it is the live T0 LAG and is restored below.

   sudo config portchannel member del PortChannel20 <child2>
   sudo config portchannel del PortChannel20
   ```

   Restore the DUT and fanout to the recorded original breakout modes, then restore the recorded `PortChannel101` member and IP addresses, fanout VLAN, route, and other changed DUT configuration:

   ```text
   sudo config interface breakout InterfaceName '<ORIGINAL_BREAKOUT_MODE>' -f -y
   sudo config interface breakout <FANOUT_PARENT> '<ORIGINAL_FANOUT_MODE>' -f -y
   sudo config interface startup InterfaceName

   sudo config portchannel member add PortChannel101 InterfaceName
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126
   sudo config save -y
   ```

   Verify the original breakout, PortChannel, IP, BGP, fanout, and peer-reachability state. Remove only test-created mirror/ACL/route configuration and restore any modified `ip nht resolve-via-default` setting to its recorded baseline.

#### Expected result

- Only one breakout child carries the active `PortChannel101` IPv4/IPv6 and BGP binding.
- `PortChannel20` has one member or the platform rejects the unsupported mirror-destination combination clearly.
- No mirror session references a removed breakout child or stale PortChannel member.
- Traffic and BGP recover after moving the single active L3 member from `InterfaceName` to `Ethernet4`.
- Cleanup restores the recorded DUT/fanout breakout modes and removes test-created mirror, LAG, IP, IPv6, ACL, and route state while preserving the original configuration.

### Test Case # 31 - Everflow ACL and mirror session dependency on a multi-member PortChannel (T0)

**Topology:** T0  
**Breakout mode:** `2x400G[200G]`  
**Purpose:** Verify that an Everflow mirror session and ACL state remain valid and update correctly as members are added to or removed from a multi-member PortChannel.

#### Prerequisites

- Confirm the DUT parent and matching fanout path are available, support `2x400G[200G]`, and are not management, reserved, or production paths that cannot be interrupted.
- Record the original DUT/fanout breakout modes, PortChannel membership/IP configuration, fanout VLAN membership, BGP state, mirror/ACL state, and peer reachability for restoration.
- Confirm `PortChannel20`, `test_session_1`, the EVERFLOW table, and the monitor route are not already in use. Do not remove existing configuration to make room for the test.
- Confirm the monitor next hop, PTF source/monitor ports, and test peer are reachable and available. Preserve deployment-provided peer configuration; do not make peer-side changes unless explicitly authorized.
- Ensure the ASIC supports the planned mirror destination and PortChannel member transitions; capture the platform response if the combination is rejected.

#### Test setup

- DUT parent: `InterfaceName`; breakout children: `Ethernet0` and `Ethernet4`.
- Matching fanout parent and children: `<FANOUT_PARENT>` and `<FANOUT_CHILDREN>`.
- Breakout mode: `2x400G[200G]`.
- Active L3 PortChannel: `PortChannel101`.
- Multi-member mirror test PortChannel: `PortChannel20`.
- T0 IPv4 address pair: `10.0.0.56/31` and `10.0.0.57`
- T0 IPv6 address pair: `fc00::71/126` and `fc00::72`
- Mirror session: `test_session_1`; ERSPAN source/destination: `1.1.1.1`/`2.2.2.2`; DSCP `8`; TTL `4`; GRE type `35006`.
- Monitor route: `2.2.2.0/24` via `<MONITOR_NEXTHOP_IP>`.
- The IP, IPv6, and BGP configuration exists only on `PortChannel101`, never directly on a breakout child.
- PTF source port: `<PTF_SOURCE_PORT>`; monitor PTF port: `<PTF_MONITOR_PORT>`; monitor peer interface: `<MONITOR_PEER_INTERFACE>`.
- Record original DUT/fanout modes and restore those exact values during cleanup.

#### Test procedure

1. **Break out the DUT and fanout and start both children**

   ```text
   # Release the live LAG dependency on the parent before breakout. PortChannel101 is the
   # live T0 LAG and is kept; only its member and IP addresses are removed temporarily.
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config portchannel member del PortChannel101 InterfaceName

   sudo config interface breakout InterfaceName "<DUT_KEY_2x400G>" -f -y
   sudo config interface breakout <FANOUT_PARENT> "<FANOUT_KEY_2x400G>" -f -y
   sudo config interface startup InterfaceName
   sudo config interface startup Ethernet4
   ```


2. **Configure and verify `PortChannel101` as the active L3 path**

   ```text
   # PortChannel101 already exists (live T0 LAG, released in step 1); reattach it to the breakout child
   sudo config portchannel member add PortChannel101 InterfaceName
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config interface ip add PortChannel101 fc00::71/126
   ```

   Verify that no direct IP or BGP binding exists on `Ethernet4`:

   ```text
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   redis-cli -n 4 KEYS "INTERFACE|InterfaceName*"
   redis-cli -n 4 KEYS "INTERFACE|Ethernet4*"
   ping -c 10 -I PortChannel101 10.0.0.57
   ping6 -c 10 -I PortChannel101 fc00::72
   show ip bgp summary
   show ipv6 bgp summary
   ```

3. **Create `PortChannel20` with multiple members**

   ```text
   sudo config portchannel add PortChannel20
   sudo config portchannel member add PortChannel20 InterfaceName
   sudo config portchannel member add PortChannel20 Ethernet4
   ```

   Do not assign a direct IP or BGP session to `PortChannel20` or its physical members.

4. **Configure the Everflow mirror session, route, and ACL**

   Use the 5120 log format for the mirror session and ACL:

   ```text
   config mirror_session add test_session_1 1.1.1.1 2.2.2.2 8 4 35006
   vtysh -c "configure terminal" -c "ip route 2.2.2.0/24 <MONITOR_NEXTHOP_IP> tag 1"
  
   /tmp/everflow/acl-erspan.json

   {
    "ACL_TABLE": {
        "EVERFLOW": {
            "type": "MIRROR",
            "stage": "INGRESS",
            "ports": [
                "InterfaceName",
                "Ethernet4"
            ]
        }
    },
    "ACL_RULE": {
        "EVERFLOW|RULE_1": {
            "PRIORITY": "1000",
            "SRC_IP": "10.10.10.1/32",
            "DST_IP": "20.20.20.1/32",
            "IP_PROTOCOL": "6",
            "PACKET_ACTION": "FORWARD",
            "MIRROR_ACTION": "test_session_1"
        }
     }
   }

   acl-loader update full /tmp/everflow/acl-erspan.json --table_name EVERFLOW --session_name test_session_1
   ```

   A PortChannel destination is not assumed. `Ethernet4` may be the resolved monitor dependency when `PortChannel20` is used only as the physical member container.

5. **Update `PortChannel20` members and verify mirror/ACL state**

   ```text
   sudo config portchannel member del PortChannel20 InterfaceName
   show interfaces portchannel
   show mirror_session
   show acl rule EVERFLOW
   sonic-db-cli CONFIG_DB KEYS "*ACL_RULE*"
   sonic-db-cli STATE_DB HGETALL "MIRROR_SESSION_TABLE|test_session_1"
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_ENTRY*"
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel20|*"

   sudo config portchannel member add PortChannel20 InterfaceName
   sudo config portchannel member del PortChannel20 Ethernet4
   show interfaces portchannel
   show mirror_session
   show acl rule EVERFLOW
   redis-cli -n 6 KEYS "MIRROR_SESSION_TABLE*"
   ```

   `test_session_1` must remain present. Any no-op or temporary monitor Nexthop state change must update cleanly; it must not be silently removed or leave stale mirror/ACL ASIC entries.

6. **Generate traffic and verify ERSPAN capture**

   ```text
   ping -c 20 -I PortChannel101 10.0.0.57
   ping6 -c 20 -I PortChannel101 fc00::72
   tcpdump -i <monitor-peer-interface> -n -e 'proto 47'
   ```

   Run Everflow PTF traffic with session source 1.1.1.1, destination 2.2.2.2, DSCP 8, TTL 4, and GRE type 35006. PASS requires `Ether / IP / GRE / ERSPAN_I / Ether / IP / TCP`, an ingress-mirror ASIC ACL action, and no stale PortChannel member dependency.

7. **Move the active L3 binding from `InterfaceName` to `Ethernet4`**

   ```text
   sudo config portchannel member del PortChannel101 InterfaceName
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126

   sudo config portchannel member add PortChannel101 Ethernet4
   sudo config interface ip add PortChannel101 10.0.0.56/31 
   sudo config interface ip add PortChannel101 fc00::71/126

   sudo config vlan member del <FanoutVlan> <FanoutChild1>
   sudo config vlan member add -u <FanoutVlan> <FanoutChild2>
   ```

8. **Verify IPv4, IPv6, BGP, mirror, and routing state**

   ```text
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   redis-cli -n 4 KEYS "INTERFACE|InterfaceName*"
   redis-cli -n 4 KEYS "INTERFACE|Ethernet4*"
   ping -c 10 -I PortChannel101 10.0.0.57
   ping6 -c 10 -I PortChannel101 fc00::72
   show ip bgp summary
   show ipv6 bgp summary
   show ip route
   show ipv6 route
   show mirror_session
   ```

9. **Check mirror behavior when removing the monitor member**

   ```text
   sudo config portchannel member del PortChannel20 InterfaceName
   show interfaces portchannel
   show mirror_session
   redis-cli -n 6 KEYS "MIRROR_SESSION_TABLE*"
   ```

   The platform must reject the member removal, or remove/reconfigure `test_session_1`, with no stale mirror reference.

10. **Clean up and restore the original topology**

   Remove `test_session_1`, the Everflow ACL, the test route, and test PortChannels:

   ```text
   sudo config mirror_session remove test_session_1
   acl-loader delete
   vtysh -c "configure terminal" -c "no ip route 2.2.2.0/24 <MONITOR_NEXTHOP_IP> tag 1"

   sudo config portchannel member del PortChannel101 InterfaceName
   sudo config portchannel member del PortChannel101 Ethernet4
   sudo config interface ip remove PortChannel101 10.0.0.57
   sudo config interface ip remove PortChannel101 fc00::71

   sudo config portchannel member del PortChannel20 InterfaceName
   sudo config portchannel member del PortChannel20 Ethernet4
   sudo config portchannel del PortChannel20
   ```

   Restore the DUT and fanout to their recorded original breakout modes:

   ```text
   sudo config interface breakout InterfaceName '<ORIGINAL_BREAKOUT_MODE>' -f -y
   sudo config interface breakout <FANOUT_PARENT> '<ORIGINAL_FANOUT_MODE>' -f -y
   sudo config interface startup InterfaceName
   sudo config save -y
   ```

   Restore the recorded PortChannel, fanout VLAN membership, route, and `ip nht resolve-via-default` setting. Verify the original DUT/fanout, BGP, and peer-reachability state; remove only test-created mirror/ACL/route configuration.

#### Expected result

- Only one logical `PortChannel101` IP/IPv6/BGP binding is active at a time.
- `InterfaceName` or `Ethernet4` is the active physical L3 member; the sibling has no direct IP or BGP binding.
- `PortChannel20` member updates keep `test_session_1` and EVERFLOW ACL state consistent.
- `test_session_1` remains present or updates cleanly instead of being silently removed.
- No mirror table or ASIC ACL entry retains a removed child or stale LAG member.
- Moving the L3 binding restores IPv4, IPv6, routing, and BGP.
- Cleanup restores the recorded breakout mode and removes test mirror, LAG, IP, IPv6, and BGP state.`

### Test Case # 32 - Everflow ACL and mirror session dependency on a T0 VLAN breakout interface

**Topology:** T0  
**Breakout mode:** `2x400G[200G]`  
**Purpose:** Verify Everflow/ERSPAN on traffic received through a breakout child that is an untagged member of `Vlan1000`, and verify mirror/ACL behavior during a breakout mode change.

#### Prerequisites

- Confirm the DUT and matching fanout parents support `2x400G[200G]` and have the required optics; exclude management and reserved interfaces.
- The supplied live state shows `Vlan1000` with SVI addresses `192.168.0.1/21` and `fc02:1000::1/64`, existing untagged members, and DHCP helpers. Record and preserve the full baseline; do not remove or alter any pre-existing VLAN member.
- Confirm the selected 800G parent can be channelized without interrupting an unapproved live VLAN or PortChannel path. Obtain an approved maintenance window if the selected parent carries live traffic.
- Confirm `everflow_vlan_1`, `EVERFLOW_VLAN`, and the monitor route are test-owned and not already in use. Do not remove unrelated mirror, ACL, or route configuration.
- Confirm the PTF source/monitor ports, monitor next hop, and `Vlan1000` test traffic are available; preserve peer-side configuration.

#### Test setup

- DUT 800G parent: `<T0_800G_PARENT>`.
- Matching fanout 800G parent: `<T0_800G_FANOUT_PARENT>`.
- Breakout mode: `2x400G[200G]`; children: `<SOURCE_CHILD>` and `<DESTINATION_CHILD>`.
- Test VLAN: `Vlan1000` (VLAN ID `1000`); DUT IPv4 SVI: `192.168.0.1/21`; DUT IPv6 SVI: `fc02:1000::1/64`.
- Everflow session: `everflow_vlan_1`.
- Outer ERSPAN IPs: source `1.1.1.1`; destination `2.2.2.2`; DSCP `8`; TTL `4`; GRE/ERSPAN type `35006`.
- `<SOURCE_CHILD>` is the untagged VLAN 1000 source port.
- `<DESTINATION_CHILD>` is the PTF monitor port and must have no IP, VLAN, or PortChannel binding.
- Monitor next hop: `<MONITOR_NEXTHOP_IP>`; PTF source/monitor ports: `<PTF_SOURCE_PORT>` and `<PTF_MONITOR_PORT>`.
- Original DUT/fanout breakout modes: record before the test and restore during cleanup.

#### Test procedure

1. **Record the live VLAN, breakout, and mirror baseline**

   ```text
   show vlan brief
   show interfaces status
   show interfaces breakout current-mode
   redis-cli -n 4 KEYS "VLAN_MEMBER|Vlan1000|*"
   show mirror_session
   ```

   Confirm `Vlan1000` uses `192.168.0.1/21`, `fc02:1000::1/64`, and record all current untagged members and original DUT/fanout modes.

2. **Release any original parent membership and break out DUT/fanout**

   If the selected 800G parent is already a `Vlan1000` member, remove only that recorded parent membership after the approved maintenance window begins. Remove the matching fanout parent membership as well, preserving every other VLAN member and the SVI/DHCP configuration. Record the original tagging mode for restoration.

   ```text
   # Run only if the parent is currently a Vlan1000 member:
   sudo config vlan member del 1000 <T0_800G_PARENT>
   sudo config interface breakout <T0_800G_PARENT> "<DUT_KEY_2x400G>" -f -y
   sudo config interface breakout <T0_800G_FANOUT_PARENT> "<FANOUT_KEY_2x400G>" -f -y
   sudo config interface startup <SOURCE_CHILD>
   sudo config interface startup <DESTINATION_CHILD>
   ```

   Configure and start the matching fanout sub-ports. `<SOURCE_CHILD>` and `<DESTINATION_CHILD>` must both be 400G and operational.

3. **Verify the breakout state**

   ```text
   show interfaces breakout current-mode <T0_800G_PARENT>
   show interfaces status | grep -E "<SOURCE_CHILD>|<DESTINATION_CHILD>"
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<T0_800G_PARENT>"
   redis-cli -n 4 HMGET "PORT|<SOURCE_CHILD>" alias lanes speed mtu admin_status
   redis-cli -n 4 HMGET "PORT|<DESTINATION_CHILD>" alias lanes speed mtu admin_status
   ```

4. **Add only `<SOURCE_CHILD>` as an untagged VLAN 1000 member**

   ```text
   sudo config vlan member add -u 1000 <SOURCE_CHILD>
   show vlan brief
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan1000|<SOURCE_CHILD>"
   ```

   Configure the matching fanout sub-port as untagged. Preserve every existing live VLAN 1000 member.

5. **Configure the Everflow/ERSPAN session and monitor route**

   ```text
   sudo config mirror_session add everflow_vlan_1 1.1.1.1 2.2.2.2 8 4 35006
   vtysh -c "configure terminal" -c "ip route 2.2.2.0/24 <MONITOR_NEXTHOP_IP> tag 1"
   show ip route 2.2.2.2
   show mirror_session
   redis-cli -n 6 HGETALL "MIRROR_SESSION_TABLE|everflow_vlan_1"
   ```

   Configure `<MONITOR_NEXTHOP_IP>` through an established T0 VLAN/routed nexthop. `<DESTINATION_CHILD>` is the PTF monitor port and must not receive an IP or VLAN binding.

6. **Create and verify the Everflow ACL rule**

   ```text
   cat > /tmp/everflow_vlan_rules.json <<'EOF'
   {"ACL_RULE": {
     "EVERFLOW_VLAN|RULE_1": {
       "PRIORITY": "9999",
       "PACKET_ACTION": "FORWARD",
       "MIRROR_INGRESS_ACTION": "everflow_vlan_1",
       "ETHER_TYPE": "2048",
       "IP_PROTOCOL": "6"
     }
   }}
   EOF

   sudo config acl add table EVERFLOW_VLAN L3 -s ingress -p <SOURCE_CHILD>
   sonic-cfggen -j /tmp/everflow_vlan_rules.json --write-to-db
   show acl table EVERFLOW_VLAN
   show acl rule EVERFLOW_VLAN
   ```

   Change `IP_PROTOCOL` to the protocol used by the PTF test. The ACL table must be bound only to `<SOURCE_CHILD>`.

7. **Run Everflow PTF traffic on `Vlan1000`**

   ```text
   ./run_tests.sh -n <TESTBED> -d <DUT> -f testbed.yaml -i ../ansible/veos -u -c everflow/test_everflow_testbed.py
   ```

   Use PTF ports connected to `Vlan1000`:
   - Send matched probe packets from the PTF source port through `<SOURCE_CHILD>`.
   - Receive mirrored packets on the PTF monitor port connected to `<DESTINATION_CHILD>`.
   - The PTF test must verify both matched and unmatched traffic behavior.

   Expected mirrored packet format:

   ```text
   Ether / IP / GRE / ERSPAN_I / Ether / IP / TCP
   ```

   Verify outer ERSPAN fields:
   - Source IP: `1.1.1.1`
   - Destination IP: `2.2.2.2`
   - DSCP: `8`
   - TTL: `4`
   - GRE/ERSPAN type: `35006`

   Verify DUT and ASIC state:

   ```text
   show mirror_session
   show acl table EVERFLOW_VLAN
   show acl rule EVERFLOW_VLAN
   show interfaces counters -i <SOURCE_CHILD>
   show interfaces counters -i <DESTINATION_CHILD>
   sonic-db-cli STATE_DB HGETALL "MIRROR_SESSION_TABLE|test_session_1"
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_ENTRY*"
   ```

   PTF PASS requires matched traffic on the monitor port and no mirror copy for unmatched traffic.

8. **Verify the breakout mode-change dependency**

   ```text
   sudo config interface breakout <T0_800G_PARENT> "<DUT_KEY_1x800G>" -y
   show interfaces breakout current-mode <T0_800G_PARENT>
   show mirror_session
   show acl rule EVERFLOW_VLAN
   redis-cli -n 6 KEYS "MIRROR_SESSION_TABLE*"
   ```

   The DUT must reject the breakout change because of the VLAN/mirror dependency, or remove/reconfigure Everflow cleanly. No stale Everflow mirror or ASIC ACL entry may remain.

9. **Clean up and restore the original topology**

   Remove the test Everflow session, route, and ACL state:

   ```text
   sudo config mirror_session remove everflow_vlan_1
   sudo config acl remove table EVERFLOW_VLAN
   vtysh -c "configure terminal" -c "no ip route 2.2.2.0/24 <MONITOR_NEXTHOP_IP> tag 1"
   rm -f /tmp/everflow_vlan_rules.json
   show mirror_session
   show acl table EVERFLOW_VLAN
   ```

   Remove only the test VLAN member:

   ```text
   sudo config vlan member del 1000 <SOURCE_CHILD>
   redis-cli -n 4 KEYS "VLAN_MEMBER|Vlan1000|*"
   ```

   If the recorded baseline had a VLAN membership on the original parent, restore that exact membership and tagging mode after restoring the parent mode:

   ```text
   # Run only if the parent was a Vlan1000 member in the recorded baseline:
   sudo config vlan member add -u 1000 <T0_800G_PARENT>
   ```

   For a tagged baseline, use the tagged member command instead. Restore the matching fanout's original VLAN membership and tagging mode as well. Do not leave the original parent membership removed.

   Restore the DUT and fanout to the recorded original breakout modes:

   ```text
   sudo config interface breakout <T0_800G_PARENT> '<ORIGINAL_BREAKOUT_MODE>' -f -y
   sudo config interface breakout <T0_800G_FANOUT_PARENT> '<ORIGINAL_FANOUT_MODE>' -f -y
   sudo config interface startup <T0_800G_PARENT>
   sudo config save -y
   ```

   Verify final VLAN, Everflow, and breakout state:

   ```text
   show vlan brief
   show interfaces breakout current-mode
   show mirror_session
   show acl table EVERFLOW_VLAN
   redis-cli -n 4 KEYS "VLAN_MEMBER|Vlan1000|*"
   ```

   Confirm the temporary child membership is removed and all original `Vlan1000` members, SVI addresses, DHCP helpers, and peer reachability match the baseline.

#### Expected result

- `<SOURCE_CHILD>` is an untagged member of `Vlan1000` under a verified 800G parent.
- PTF matched traffic generates the expected ERSPAN packet to the monitor port.
- Unmatched PTF traffic is not mirrored.
- `<DESTINATION_CHILD>` counters increase only for matched mirrored traffic and has no IP, VLAN, or PortChannel binding.
- Everflow and ASIC ACL state remain consistent during the breakout lifecycle.
- Mode change is rejected or cleanly removes/reconfigures Everflow.
- Cleanup restores `1x800G[400G]` and leaves the original `Vlan1000` configuration unchanged.

### Test Case # 33 - Everflow ACL and mirror session dependency on a T1 routed breakout interface

**Topology:** T1  
**Breakout mode:** `2x400G[200G]`  
**Purpose:** Verify that an Everflow (ERSPAN) mirror session and its EVERFLOW ACL remain valid when the ingress source is a channelized routed interface. PTF injects traffic; the ERSPAN copy leaves through an existing T2 uplink, with no peer configured on the breakout link.

#### Prerequisites

- Confirm the T1 baseline is routed (no VLAN or PortChannel members on the selected path) and `Ethernet8` plus its matching fanout path can be isolated for the test.
- Record the original DUT/fanout breakout modes, `Ethernet8` IP configuration, route state, `ip nht resolve-via-default` setting, mirror/ACL state, and BGP summary for restoration.
- Confirm `test_session_1`, the EVERFLOW test table/rules, route `2.2.2.0/24`, and the proposed source IP are not already in use. Do not remove unrelated configuration; temporarily remove only the recorded `Ethernet8` address needed for breakout and restore the original routed state afterward.
- Confirm the T2 monitor uplink and next hop are established, and the PTF source/monitor ports are available.
- Existing T1 BGP neighbors on other ports must remain `Established`; do not configure or change peer-side configuration on the breakout link.

#### Test setup

- Topology: T1 only. Front-panel ports are routed; BGP runs on point-to-point routed links.
- DUT parent: `Ethernet8`; matching fanout parent: `<T1_FANOUT_PARENT>`.
- Breakout mode: `2x400G[200G]`; children: `Ethernet8` and `Ethernet12`.
- Source routed interface: `Ethernet0`, DUT IPv4 address `10.0.0.0/31`.
- Sibling `Ethernet4`: started only, with no IP, VLAN, PortChannel, or ACL binding.
- No peer device, peer IP, or BGP neighbor is configured on the breakout links. PTF traffic is injected through the fanout.
- Monitor path: existing T2 uplink `<MONITOR_PORT>` via `<MONITOR_NEXTHOP_IP>` (the T2 BGP neighbor IP from `show ip bgp summary`).
- PTF source port: `<PTF_SOURCE_PORT>` (connected to `Ethernet8`); monitor port: `<PTF_MONITOR_PORT>` (connected to `<MONITOR_PORT>`).
- Mirror session: `test_session_1`.
- ERSPAN parameters: source `1.1.1.1`, destination `2.2.2.2`, DSCP `8`, TTL `4`, GRE type `35006`.
- Record the original DUT/fanout modes and restore those values during cleanup.

#### Test procedure

1. **Record the baseline and prepare the routed parent**

   ```text
   show ip interface
   show interfaces breakout current-mode Ethernet0
   show ip route
   show ip bgp summary
   ```

   Before the breakout command, remove the recorded `10.0.0.0/31` binding from `Ethernet0` and retain all original addresses for restoration:

   ```text
   sudo config interface ip remove Ethernet0 10.0.0.0/31
   ```

   Then break out the DUT and matching fanout parent and start both children:

   ```text
   sudo config interface breakout Ethernet0 "<DUT_KEY_2x400G>" -f -y
   sudo config interface breakout <T1_FANOUT_PARENT> "<FANOUT_KEY_2x400G>" -f -y
   sudo config interface startup Ethernet0
   sudo config interface startup Ethernet4
   ```

2. **Verify breakout state**

   ```text
   show interfaces breakout current-mode Ethernet0
   show interfaces status | grep -E "Ethernet(0|4)"
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|Ethernet8"
   ```

   Both children must be 400G, up, and listed as `routed`.

3. **Configure `Ethernet8` as the DUT-side routed source**

   ```text
   sudo config interface ip add Ethernet0 10.0.0.0/31
   show ip interface
   redis-cli -n 4 KEYS "INTERFACE|Ethernet0*"
   redis-cli -n 4 KEYS "INTERFACE|Ethernet4*"
   ```

   `Ethernet0` must show the DUT address and be oper up. `Ethernet4` must have no IP binding.

4. **Configure the Everflow mirror session, route, and ACL**

   Configure the mirror session using the IPv4 ERSPAN format shown in the 5120 log:

   ```text
   config mirror_session add test_session_1 1.1.1.1 2.2.2.2 8 4 35006
   ```

   Add and verify the route to the mirror destination through the T2 uplink:

   ```text
   vtysh -c "configure terminal" -c "no ip nht resolve-via-default"
   vtysh -c "configure terminal" -c "ip route 2.2.2.0/24 <MONITOR_NEXTHOP_IP> tag 1"
   show ip route 2.2.2.2
   ```

   Create the Everflow ACL rule file `/tmp/everflow/acl-erspan.json` (OpenConfig format used by `acl-loader`; the `acl-set` name must match the table name `EVERFLOW`):

   ```text
   mkdir -p /tmp/everflow
   cat > /tmp/everflow/acl-erspan.json <<'EOF'
   {
     "acl": {
       "acl-sets": {
         "acl-set": {
           "EVERFLOW": {
             "acl-entries": {
               "acl-entry": {
                 "1": {
                   "config": { "sequence-id": 1 },
                   "actions": { "config": { "forwarding-action": "ACCEPT" } },
                   "ip": {
                     "config": {
                       "source-ip-address": "20.0.0.10/32",
                       "protocol": "IP_TCP"
                     }
                   }
                 }
               }
             }
           }
         }
       }
     }
   }
   EOF
   ```

   Set `source-ip-address` and `protocol` to match the PTF probe packet (source IP and protocol used by `everflow_tb_test.EverflowTest`). The file has no mirror action; `--session_name` adds it.

   Create the EVERFLOW ACL table on `Ethernet8`, load the rules, and bind them to `test_session_1`:

   ```text
   sudo config acl add table EVERFLOW MIRROR -s ingress -p Ethernet0
   acl-loader update full /tmp/everflow/acl-erspan.json --table_name EVERFLOW --session_name test_session_1
   ```

   This test uses the same mirror-session/ACL/ASIC method as `test_everflow_basic_forwarding`.

5. **Verify mirror session, ACL, route, and dependencies**

   ```text
   show mirror_session
   show acl table EVERFLOW
   show acl rule EVERFLOW
   sonic-db-cli CONFIG_DB KEYS "*ACL_RULE*"
   sonic-db-cli STATE_DB HGETALL "MIRROR_SESSION_TABLE|test_session_1"
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_ENTRY*"
   redis-cli -n 6 KEYS "MIRROR_SESSION_TABLE*"
   ```

   Confirm:
   - `test_session_1` is active.
   - The `EVERFLOW` table is bound to `Ethernet0` and has mirror ACL rules bound to `test_session_1`.
   - ASIC ACL entries contain `SAI_ACL_ENTRY_ATTR_ACTION_MIRROR_INGRESS` and point to the mirror-session OID.
   - The `2.2.2.0/24` route resolves to `<MONITOR_NEXTHOP_IP>` through `<MONITOR_PORT>`.
   - There is no stale VLAN, PortChannel, or removed-port mirror reference.

6. **Generate traffic and verify ERSPAN packets**

   ```text
   show interfaces counters -i Ethernet0
   show interfaces counters -i <MONITOR_PORT>
   ```

   Run Everflow PTF traffic using the parameters observed in the 5120 log:

   ```text
   /root/env-python3/bin/ptf --test-dir acstests everflow_tb_test.EverflowTest \
     --platform-dir ptftests --qlen=15000 --platform remote \
     -t "hwsku='<HWSKU>';asic_type='broadcom';router_mac='<ROUTER_MAC>';session_src_ip='1.1.1.1';session_dst_ip='2.2.2.2';session_ttl='4';session_dscp='8';acl_stage='ingress';mirror_stage='ingress';expect_received=True;src_port='<PTF_SOURCE_PORT>';dst_ports='<PTF_MONITOR_PORT>'" \
     --relax --debug info
   ```

   PTF sends probe packets from `<PTF_SOURCE_PORT>` to the DUT router MAC. The ingress ACL mirrors the packet before forwarding, so no peer or ARP entry on `Ethernet8` is required.

   PASS evidence:
   - PTF captures `Ether / IP / GRE / ERSPAN_I / Ether / IP / TCP` on `<PTF_MONITOR_PORT>`.
   - The outer IP source/destination is `1.1.1.1`/`2.2.2.2`.
   - DSCP is `8`, TTL is `4`, and GRE/ERSPAN type is `35006`.
   - The inner packet matches the PTF probe payload.
   - `Ethernet8` RX and `<MONITOR_PORT>` TX counters increase.

7. **Verify routing and BGP state with mirroring active**

   ```text
   show ip interface
   show ip route
   show ip bgp summary
   show interfaces status | grep -E "Ethernet(0|4)"
   ```

   Existing T1 BGP neighbors must remain established.

8. **Attempt a mode change without forcing past dependencies**

   ```text
   sudo config interface breakout Ethernet0 "<DUT_KEY_1x800G>" -y
   show interfaces breakout current-mode Ethernet0
   show mirror_session
   show acl table EVERFLOW
   show acl rule EVERFLOW
   redis-cli -n 6 KEYS "MIRROR_SESSION_TABLE*"
   sonic-db-cli ASIC_DB KEYS "*SAI_OBJECT_TYPE_ACL_ENTRY*"
   ```

   The platform must reject the change, or remove/reconfigure `test_session_1` and the EVERFLOW ACL port binding, with no stale reference to a removed child port.

9. **Clean up and restore the original topology**

   Remove the test Everflow ACL, session, route, and temporary files:

   ```text
   sudo config acl remove table EVERFLOW
   sudo config mirror_session remove test_session_1
   vtysh -c "configure terminal" -c "no ip route 2.2.2.0/24 <MONITOR_NEXTHOP_IP> tag 1"
   rm -f /tmp/everflow/acl-erspan.json
   show mirror_session
   show acl table
   ```

   Remove the temporary routed IP address:

   ```text
   sudo config interface ip remove Ethernet0 10.0.0.0/31
   ```

   Restore the DUT and fanout to the recorded breakout modes:

   ```text
   sudo config interface breakout Ethernet8 '<ORIGINAL_BREAKOUT_MODE>' -f -y
   sudo config interface breakout <T1_FANOUT_PARENT> '<ORIGINAL_FANOUT_MODE>' -f -y
   sudo config interface startup Ethernet0
   ```

   Restore the original routed configuration recorded before the test and save:

   ```text
   sudo config interface ip add Ethernet0 <ORIGINAL_IP>
   sudo config save -y
   ```

   Verify final routed, BGP, mirror, ACL, and breakout state:

   ```text
   show interfaces breakout current-mode Ethernet0
   show ip interface
   show mirror_session
   show ip bgp summary
   ```

   Restore the recorded `ip nht resolve-via-default` setting and confirm the original T1 BGP neighbors remain established.

#### Expected result

- `Ethernet8` is the active routed T1 source with only the DUT-side IP; no peer, ping, or BGP session is used on the breakout link.
- `test_session_1` is active and the EVERFLOW ACL on `Ethernet8` mirrors ingress traffic with ERSPAN parameters `1.1.1.1` / `2.2.2.2` / DSCP `8` / TTL `4` / GRE `35006`.
- PTF captures `Ether / IP / GRE / ERSPAN_I / Ether / IP / TCP` on the monitor port through the T2 uplink.
- Existing T1 BGP sessions remain up.
- A breakout mode change is rejected or cleanly removes/reconfigures Everflow with no stale mirror or ASIC ACL reference.
- Cleanup removes all test mirror, ACL, route, and IP state and restores the recorded DUT/fanout breakout and routed configuration.

### Test Case # 34 - CACL on T0 PortChannel breakout interface

**Topology:** T0
**Breakout mode:** `4x200G[100G]`
**Purpose:** Verify that a control-plane ACL permits SSH from the approved peer and blocks SSH from a different source after a breakout child is added to `PortChannel101`.

#### Prerequisites

- Confirm `InterfaceName` and its matching fanout path are available and support `4x200G[100G]`; do not use management, reserved, or production paths without an approved window.
- Record the original DUT/fanout breakout modes, `PortChannel101` membership and IP configuration, peer reachability, and CACL configuration for restoration.
- `PortChannel101` is the live T0 PortChannel to peer `10.0.0.57`. Record its member and IP state before the test and restore them afterwards; do not delete the logical PortChannel or modify the deployment-provided peer configuration.
- Confirm out-of-band console access is available before changing CACL rules, so a failed ACL cannot lock out management.
- Review the active CACL and verify that the test ACL update will not remove required management or production rules. Use an isolated lab DUT if the repository's `acl-loader update full` replaces the active policy.
- Confirm the peer/source address and ACL table are approved for testing. Preserve deployment-provided peer configuration unless the testbed owner authorizes a change.

#### Test setup

- Parent port: `InterfaceName`; matching fanout parent: `<FANOUT_PARENT>`.
- Breakout mode: `4x200G[100G]`.
- Breakout children: `InterfaceName`, `Ethernet2`, `Ethernet4`, and `Ethernet6`.
- Tested PortChannel member: `Ethernet2`.
- PortChannel: `PortChannel101`.
- T0 IPv4 address pair: `10.0.0.56/31` and `10.0.0.57`
- T0 IPv6 address pair: `fc00::71/126` and `fc00::72`
- Negative-test source IP: `10.10.10.2/32`.
- Record the original DUT/fanout modes and complete PortChannel/CACL state before the test.

#### Test procedure

1. **Record the original breakout, PortChannel, and CACL state**

   ```text
   show interfaces breakout current-mode InterfaceName
   show interfaces portchannel
   show ip interface
   show acl table
   ```

   Save the original CACL configuration:

   ```text
   sudo acl-loader show > /tmp/cacl_before.txt
   ```

2. **Break out the DUT and matching fanout parent**

   ```text
   # Release the live LAG dependency on the parent before breakout. PortChannel101 is the
   # live T0 LAG and is kept; only its member and IP addresses are removed temporarily.
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config portchannel member del PortChannel101 InterfaceName

   sudo config interface breakout InterfaceName "<DUT_KEY_4x200G>" -f -y
   sudo config interface breakout <FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   sudo config interface startup InterfaceName
   sudo config interface startup Ethernet2
   sudo config interface startup Ethernet4
   sudo config interface startup Ethernet6
   ```

   Verify:

   ```text
   show interfaces breakout current-mode InterfaceName
   show interfaces status | grep -E "Ethernet(0|2|4|6)"
   ```

   The mode must be `4x200G[100G]`, and all four children must exist.

3. **Attach `Ethernet2` to `PortChannel101`**

   ```text
    PortChannel101 already exists (live T0 LAG, released in step 2); reattach it to the breakout child
   sudo config portchannel member add PortChannel101 Ethernet2
   sudo config interface ip add PortChannel101 10.0.0.56/31
   ```

   ```text
   show interfaces portchannel
   ping -c 5 -I PortChannel101 10.0.0.57
   ```

   The IP must be on `PortChannel101` only, not on `Ethernet2`.

4. **Create and install the test CACL**

   Create `/tmp/test_cacl_portchannel.json`:

   ```json
   {
     "acl": {
       "acl-sets": {
         "acl-set": {
           "ssh-only": {
             "acl-entries": {
               "acl-entry": {
                 "1": {
                   "actions": {"config": {"forwarding-action": "ACCEPT"}},
                   "config": {"sequence-id": 1},
                   "ip": {
                     "config": {
                       "protocol": "IP_TCP",
                       "source-ip-address": "10.0.0.57/31"
                     }
                   }
                 }
               }
             },
             "config": {"name": "ssh-only"}
           }
         }
       }
     }
   }
   ```

   Install the CACL:

   ```text
   sudo acl-loader update full /tmp/test_cacl_portchannel.json
   ```

5. **Verify the CACL**

   ```text
   show acl table
   show acl rule ssh-only
   sudo iptables -nL -v | grep -iE "ssh|tcp dpt:22"
   ```

   Confirm that `ssh-only` is a control-plane ACL and accepts TCP source `10.0.0.56/31`.

6. **Verify SSH from the permitted peer**

   ```text
   ssh admin@<DUT_IP>
   ```

   SSH must succeed.

7. **Verify SSH is blocked from the unpermitted source**

   Add a different source IP on the peer or test server only if authorized:

   ```text
   sudo ip addr add 10.10.10.2/32 dev lo
   ```

   Try SSH from that source:

   ```text
   ssh -b 10.10.10.2 -o ConnectTimeout=10 admin@<DUT_IP>
   ```

   SSH must fail or time out.

   Check the counters:

   ```text
   sudo iptables -nL -v
   show interfaces counters -i Ethernet2
   ```

8. **Verify breakout and PortChannel forwarding remain active**

   ```text
   show interfaces breakout current-mode InterfaceName
   show interfaces portchannel
   show interfaces status | grep -E "Ethernet(0|2|4|6)"
   ping -c 5 -I PortChannel101 10.0.0.57
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   ```

9. **Clean up and restore the original topology**

   Remove the test CACL configuration and reapply the original CACL using the approved baseline restore procedure. Run `acl-loader delete` only if it is appropriate for the isolated DUT; then reload the saved original policy before disconnecting out-of-band access. Do not leave the DUT with the test-only policy or delete the saved baseline before restoration is verified.

   ```text
   sudo acl-loader delete
   rm -f /tmp/test_cacl_portchannel.json
   ```

   Verify:

   ```text
   show acl table
   sudo iptables -nL
   ```

   Remove the test member from `PortChannel101`. Keep the logical PortChannel; it is the live T0 LAG and is restored below:

   ```text
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config portchannel member del PortChannel101 Ethernet2
   ```

   Restore the DUT and fanout to the recorded original breakout modes, then restore the recorded `PortChannel101` member and IP:

   ```text
   sudo config interface breakout InterfaceName '<ORIGINAL_BREAKOUT_MODE>' -f -y
   sudo config interface breakout <FANOUT_PARENT> '<ORIGINAL_FANOUT_MODE>' -f -y
   sudo config interface startup InterfaceName
   sudo config portchannel member add PortChannel101 InterfaceName
   sudo config interface ip add PortChannel101 10.0.0.56/31
   sudo config save -y
   ```

   If `10.10.10.2/32` was added temporarily to the test host, remove it and delete the backup only after the original CACL is verified:

   ```text
   sudo ip addr del 10.10.10.2/32 dev lo
   rm -f /tmp/cacl_before.txt
   ```

   Verify the original PortChannel, CACL, breakout, and peer state:

   ```text
   show interfaces breakout current-mode InterfaceName
   show interfaces portchannel
   show acl table
   ```

#### Expected result

- `Ethernet2` is created by breakout and joins `PortChannel101`.
- SSH from `10.0.0.57` succeeds.
- SSH from `10.10.10.2/32` is blocked and times out.
- The CACL does not interrupt PortChannel traffic or breakout state.
- Cleanup removes the test member from `PortChannel101`, restores its recorded member and IP, restores the original CACL and DUT/fanout breakout modes, and leaves original peer settings unchanged.


### Test Case # 35 - CACL on T0 VLAN breakout interface

**Topology:** T0  
**Breakout mode:** `2x400G[200G]`  
**Purpose:** Verify that a control-plane ACL permits SSH from the approved VLAN 1000 peer and blocks SSH from a different source after the VLAN member is channelized.

#### Prerequisites

- The supplied live state shows `Ethernet8` as an untagged member of `Vlan1000`; removing it and channelizing it interrupts that VLAN path. Obtain an approved maintenance window or use an isolated equivalent parent. Do not proceed on a production path without authorization.
- Record the original DUT/fanout breakout modes, VLAN tagging/membership, SVI and DHCP helper state, peer reachability, and CACL configuration for restoration.
- Confirm `Ethernet8` and the matching fanout path support `2x400G[200G]`, and that `Ethernet8` has no conflicting PortChannel dependency.
- Confirm out-of-band console access is available before changing CACL rules. Review whether `acl-loader update full` replaces the active policy; use an isolated lab DUT if it would remove required management or production rules.
- Confirm the permitted and negative-test source IPs are approved and available. Preserve deployment-provided peer configuration unless the testbed owner authorizes a change.

#### Test setup

- Parent port: `Ethernet8`; matching fanout parent: `<FANOUT_PARENT>`.
- Breakout mode: `2x400G[200G]`; children: `Ethernet8` and `Ethernet12`.
- VLAN: `Vlan1000` (VLAN ID `1000`); gateway: `192.168.0.1/21`.
- DUT management IP: `<DUT_MGMT_IP>`.
- Permitted VLAN peer IP: `192.168.0.2/32`.
- Negative-test source IP: `192.168.0.200/32`.
- Original DUT/fanout breakout modes and VLAN tagging: record before the test; supplied state shows untagged VLAN membership.
- Record the complete original `Vlan1000` members, IPv4/IPv6 SVI addresses, DHCP helpers, and CACL state.

#### Test procedure

1. **Record the original VLAN and breakout state**

   ```text
   show vlan brief
   show interfaces breakout current-mode Ethernet8
   show interfaces status | grep -E "Ethernet(8|12)"
   show acl table
   ```

   Confirm `Vlan1000` uses the recorded SVI and DHCP helpers, then save the original CACL configuration:

   ```text
   sudo acl-loader show > /tmp/cacl_vlan_before.txt
   ```

2. **Confirm the parent VLAN membership and remove it before breakout**

   ```text
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan1000|Ethernet8"
   sudo config vlan member del 1000 Ethernet8
   ```

   Remove only the matching fanout parent from VLAN 1000. Preserve all other members and the SVI/DHCP configuration.

3. **Break out `Ethernet8` and configure both children**

   ```text
   sudo config interface breakout Ethernet8 "<DUT_KEY_2x400G>" -f -y
   sudo config interface startup Ethernet8
   sudo config interface startup Ethernet12
   ```

   Configure the matching fanout sub-ports in `2x400G[200G]` mode, then verify:

   ```text
   show interfaces breakout current-mode Ethernet8
   show interfaces status | grep -E "Ethernet(8|12)"
   ```

   The mode must be `2x400G[200G]`, and both children must exist.

4. **Add `Ethernet8` back to VLAN 1000**

   ```text
   sudo config vlan member add -u 1000 Ethernet8
   ```

   Configure the matching fanout port as an untagged VLAN 1000 member. Verify:

   ```text
   show vlan brief
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan1000|Ethernet8"
   ping -c 5 -I Vlan1000 192.168.0.2
   ```

   The IP address must remain on `Vlan1000`, and `Ethernet8` must be its breakout member.

5. **Create and install the test CACL**

   Create `/tmp/test_cacl_vlan.json`:

   ```json
   {
     "acl": {
       "acl-sets": {
         "acl-set": {
           "ssh-only": {
             "acl-entries": {
               "acl-entry": {
                 "1": {
                   "actions": {"config": {"forwarding-action": "ACCEPT"}},
                   "config": {"sequence-id": 1},
                   "ip": {
                     "config": {
                       "protocol": "IP_TCP",
                       "source-ip-address": "192.168.0.2/32"
                     }
                   }
                 }
               }
             },
             "config": {"name": "ssh-only"}
           }
         }
       }
     }
   }
   ```

   Install the CACL:

   ```text
   sudo acl-loader update full /tmp/test_cacl_vlan.json
   ```

6. **Verify the CACL**

   ```text
   show acl table
   show acl rule ssh-only
   sudo iptables -nL -v | grep -iE "ssh|tcp dpt:22"
   ```

   Confirm that `ssh-only` is a control-plane ACL and accepts TCP source `192.168.0.2/32`.

7. **Verify SSH from the permitted peer**

   From the permitted peer IP `192.168.0.2`, connect to the DUT:

   ```text
   ssh admin@<DUT_MGMT_IP>
   ```

   SSH must succeed.

8. **Verify SSH is blocked from the unpermitted source**

   Add a second source IP on the VLAN peer or test server only if authorized:

   ```text
   sudo ip addr add 192.168.0.200/32 dev lo
   ```

   Try SSH from that source:

   ```text
   ssh -b 192.168.0.200 -o ConnectTimeout=10 admin@<DUT_MGMT_IP>
   ```

   SSH must fail or time out.

   Check the counters:

   ```text
   sudo iptables -nL -v
   show interfaces counters -i Ethernet8
   ```

9. **Verify breakout and VLAN forwarding remain active**

   ```text
   show interfaces breakout current-mode Ethernet8
   show vlan brief
   show interfaces status | grep -E "Ethernet(8|12)"
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan1000|Ethernet8"
   ping -c 5 -I Vlan1000 192.168.0.2
   ```

10. **Clean up and restore the original topology**

   Remove the test CACL and reapply the original CACL using the approved baseline restore procedure. Do not leave the DUT with the test-only policy or delete the saved baseline before restoration is verified.

   ```text
   sudo acl-loader delete
   rm -f /tmp/test_cacl_vlan.json
   ```

   Verify:

   ```text
   show acl table
   sudo iptables -nL
   ```

   Remove the VLAN breakout child memberships:

   ```text
   sudo config vlan member del 1000 Ethernet8
   sudo config vlan member del 1000 Ethernet12
   ```

   Remove the matching fanout sub-ports from VLAN 1000.

   Restore `Ethernet8` and its matching fanout parent to the recorded original breakout modes:

   ```text
   sudo config interface breakout Ethernet8 '<ORIGINAL_BREAKOUT_MODE>' -f -y
   sudo config interface breakout <FANOUT_PARENT> '<ORIGINAL_FANOUT_MODE>' -f -y
   sudo config interface startup Ethernet8
   ```

   Restore `Ethernet8` to VLAN 1000 with the original tagging mode:

   ```text
   sudo config vlan member add -u 1000 Ethernet8
   sudo config save -y
   ```

   For a tagged baseline, use the tagged member command instead. Restore the matching fanout VLAN membership, remove the temporary negative-test IP if added, and verify the original VLAN members, SVI, DHCP helpers, CACL, breakout, and peer state. Delete `/tmp/cacl_vlan_before.txt` only after the CACL restore is verified.

   Final verification:

   ```text
   show interfaces breakout current-mode Ethernet8
   show vlan brief
   show acl table
   ```

#### Expected result

- `Ethernet8` is created by the `2x400G[200G]` breakout and is restored as an untagged member of VLAN 1000.
- SSH from `192.168.0.2/32` succeeds.
- SSH from `192.168.0.200/32` is blocked and times out.
- The CACL does not interrupt VLAN traffic or breakout state.
- Cleanup removes the VLAN child and CACL test configuration, restores the original CACL and DUT/fanout breakout modes, and leaves original `Vlan1000` state unchanged.

### Test Case # 36 - CACL on T1 routed breakout interface

**Topology:** T1 only  
**Breakout mode:** `2x400G[200G]`  
**Purpose:** Verify that the CACL permits SSH from the approved T1 peer and blocks SSH from a different source after the routed breakout interface is recreated.

#### Prerequisites

- Confirm `Ethernet8` and the matching fanout port support `2x400G[200G]`; ensure the parent is not needed by another live service during the test.
- Record the original DUT/fanout breakout modes, routed address and peer configuration, routes, and CACL state so they can be restored exactly.
- Confirm out-of-band console access is available before changing CACL rules. `acl-loader update full` may replace active policy; use an isolated lab DUT or an approved maintenance window if necessary.
- Ensure the negative-test source IP `10.10.10.2/32` and any temporary route are authorized and do not conflict with existing routes or services.
- Preserve existing routed configuration. Do not remove an existing address unless it conflicts with the test address and its original value has been recorded.

#### Test setup

- DUT parent: `Ethernet0`; matching fanout parent: `<FANOUT_PARENT>`.
- Breakout mode: `2x400G[200G]`; DUT children: `Ethernet8` and `Ethernet12`.
- Tested routed interface: `Ethernet8`.
- T1 IPv4 address pair: `10.0.0.0/31` and `10.0.0.1`
- T1 IPv6 address pair: `fc00::1/126` and `fc00::2`
- Permitted peer IP: `10.0.0.1/31`.
- Negative-test source IP: `10.10.10.2/32`.
- DUT management IP: `<DUT_MGMT_IP>`.
- Original DUT/fanout breakout mode, routed address, routes, and CACL: record before the test.

#### Test procedure

1. **Record the original routed, breakout, and CACL state**

   ```text
   show ip interface
   show interfaces status
   show interfaces breakout current-mode Ethernet8
   show acl table
   show ip route
   sudo acl-loader show > /tmp/cacl_t1_before.txt
   ```

   Record the exact existing address on `Ethernet0` and the matching fanout configuration. Remove an existing address only if required for the test, and only after recording it:

   ```text
   sudo config interface ip remove Ethernet8 <ORIGINAL_IP/PREFIX>
   ```

2. **Break out `Ethernet8` and configure the matching fanout port**

   ```text
   sudo config interface breakout Ethernet0 "<DUT_KEY_2x400G>" -f -y
   sudo config interface breakout <FANOUT_PARENT> "<FANOUT_KEY_2x400G>" -f -y
   sudo config interface startup Ethernet0
   sudo config interface startup Ethernet4
   ```

   Verify:

   ```text
   show interfaces breakout current-mode Ethernet0
   show interfaces status | grep -E "Ethernet(0|4)"
   ```

   The mode must be `2x400G[200G]`, and both children must exist.

3. **Configure and verify the routed peer**

   ```text
   sudo config interface ip add Ethernet0 10.0.0.0/31
   ```
   
   ```text
   show ip interface
   ping -c 5 -I Ethernet8 10.0.0.1
   ```

   Confirm that the test address exists only on `Ethernet0` and peer connectivity succeeds.

4. **Create and install the test CACL**

   Create `/tmp/test_cacl_t1.json`:

   ```json
   {
     "acl": {
       "acl-sets": {
         "acl-set": {
           "ssh-only": {
             "acl-entries": {
               "acl-entry": {
                 "1": {
                   "actions": {"config": {"forwarding-action": "ACCEPT"}},
                   "config": {"sequence-id": 1},
                   "ip": {
                     "config": {
                       "protocol": "IP_TCP",
                       "source-ip-address": "10.0.0.1/31"
                     }
                   }
                 }
               }
             },
             "config": {"name": "ssh-only"}
           }
         }
       }
     }
   }
   ```

   Install the CACL:

   ```text
   sudo acl-loader update full /tmp/test_cacl_t1.json
   ```

5. **Verify the CACL**

   ```text
   show acl table
   show acl rule ssh-only
   sudo iptables -nL -v | grep -iE "ssh|tcp dpt:22"
   ```

   Confirm that `ssh-only` is a control-plane ACL and accepts TCP source `10.0.0.1/31`.

6. **Verify SSH from the permitted peer**

   From the permitted peer IP `10.0.0.1`, connect to the DUT:

   ```text
   ssh admin@<DUT_MGMT_IP>
   ```

   SSH must succeed.

7. **Verify SSH is blocked from the unpermitted source**

   Add a different source IP on the peer or test server only if authorized:

   ```text
   sudo ip addr add 10.10.10.2/32 dev lo
   ```

   Ensure the DUT has a route to this source through `10.0.0.1` if required, after confirming that the route does not conflict with existing routing:

   ```text
   sudo config route add prefix 10.10.10.2/32 nexthop 10.0.0.1
   ```

   Try SSH from that source:

   ```text
   ssh -b 10.10.10.2 -o ConnectTimeout=10 admin@<DUT_MGMT_IP>
   ```

   SSH must fail or time out. Check the counters:

   ```text
   sudo iptables -nL -v
   show interfaces counters -i Ethernet0
   ```

8. **Verify breakout and routed traffic remain active**

   ```text
   show interfaces breakout current-mode Ethernet0
   show ip interface
   show interfaces status | grep -E "Ethernet(0|4)"
   ping -c 5 -I Ethernet0 10.0.0.1
   ```

9. **Clean up and restore the original configuration**

   Remove the temporary route only if this test added it. Remove the test CACL and reapply the original CACL using the approved baseline restore procedure; verify the restored policy before deleting its saved baseline. Remove the temporary source IP only if this test added it.

   ```text
   # Run only if this test added the route:
   sudo config route del prefix 10.10.10.2/32 nexthop 10.0.0.1
   # Run only if this test added the source address:
   sudo ip addr del 10.10.10.2/32 dev lo
   sudo acl-loader delete
   rm -f /tmp/test_cacl_t1.json
   ```

   Verify the CACL restoration:

   ```text
   show acl table
   sudo iptables -nL
   ```

   Remove `10.0.0.0/31` only if this test added it; if it was present before the test, preserve or restore the recorded original value. Then restore the DUT and matching fanout parent to the original breakout modes:

   ```text
   # Run only if this test added the address:
   sudo config interface ip remove Ethernet0 10.0.0.0/31
   sudo config interface breakout Ethernet0 '<ORIGINAL_BREAKOUT_MODE>' -f -y
   sudo config interface breakout <FANOUT_PARENT> '<ORIGINAL_FANOUT_MODE>' -f -y
   sudo config interface startup Ethernet0
   ```

   Restore the original routed address and peer configuration if they existed, using the recorded values. Save and verify the original breakout, routed, route, peer, and CACL state before deleting `/tmp/cacl_t1_before.txt`.

   ```text
   sudo config save -y
   show interfaces breakout current-mode Ethernet8
   show ip interface
   show acl table
   ```

#### Expected result

- `Ethernet8` is created by the `2x400G[200G]` breakout and can carry the routed T1 peer IP.
- SSH from `10.0.0.1/31` succeeds.
- SSH from `10.10.10.2/32` is blocked and times out.
- The CACL does not interrupt routed traffic or breakout state.
- Cleanup removes the temporary route, source IP, routed test address, and CACL test configuration; restores the original CACL and DUT/fanout breakout modes; and returns routed and peer configuration to its recorded baseline.

### Test Case # 37 - BMP monitoring of BGP over a T0 PortChannel breakout member

**Topology:** T0  
**Breakout mode:** `4x200G[100G]`  
**Purpose:** Verify that BMP reports BGP Peer Up, Peer Down, and route-monitoring events after a T0 PortChannel is recreated with a breakout child.

#### Prerequisites

- Confirm `InterfaceName` and the matching fanout port support `4x200G[100G]`; ensure the parent and `PortChannel101` can be used for the test without disrupting live traffic.
- Record the original DUT/fanout breakout modes, PortChannel membership and IP configuration, BGP neighbor state, peer routes, and BMP configuration for restoration.
- If existing BMP configuration must be removed, save its original state and ensure the test is isolated or authorized. Do not remove active collector configuration without approval.
- The BGP peer is the deployment-provided live ARISTA neighbor `10.0.0.57` (DUT `10.0.0.56/31`, `fc00::71/126`). It is never configured by this test; the DUT-side neighbor configuration is also left unchanged. Confirm the session is `Established` and record its AS and received-prefix count before the test.
- Confirm the BMP collector at `<COLLECTOR_IP>` is reachable and available, and that TCP port `5000` is permitted.
- Confirm the DUT ASN `<DUT_ASN>` and the live peer ASN `<PEER_ASN>` (from `show ip bgp summary`).
- The expected original breakout mode is `1x800G[400G]`; verify this before the test and record the actual mode for cleanup.

#### Test setup

- DUT parent: `InterfaceName`; matching fanout parent: `<FANOUT_PARENT>`.
- Breakout mode: `4x200G[100G]`.
- DUT children: `InterfaceName`, `Ethernet2`, `Ethernet4`, and `Ethernet6`.
- Tested PortChannel member: `Ethernet2`; PortChannel: `PortChannel101`.
- T0 IPv4 address pair: `10.0.0.56/31` and `10.0.0.57`
- T0 IPv6 address pair: `fc00::71/126` and `fc00::72`
- DUT BGP AS: `<DUT_ASN>`; live peer BGP AS: `<PEER_ASN>`.
- BMP collector: `<COLLECTOR_IP>`, TCP port `5000`.
- Route events: the routes the live peer already advertises (`<PFX_RCVD>` prefixes recorded before the test); no routes are injected from the peer.
- Record original DUT/fanout breakout, PortChannel, BGP, peer-route, and BMP configuration before making changes.

#### Test procedure

1. **Record and prepare the original topology and routing state**

   ```text
   show interfaces breakout current-mode InterfaceName
   show interfaces portchannel
   show ip interface
   show ip bgp summary | grep -w 10.0.0.57
   show bmp bgp-neighbor-table
   ```

   If a conflicting BMP configuration already exists, preserve its original settings and remove it only if authorized and necessary:

   ```text
   # Run only for conflicting BMP configuration that has been recorded and approved for removal:
   vtysh -c "configure terminal" -c "no bmp targets t1"
   ```
  
   Release the live LAG dependency on the parent before breakout. `PortChannel101` is the live T0 LAG and is kept; only its member and IP addresses are removed temporarily after recording their original values:

   ```text
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config interface ip remove PortChannel101 fc00::71/126
   sudo config portchannel member del PortChannel101 InterfaceName
   ```

2. **Break out `InterfaceName` and verify all children**

   ```text
   sudo config interface breakout InterfaceName "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup InterfaceName
   sudo config interface startup Ethernet2
   sudo config interface startup Ethernet4
   sudo config interface startup Ethernet6
   ```

   Configure and start the matching fanout port/sub-ports in `4x200G[100G]` mode. Verify:

   ```text
   show interfaces breakout current-mode InterfaceName
   show interfaces status | grep -E "Ethernet(0|2|4|6)"
   ```

3. **Recreate `PortChannel101` with breakout child `Ethernet2`**

   ```text
   # PortChannel101 already exists (live T0 LAG, released in step 1); reattach it to the breakout child
   sudo config portchannel member add PortChannel101 Ethernet2
   sudo config interface ip add PortChannel101 10.0.0.56/31
   ```

   ```text
   show interfaces portchannel
   ping -c 5 -I PortChannel101 10.0.0.57
   ```

   The IP must exist on `PortChannel101` only. `Ethernet2` must not have a direct IP address.

4. **Verify the live BGP session re-establishes**

   The DUT-side neighbor configuration and the ARISTA peer are unchanged. Poll until the live session over `PortChannel101` returns to `Established` (timeout 180 seconds):

   ```text
   wait_until 180 5 'show ip bgp neighbors 10.0.0.57 | grep -q "BGP state = Established"'
   show ip bgp summary | grep -w 10.0.0.57
   show ip route bgp | head -n 20
   ```

   The BGP neighbor must be `Established` and the received-prefix count must return to the recorded `<PFX_RCVD>`.

   The BGP neighbor must be `Established`.

5. **Configure and verify BMP on the DUT**

   ```text
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "bmp targets t1" -c "bmp connect <COLLECTOR_IP> port 5000" -c "bmp monitor ipv4 unicast pre-policy"
   ```

   Verify:

   ```text
   show bmp bgp-neighbor-table
   ```

   If the image does not support the `bmp` VTY commands, record BMP as image-dependent and continue with the ConfigDB/BMP state checks supported by the image.

6. **Capture BMP traffic and verify the live peer's routes**

   Start capture on the BMP collector:

   ```text
   tcpdump -nn -i any -s0 port 5000
   ```

   The collector must show a BMP connection from the DUT to `<COLLECTOR_IP>:5000`. No route is injected from the peer; the routes the live peer already advertises are the monitored routes.

   Verify on the DUT:

   ```text
   show ip bgp summary | grep -w 10.0.0.57
   show ip route bgp | head -n 20
   ping -c 5 -I PortChannel101 10.0.0.57
   show interfaces counters -i Ethernet2
   ```

   The peer's prefixes must be learned through `PortChannel101` (received-prefix count equal to the recorded `<PFX_RCVD>`), and the collector must receive BMP Peer Up for `10.0.0.57` and Route Monitoring messages for those prefixes.

7. **Flap `Ethernet2` and verify BMP peer and route events**

   ```text
   sudo config interface shutdown Ethernet2
   ```

   Poll until BGP neighbor `10.0.0.57` leaves `Established` (timeout 30 seconds), then verify:

   ```text
   wait_until 30 2 '! show ip bgp neighbors 10.0.0.57 | grep -q "BGP state = Established"'
   show interfaces portchannel
   show ip bgp summary | grep -w 10.0.0.57
   ```

   The collector must receive a BMP Peer Down message for `10.0.0.57`, and the routes learned from it must be withdrawn.

   Restore the member:

   ```text
   sudo config interface startup Ethernet2
   ```

   Poll until BGP neighbor `10.0.0.57` is `Established` again (timeout 180 seconds), then verify:

   ```text
   wait_until 180 5 'show ip bgp neighbors 10.0.0.57 | grep -q "BGP state = Established"'
   show interfaces portchannel
   show ip bgp summary | grep -w 10.0.0.57
   ping -c 5 -I PortChannel101 10.0.0.57
   ```

   The collector must receive Peer Up again and Route Monitoring messages for the peer's prefixes. BGP must return to `Established` with the recorded `<PFX_RCVD>` prefixes.

8. **Verify PortChannel, breakout, and BMP state**

   ```text
   show interfaces breakout current-mode InterfaceName
   show interfaces portchannel
   show ip bgp summary | grep -w 10.0.0.57
   show bmp bgp-neighbor-table
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   ```

9. **Clean up and restore the original configuration**

   Remove the BMP configuration added by this test and restore any original BMP settings recorded before the test. The ARISTA peer and the DUT BGP neighbor configuration were never changed.

   ```text
   # Run only for BMP configuration added by this test:
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "no bmp targets t1"
   ```

   Restore the original `PortChannel101` membership and IP (the live configuration recorded in step 1), and delete `PortChannel101` only if it was created by this test:

   ```text
   # Run only for the test-created PortChannel configuration:
   sudo config interface ip remove PortChannel101 10.0.0.56/31
   sudo config portchannel member del PortChannel101 Ethernet2
   ```

   Restore the DUT and matching fanout parent to the original breakout modes (expected: `1x800G[400G]`):

   ```text
   sudo config interface breakout InterfaceName '<ORIGINAL_BREAKOUT_MODE>' -f -y
   sudo config interface breakout <FANOUT_PARENT> '<ORIGINAL_FANOUT_MODE>' -f -y
   sudo config interface startup InterfaceName
   sudo config save -y
   ```

   Restore the original PortChannel and BMP state if present, then verify the live session returns to `Established`:

   ```text
   show interfaces breakout current-mode InterfaceName
   show interfaces portchannel
   wait_until 180 5 'show ip bgp neighbors 10.0.0.57 | grep -q "BGP state = Established"'
   show ip bgp summary | grep -w 10.0.0.57
   show bmp bgp-neighbor-table
   ```

#### Expected result

- `Ethernet2` is created by breakout and joins `PortChannel101`.
- The live BGP session with `10.0.0.57` over `PortChannel101` reaches `Established` without any peer or DUT neighbor configuration change.
- BMP is connected to the collector and sends Peer Up for `10.0.0.57`.
- The collector receives Route Monitoring messages for the prefixes the live peer advertises.
- Flapping `Ethernet2` creates Peer Down and route withdrawal; restarting it creates Peer Up and route updates again.
- Cleanup restores the DUT/fanout breakout, PortChannel, BMP, and original configuration; `PortChannel101` is removed only if it was created for this test. The ARISTA peer configuration is unchanged.



### Test Case # 38 - BMP monitoring of BGP over a T0 VLAN breakout member

**Topology:** T0  
**Breakout mode:** `2x400G[200G]`  
**Purpose:** Verify that BMP reports BGP Peer Up, Peer Down, and route-monitoring events after a `Vlan1000` member is recreated as a breakout child.

#### Prerequisites

- The supplied live state shows `Ethernet8` as an untagged member of `Vlan1000`. Removing and channelizing it interrupts that VLAN path; use an approved maintenance window or an isolated equivalent parent, and do not proceed on a production path without authorization.
- Record the original DUT/fanout breakout modes, complete `Vlan1000` membership and tagging, IPv4/IPv6 SVI addresses, DHCP helpers, peer configuration, BGP state, and BMP configuration for restoration.
- Confirm `Ethernet8` and its matching fanout path support `2x400G[200G]`; ensure there is no conflicting PortChannel dependency.
- Confirm the BMP collector at `<COLLECTOR_IP>` is reachable and available, and TCP port `5000` is permitted.
- The BGP peer is a test-owned ExaBGP speaker on the PTF host connected through the fanout to `Ethernet8`; the ARISTA VMs are never configured. Confirm the PTF host has ExaBGP installed and that `192.168.0.2` is unused. The speaker, its address and the DUT neighbor are removed at cleanup.
- Confirm the DUT ASN `<DUT_ASN>` and the speaker ASN `<PEER_ASN>` (not an ASN used by a live neighbor). The ten test prefixes `10.60.1.0/24` through `10.60.10.0/24` must not conflict with existing routes.
- If existing BGP or BMP configuration must be removed, save its original state and proceed only in an isolated or approved test environment. Preserve all unrelated `Vlan1000` members and SVI/DHCP configuration.

#### Test setup

- DUT parent: `Ethernet8`; matching fanout parent: `<FANOUT_PARENT>`.
- Breakout mode: `2x400G[200G]`; DUT children: `Ethernet8` and `Ethernet12`.
- Tested VLAN member: `Ethernet8`; VLAN: `Vlan1000` (VLAN ID `1000`).
- VLAN IPv4 gateway: `192.168.0.1/21`; live IPv6 SVI: `fc02:1000::1/64`.
- Test-owned BGP speaker: ExaBGP on the PTF host (`<PTF_IF>`), address `192.168.0.2/21` (added for this test, removed at cleanup).
- DUT BGP AS: `<DUT_ASN>`; speaker BGP AS: `<PEER_ASN>`.
- BMP collector: `<COLLECTOR_IP>`, TCP port `5000`.
- Ten prefixes announced by the test-owned speaker: `10.60.1.0/24` through `10.60.10.0/24`.

#### Test procedure

1. **Record and verify the original VLAN, breakout, and routing state**

   ```text
   show vlan brief
   show interfaces breakout current-mode Ethernet8
   show interfaces status | grep -E "Ethernet(8|12)"
   show ip interface
   show ip bgp summary
   show bmp bgp-neighbor-table
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan1000|Ethernet8"
   ```

   Record all `Vlan1000` members, the IPv4/IPv6 SVI addresses, DHCP helpers, and matching fanout state. If conflicting peer or BMP configuration exists, preserve its original settings and remove it only if authorized and necessary:

   ```text
   # Run only for conflicting configuration that has been recorded and approved for removal:
   vtysh -c "configure terminal" -c "no bmp targets t1"
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "no neighbor 192.168.0.2 remote-as <PEER_ASN>"
   ```

2. **Remove only the parent member from `Vlan1000` before breakout**

   ```text
   sudo config vlan member del 1000 Ethernet8
   ```

   Remove only the matching fanout parent from VLAN 1000. Preserve all other VLAN members, SVI addresses, and DHCP helpers.

3. **Break out `Ethernet8` and verify both children**

   ```text
   sudo config interface breakout Ethernet8 "<DUT_KEY_2x400G>" -f -y
   sudo config interface breakout <FANOUT_PARENT> "<FANOUT_KEY_2x400G>" -f -y
   sudo config interface startup Ethernet8
   sudo config interface startup Ethernet12
   ```

   Configure and start the matching fanout sub-ports in `2x400G[200G]` mode. Verify:

   ```text
   show interfaces breakout current-mode Ethernet8
   show interfaces status | grep -E "Ethernet(8|12)"
   ```

   Both children must exist in the expected mode.

4. **Add `Ethernet8` back to `Vlan1000`**

   ```text
   sudo config vlan member add -u 1000 Ethernet8
   ```

   Configure the matching fanout child as an untagged VLAN 1000 member. On the PTF host connected to that fanout child, add the test-owned speaker address:

   ```text
   sudo ip addr add 192.168.0.2/21 dev <PTF_IF>
   sudo ip link set <PTF_IF> up
   ```

   Verify:

   ```text
   show vlan brief
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan1000|Ethernet8"
   ping -c 5 -I Vlan1000 192.168.0.2
   ```

   The SVI and DHCP helpers must remain unchanged, and `Ethernet8` must be the active physical VLAN member.

5. **Configure BGP and verify the session**

   On the DUT:

   ```text
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "neighbor 192.168.0.2 remote-as <PEER_ASN>"
   ```
  
   
   On the PTF host, start the test-owned ExaBGP speaker that announces the ten test prefixes (this is the only BGP peer; no ARISTA configuration is touched):

   ```text
   cat > /tmp/exabgp_vlan1000.conf <<'EOF'
   neighbor 192.168.0.1 {
     router-id 192.168.0.2;
     local-address 192.168.0.2;
     local-as <PEER_ASN>;
     peer-as <DUT_ASN>;
     family { ipv4 unicast; }
     static {
       route 10.60.1.0/24 next-hop 192.168.0.2;
       # Repeat for 10.60.2.0/24 through 10.60.10.0/24
     }
   }
   EOF
   nohup exabgp /tmp/exabgp_vlan1000.conf > /tmp/exabgp_vlan1000.log 2>&1 &
   echo $! > /tmp/exabgp_vlan1000.pid
   ```

   Poll until the session is `Established` (timeout 180 seconds), then verify:

   ```text
   wait_until 180 5 'show ip bgp neighbors 192.168.0.2 | grep -q "BGP state = Established"'
   show ip bgp summary | grep -w 192.168.0.2
   show ip route bgp | grep 10.60
   ```

   The BGP neighbor must be `Established`.

6. **Configure and verify BMP on the DUT**

   ```text
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "bmp targets t1" -c "bmp connect <COLLECTOR_IP> port 5000" -c "bmp monitor ipv4 unicast pre-policy"
   ```

   Verify:

   ```text
   ```

   If the image does not support the BMP VTY commands, record BMP as image-dependent and continue with the supported ConfigDB/BMP state checks.

7. **Capture BMP traffic and verify the announced routes**

   Start capture on the BMP collector:

   ```text
   tcpdump -nn -i any -s0 port 5000
   ```

   The collector must show a BMP connection from the DUT to `<COLLECTOR_IP>:5000`. The ten routes are announced by the test-owned speaker started in step 5.

   Verify on the DUT:

   ```text
   show ip bgp summary | grep -w 192.168.0.2
   show ip bgp 10.60.1.0/24
   show ip route bgp | grep 10.60
   show interfaces counters -i Ethernet8
   ```

   The ten prefixes must be learned through `Vlan1000`, and the collector must receive BMP Peer Up for `192.168.0.2` and Route Monitoring or Route Update messages for the ten prefixes.

8. **Flap `Ethernet8` and verify BMP peer and route events**

   ```text
   sudo config interface shutdown Ethernet8
   ```

   Poll until BGP neighbor `192.168.0.2` leaves `Established` (timeout 30 seconds), then verify:

   ```text
   wait_until 30 2 '! show ip bgp neighbors 192.168.0.2 | grep -q "BGP state = Established"'
   show vlan brief
   show ip bgp summary
   show ip route bgp | grep 10.60
   ```

   The collector must receive a BMP Peer Down message for `192.168.0.2`, and the ten routes must be withdrawn or marked unreachable.

   Restore the VLAN member:

   ```text
   sudo config interface startup Ethernet8
   ```

   Poll until BGP neighbor `192.168.0.2` is `Established` again (timeout 180 seconds), then verify:

   ```text
   wait_until 180 5 'show ip bgp neighbors 192.168.0.2 | grep -q "BGP state = Established"'
   show ip bgp summary | grep -w 192.168.0.2
   show ip route bgp | grep 10.60
   ```

   The collector must receive Peer Up again and Route Monitoring messages for the ten prefixes. BGP must return to `Established`.

9. **Verify VLAN, breakout, and BMP state**

   ```text
   show interfaces breakout current-mode Ethernet8
   show vlan brief
   show ip bgp summary
   show bmp bgp-neighbor-table
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan1000|Ethernet8"
   ```

10. **Clean up and restore the original configuration**
   
  
   Stop the test-owned speaker and remove its address from the PTF host, then remove the BMP/BGP configuration added on the DUT. Restore any original BGP/BMP settings recorded before the test.

   ```text
   # On the PTF host:
   kill "$(cat /tmp/exabgp_vlan1000.pid)"
   sudo ip addr del 192.168.0.2/21 dev <PTF_IF>
   rm -f /tmp/exabgp_vlan1000.conf /tmp/exabgp_vlan1000.log /tmp/exabgp_vlan1000.pid

   # On the DUT, only for BMP/BGP configuration added by this test:
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "no bmp targets t1"
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "no neighbor 192.168.0.2 remote-as <PEER_ASN>"
   ```

   Remove the VLAN breakout child memberships and matching fanout child memberships:

   ```text
   sudo config vlan member del 1000 Ethernet8
   sudo config vlan member del 1000 Ethernet12
   ```

   Restore `Ethernet8` and the matching fanout parent to their original breakout modes (expected DUT mode: `1x800G[400G]`):

   ```text
   sudo config interface breakout Ethernet8 '<ORIGINAL_BREAKOUT_MODE>' -f -y
   sudo config interface breakout <FANOUT_PARENT> '<ORIGINAL_FANOUT_MODE>' -f -y
   sudo config interface startup Ethernet8
   ```

   Restore `Ethernet8` and the matching fanout port to the recorded original VLAN 1000 tagging mode. For the supplied untagged baseline:

   ```text
   sudo config vlan member add -u 1000 Ethernet8
   sudo config save -y
   ```

   Restore original BGP/BMP and peer state if present. Verify that all original `Vlan1000` members, IPv4/IPv6 SVI addresses, DHCP helpers, breakout modes, and peer configuration match the recorded baseline:

   ```text
   show interfaces breakout current-mode Ethernet8
   show vlan brief
   show ip interface
   show ip bgp summary
   show bmp bgp-neighbor-table
   ```

#### Expected result

- `Ethernet8` is created by breakout and restored as an untagged member of VLAN 1000.
- BGP over `Vlan1000` reaches `Established`.
- BMP is connected to the collector and sends Peer Up for `192.168.0.2`.
- The collector receives Route Monitoring messages for the ten prefixes announced by the test-owned speaker.
- Flapping `Ethernet8` creates Peer Down and route withdrawal; restarting it creates Peer Up and route updates again.
- Cleanup restores the recorded DUT/fanout breakout and `Vlan1000` state, including all original VLAN members, SVI addresses, DHCP helpers, peer, BGP, and BMP configuration.

### Test Case # 39 - BMP monitoring of BGP over a T1 routed breakout interface

**Topology:** T1 only
**Breakout mode:** `2x400G[200G]`
**Purpose:** Verify that BMP reports BGP Peer Up, Peer Down, and route-monitoring events after a T1 routed breakout interface is recreated.

#### Prerequisites

- Confirm `Ethernet0` and the matching fanout port support `2x400G[200G]`; ensure the parent is not needed by another live service during the test.
- Record the original DUT/fanout breakout modes, routed address and peer configuration, BGP neighbor state, peer routes, and BMP configuration for restoration.
- If an existing routed address conflicts with the test address, record it before changing it. Preserve existing routed configuration whenever possible.
- If existing BMP configuration must be removed, save its original state and proceed only in an isolated or approved test environment.
- The BGP peer is the deployment-provided live neighbor `10.0.0.1` (DUT `10.0.0.0/31`). It is never configured by this test, and the DUT-side neighbor configuration is left unchanged. Confirm the session is `Established` and record its AS and received-prefix count `<PFX_RCVD>` before the test.
- Confirm the BMP collector at `<COLLECTOR_IP>` is reachable and available, and TCP port `5000` is permitted.
- Confirm the DUT ASN `<DUT_ASN>` and the live peer ASN `<PEER_ASN>` (from `show ip bgp summary`).
- The expected original breakout mode is `1x800G[400G]`; verify and record the actual DUT and fanout modes before the test.

#### Test setup

- DUT parent: `Ethernet0`; matching fanout parent: `<FANOUT_PARENT>`.
- Breakout mode: `2x400G[200G]`; DUT children: `Ethernet8` and `Ethernet12`.
- Tested routed interface: `Ethernet8`.
- T1 IPv4 address pair: `10.0.0.0/31` and `10.0.0.1/31`
- DUT BGP AS: `<DUT_ASN>`; live peer BGP AS: `<PEER_ASN>`.
- BMP collector: `<COLLECTOR_IP>`, TCP port `5000`.
- Route events: the routes the live peer already advertises (`<PFX_RCVD>` prefixes recorded before the test); no routes are injected from the peer.
- Record the original DUT/fanout breakout, routed address, peer, BGP, peer-route, and BMP state before making changes.

#### Test procedure

1. **Record and prepare the original routed and breakout state**

   ```text
   show ip interface
   show interfaces status
   show interfaces breakout current-mode Ethernet8
   show ip bgp summary
   show bmp bgp-neighbor-table
   ```

   If required for the breakout dependency, remove the existing `Ethernet8` address only after recording it:

   ```text
   # Run only if the existing address conflicts with the test address:
   sudo config interface ip remove Ethernet0 <ORIGINAL_IP/PREFIX>
   ```

   If a conflicting BMP configuration exists, preserve its original settings and remove it only if authorized and necessary:

   ```text
   # Run only for conflicting BMP configuration that has been recorded and approved for removal:
   vtysh -c "configure terminal" -c "no bmp targets t1"
   ```

2. **Break out `Ethernet8` and verify both children**

   ```text
   sudo config interface breakout Ethernet0 "<DUT_KEY_2x400G>" -f -y
   sudo config interface breakout <FANOUT_PARENT> "<FANOUT_KEY_2x400G>" -f -y
   sudo config interface startup Ethernet0
   sudo config interface startup Ethernet4
   ```

   Configure and start the matching fanout sub-ports in `2x400G[200G]` mode. Verify:

   ```text
   show interfaces breakout current-mode Ethernet0
   show interfaces status | grep -E "Ethernet(0|4)"
   ```

3. **Configure `Ethernet8` as a routed interface**

   ```text
   sudo config interface ip add Ethernet0 10.0.0.0/31
   ```

   The live peer already holds `10.0.0.1/31`; no peer-side change is made. Verify:

   ```text
   show ip interface
   ping -c 5 -I Ethernet0 10.0.0.1
   ```

   Confirm the test address is on `Ethernet0` and peer connectivity succeeds.

4. **Verify the live BGP session re-establishes**

   The DUT-side neighbor configuration and the peer are unchanged. Poll until the live session returns to `Established` (timeout 180 seconds):

   ```text
   wait_until 180 5 'show ip bgp neighbors 10.0.0.1 | grep -q "BGP state = Established"'
   show ip bgp summary | grep -w 10.0.0.1
   show ip route bgp | head -n 20
   ```

   The BGP neighbor must be `Established` and the received-prefix count must return to the recorded `<PFX_RCVD>`.

5. **Configure and verify BMP on the DUT**

   ```text
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "bmp targets t1" -c "bmp connect <COLLECTOR_IP> port 5000" -c "bmp monitor ipv4 unicast pre-policy"
   ```

   Verify:

   ```text
   show bmp bgp-neighbor-table
   ```

   If the image does not support the BMP VTY commands, record BMP as image-dependent and continue with the supported ConfigDB/BMP state checks.

6. **Capture BMP traffic and verify the live peer's routes**

   Start capture on the BMP collector:

   ```text
   tcpdump -nn -i any -s0 port 5000
   ```

   The collector must show a BMP connection from the DUT to `<COLLECTOR_IP>:5000`. No route is injected from the peer; the routes the live peer already advertises are the monitored routes.

   Verify on the DUT:

   ```text
   show ip bgp summary | grep -w 10.0.0.1
   show ip route bgp | head -n 20
   ping -c 5 -I Ethernet0 10.0.0.1
   show interfaces counters -i Ethernet0
   ```

   The peer's prefixes must be learned through `Ethernet0` (received-prefix count equal to the recorded `<PFX_RCVD>`), and the collector must receive BMP Peer Up for `10.0.0.1` and Route Monitoring messages for those prefixes.

7. **Flap `Ethernet8` and verify BMP peer and route events**

   ```text
   sudo config interface shutdown Ethernet0
   ```
   Poll until BGP neighbor `10.0.0.1` leaves `Established` (timeout 30 seconds), then verify:

   ```text
   wait_until 30 2 '! show ip bgp neighbors 10.0.0.1 | grep -q "BGP state = Established"'
   show ip interface
   show ip bgp summary | grep -w 10.0.0.1
   ```

   The collector must receive a BMP Peer Down message for `10.0.0.1`, and the routes learned from it must be withdrawn.

   Restore the routed interface:

   ```text
   sudo config interface startup Ethernet0
   ```

   Poll until BGP neighbor `10.0.0.1` is `Established` again (timeout 180 seconds), then verify:

   ```text
   wait_until 180 5 'show ip bgp neighbors 10.0.0.1 | grep -q "BGP state = Established"'
   show ip bgp summary | grep -w 10.0.0.1
   ping -c 5 -I Ethernet0 10.0.0.1
   ```

   The collector must receive Peer Up again and Route Monitoring messages for the peer's prefixes. BGP must return to `Established` with the recorded `<PFX_RCVD>` prefixes.

8. **Verify routed, breakout, and BMP state**

   ```text
   show interfaces breakout current-mode Ethernet0
   show ip interface
   show ip bgp summary
   show bmp bgp-neighbor-table
   redis-cli -n 4 KEYS "INTERFACE|Ethernet0*"
   ```

9. **Clean up and restore the original configuration**

   Remove only the test-added BMP configuration on the DUT. The ARISTA peer and the DUT BGP neighbor configuration were never changed. Restore any original BMP settings recorded before the test.

   ```text
   # Run only for BMP configuration added by this test:
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "no bmp targets t1"
   ```

   Remove the test IP only if this test added it:

   ```text
   # Run only if this test added the address:
   sudo config interface ip remove Ethernet0 10.0.0.0/31
   ```

   Restore the DUT and matching fanout parent to the original breakout modes (expected DUT mode: `1x800G[400G]`):

   ```text
   sudo config interface breakout Ethernet8 '<ORIGINAL_BREAKOUT_MODE>' -f -y
   sudo config interface breakout <FANOUT_PARENT> '<ORIGINAL_FANOUT_MODE>' -f -y
   sudo config interface startup Ethernet0
   ```

   Restore the original routed address and peer configuration if present, using the recorded values. Save and verify the original breakout, routed, BGP, peer-route, and BMP state:

   ```text
   sudo config save -y
   show interfaces breakout current-mode Ethernet0
   show ip interface
   show ip bgp summary
   show bmp bgp-neighbor-table
   ```

#### Expected result

- `Ethernet0` is created by breakout and active as a routed T1 interface.
- BGP over `Ethernet0` reaches `Established` with the live peer `10.0.0.1`, without any peer or DUT neighbor configuration change.
- BMP is connected to the collector and sends Peer Up for `10.0.0.1`.
- The collector receives Route Monitoring messages for the prefixes the live peer advertises.
- Flapping `Ethernet0` creates Peer Down and route withdrawal; restarting it creates Peer Up and route updates again.
- Cleanup restores the recorded DUT/fanout breakout, routed address, peer, BGP, BMP, and peer-route state.

### Test Case # 40 - BFD link recovery over a T1 routed breakout interface

**Topology:** T1 only  
**Breakout mode:** `2x400G[200G]`  
**Purpose:** Verify that BFD detects failure of a routed T1 breakout child and that BGP and route forwarding recover when the child is restored.

#### Prerequisites

- Confirm `Ethernet0` and the matching fanout port support `2x400G[200G]`; ensure the parent is not needed by another live service during the test.
- Record the original DUT/fanout breakout modes, routed address and peer configuration, BGP neighbors, BFD sessions, and routes for restoration.
- T1 IPv4 address pair: `10.0.0.0/31` and `10.0.0.1/31`
- Preserve existing BGP/BFD configuration. The BGP peer is the deployment-provided live neighbor `10.0.0.1` (DUT `10.0.0.0/31`); it is never configured by this test, and the DUT BGP neighbor configuration is left unchanged. The only DUT configuration added is a BFD session in APPL_DB, removed at cleanup.
- The live peer must answer BFD for the `10.0.0.0` / `10.0.0.1` session without any peer-side change. If the session does not reach `Up` within 30 seconds in step 5, mark the case NOT APPLICABLE (peer does not respond to BFD) and restore the state; do not configure the peer.
- Record a prefix `<PEER_PREFIX>` learned from `10.0.0.1` (`show ip bgp neighbors 10.0.0.1 routes`) to check route withdrawal and recovery.
- The expected original breakout mode is `1x800G[400G]`; verify and record the actual DUT and fanout modes before the test.

#### Test setup

- DUT parent: `Ethernet0`; matching fanout parent: `<FANOUT_PARENT>`.
- Breakout mode: `2x400G[200G]`; DUT children: `Ethernet0` and `Ethernet4`.
- Tested routed interface: `Ethernet0`.
- T1 IPv4 address pair: `10.0.0.0/31` and `10.0.0.1`
- T1 IPv6 address pair: `fc00::1/126` and `fc00::2`
- DUT BGP AS: `65100`; live peer BGP AS: `<PEER_ASN>`.
- Route checked on the DUT: `<PEER_PREFIX>`, learned from the live peer `10.0.0.1` (no route is injected from the peer).
- BFD timers: `300 ms` transmit/receive, multiplier `3`.
- Record the original DUT/fanout breakout, routed, BGP, BFD, peer, and route state before making changes.

#### Test procedure

1. **Record and prepare the original routed and breakout state**

   ```text
   show ip interface
   show interfaces status
   show interfaces breakout current-mode Ethernet8
   show ip bgp summary
   show bfd summary
   ```

   Remove an existing test IP or BFD session only if required and after recording its original value. Do not disturb the existing T1 uplink neighbors:

   ```text
   # Run only for conflicting test configuration that has been recorded and approved for removal:
   sudo config interface ip remove Ethernet0 <ORIGINAL_IP/PREFIX>
   ```

2. **Break out `Ethernet0` and verify both children**

   ```text
   sudo config interface breakout Ethernet0 "<DUT_KEY_2x400G>" -f -y
   sudo config interface breakout <FANOUT_PARENT> "<FANOUT_KEY_2x400G>" -f -y
   sudo config interface startup Ethernet0
   sudo config interface startup Ethernet4
   ```

   Configure and start the matching fanout sub-ports in `2x400G[200G]` mode. Verify:

   ```text
   show interfaces breakout current-mode Ethernet0
   show interfaces status | grep -E "Ethernet(0|4)"
   ```

   The mode must be `2x400G[200G]`, and both routed children must exist.

3. **Configure `Ethernet0` as a routed interface (the live peer already holds `10.0.0.1/31`)**

   On the DUT:

   ```text
   sudo config interface ip add Ethernet0 10.0.0.0/31
   ```

   Verify:

   ```text
   show ip interface
   ping -c 5 -I Ethernet0 10.0.0.1
   redis-cli -n 4 KEYS "INTERFACE|Ethernet0*"
   ```

   The `/31` address must exist only on `Ethernet0`, not on `Ethernet4`.

4. **Verify the live BGP session and the peer route**

   The DUT BGP neighbor configuration and the peer are unchanged. Poll until the live session returns to `Established` (timeout 180 seconds):

   ```text
   wait_until 180 5 'show ip bgp neighbors 10.0.0.1 | grep -q "BGP state = Established"'
   show ip bgp summary | grep -w 10.0.0.1
   show ip route <PEER_PREFIX>
   ping -c 5 -I Ethernet0 10.0.0.1
   ```

   BGP must be `Established`, and `<PEER_PREFIX>` must use `Ethernet0`.

5. **Create the BFD session and verify it**

   BFD is created on the DUT only, as repository BFD tests do, in APPL_DB with local address `10.0.0.0` and neighbor `10.0.0.1`. The peer is not configured:

   ```text
   cat > /tmp/bfd_t1.json <<'EOF'
   [{"BFD_SESSION_TABLE:default:default:10.0.0.1": {"local_addr": "10.0.0.0", "tx_interval": "300", "rx_interval": "300", "multiplier": "3"}, "OP": "SET"}]
   EOF
   docker exec -i swss swssconfig /dev/stdin < /tmp/bfd_t1.json
   ```

   Poll until the session is `Up` (timeout 30 seconds); a timeout means the peer does not answer BFD, so mark the case NOT APPLICABLE and go to cleanup:

   ```text
   wait_until 30 2 'sonic-db-cli STATE_DB HGET "BFD_SESSION_TABLE|default|default|10.0.0.1" state | grep -qix up'
   show bfd summary
   vtysh -c "show bfd peers"
   show ip bgp summary | grep -w 10.0.0.1
   show ip route <PEER_PREFIX>
   ```

   BFD must be `Up`, BGP must be `Established`, and `<PEER_PREFIX>` must be reachable through `Ethernet0`.

6. **Shut down only the routed breakout child and verify failure detection**

   ```text
   sudo config interface shutdown Ethernet0
   ```

   Within the BFD detection time, about `1 second`, verify:

   ```text
   show interfaces status | grep -E "Ethernet(0|4)"
   show bfd summary
   vtysh -c "show bfd peers"
   sonic-db-cli STATE_DB HGET 'BFD_SESSION_TABLE|default|default|10.0.0.1' 'state'
   show ip bgp summary | grep -w 10.0.0.1
   show ip route <PEER_PREFIX>
   ```

   Confirm that `Ethernet0` is down, BFD changes to `Down`, BGP leaves `Established`, and `<PEER_PREFIX>` is withdrawn or has no usable next hop.

7. **Restart `Ethernet0` and verify recovery**

   ```text
   sudo config interface startup Ethernet0
   ```

   Poll until the BFD session is `Up`, BGP neighbor `10.0.0.1` is `Established`, and `<PEER_PREFIX>` is installed (timeout 180 seconds). Verify:

   ```text
   wait_until 180 5 'sonic-db-cli STATE_DB HGET "BFD_SESSION_TABLE|default|default|10.0.0.1" state | grep -qix up && show ip bgp neighbors 10.0.0.1 | grep -q "BGP state = Established" && show ip route <PEER_PREFIX> | grep -q Ethernet0'
   show interfaces status | grep -E "Ethernet(0|4)"
   show bfd summary
   vtysh -c "show bfd peers"
   show ip bgp summary | grep -w 10.0.0.1
   show ip route <PEER_PREFIX>
   ping -c 5 -I Ethernet0 10.0.0.1
   ```

   Confirm that `Ethernet0` is `Up`, BFD returns to `Up`, BGP returns to `Established`, `<PEER_PREFIX>` is installed again, and the ping succeeds.

8. **Verify breakout and routed state**

   ```text
   show interfaces breakout current-mode Ethernet0
   show ip interface
   show interfaces status | grep -E "Ethernet(0|4)"
   redis-cli -n 4 KEYS "INTERFACE|Ethernet8*"
   ```

9. **Clean up and restore the original configuration**

   Remove only the test-created BFD session. The ARISTA peer and the DUT BGP neighbor configuration were never changed. Restore any original BFD settings recorded before the test.

   ```text
   # Run only for the BFD session added by this test:
   cat > /tmp/bfd_t1.json <<'EOF'
   [{"BFD_SESSION_TABLE:default:default:10.0.0.1": {}, "OP": "DEL"}]
   EOF
   docker exec -i swss swssconfig /dev/stdin < /tmp/bfd_t1.json
   rm -f /tmp/bfd_t1.json
   ```

   Remove `10.0.0.0/31` only if this test added it:

   ```text
   # Run only if this test added the address:
   sudo config interface ip remove Ethernet0 10.0.0.0/31
   ```

   Restore the DUT and matching fanout parent to the original breakout modes (expected DUT mode: `1x800G[400G]`):

   ```text
   sudo config interface breakout Ethernet0 '<ORIGINAL_BREAKOUT_MODE>' -f -y
   sudo config interface breakout <FANOUT_PARENT> '<ORIGINAL_FANOUT_MODE>' -f -y
   sudo config interface startup Ethernet8
   ```

   Restore the original routed address and peer configuration if present, using the recorded values. Save and verify the original breakout, routed, BGP, and BFD state:

   ```text
   sudo config save -y
   show interfaces breakout current-mode Ethernet0
   show ip interface
   show ip bgp summary
   show bfd summary
   ```

#### Expected result

- BFD is `Up` while `Ethernet0` and the routed T1 peer are active.
- BGP is `Established` with the live peer and `<PEER_PREFIX>` is reachable through `Ethernet0`, with no peer or DUT neighbor configuration change.
- Shutdown of `Ethernet0` causes BFD to go `Down`, BGP to leave `Established`, and the route to be withdrawn.
- Startup of `Ethernet0` restores BFD, BGP, and the route.
- Cleanup removes only the test-created BFD session and routed configuration and restores the original DUT/fanout breakout and routed state.

### Test Case # 41 - Service restart with existing L3 topology

**Topology:** T0 and T1; run the applicable variant only.  
**Breakout mode:** `4x200G[100G]`  
**Purpose:** Verify that LLDP, BGP, teamd, and SWSS restarts preserve the applicable live T0 PortChannel or T1 routed BGP topology and recover traffic.

#### Prerequisites

- This test modifies live breakout parents and restarts network services. Run only the applicable T0 or T1 variant, under an approved maintenance window or on an isolated equivalent testbed with out-of-band access.
- Record the complete baseline, including DUT/fanout breakout modes, BGP sessions, PortChannel membership, routed interfaces, service status, and service autorestart settings. Keep the baseline files until restoration is verified.
- Confirm the T0 physical parent for `InterfaceName` and T1 physical parent for `<T1_ROUTED_INTERFACE>` before proceeding. Never apply breakout to `PortChannel101` itself.
- Do not remove or change T1 uplink neighbors `10.0.0.57`, `10.0.0.59`, `10.0.0.61`, and `10.0.0.63` unless explicitly covered by the approved restoration plan.
- Ensure the service restarts are approved and have sufficient recovery time. For T1, all `64` BGP sessions must be established before breakout and restored after each restart.
- Record the original service autorestart configuration so it can be restored exactly, especially after the SWSS test.

#### Test setup

- T0 and T1 topology variants; run only one variant per execution.
- Breakout mode: `4x200G[100G]`.
- T0 live values:
  - DUT AS: `65100`.
  - Live BGP peer: `10.0.0.57`, AS `64600`, name `ARISTA01T1`.
  - PortChannel: `PortChannel101`; live member: `InterfaceName` as recorded on the DUT.
  - Physical parent: `<T0_PORTCHANNEL_PARENT>`, derived from `InterfaceName`.
  - Matching fanout parent: `<T0_FANOUT_PARENT>`.
- T1 live values:
  - DUT AS: `65100`.
  - T2 peers: `10.0.0.1`–`10.0.0.31`, AS `65200`.
  - T0 peers: `10.0.0.33`–`10.0.0.127`, AS `64001`–`64048`.
  - Reference routed interface: `<T1_ROUTED_INTERFACE>` for peer `10.0.0.1`.
  - Physical parent: `<T1_ROUTED_PARENT>`, derived from `<T1_ROUTED_INTERFACE>`.
  - Matching fanout parent: `<T1_FANOUT_PARENT>`.
  - All `64` BGP sessions must remain established throughout the test.
- Record original T0/T1 DUT and fanout breakout modes and all relevant live interface and service settings before changes.

#### Test procedure

1. **Record the baseline and identify the live breakout parents**

   ```text
   show ip bgp summary
   show interfaces portchannel
   show ip interface
   show interfaces status
   show feature status
   show feature autorestart
   docker ps
   ```

   For T0, identify the live PortChannel member and its parent:

   ```text
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip bgp summary | grep 10.0.0.57
   ping -c 5 10.0.0.57
   ```

   `InterfaceName` is the live member recorded in the DUT evidence. Find its physical parent and assign it to `<T0_PORTCHANNEL_PARENT>`. Do not break out `PortChannel101` itself.

   For T1, identify the routed interface for peer `10.0.0.1`:

   ```text
   show ip bgp neighbors 10.0.0.1
   show ip route 10.0.0.1/32
   show ip interface
   show ipv6 interface
   show ip bgp summary
   ```

   Assign the routed interface used for `10.0.0.1` to `<T1_ROUTED_INTERFACE>` and derive `<T1_ROUTED_PARENT>` from that interface. Confirm all `64` T1 peers are `Established` before breakout. Record the original live-parent modes:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces breakout
   ```

2. **Apply the applicable T0 or T1 breakout**

   For T0, remove live member `InterfaceName` from `PortChannel101`, then break out its parent:

   ```text
   sudo config portchannel member del PortChannel101 InterfaceName
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   ```

   Configure the matching fanout parent `<T0_FANOUT_PARENT>` and start the fanout children.

   For T1, break out the routed parent carrying the live `10.0.0.1` session:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   ```

   Re-apply routed/fanout mapping so `<T1_ROUTED_INTERFACE>` remains the live interface for peer `10.0.0.1`. Configure `<T1_FANOUT_PARENT>` and start its fanout children.

3. **Verify breakout and live-session health**

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces status
   show interfaces portchannel
   show ip bgp summary
   show ip bgp summary | grep 10.0.0.57
   show ip bgp summary | grep 10.0.0.1
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.1
   ```

   Confirm that both applicable live parents are in `4x200G[100G]` mode, T0 `PortChannel101` remains `LACP(A)(Up)` with the recreated child member, and all existing `64` BGP sessions remain established.

4. **Start continuous ping traffic and save the service baseline**

   Start the applicable continuous ping:

   ```text
   # T0 variant
   nohup ping -i 0.2 10.0.0.57 > /tmp/ping_autorestart.txt 2>&1 &

   # T1 variant
   nohup ping -i 0.2 10.0.0.1 > /tmp/ping_autorestart.txt 2>&1 &
   ```

   Save service state:

   ```text
   show feature status | tee /tmp/feature_before.txt
   show feature autorestart | tee /tmp/autorestart_before.txt
   docker ps --format '{{.Names}} {{.Status}}' | sort | tee /tmp/docker_before.txt
   ```

5. **Restart LLDP and verify recovery**

   ```text
   docker exec lldp pkill -9 lldpd
   ```

   Poll until `lldpd` is `RUNNING` again and `LLDP_ENTRY_TABLE` is repopulated (timeout 60 seconds), then verify:

   ```text
   wait_until 60 5 'docker exec lldp supervisorctl status | grep -qE "^lldpd +RUNNING" && redis-cli -n 0 KEYS "LLDP_ENTRY_TABLE:*" | grep -q LLDP_ENTRY_TABLE'
   docker ps | grep lldp
   docker exec lldp supervisorctl status
   show lldp table
   ```

   For T0:

   ```text
   show interfaces portchannel
   ping -c 5 10.0.0.57
   ```

   For T1:

   ```text
   ping -c 5 10.0.0.1
   ```

6. **Restart BGP and verify peers and traffic**

   ```text
   sudo systemctl restart bgp
   ```

   Wait up to 5 minutes and verify:

   ```text
   docker ps | grep bgp
   show ip bgp summary
   ```

   For T0:

   ```text
   show interfaces portchannel
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

   For T1:

   ```text
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   T0 must have the live uplink peers `Established`. T1 must return to `64` established neighbors.

7. **Restart teamd for T0 only**

   ```text
   sudo systemctl restart teamd
   ```

   Wait up to 2 minutes and verify:

   ```text
   show interfaces portchannel
   ping -c 5 10.0.0.57
   ```

8. **Restart SWSS for T1 only and restore autorestart**

   ```text
   sudo config feature autorestart swss disabled
   sudo systemctl restart swss
   ```

   Wait up to 10 minutes and verify:

   ```text
   docker ps
   show system-health summary
   show ip bgp summary
   ping -c 5 10.0.0.1
   ```

   Restore the original SWSS autorestart setting recorded before the test (the expected baseline is enabled):

   ```text
   sudo config feature autorestart swss enabled
   ```

9. **Verify final service, traffic, and session state**

   ```text
   show feature status
   show feature autorestart
   show ip bgp summary
   show interfaces portchannel
   docker ps
   pkill -SIGINT ping
   tail -5 /tmp/ping_autorestart.txt
   show logging | grep -iE "lldp|bgp|teamd|swss|syncd|orchagent" | tail -50
   ```

10. **Clean up and restore the original topology**

   Stop any remaining continuous ping and remove the temporary output files after preserving any needed results:

   ```text
   pkill -SIGINT ping
   rm -f /tmp/ping_autorestart.txt /tmp/feature_before.txt /tmp/autorestart_before.txt /tmp/docker_before.txt
   ```

   For T0, restore the original PortChannel member and parent mode:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '<T0_ORIGINAL_MODE>' -f -y
   sudo config interface startup InterfaceName
   sudo config portchannel member add PortChannel101 InterfaceName
   ```

   For T1, restore the original routed parent mode and interface mapping:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '<T1_ORIGINAL_MODE>' -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   ```

   Restore the matching fanout parents (`<T0_FANOUT_PARENT>` and `<T1_FANOUT_PARENT>`) and all service autorestart settings to their recorded original states. Verify:

   ```text
   show interfaces breakout current-mode
   show interfaces portchannel
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.1
   show feature autorestart
   sudo config save -y
   ```

#### Expected result

- T0 `PortChannel101` remains `LACP(A)(Up)` and peer `10.0.0.57` remains `Established`.
- T0 live uplink peers remain `Established`.
- T1 returns to `64` established BGP sessions.
- LLDP, BGP, teamd, and SWSS recover to healthy running states.
- Continuous ping recovers after restart; temporary packet loss during restart is acceptable.
- No live PortChannel, routed interface, IP address, or BGP neighbor is changed outside the controlled parent breakouts and immediate restoration steps.
- Cleanup restores the live T0/T1 breakout parents, fanout parents, PortChannel/routed mappings, and service autorestart settings to baseline with all live sessions established.

### Test Case # 42 - Audit records for breakout configuration changes

**Topology:** T0 and T1 live topology  
**Breakout mode:** `4x200G[100G]`  
**Purpose:** Verify audit records for breakout and startup operations on the live T0 PortChannel parent and T1 routed-interface parent, then restore both topologies.

#### Prerequisites

- This test modifies live T0/T1 links and can interrupt traffic and BGP sessions. Run only under an approved maintenance window or on an isolated equivalent testbed with out-of-band access.
- Record the complete original DUT/fanout breakout modes, PortChannel membership/IP, routed-interface IP, BGP state, and auditd configuration before making changes.
- Confirm the T0 parent is the physical parent of `InterfaceName`; never apply breakout to the logical `PortChannel101` itself.
- Confirm the T1 routed parent carrying peer `10.0.0.1` and ensure all `64` T1 BGP sessions are `Established` before the test.
- Do not remove or alter any unrelated live peer, PortChannel member, route, or BGP neighbor. Keep the original values available until restoration is verified.
- Confirm `auditd` is active and audit records can be read with the required privileges. Do not change audit rules or disable auditing as part of this test.

#### Test setup

- T0 live PortChannel: `PortChannel101`; member: `InterfaceName`; peer: `10.0.0.57`, AS `64600`, name `ARISTA01T1`.
- T0 physical breakout parent: `<T0_PORTCHANNEL_PARENT>`, derived from `InterfaceName`; matching fanout parent: `<T0_FANOUT_PARENT>`.
- T1 reference routed interface: `<T1_ROUTED_INTERFACE>`, used by peer `10.0.0.1`, AS `65200`, name `ARISTA01T2`.
- T1 physical breakout parent: `<T1_ROUTED_PARENT>`, derived from `<T1_ROUTED_INTERFACE>`; matching fanout parent: `<T1_FANOUT_PARENT>`.
- Breakout mode for the test: `4x200G[100G]`.
- T1 live topology: all `64` BGP sessions must remain `Established`.
- Record original T0/T1 DUT and fanout breakout modes, IP/BGP mappings, and auditd status before execution.

#### Test procedure

1. **Record and verify the live T0 and T1 topology**

   ```text
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip bgp summary
   show ip bgp neighbors 10.0.0.1
   show ip route 10.0.0.1/32
   show ip interface
   show interfaces breakout current-mode
   ```

   Verify the T0 parent and peer:

   ```text
   show interfaces portchannel
   show ip bgp summary | grep 10.0.0.57
   ping -c 5 10.0.0.57
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   ```

   `InterfaceName` must be a member of `PortChannel101`. `<T0_PORTCHANNEL_PARENT>` is the parent of `InterfaceName`, not the logical PortChannel.

   Verify the T1 routed parent and peer:

   ```text
   show ip route 10.0.0.1/32
   show ip interface
   show ip bgp summary | grep 10.0.0.1
   ping -c 5 10.0.0.1
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   ```

   Confirm all `64` T1 BGP sessions are present and established. Record the audit start time and current auditd state:

   ```text
   START=$(date '+%m/%d/%Y %H:%M:%S')
   systemctl is-active auditd
   sudo auditctl -s
   sudo auditctl -l
   ```

2. **Recreate the live T0 PortChannel after breakout**

   Remove `InterfaceName` from the PortChannel before channelizing its physical parent:

   ```text
   sudo config portchannel member del PortChannel101 InterfaceName
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   ```

   Configure and start the matching fanout children. Restore the original PortChannel IP and peer AS/session settings if needed. Verify:

   ```text
   show interfaces portchannel
   show ip bgp summary | grep 10.0.0.57
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

3. **Recreate the live T1 routed interface after breakout**

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   ```

   Configure and start the matching fanout children. Reapply the original IP and BGP neighbor configuration to `<T1_ROUTED_INTERFACE>` using the recreated routed child selected for peer `10.0.0.1`. Verify:

   ```text
   show ip interface
   show ip bgp summary
   show ip bgp summary | grep 10.0.0.1
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   All `64` T1 sessions must be `Established`.

4. **Search audit records for breakout and startup operations**

   ```text
   sudo ausearch -ts "$START" -i | grep -iE "breakout|startup|PortChannel101|10.0.0.1"
   sudo aureport -x -ts "$START" --summary
   show logging | grep 'audisp-syslog' | tail -100
   ```

5. **Confirm process, Docker, and configuration audit records**

   ```text
   sudo ausearch -ts "$START" -m EXECVE -i | tail -100
   echo "audit-breakout-$START" >/tmp/audit_breakout_test
   sudo rm -f /tmp/audit_breakout_test
   sudo touch /etc/hosts
   sudo docker ps
   ```

   The `/etc/hosts` timestamp operation is included only to generate an auditable file-operation event; do not alter its contents.

6. **Clean up and restore the original topology**

   Restore `PortChannel101` to `InterfaceName` and restore the original T0 DUT/fanout breakout modes:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '<T0_ORIGINAL_MODE>' -f -y
   sudo config interface startup InterfaceName
   sudo config portchannel member add PortChannel101 InterfaceName
   sudo config interface breakout <T0_FANOUT_PARENT> '<T0_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Restore the T1 routed interface and matching fanout parent to their original modes, then reapply the recorded IP/BGP mapping if needed:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '<T1_ORIGINAL_MODE>' -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config interface breakout <T1_FANOUT_PARENT> '<T1_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Verify all live sessions and that auditing remains active:

   ```text
   sudo config save -y
   show interfaces breakout current-mode
   show interfaces portchannel
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ping -c 5 10.0.0.1
   sudo auditctl -s
   systemctl is-active auditd
   ```

#### Expected result

- Audit logs contain breakout and startup commands for the live T0 PortChannel parent and live T1 routed parent.
- T0 `PortChannel101` is restored with `InterfaceName` and peer `10.0.0.57` is `Established`.
- T1 `<T1_ROUTED_INTERFACE>` is restored and all `64` BGP neighbors are `Established`.
- No live T0 or T1 BGP session is removed during cleanup.

### Test Case # 43 - ARP/NDP on live T0 PortChannel and T1 routed breakout interfaces

**Topology:** T0 and T1 live topology  
**Breakout mode:** `4x200G[100G]`  
**Purpose:** Verify ARP/NDP resolution and recovery while the live T0 PortChannel parent and T1 routed-interface parent are channelized and recreated.

#### Prerequisites

- This test modifies live T0/T1 links and can interrupt traffic or BGP sessions. Run only under an approved maintenance window or on an isolated equivalent testbed with out-of-band access.
- Record the complete original DUT/fanout breakout modes, PortChannel membership and IP configuration, T1 routed-interface IPv4/IPv6 addresses, and BGP state before making changes.
- Confirm the T0 parent is the physical parent of `InterfaceName`; do not apply breakout to the logical `PortChannel101` itself.
- Confirm the T1 routed parent carries peer `10.0.0.1`. All `64` T1 BGP sessions must be `Established` before and after the test.
- `sonic-clear arp` and `sonic-clear ndp` may clear neighbor entries beyond the test peer. Prefer a peer/interface-scoped clear if supported by the image; use these global commands only with approval and awareness of the forwarding impact.
- Preserve unrelated PortChannel members, routed interfaces, addresses, and live peers. Keep recorded baseline values until restoration is verified.

#### Test setup

- Breakout mode: `4x200G[100G]`.
- T0 live PortChannel: `PortChannel101`; live member: `InterfaceName`; live peer: `10.0.0.57`, AS `64600`.
- T0 physical parent: `<T0_PORTCHANNEL_PARENT>`, the parent of `InterfaceName`; matching fanout parent: `<T0_FANOUT_PARENT>`.
- T1 routed interface: `<T1_ROUTED_INTERFACE>`, carrying peer `10.0.0.1`.
- T1 physical parent: `<T1_ROUTED_PARENT>`, derived from `<T1_ROUTED_INTERFACE>`; matching fanout parent: `<T1_FANOUT_PARENT>`.
- T1 live peers: `10.0.0.1`–`10.0.0.127`, total `64` sessions.
- Record the original DUT/fanout breakout modes, PortChannel IP/member state, and T1 routed IPv4/IPv6 and BGP configuration.

#### Test procedure

1. **Record and verify the live T0 and T1 topology**

   For T0:

   ```text
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface
   show ipv6 interface
   show ip bgp summary | grep 10.0.0.57
   ping -c 5 10.0.0.57
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   ```

   For T1:

   ```text
   show ip route 10.0.0.1/32
   show ip interface
   show ipv6 interface
   show ip bgp summary
   show ip bgp neighbors 10.0.0.1
   ping -c 5 10.0.0.1
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   ```

   Confirm `InterfaceName` is a `PortChannel101` member and all `64` T1 peers are `Established`.

2. **Channelize and verify the T0 PortChannel parent**

   Remove `InterfaceName` only, then break out `<T0_PORTCHANNEL_PARENT>`:

   ```text
   sudo config portchannel member del PortChannel101 InterfaceName
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   ```

   Configure and start the matching fanout children. Verify:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces portchannel
   show ip interface
   show ipv6 interface
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

   `PortChannel101` must be `LACP(A)(Up)` and `<T0_CHILD1>` must be its active member.

3. **Clear and resolve T0 ARP/NDP entries**

   After confirming the approved scope of the cache clear, clear neighbor entries:

   ```text
   sonic-clear arp
   sonic-clear ndp
   show arp
   show ndp
   ```

   Resolve the T0 peer through `PortChannel101` and verify:

   ```text
   ping -c 5 10.0.0.57
   show arp
   show ndp
   ip neigh show dev PortChannel101
   redis-cli -n 0 KEYS "NEIGH_TABLE:*"
   ```

4. **Flap the T0 breakout child and verify neighbor recovery**

   ```text
   sudo config interface shutdown <T0_CHILD1>
   wait_until 30 5 'redis-cli -n 0 HGET "PORT_TABLE:<T0_CHILD1>" oper_status | grep -qx down'
   show interfaces portchannel
   show arp
   show ndp
   sudo config interface startup <T0_CHILD1>
   wait_until 60 5 'redis-cli -n 0 HGET "PORT_TABLE:<T0_CHILD1>" oper_status | grep -qx up && show interfaces portchannel | grep -q "LACP(A)(Up)" && ping -c 1 -W 1 10.0.0.57'
   show interfaces portchannel
   ping -c 5 10.0.0.57
   show arp
   show ndp
   ```

5. **Channelize and verify the T1 routed-interface parent**

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   ```

   Configure and start the matching fanout children. Reapply the recorded IPv4/IPv6 and BGP configuration to the recreated routed child selected for peer `10.0.0.1`:

   ```text
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

   Verify peer `10.0.0.1` and all T1 neighbors:

   ```text
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show ip interface
   show ipv6 interface
   show ip bgp summary
   show ip bgp neighbors 10.0.0.1
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   All `64` T1 BGP sessions must remain `Established`.

6. **Clear and resolve T1 ARP/NDP entries**

   Use a peer/interface-scoped clear if supported; otherwise run the global cache-clear commands only under the approved scope:

   ```text
   sonic-clear arp
   sonic-clear ndp
   ping -c 5 10.0.0.1
   show arp
   show ndp
   ip neigh show dev <T1_ROUTED_INTERFACE>
   redis-cli -n 0 KEYS "NEIGH_TABLE:*"
   ```

7. **Flap the T1 routed child and verify neighbor recovery**

   ```text
   sudo config interface shutdown <T1_ROUTED_INTERFACE>
   wait_until 30 5 'redis-cli -n 0 HGET "PORT_TABLE:<T1_ROUTED_INTERFACE>" oper_status | grep -qx down'
   show ip interface
   show arp
   show ndp
   sudo config interface startup <T1_ROUTED_INTERFACE>
   wait_until 60 5 'redis-cli -n 0 HGET "PORT_TABLE:<T1_ROUTED_INTERFACE>" oper_status | grep -qx up && ping -c 1 -W 1 10.0.0.1'
   ping -c 5 10.0.0.1
   show arp
   show ndp
   show ip bgp summary
   ```

8. **Clean up and restore the original topology**

   Restore `PortChannel101`, `InterfaceName`, and the T0 DUT/fanout parent to their recorded original configuration:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '<T0_ORIGINAL_MODE>' -f -y
   sudo config interface startup InterfaceName
   sudo config portchannel member add PortChannel101 InterfaceName
   sudo config interface breakout <T0_FANOUT_PARENT> '<T0_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Restore the T1 routed interface and fanout parent to their original breakout modes, then reapply the recorded IPv4/IPv6 and BGP mapping if needed:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '<T1_ORIGINAL_MODE>' -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config interface breakout <T1_FANOUT_PARENT> '<T1_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Save and verify the full live topology:

   ```text
   sudo config save -y
   show interfaces portchannel
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ping -c 5 10.0.0.1
   ```

#### Expected result

- T0 `PortChannel101` uses the recreated breakout child temporarily and is restored to `InterfaceName`.
- T0 live uplink peers remain `Established`.
- T1 `<T1_ROUTED_INTERFACE>` is recreated under its breakout parent and ARP/NDP recovers.
- All `64` T1 BGP sessions remain `Established`.

### Test Case # 44 - Time and event ordering during live PortChannel and routed breakout

**Topology:** T0 and T1 live topology  
**Breakout mode:** `4x200G[100G]`  
**Purpose:** Verify synchronized time and event-log ordering during T0 PortChannel and T1 routed-interface breakout operations, then restore both live topologies.

#### Prerequisites

- This test modifies live T0/T1 links and can interrupt traffic or BGP sessions. Run only under an approved maintenance window or on an isolated equivalent testbed with out-of-band access.
- Record the original DUT/fanout breakout modes, T0 `PortChannel101` membership and configuration, T1 routed IPv4/IPv6 and BGP configuration, and NTP state before making changes.
- Confirm `InterfaceName` is the live T0 member and identify its physical parent. Do not apply breakout to the logical `PortChannel101` itself.
- Confirm `<T1_ROUTED_INTERFACE>` and `<T1_ROUTED_PARENT>` carry peer `10.0.0.1`; all `64` T1 BGP sessions must be `Established` before and after the test.
- Keep the original values available until restoration is verified. Do not change NTP configuration or system time during this test.

#### Test setup

- T0: DUT AS `65100`; peer `10.0.0.57`, AS `64600`; live PortChannel `PortChannel101`; live member `InterfaceName`.
- T0 physical DUT parent: `<T0_PORTCHANNEL_PARENT>`; matching fanout parent: `<T0_FANOUT_PARENT>`.
- T1: DUT AS `65100`; reference peer `10.0.0.1`, AS `65200`; routed interface `<T1_ROUTED_INTERFACE>`.
- T1 physical DUT parent: `<T1_ROUTED_PARENT>`; matching fanout parent: `<T1_FANOUT_PARENT>`.
- Breakout mode: `4x200G[100G]`.
- T1 live topology: all `64` BGP sessions are expected to remain established.
- Timestamp file: `/tmp/clock_ts.txt`; record original T0/T1 breakout modes and routed/PortChannel configuration before execution.

#### Test procedure

1. **Record baseline time, NTP, and live topology**

   Check baseline time and NTP:

   ```text
   show clock
   show ntp
   date -u
   timedatectl
   chronyc tracking
   ```

   Record the NTP state, selected server, offset, and `System time` as the baseline.

   Record T0:

   ```text
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip bgp summary | grep 10.0.0.57
   ping -c 5 10.0.0.57
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   ```

   Confirm `InterfaceName` is in `PortChannel101` and `<T0_PORTCHANNEL_PARENT>` is its physical parent.

   Record T1:

   ```text
   show ip route 10.0.0.1/32
   show ip interface
   show ip bgp neighbors 10.0.0.1
   show ip bgp summary
   ping -c 5 10.0.0.1
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   ```

   Confirm all `64` T1 sessions are `Established`. Initialize the timestamp file:

   ```text
   rm -f /tmp/clock_ts.txt
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   ```

2. **Remove the T0 member and record the operation time**

   ```text
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   sudo config portchannel member del PortChannel101 InterfaceName
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   ```

3. **Break out the T0 PortChannel parent and start the children**

   ```text
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_4x200G>" -f -y
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt

   for p in <T0_CHILD1> <T0_CHILD2> <T0_CHILD3> <T0_CHILD4>; do
     sudo config interface startup $p
     date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   done
   ```

   Add one recreated child back to `PortChannel101` and record the time:

   ```text
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   ```

4. **Break out the T0 fanout parent and verify T0 state**

   ```text
   sudo config interface breakout <T0_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   ```

   Configure and start the matching fanout children, then verify T0 state and traffic:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces portchannel
   show ip bgp summary | grep 10.0.0.57
   ping -c 5 10.0.0.57
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

   `PortChannel101` must remain `LACP(A)(Up)`, and the live T0 peers must remain `Established`.

5. **Break out the T1 routed parent and start the children**

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_4x200G>" -f -y
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt

   for p in <T1_CHILD1> <T1_CHILD2> <T1_CHILD3> <T1_CHILD4>; do
     sudo config interface startup $p
     date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   done
   ```

6. **Reapply T1 routed configuration and break out the fanout parent**

   Reapply the original routed IP/BGP configuration for `<T1_ROUTED_INTERFACE>` on the recreated child selected for peer `10.0.0.1`:

   ```text
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   ```

   Break out the T1 fanout parent and record the operation:

   ```text
   sudo config interface breakout <T1_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   ```

   Configure and start the matching fanout children. Verify T1 state and traffic:

   ```text
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show ip interface | grep -E "^<T1_ROUTED_INTERFACE> "
   show ip bgp summary
   ping -c 5 10.0.0.1
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   All `64` T1 neighbors must remain `Established`.

7. **Compare event ordering and verify NTP after breakout**

   Compare recorded timestamps with SONiC logs:

   ```text
   show logging | grep -iE "<T0_PORTCHANNEL_PARENT>|<T1_ROUTED_PARENT>|breakout|startup|InterfaceName|10.0.0.1" | tail -100
   cat /tmp/clock_ts.txt
   ```

   The sequence must be: T0 member removed; T0 parent broken out; T0 recreated child started; T0 recreated member added to `PortChannel101`; T1 parent broken out; T1 recreated children started; T1 routed IP reapplied; T1 fanout broken out.

   Check time synchronization again:

   ```text
   show clock
   show ntp
   date -u
   timedatectl
   chronyc tracking
   ```

8. **Clean up and restore the original topology**

   Restore T0 live PortChannel state and original DUT/fanout breakout modes:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '<T0_ORIGINAL_MODE>' -f -y
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   sudo config interface startup InterfaceName
   sudo config portchannel member add PortChannel101 InterfaceName
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   sudo config interface breakout <T0_FANOUT_PARENT> '<T0_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Restore T1 live routed state and original DUT/fanout breakout modes:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '<T1_ORIGINAL_MODE>' -f -y
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   sudo config interface startup <T1_ROUTED_INTERFACE>
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   sudo config interface breakout <T1_FANOUT_PARENT> '<T1_FANOUT_ORIGINAL_MODE>' -f -y
   date -u +%FT%T.%3N | tee -a /tmp/clock_ts.txt
   ```

   Reapply the original T1 IP/BGP configuration if the recreated interface replaced `<T1_ROUTED_INTERFACE>`. Verify and save:

   ```text
   show interfaces breakout current-mode
   show interfaces portchannel
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.1
   show clock
   show ntp
   sudo config save -y
   ```

   Remove `/tmp/clock_ts.txt` only after preserving the timestamps needed for the test result:

   ```text
   rm -f /tmp/clock_ts.txt
   ```

#### Expected result

- NTP remains synchronized before and after breakout.
- Recorded timestamps increase monotonically.
- SONiC log events appear in the same order as the recorded commands.
- T0 `PortChannel101` is restored with `InterfaceName` and peer `10.0.0.57` is `Established`.
- T1 `<T1_ROUTED_INTERFACE>` is restored and all `64` BGP neighbors are `Established`.

### Test Case # 45 - GCU patch, rollback and member/IP removal on live breakout interfaces (T0 and T1)

**Topology:** T0 and T1 live topology; run the applicable variant only.  
**Breakout mode:** `4x200G[100G]`  
**Purpose:** Verify GCU checkpoint, patch-apply, and rollback behavior on the live T0 PortChannel and T1 routed breakout paths.

#### Prerequisites

- This test modifies live PortChannel membership and a live routed IP; the removal patches can interrupt T0/T1 traffic. Run only under an approved maintenance window or on an isolated equivalent testbed with out-of-band access.
- Record the complete original DUT/fanout breakout modes, T0 `PortChannel101` member/IP, T1 routed IPv4/IPv6 and BGP configuration, and all live BGP sessions before changes.
- Confirm the T0 physical parent is derived from `InterfaceName` and the T1 parent carries peer `10.0.0.1`. Never apply breakout to the logical PortChannel itself.
- Confirm `before_gcu` and `before_gcu_t1` checkpoint names are not already in use; save any existing checkpoint state before reusing those names.
- Inspect the exact T1 ConfigDB key and JSON pointer before applying the IP-removal patch. Do not remove the live BGP neighbor or any unrelated IP/PortChannel configuration.
- Keep all live T0 uplink peers and all `64` T1 BGP sessions established except for the explicitly expected interruption caused by the patch under test.

#### Test setup

- Breakout mode: `4x200G[100G]`.
- T0 live peer: `10.0.0.57`, AS `64600`, name `ARISTA01T1`; PortChannel: `PortChannel101`; live member: `InterfaceName`.
- T0 physical parent: `<T0_PORTCHANNEL_PARENT>`, derived from `InterfaceName`; fanout parent: `<T0_FANOUT_PARENT>`; recreated child: `<T0_CHILD1>`.
- T1 live reference peer: `10.0.0.1`, AS `65200`, name `ARISTA01T2`; routed interface: `<T1_ROUTED_INTERFACE>`.
- T1 physical parent: `<T1_ROUTED_PARENT>`, derived from `<T1_ROUTED_INTERFACE>`; fanout parent: `<T1_FANOUT_PARENT>`.
- T1 live topology: all `64` BGP sessions.
- Temporary checkpoints: `before_gcu` and `before_gcu_t1`; temporary patches use `/tmp/patch_*.json`.

#### Test procedure

1. **Record and verify the live T0/T1 topology and original modes**

   ```text
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface
   show ip bgp summary
   show ip bgp summary | grep 10.0.0.57
   ping -c 5 10.0.0.57

   show ip bgp neighbors 10.0.0.1
   show ip route 10.0.0.1/32
   show ip interface
   show ipv6 interface
   ping -c 5 10.0.0.1
   ```

   Confirm `<T0_PORTCHANNEL_PARENT>` is the physical parent of `InterfaceName` and `<T1_ROUTED_PARENT>` is the parent of `<T1_ROUTED_INTERFACE>`. Record original values:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces breakout
   show runningconfiguration all | grep -E "PortChannel101|InterfaceName|10.0.0.1"
   ```

2. **Create and verify the recreated T0 PortChannel path**

   Remove live member `InterfaceName` and create the breakout state:

   ```text
   sudo config portchannel member del PortChannel101 InterfaceName
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   ```

   Start and attach the matching fanout children. Verify:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces portchannel
   show ip interface
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

   `<T0_CHILD1>` must be the active recreated member and `PortChannel101` must remain `LACP(A)(Up)`.

3. **Create the T0 checkpoint and patch files**

   ```text
   sudo config checkpoint before_gcu
   sudo config list-checkpoints

   cat > /tmp/patch_add_desc.json <<'EOF'
   [{"op": "add", "path": "/PORT/<T0_CHILD1>/description", "value": "bk-gcu-test"}]
   EOF

   cat > /tmp/patch_remove_t0_member.json <<'EOF'
   [{"op": "remove", "path": "/PORTCHANNEL_MEMBER/PortChannel101|<T0_CHILD1>"}]
   EOF

   cat > /tmp/patch_bad_port.json <<'EOF'
   [{"op": "add", "path": "/PORT/Ethernet1/description", "value": "bk-gcu-test"}]
   EOF
   ```

4. **Apply the T0 description patch and verify traffic remains up**

   ```text
   sudo config apply-patch /tmp/patch_add_desc.json
   show runningconfiguration all | grep bk-gcu-test
   redis-cli -n 4 HGET "PORT|<T0_CHILD1>" description
   show interfaces description <T0_CHILD1>
   ping -c 5 10.0.0.57
   ```

   The link and live PortChannel sessions must remain up.

5. **Roll back the T0 description patch and verify membership**

   ```text
   sudo config rollback before_gcu
   show runningconfiguration all | grep bk-gcu-test
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   ping -c 5 10.0.0.57
   ```

   The checkpoint must remove `bk-gcu-test` and restore `<T0_CHILD1>` as the live PortChannel member.

6. **Apply the T0 member-removal patch and verify the dependency impact**

   ```text
   sudo config apply-patch /tmp/patch_remove_t0_member.json
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show mac
   show arp
   ping -c 5 10.0.0.57
   ```

   PortChannel traffic may fail or the PortChannel may go down after the recreated member is removed. Do not reattach live `InterfaceName` until cleanup.

7. **Restore the T0 checkpoint and test rejection of an invalid port**

   ```text
   sudo config rollback before_gcu
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config apply-patch /tmp/patch_bad_port.json
   echo $?
   redis-cli -n 4 EXISTS "PORT|Ethernet1"
   show interfaces status
   ping -c 5 10.0.0.57
   ```

   The patch for `Ethernet1` must be rejected and must not create a new port entry.

8. **Create and verify the recreated T1 routed path**

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

   Reapply the fanout mapping and original IPv4/IPv6 and BGP configuration if the live interface name or selected child changes. Verify:

   ```text
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show ip interface
   show ipv6 interface
   show ip route 10.0.0.1/32
   show ip bgp summary
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   Peer `10.0.0.1` and all `64` T1 neighbors must remain `Established`.

9. **Create the T1 checkpoint and patch files**

   ```text
   sudo config checkpoint before_gcu_t1
   sudo config list-checkpoints

   cat > /tmp/patch_add_t1_desc.json <<'EOF'
   [{"op": "add", "path": "/PORT/<T1_ROUTED_INTERFACE>/description", "value": "bk-gcu-t1-test"}]
   EOF

   cat > /tmp/patch_remove_t1_ip.json <<'EOF'
   [{"op": "remove", "path": "/INTERFACE/<T1_ROUTED_INTERFACE>|<T1_IPV4_ADDRESS>~1<PREFIX>"}]
   EOF

   cat > /tmp/patch_bad_t1_port.json <<'EOF'
   [{"op": "add", "path": "/PORT/Ethernet1/description", "value": "bk-gcu-t1-test"}]
   EOF
   ```

   Confirm the exact JSON pointer in `/INTERFACE|<T1_ROUTED_INTERFACE>*` before applying it. Replace `<PREFIX>` with the actual prefix length and encode the slash as `~1`.

10. **Apply and roll back the T1 description patch**

   Apply and verify:

   ```text
   sudo config apply-patch /tmp/patch_add_t1_desc.json
   show runningconfiguration all | grep bk-gcu-t1-test
   redis-cli -n 4 HGET "PORT|<T1_ROUTED_INTERFACE>" description
   show interfaces description <T1_ROUTED_INTERFACE>
   ping -c 5 10.0.0.1
   ```

   Roll back and verify the checkpoint:

   ```text
   sudo config rollback before_gcu_t1
   show runningconfiguration all | grep bk-gcu-t1-test
   show ip interface
   show ip route 10.0.0.1/32
   ping -c 5 10.0.0.1
   show ip bgp summary
   ```

   The description and routed configuration must match the checkpoint and all `64` BGP sessions must recover.

11. **Apply and roll back the T1 IP-removal patch**

   Apply the patch and verify its route/session impact:

   ```text
   sudo config apply-patch /tmp/patch_remove_t1_ip.json
   show ip interface
   show ip route 10.0.0.1/32
   show arp
   redis-cli -n 4 KEYS "INTERFACE|<T1_ROUTED_INTERFACE>*"
   ping -c 5 10.0.0.1
   show ip bgp summary
   ```

   The peer route and ping may fail only while the patched routed IP is removed. Do not remove the live BGP neighbor entry by GCU unless explicitly authorized.

   Roll back and verify recovery:

   ```text
   sudo config rollback before_gcu_t1
   show ip interface
   show ip route 10.0.0.1/32
   ping -c 5 10.0.0.1
   show ip bgp summary
   ```

12. **Test rejection of an invalid T1 port patch**

   ```text
   sudo config apply-patch /tmp/patch_bad_t1_port.json
   echo $?
   redis-cli -n 4 EXISTS "PORT|Ethernet1"
   show interfaces status
   ```

   The invalid port patch must be rejected and create no port entry.

13. **Clean up and restore the original topology**

   Roll back the T0 checkpoint, restore the original `PortChannel101` member and T0 DUT/fanout breakout modes:

   ```text
   sudo config rollback before_gcu
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '<T0_ORIGINAL_MODE>' -f -y
   sudo config interface startup InterfaceName
   sudo config portchannel member add PortChannel101 InterfaceName
   sudo config interface breakout <T0_FANOUT_PARENT> '<T0_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Roll back the T1 checkpoint and restore the original routed parent and fanout modes:

   ```text
   sudo config rollback before_gcu_t1
   sudo config interface breakout <T1_ROUTED_PARENT> '<T1_ORIGINAL_MODE>' -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config interface breakout <T1_FANOUT_PARENT> '<T1_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Reapply the original T1 IPv4/IPv6 and BGP neighbor configuration if the recreated interface replaced `<T1_ROUTED_INTERFACE>`. Save and verify:

   ```text
   sudo config save -y
   show interfaces breakout current-mode
   show interfaces portchannel
   show ip interface
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ping -c 5 10.0.0.1
   ```

   Remove only the temporary patch files after preserving any needed results:

   ```text
   rm -f /tmp/patch_add_desc.json /tmp/patch_remove_t0_member.json /tmp/patch_bad_port.json /tmp/patch_add_t1_desc.json /tmp/patch_remove_t1_ip.json /tmp/patch_bad_t1_port.json
   ```

#### Expected result

- GCU description patches apply successfully on both live breakout paths.
- T0 checkpoint rollback restores `InterfaceName` or `<T0_CHILD1>` as required and `PortChannel101` returns to `LACP(A)(Up)`.
- Removing `<T0_CHILD1>` from `PortChannel101` removes the dependency and disrupts only the temporary T0 test path.
- T1 IP removal is limited to `<T1_ROUTED_INTERFACE>` and is fully reversed by checkpoint rollback.
- Invalid port patches are rejected and do not create `Ethernet1` or other stale port entries.
- T0 peers `10.0.0.57/59/61/63` remain `Established` and T1 returns to all `64` established BGP sessions.
- Cleanup restores both physical and fanout parents to their original modes and restores live `InterfaceName` and `<T1_ROUTED_INTERFACE>` configuration.

### Test Case # 46 - Packet and byte counters on live breakout interfaces (T0 and T1)

**Topology:** T0 and T1 live topology; run the applicable variant only.  
**Breakout mode:** `4x200G[100G]`  
**Purpose:** Verify packet, byte, error, and discard counters on the live T0 PortChannel and T1 routed breakout paths.

#### Prerequisites

- This test modifies live T0/T1 links and clears counters. Run only under an approved maintenance window or on an isolated equivalent testbed with out-of-band access.
- Record the original DUT/fanout breakout modes, PortChannel membership/IP, T1 routed IPv4/IPv6 and BGP configuration, and `counterpoll` port/RIF settings before changes.
- Confirm the T0 physical parent is for live `PortChannel101` member `InterfaceName`; confirm the T1 parent carries peer `10.0.0.1`. Do not break out the logical PortChannel itself.
- Preserve all live T0 uplinks and all `64` T1 BGP sessions. Ensure the test peer addresses are reachable and the test traffic is approved.
- `sonic-clear counters` and `sonic-clear rifcounters` may reset device-wide statistics. Prefer interface-scoped clearing if supported; use global clears only when the impact on other counter consumers is understood and approved.
- If port or RIF counter polling is disabled, record its original state and restore that state after the test; do not leave polling settings changed unintentionally.

#### Test setup

- Breakout mode: `4x200G[100G]`.
- T0: live PortChannel `PortChannel101`; member `InterfaceName`; peer `10.0.0.57`, AS `64600`; parent `<T0_PORTCHANNEL_PARENT>`; fanout parent `<T0_FANOUT_PARENT>`; recreated member `<T0_CHILD1>`.
- T0 L3 counter interface: `PortChannel101`.
- T1: peer `10.0.0.1`, AS `65200`; routed interface `<T1_ROUTED_INTERFACE>`; parent `<T1_ROUTED_PARENT>`; fanout parent `<T1_FANOUT_PARENT>`.
- T1 selected physical counter child: `<T1_COUNTER_CHILD>`; all `64` T1 BGP sessions must remain established.
- Record original T0/T1 DUT/fanout breakout modes and counter polling configuration before execution.

#### Test procedure

1. **Record the live topology and counter-polling state**

   ```text
   counterpoll show
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface
   show ip bgp summary | grep 10.0.0.57

   show ip route 10.0.0.1/32
   show ip interface
   show ipv6 interface
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.1
   ```

   If required polling is disabled, enable it only after recording the original state:

   ```text
   sudo counterpoll port enable
   sudo counterpoll rif enable
   counterpoll show
   ```

   Record original breakout modes:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces breakout
   ```

2. **Recreate and verify the T0 PortChannel path**

   Remove `InterfaceName` from `PortChannel101`, break out `<T0_PORTCHANNEL_PARENT>`, and attach a recreated child:

   ```text
   sudo config portchannel member del PortChannel101 InterfaceName
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   ```

   Configure and start the matching fanout children. Verify the T0 state and identify counter ports:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

   Confirm `PortChannel101` is `LACP(A)(Up)`, `<T0_CHILD1>` is the selected PortChannel counter member, and the T0 peers remain `Established`.

3. **Clear T0 counters and verify the baseline**

   Use interface-scoped counter clearing if supported; otherwise proceed with the global clear only if approved:

   ```text
   sonic-clear counters
   sonic-clear rifcounters
   wait_until 30 5 '[ "$(rx_ok <T0_CHILD1>)" -lt 100 ]'
   show interfaces counters -i <T0_CHILD1>
   show interfaces counters -i <T0_CHILD1>,<T0_CHILD2>,<T0_CHILD3>,<T0_CHILD4>
   show interfaces counters rif | grep -E "PortChannel101"
   ```

   The poll waits until `<T0_CHILD1>` reads below `100` RX_OK packets (control traffic only) after the clear.

   RX/TX packet and byte counters for `<T0_CHILD1>` and `PortChannel101` should be near zero after clearing.

4. **Send 1000 IPv4 ping packets to T0 peer `10.0.0.57`**

   ```text
   ping -c 1000 -s 972 -i 0.01 10.0.0.57
   wait_until 30 5 '[ "$(rx_ok <T0_CHILD1>)" -ge 1000 ]'
   ```

   Packet payload is `972` bytes. The ping summary must show `0% packet loss`.

5. **Read T0 packet and byte counters**

   ```text
   show interfaces counters -i <T0_CHILD1>
   portstat -i <T0_CHILD1>
   portstat -i <T0_CHILD1>,<T0_CHILD2>,<T0_CHILD3>,<T0_CHILD4>
   show interfaces counters rif | grep -E "PortChannel101"
   OID=$(redis-cli -n 2 HGET COUNTERS_PORT_NAME_MAP <T0_CHILD1>)
   redis-cli -n 2 HGETALL "COUNTERS:$OID"
   ```

   For `<T0_CHILD1>`, RX_OK/TX_OK should rise by approximately `1000` packets each and RX_BYTE/TX_BYTE by approximately `1,000,000` to `1,020,000` bytes. `PortChannel101` RIF counters should show the traffic only on the L3 interface.

6. **Check T0 sibling counters and verify reset**

   ```text
   show interfaces counters -i <T0_CHILD2>
   show interfaces counters -i <T0_CHILD3>
   show interfaces counters -i <T0_CHILD4>
   sonic-clear counters
   wait_until 30 5 '[ "$(rx_ok <T0_CHILD1>)" -lt 100 ]'
   show interfaces counters -i <T0_CHILD1>
   ```

   The siblings must not show the main test traffic unless they carry control traffic. RX_ERR/TX_ERR/RX_DRP/TX_DRP must remain zero. The cleared `<T0_CHILD1>` counter must return near zero.

7. **Recreate and verify the T1 routed path**

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

   Select `<T1_COUNTER_CHILD>` as the recreated child assigned to `<T1_ROUTED_INTERFACE>` for peer `10.0.0.1`. Verify routed and BGP state:

   ```text
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show ip interface
   show ipv6 interface | grep -E "^<T1_ROUTED_INTERFACE> "
   show ip route 10.0.0.1/32
   show ip bgp summary
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   Peer `10.0.0.1` and all `64` T1 neighbors must remain `Established`.

8. **Clear T1 counters and verify the baseline**

   Use interface-scoped counter clearing if supported; otherwise proceed with the global clear only if approved:

   ```text
   sonic-clear counters
   sonic-clear rifcounters
   wait_until 30 5 '[ "$(rx_ok <T1_COUNTER_CHILD>)" -lt 100 ]'
   show interfaces counters -i <T1_COUNTER_CHILD>
   show interfaces counters -i <T1_CHILD1>,<T1_CHILD2>,<T1_CHILD3>,<T1_CHILD4>
   show interfaces counters rif | grep -E "<T1_ROUTED_INTERFACE>"
   ```

   The selected child and routed-interface RIF counters should be near zero after clearing.

9. **Send 1000 ping packets to T1 peer `10.0.0.1`**

   ```text
   ping -c 1000 -s 972 -i 0.01 10.0.0.1
   wait_until 30 5 '[ "$(rx_ok <T1_COUNTER_CHILD>)" -ge 1000 ]'
   ```

   The ping summary must show `0% packet loss`.

10. **Read T1 packet and byte counters**

   ```text
   show interfaces counters -i <T1_COUNTER_CHILD>
   portstat -i <T1_COUNTER_CHILD>
   portstat -i <T1_CHILD1>,<T1_CHILD2>,<T1_CHILD3>,<T1_CHILD4>
   show interfaces counters rif | grep -E "<T1_ROUTED_INTERFACE>"
   OID=$(redis-cli -n 2 HGET COUNTERS_PORT_NAME_MAP <T1_COUNTER_CHILD>)
   redis-cli -n 2 HGETALL "COUNTERS:$OID"
   ```

   The selected physical child and `<T1_ROUTED_INTERFACE>` RIF should show approximately `1000` RX_OK/TX_OK packets and approximately `1,000,000` to `1,020,000` RX_BYTE/TX_BYTE bytes. Siblings should remain near zero except for control traffic.

11. **Clear T1 counters and verify reset**

   ```text
   sonic-clear counters
   sonic-clear rifcounters
   wait_until 30 5 '[ "$(rx_ok <T1_COUNTER_CHILD>)" -lt 100 ]'
   show interfaces counters -i <T1_COUNTER_CHILD>
   show interfaces counters rif | grep -E "<T1_ROUTED_INTERFACE>"
   ```

12. **Clean up and restore the original topology and polling state**

   Restore T0 live `PortChannel101` and the T0 DUT/fanout parent:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '<T0_ORIGINAL_MODE>' -f -y
   sudo config interface startup InterfaceName
   sudo config portchannel member add PortChannel101 InterfaceName
   sudo config interface breakout <T0_FANOUT_PARENT> '<T0_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Restore T1 routed state and the T1 DUT/fanout parent:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '<T1_ORIGINAL_MODE>' -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config interface breakout <T1_FANOUT_PARENT> '<T1_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Reapply the original T1 IPv4/IPv6 and BGP configuration if the recreated interface replaced `<T1_ROUTED_INTERFACE>`. Restore port/RIF polling to its recorded original state, then save and verify:

   ```text
   sudo config save -y
   counterpoll show
   show interfaces breakout current-mode
   show interfaces portchannel
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ping -c 5 10.0.0.1
   ```

#### Expected result

- T0 `<T0_CHILD1>` counter and `PortChannel101` RIF counters increase by approximately `1000` packets and `1 MB` of traffic.
- T1 `<T1_COUNTER_CHILD>` counter and `<T1_ROUTED_INTERFACE>` RIF counters increase by approximately `1000` packets and `1 MB` of traffic.
- Sibling breakout children remain at about zero for the test traffic.
- RX_ERR, TX_ERR, RX_DRP, and TX_DRP remain zero.
- Cleared counters return near zero.
- T0 peer `10.0.0.57` remains `Established`, and all live T0 uplinks remain established.
- All `64` T1 BGP neighbors remain `Established`.
- Cleanup restores `InterfaceName` and `<T1_ROUTED_INTERFACE>`, with the physical and fanout parents in their original modes.

### Test Case # 47 - ConfigDB migration with live T0 PortChannel and T1 routed breakout (T0 and T1)

**Topology:** T0 and T1 live topology  
**Breakout mode:** `4x200G[100G]`  
**Purpose:** Verify that ConfigDB migration and reload preserve the live T0 PortChannel and T1 routed breakout configuration.

#### Prerequisites

- This test runs a ConfigDB migration and reloads SONiC while live T0/T1 paths are configured. Run only on a compatible lab/testbed or during an approved maintenance window with out-of-band access and a tested recovery plan.
- Back up the current ConfigDB and record the original DUT/fanout breakout modes, `PortChannel101` membership/IP, T1 routed IPv4/IPv6 and BGP configuration, and all live BGP sessions before changes.
- Confirm the T0 physical parent is for live `InterfaceName` and the T1 physical parent carries peer `10.0.0.1`. Do not apply breakout to the logical PortChannel itself.
- Verify the target image and database schema are supported by `db_migrator.py`; do not run migration if its compatibility or rollback path is unknown.
- Preserve the before/after ConfigDB dumps and migration logs until the test results and cleanup are verified. All live T0 uplinks and all `64` T1 BGP sessions must recover.

#### Test setup

- Breakout mode: `4x200G[100G]`.
- T0: live member `InterfaceName`; PortChannel `PortChannel101`; peer `10.0.0.57`, AS `64600`; parent `<T0_PORTCHANNEL_PARENT>`; matching fanout parent `<T0_FANOUT_PARENT>`; recreated member `<T0_CHILD1>`.
- T1: peer `10.0.0.1`, AS `65200`; routed interface `<T1_ROUTED_INTERFACE>`; parent `<T1_ROUTED_PARENT>`; matching fanout parent `<T1_FANOUT_PARENT>`.
- T1 live topology: all `64` BGP sessions.
- Temporary migration snapshots: `/tmp/before.txt`, `/tmp/before.json`, `/tmp/after.txt`, and `/tmp/after.json`.

#### Test procedure

1. **Record and verify the live topology and migration baseline**

   ```text
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface
   show ip bgp summary
   ping -c 5 10.0.0.57

   show ip route 10.0.0.1/32
   show ip interface
   show ipv6 interface
   show ip bgp neighbors 10.0.0.1
   ping -c 5 10.0.0.1
   ```

   Confirm the live breakout parents:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   ```

   `<T0_PORTCHANNEL_PARENT>` must be the physical parent of `InterfaceName`. `<T1_ROUTED_PARENT>` must be the physical parent of `<T1_ROUTED_INTERFACE>`.

2. **Recreate and verify the T0 PortChannel path**

   Remove `InterfaceName`, break out `<T0_PORTCHANNEL_PARENT>`, and attach a recreated member:

   ```text
   sudo config portchannel member del PortChannel101 InterfaceName
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   ```

   Start the matching fanout children after the DUT breakout.

   Verify live T0 state before migration:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip interface
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

   `PortChannel101` must be `LACP(A)(Up)`, and `<T0_CHILD1>` must be its recreated member.

3. **Recreate and verify the T1 routed path**

   Break out `<T1_ROUTED_PARENT>`, start recreated children, and restore the routed interface:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

   Reapply the original BGP neighbor configuration if it is not retained after breakout.

   Verify live T1 state before migration:

   ```text
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show ip interface
   show ipv6 interface
   show ip route 10.0.0.1/32
   show ip bgp summary
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   Peer `10.0.0.1` and all `64` T1 neighbors must remain `Established`.

4. **Save the live configuration and capture ConfigDB state**

   ```text
   sudo config save -y
   sonic-db-cli CONFIG_DB HGET "VERSIONS|DATABASE" VERSION
   redis-cli -n 4 KEYS "*" | sort > /tmp/before.txt
   sonic-cfggen -d --print-data > /tmp/before.json

   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<T0_PORTCHANNEL_PARENT>"
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<T1_ROUTED_PARENT>"
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   redis-cli -n 4 KEYS "INTERFACE|<T1_ROUTED_INTERFACE>*"
   redis-cli -n 4 KEYS "BGP_NEIGHBOR|*"
   ```

5. **Check the database migrator version and run migration**

   ```text
   sudo db_migrator.py -o get_version
   sudo db_migrator.py -o migrate
   echo $?
   sudo db_migrator.py -o get_version
   show logging | grep -i db_migrator | tail -20
   ```

   The migration command must return `0`. Review any migration log error before continuing.

6. **Compare ConfigDB before and after migration**

   ```text
   redis-cli -n 4 KEYS "*" | sort > /tmp/after.txt
   sonic-cfggen -d --print-data > /tmp/after.json

   diff /tmp/before.txt /tmp/after.txt
   diff /tmp/before.json /tmp/after.json

   diff \
     <(grep -E "PORT|BREAKOUT_CFG|PORTCHANNEL_MEMBER|INTERFACE|BGP_NEIGHBOR" /tmp/before.txt) \
     <(grep -E "PORT|BREAKOUT_CFG|PORTCHANNEL_MEMBER|INTERFACE|BGP_NEIGHBOR" /tmp/after.txt)
   ```

   The migration may change `VERSIONS|DATABASE`, but it must not remove or change:
   - T0 `<T0_PORTCHANNEL_PARENT>` breakout configuration.
   - `PortChannel101` membership.
   - T1 `<T1_ROUTED_PARENT>` breakout configuration.
   - `<T1_ROUTED_INTERFACE>` IP entries.
   - The live T1 `BGP_NEIGHBOR` entries.

7. **Verify state and traffic immediately after migration**

   ```text
   show interfaces breakout current-mode
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<T0_PORTCHANNEL_PARENT>"
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<T1_ROUTED_PARENT>"

   show interfaces portchannel
   show ip interface
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63

   show ip interface
   show ipv6 interface
   show ip route 10.0.0.1/32
   ping -c 5 10.0.0.1
   ```

8. **Reload SONiC and wait for recovery**

   Save the migrated configuration and reload SONiC:

   ```text
   sudo config save -y
   sudo config reload -y
   ```

   Wait until system health and containers recover:

   ```text
   docker ps
   show system-health summary
   ```

   Do not continue until all required containers are `Up` and the system-health state is acceptable.

9. **Verify T0/T1 migration persistence after reload**

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces portchannel
   show ip interface
   show ip bgp summary
   ping -c 5 10.0.0.57

   show ip interface
   show ipv6 interface
   show ip route 10.0.0.1/32
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

10. **Clean up and restore the original topology**

   Restore T0 live `PortChannel101`:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '<T0_ORIGINAL_MODE>' -f -y
   sudo config interface startup InterfaceName
   sudo config portchannel member add PortChannel101 InterfaceName
   sudo config interface breakout <T0_FANOUT_PARENT> '<T0_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Restore T1 live routed interface:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '<T1_ORIGINAL_MODE>' -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config interface breakout <T1_FANOUT_PARENT> '<T1_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Reapply the original T1 IP and BGP configuration if it was recreated during breakout.

   Save and perform final verification:

   ```text
   sudo config save -y
   show interfaces breakout current-mode
   show interfaces portchannel
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ping -c 5 10.0.0.1
   rm -f /tmp/before.txt /tmp/before.json /tmp/after.txt /tmp/after.json
   ```

#### Expected result

- `db_migrator.py -o migrate` returns `0` and reports no migration errors.
- ConfigDB differences are limited to database-version keys unless the image intentionally changes migrated entries.
- `<T0_PORTCHANNEL_PARENT>` remains in `4x200G[100G]` and `BREAKOUT_CFG|<T0_PORTCHANNEL_PARENT>` is unchanged.
- `PortChannel101` remains operational with `<T0_CHILD1>` before cleanup and live uplink peers remain established.
- `<T1_ROUTED_PARENT>` remains in `4x200G[100G]` and `<T1_ROUTED_INTERFACE>` keeps its original IP/BGP configuration.
- All `64` T1 BGP neighbors remain `Established`.
- Both live breakout states survive `sudo config reload -y` and return after container recovery.
- Cleanup restores `InterfaceName`, `<T1_ROUTED_INTERFACE>`, both physical parents, and both fanout parents to their original modes and configuration.

### Test Case # 48 - Disk and memory health during live breakout cycles (T0 and T1)

**Topology:** T0 and T1 live topology  
**Breakout mode:** `4x200G[100G]` and `1x800G[400G]`  
**Purpose:** Check disk, memory, container, and system health during repeated live T0/T1 breakout cycles.

#### Prerequisites

- This test repeatedly changes breakout modes on live T0/T1 links. Run only on a compatible lab/testbed or during an approved maintenance window with out-of-band access and a tested recovery plan.
- Record the original DUT/fanout breakout modes and live T0/T1 configuration. Back up the configuration before starting.
- Confirm the T0 parent carries live `InterfaceName` in `PortChannel101` and the T1 parent carries the routed interface for peer `10.0.0.1`.
- Ensure peer/fanout access is available to restore the original topology if a cycle fails. Stop the loop and restore live paths immediately if recovery or traffic verification fails.
- Confirm all required T0 uplinks and all `64` T1 BGP sessions are established before beginning.

#### Test setup

- T0:
  - Live PortChannel: `PortChannel101`.
  - Live member: `InterfaceName`.
  - Physical DUT parent: `<T0_PORTCHANNEL_PARENT>`.
  - Fanout parent: `<T0_FANOUT_PARENT>`.
  - Recreated children: `<T0_CHILD1>`–`<T0_CHILD4>`.
  - Reference peer: `10.0.0.57`.
- T1:
  - Reference peer: `10.0.0.1`, AS `65200`.
  - Routed interface: `<T1_ROUTED_INTERFACE>`.
  - Physical DUT parent: `<T1_ROUTED_PARENT>`.
  - Fanout parent: `<T1_FANOUT_PARENT>`.
  - Recreated children: `<T1_CHILD1>`–`<T1_CHILD4>`.
  - Existing `64` T1 BGP sessions.

#### Test procedure

1. **Record the live topology, resource baseline, and original breakout modes**

   Record the live baseline state:

   ```text
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip bgp summary
   ping -c 5 10.0.0.57

   show ip route 10.0.0.1/32
   show ip interface
   show ip bgp neighbors 10.0.0.1
   ping -c 5 10.0.0.1
   ```

   Confirm both physical parents and record their original modes:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces breakout
   ```

   Record disk, memory, containers, Monit, and system health:

   ```text
   df -h / /var/log | tee /tmp/disk_before.txt
   free -m | tee /tmp/mem_before.txt
   docker stats --no-stream | tee /tmp/docker_before.txt
   sudo du -sh /var/log /var/core 2>/dev/null
   ls /var/core 2>/dev/null | wc -l
   sudo monit summary
   show system-health summary
   docker ps -a --format '{{.Names}} {{.Status}}'
   ```

2. **Prepare the live T0 and T1 breakout state**

   Prepare T0:

   ```text
   sudo config portchannel member del PortChannel101 InterfaceName
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   ```

   Prepare T1:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

3. **Verify live traffic and health before the cycles**

   ```text
   show interfaces portchannel
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63

   show ip interface
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

4. **Run continuous traffic and collect resource samples**

   Start five-minute continuous ping for both live paths:

   ```text
   sudo ping -i 0.2 -w 300 10.0.0.57 | tail -3
   ```

   In a T1 maintenance window, repeat the traffic check from the T1 DUT:

   ```text
   sudo ping -i 0.2 -w 300 10.0.0.1 | tail -3
   ```

   While traffic runs, collect resource samples:

   ```text
   free -m
   docker stats --no-stream
   df -h /
   show system-health summary
   ```

   Ping loss must be `0%`, apart from the first packet if one control-plane link is temporarily starting.

5. **Repeat 10 breakout cycles**

    Each cycle must restore the live parent state, switch to `1x800G[400G]`, and then recreate `4x200G[100G]`.

    ```text
    for i in $(seq 1 10); do
       echo "=== Cycle $i $(date -u +%FT%T) ==="

       # T0: restore InterfaceName under PortChannel101
       sudo config portchannel member del PortChannel101 <T0_CHILD1>
       sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_1x800G>" -f -y
       sudo config interface startup InterfaceName
       sudo config portchannel member add PortChannel101 InterfaceName

       # T1: restore the live routed parent
       sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_1x800G>" -f -y
       sudo config interface startup <T1_ROUTED_INTERFACE>

       # Wait for both parents to report 1x800G[400G] and both restored interfaces to be oper up
       wait_until 60 5 'show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT> | grep -q "1x800G" && show interfaces breakout current-mode <T1_ROUTED_PARENT> | grep -q "1x800G" && redis-cli -n 0 HGET "PORT_TABLE:InterfaceName" oper_status | grep -qx up && redis-cli -n 0 HGET "PORT_TABLE:<T1_ROUTED_INTERFACE>" oper_status | grep -qx up' || { echo "Cycle $i FAILED: 1x800G restore"; break; }

       # T0: recreate the breakout and PortChannel member
       sudo config portchannel member del PortChannel101 InterfaceName
       sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_4x200G>" -f -y
       sudo config interface startup <T0_CHILD1>
       sudo config interface startup <T0_CHILD2>
       sudo config interface startup <T0_CHILD3>
       sudo config interface startup <T0_CHILD4>
       sudo config portchannel member add PortChannel101 <T0_CHILD1>

       # T1: recreate the breakout and routed interface
       sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_4x200G>" -f -y
       sudo config interface startup <T1_CHILD1>
       sudo config interface startup <T1_CHILD2>
       sudo config interface startup <T1_CHILD3>
       sudo config interface startup <T1_CHILD4>
       sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
       sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>

       # Wait for LACP, all 64 BGP sessions and both peers
       wait_until 90 5 'show interfaces portchannel | grep -q "LACP(A)(Up)" && [ "$(show ip bgp summary | grep -c Established)" -ge 64 ] && ping -c 1 -W 1 10.0.0.57 && ping -c 1 -W 1 10.0.0.1' || { echo "Cycle $i FAILED: 4x200G recreate"; break; }

       ping -c 5 10.0.0.57 | tail -2
       ping -c 5 10.0.0.1 | tail -2
       show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
       show interfaces breakout current-mode <T1_ROUTED_PARENT>
       show interfaces portchannel
       show ip bgp summary

       free -m | sed -n 2p
       df -h / | tail -1
       echo "Cycle $i complete"
    done | tee /tmp/breakout_cycles.txt
    ```

    If a cycle fails:
    - Stop the loop.
    - Record the cycle number and both breakout modes.
    - Record `PortChannel101`, `<T1_ROUTED_INTERFACE>`, `show ip bgp summary`, disk, memory, and container state.
    - Restore the live T0 and T1 state before continuing or retrying.

6. **Collect post-cycle resource and system-health results**

   Re-collect disk, memory, containers, and system health:

   ```text
   df -h / /var/log | tee /tmp/disk_after.txt
   free -m | tee /tmp/mem_after.txt
   docker stats --no-stream | tee /tmp/docker_after.txt
   sudo du -sh /var/log /var/core 2>/dev/null
   ls /var/core 2>/dev/null | wc -l
   sudo monit summary
   show system-health summary
   docker ps -a --format '{{.Names}} {{.Status}}'
   ```

   Compare baseline and final values:

   ```text
   diff /tmp/disk_before.txt /tmp/disk_after.txt
   diff /tmp/mem_before.txt /tmp/mem_after.txt
   diff /tmp/docker_before.txt /tmp/docker_after.txt
   ```

   Check OOM and restart events:

   ```text
   show logging | grep -iE "oom|out of memory|memory_checker|killed process"
   sudo dmesg | grep -iE "oom|out of memory"
   show logging | grep -iE "ERR|CRIT"
   ```

7. **Restore the original topology and verify recovery**

   Restore T0 live `InterfaceName`:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '<T0_ORIGINAL_MODE>' -f -y
   sudo config interface startup InterfaceName
   sudo config portchannel member add PortChannel101 InterfaceName
   sudo config interface breakout <T0_FANOUT_PARENT> '<T0_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Restore T1 live routed interface:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '<T1_ORIGINAL_MODE>' -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config interface breakout <T1_FANOUT_PARENT> '<T1_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Reapply the original T1 IP and BGP configuration if required.

   Perform final verification and remove temporary files:

   ```text
   sudo config save -y
   show interfaces breakout current-mode
   show interfaces portchannel
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ping -c 5 10.0.0.1
   docker ps
   show system-health summary
   rm -f /tmp/disk_*.txt /tmp/mem_*.txt /tmp/docker_*.txt /tmp/breakout_cycles.txt
   ```

#### Expected result

- Continuous T0 and T1 ping traffic has `0%` loss apart from one allowed temporary first-packet loss during relink.
- Disk usage on `/` grows by less than `1%`.
- No new `/var/core` files are created.
- Free memory and container memory remain stable.
- No OOM, `memory_checker`, container restart, or critical system-health event appears.
- T0 `PortChannel101` remains operational and peer `10.0.0.57` remains `Established`.
- T1 returns to `64` established BGP neighbors after every cycle.
- Cleanup restores `InterfaceName`, `<T1_ROUTED_INTERFACE>`, both physical parents, and both fanout parents to their original modes.

### Test Case # 49 - FIPS, password hardening and container hardening with live breakout traffic (T0 and T1)

**Topology:** T0 and T1 live topology
**Breakout mode:** `4x200G[100G]`
**Purpose:** Verify FIPS, password hardening, container hardening, and traffic forwarding during live breakout operations.

#### Prerequisites

- Run only on a compatible lab/testbed or during an approved maintenance window. Password-policy and live-breakout changes can affect management access and live traffic.
- Confirm out-of-band access and a tested recovery plan before changing password policy or live breakout modes.
- Record the original FIPS state, password policy, DUT/fanout breakout modes, T0 PortChannel membership, T1 routed IPv4/IPv6 and BGP configuration, and all live BGP sessions.
- Confirm the test user name `bk_user_test` is unused and that the test environment permits creating/removing it and running the SSH/cipher and container-inspection checks.
- Confirm all required T0 uplinks and all `64` T1 BGP sessions are established before changes. Restore configuration and traffic immediately if a check causes unexpected impact.

#### Test setup

- T0 live values:
  - Live PortChannel: `PortChannel101`.
  - Live member: `InterfaceName`.
  - Peer: `10.0.0.57`, AS `64600`.
  - Physical breakout parent: `<T0_PORTCHANNEL_PARENT>`.
  - Fanout parent: `<T0_FANOUT_PARENT>`.
  - Recreated children: `<T0_CHILD1>`–`<T0_CHILD4>`.
- T1 live values:
  - Reference peer: `10.0.0.1`, AS `65200`.
  - Routed interface: `<T1_ROUTED_INTERFACE>`.
  - Physical breakout parent: `<T1_ROUTED_PARENT>`.
  - Fanout parent: `<T1_FANOUT_PARENT>`.
  - Recreated children: `<T1_CHILD1>`–`<T1_CHILD4>`.
  - Existing `64` T1 BGP sessions.

#### Test procedure

1. **Record live topology, breakout modes, and security baseline**

   Record live T0 and T1 topology:

   ```text
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip bgp summary
   ping -c 5 10.0.0.57

   show ip route 10.0.0.1/32
   show ip interface
   show ipv6 interface
   show ip bgp neighbors 10.0.0.1
   ping -c 5 10.0.0.1
   ```

   Record original modes and baseline security state:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   sudo sonic-installer get-fips
   show passw-hardening policies
   docker ps --format '{{.Names}}'
   ```

2. **Prepare the live T0/T1 breakout and verify traffic**

   Prepare T0 live PortChannel breakout:

   ```text
   sudo config portchannel member del PortChannel101 InterfaceName
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   ```

   Prepare T1 live routed breakout:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

   Verify live T0 and T1 traffic:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces portchannel
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63

   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show ip interface
   show ip bgp summary
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

3. **Start continuous ping traffic while security checks run**

   ```text
   nohup ping -i 0.2 10.0.0.57 > /tmp/ping_security_t0.txt 2>&1 &
   nohup ping -i 0.2 10.0.0.1 > /tmp/ping_security_t1.txt 2>&1 &
   ```

4. **Verify FIPS configuration and SSH cipher behavior**

   Check the image-level FIPS state:

   ```text
   sudo sonic-installer get-fips
   grep -o "sonic_fips=1" /proc/cmdline
   sudo apt list --installed 2>/dev/null | grep -i fips
   ```

   `sudo sonic-installer get-fips` requires root and prints `FIPS is enabled` or `FIPS is disabled` (the QFX5120 image prints `FIPS is disabled`). If it does not report `FIPS is enabled`, mark the FIPS portion of this case **SKIPPED: FIPS not enabled on this image** and continue with the password-hardening and container-hardening steps.

   If FIPS is enabled, verify approved and unapproved SSH ciphers:

   ```text
   ssh -Q cipher
   ssh -o Ciphers=aes128-cbc admin@<DUT_MGMT_IP>
   ssh -o Ciphers=aes256-ctr admin@<DUT_MGMT_IP>
   ```

   The unapproved cipher must be rejected and an approved cipher must work.

5. **Verify password hardening policy**

   Enable password policy:

   ```text
   sudo config passw-hardening policies state enabled
   sudo config passw-hardening policies len-min 8
   sudo config passw-hardening policies upper-class true
   sudo config passw-hardening policies lower-class true
   sudo config passw-hardening policies digits-class true
   sudo config passw-hardening policies special-class true
   show passw-hardening policies
   cat /etc/pam.d/common-password
   ```

   Add a test user and test weak and strong passwords:

   ```text
   sudo useradd bk_user_test
   echo 'bk_user_test:abc' | sudo chpasswd
   echo "weak_password_rc=$?"
   echo 'bk_user_test:Str0ng#Passw0rd' | sudo chpasswd
   echo "strong_password_rc=$?"
   ```

   The weak password must be rejected. The compliant password must be accepted.

6. **Verify container hardening settings**

   List containers:

   ```text
   docker ps --format '{{.Names}}'
   ```

   Inspect each hardened container except `pmon`, `syncd`, and `gbsyncd`:

   ```text
   docker inspect --format '{{.Name}} {{.HostConfig.Privileged}}' <container>
   docker exec <container> bash -c "mount | grep /etc/hosts"
   docker exec <container> bash -c "ls <device>"
   ```

   Normal hardened containers must have `HostConfig.Privileged=false` and must not expose host devices or host partitions.

7. **Verify breakout traffic and BGP health during hardening**

   Confirm interface and breakout state:

   ```text
   show interfaces status
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces portchannel
   show ip interface
   show ip bgp summary
   ```

   Check both traffic streams:

   ```text
   pkill -SIGINT ping
   tail -3 /tmp/ping_security_t0.txt
   tail -3 /tmp/ping_security_t1.txt
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ping -c 5 10.0.0.1
   ```

   The live uplinks and all `64` T1 BGP sessions must remain healthy.

8. **Restore security settings and the original topology**

   Restore password policy and remove the test user:

   ```text
   sudo config passw-hardening policies state disabled
   sudo userdel -r bk_user_test
   ```

   Stop security traffic and remove temporary files:

   ```text
   pkill -SIGINT ping
   rm -f /tmp/ping_security_t0.txt /tmp/ping_security_t1.txt
   ```

   Restore T0 live `PortChannel101`:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '<T0_ORIGINAL_MODE>' -f -y
   sudo config interface startup InterfaceName
   sudo config portchannel member add PortChannel101 InterfaceName
   sudo config interface breakout <T0_FANOUT_PARENT> '<T0_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Restore T1 live routed interface:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '<T1_ORIGINAL_MODE>' -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config interface breakout <T1_FANOUT_PARENT> '<T1_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Reapply the original T1 IP and BGP configuration if the recreated interface replaced it.

   Save and verify:

   ```text
   sudo config save -y
   show interfaces breakout current-mode
   show interfaces portchannel
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ping -c 5 10.0.0.1
   ```

#### Expected result

- When the image reports `FIPS is enabled`, `sonic-installer get-fips`, the kernel command line (`sonic_fips=1`), and the installed FIPS packages agree; otherwise the FIPS portion is reported as skipped.
- When FIPS is enabled, an unapproved cipher is rejected and an approved cipher works.
- Weak passwords are rejected and compliant passwords are accepted.
- Password policy settings remain visible in SONiC and PAM.
- Hardened containers are not privileged and do not expose host devices or host partitions.
- T0 `PortChannel101` remains operational and live uplink peers remain `Established`.
- T1 retains all `64` established BGP sessions.
- Security configuration checks do not interrupt breakout traffic or system health.
- Cleanup restores `InterfaceName`, `<T1_ROUTED_INTERFACE>`, both physical parents, and both fanout parents to their original modes.

### Test Case # 50 - SSH, SCP, HTTP and DNS with a filter ACL on a live breakout child (T0 and T1)

**Topology:** T0 and T1 live topology; run the applicable variant only.  
**Breakout mode:** `4x200G[100G]`  
**Purpose:** Verify that an ingress filter ACL blocks only TCP port `22` from a second source while permitted SSH, SCP, HTTP, and DNS traffic continues to work.

#### Prerequisites

- Run only on an approved testbed or maintenance window with out-of-band access and a recovery plan; changes affect live T0/T1 paths.
- Record the complete original DUT/fanout breakout modes, `PortChannel101` membership and configuration, T1 routed IPv4/IPv6 and BGP configuration, and all live sessions before making changes.
- Confirm the T0 parent is the physical parent of `InterfaceName`; do not apply breakout to the logical `PortChannel101` itself. Confirm the T1 parent carries peer `10.0.0.1`.
- Confirm `<SRC1>`, `<SRC2>`, `<DUT_IP>`, `<SERVER_IP>`, `<DNS_SERVER>`, `<NAME>`, and the applicable ACL binding/interface values are valid and reachable for the selected T0 or T1 variant.
- Preserve live T0 uplinks and all `64` T1 BGP sessions. Keep original values available until cleanup and recovery are verified.

#### Test setup

- T0 live values:
  - Live PortChannel: `PortChannel101`.
  - Live PortChannel member: `InterfaceName`.
  - Live peer: `10.0.0.57`, AS `64600`.
  - Physical breakout parent: `<T0_PORTCHANNEL_PARENT>` (the parent of `InterfaceName`).
  - Matching fanout parent: `<T0_FANOUT_PARENT>`.
  - Breakout children: `<T0_CHILD1>` through `<T0_CHILD4>`.
  - ACL binding: `PortChannel101`.
  - Permitted source: `<SRC1>` = `10.0.0.57`.
  - Filtered source: `<SRC2>` = `10.10.10.2/32` on the T0 peer loopback.
- T1 live values:
  - Reference peer: `10.0.0.1`, AS `65200`.
  - Routed interface: `<T1_ROUTED_INTERFACE>`.
  - Physical breakout parent: `<T1_ROUTED_PARENT>` (the parent of `<T1_ROUTED_INTERFACE>`).
  - Matching fanout parent: `<T1_FANOUT_PARENT>`.
  - Breakout children: `<T1_CHILD1>` through `<T1_CHILD4>`.
  - ACL binding: `<T1_ROUTED_INTERFACE>`.
  - Permitted source: `<SRC1>` = `10.0.0.1`.
  - Filtered source: `<SRC2>` = `10.10.10.2/32` on the T1 peer loopback.
  - All `64` T1 BGP sessions must remain `Established`.
- `<DUT_IP>` is the DUT management IP or another reachable management address used for SSH and SCP.
- `<SERVER_IP>` is a reachable HTTP server. `<DNS_SERVER>` is a reachable DNS server, and `<NAME>` is a name it resolves.

#### Test procedure

1. **Record the live topology and original breakout modes**

   ```text
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip bgp summary
   ping -c 5 10.0.0.57

   show ip route 10.0.0.1/32
   show ip interface
   show ip bgp neighbors 10.0.0.1
   ping -c 5 10.0.0.1

   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces breakout
   ```

   Confirm that `InterfaceName` is in `PortChannel101`, that `<T1_ROUTED_INTERFACE>` carries peer `10.0.0.1`, and that all `64` T1 sessions are `Established`.

   Save the live IP configuration so it can be restored exactly:

   ```text
   show ip interface
   redis-cli -n 4 KEYS "INTERFACE|<T1_ROUTED_INTERFACE>*"
   show runningconfiguration all | grep -E "PortChannel101|InterfaceName|10.0.0.1"
   ```

2. **Create and verify the live T0 breakout state**

   Remove only live member `InterfaceName` from `PortChannel101`:

   ```text
   sudo config portchannel member del PortChannel101 InterfaceName
   ```

   Break out `<T0_PORTCHANNEL_PARENT>` and start all recreated children:

   ```text
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   ```

   Attach one recreated child to the live PortChannel and configure the matching fanout:

   ```text
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   ```

   Verify T0 breakout and live traffic:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

   `PortChannel101` must remain `LACP(A)(Up)`, and all live T0 uplinks must remain `Established`.

3. **Create and verify the live T1 breakout state**

   Break out `<T1_ROUTED_PARENT>` and start all recreated children:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   ```

   Reapply the original IP configuration of `<T1_ROUTED_INTERFACE>` to the recreated routed child selected for peer `10.0.0.1`:

   ```text
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

   Use the address recorded in the Before-test section; do not create a synthetic IP or route.

   Verify T1 breakout and all live sessions:

   ```text
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show ip interface
   show ipv6 interface
   show ip route 10.0.0.1/32
   show ip bgp summary
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   All `64` T1 BGP sessions must remain `Established`.

4. **Prepare the traffic-source ACL configuration**

   Run the applicable T0 or T1 setup only. For the T0 variant, create the table and rule configuration on the T0 peer `10.0.0.57` or a Linux host reachable through it:

   ```text
   # /tmp/filter_acl_table.json
   {"ACL_TABLE": {"BK_FILTER": {"policy_desc": "BK_FILTER", "type": "L3", "stage": "ingress", "ports": ["<ACL_PORT>"]}}}

   # /tmp/filter_acl_rules.json
   {"ACL_RULE": {
     "BK_FILTER|RULE_1": {"PRIORITY": "9999", "PACKET_ACTION": "DROP",    "IP_PROTOCOL": "6", "L4_DST_PORT": "22", "SRC_IP": "<SRC2>/32"},
     "BK_FILTER|RULE_2": {"PRIORITY": "1000", "PACKET_ACTION": "FORWARD", "ETHER_TYPE": "2048"}}}
   ```

#### Expected result

- With no filter, both sources can use SSH and SCP successfully; SCP completes and the DUT-side `md5sum` matches. HTTP returns `200`, and DNS returns the expected answer.
- With the filter active, `<SRC1>` continues to pass all four flows. `<SRC2>` is blocked for SSH/SCP, `RULE_1`'s counter increases, and HTTP/DNS continue to work.
- After removing the filter, `<SRC2>` can use SSH and SCP again.
- The breakout child remains `up/up`, and ping to the peer succeeds during the test.
- Cleanup restores the original parent mode (`1x800G[400G]` for this test) and restores live T0/T1 configuration and sessions.

### Test Case # 51 - MAC learning, aging, move, flush and MAC metadata on breakout child (T0 and T1)

**Topology:** T0 and T1 live topology; run the applicable variant only.
**Breakout mode:** `4x200G[100G]`
**Purpose:** Verify DUT and breakout-child MAC/MTU metadata, FDB learning/aging/move/flush behavior, and stale-entry removal.

#### Prerequisites

- This test changes live T0/T1 breakout state, FDB entries, VLAN membership, and MAC aging. Run only on an approved testbed or maintenance window with out-of-band access and a recovery plan.
- Record the original DUT/fanout breakout modes, `PortChannel101` membership, T1 routed IPv4/IPv6 and BGP configuration, MAC aging timer, VLAN membership, and DUT/parent MAC and MTU values before making changes.
- Do not clear the global FDB or change global MAC aging unless its impact on other traffic and test users is understood and approved. Use the T0 FDB section only if `Vlan1000` is available; create/remove `Vlan200` only for the isolated T1 variant.
- Keep test MAC addresses isolated from production entries, and preserve all live T0 uplinks and all `64` T1 BGP sessions. Restore the original topology and aging value if any step fails.

#### Test setup

- T0:
  - Live PortChannel: `PortChannel101`.
  - Live member: `InterfaceName`.
  - Live peer: `10.0.0.57`, AS `64600`.
  - Physical parent: `<T0_PORTCHANNEL_PARENT>`.
  - Fanout parent: `<T0_FANOUT_PARENT>`.
  - Recreated children: `<T0_CHILD1>` through `<T0_CHILD4>`.
  - T0 VLAN: `Vlan1000`, gateway `192.168.0.1/21`, peer `192.168.0.2/21`.
- T1:
  - Live routed interface: `<T1_ROUTED_INTERFACE>` for peer `10.0.0.1`, AS `65200`.
  - Physical parent: `<T1_ROUTED_PARENT>`.
  - Fanout parent: `<T1_FANOUT_PARENT>`.
  - Recreated children: `<T1_CHILD1>` through `<T1_CHILD4>`.
  - Isolated test VLAN: `Vlan200`.

#### Test procedure

1. **Record live topology, session state, and MAC/MTU baseline**

   Record live topology and session state:

   ```text
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip bgp summary
   ping -c 5 10.0.0.57

   show ip route 10.0.0.1/32
   show ip interface
   show ip bgp neighbors 10.0.0.1
   ping -c 5 10.0.0.1
   ```

   Confirm:
   - `InterfaceName` is a member of `PortChannel101`.
   - `<T1_ROUTED_INTERFACE>` carries peer `10.0.0.1`.
   - All `64` T1 BGP sessions are `Established`.

   Record MAC and MTU metadata:

   ```text
   redis-cli -n 4 HGET "DEVICE_METADATA|localhost" mac
   ip link show <T0_PORTCHANNEL_PARENT> | grep -E "ether|mtu"
   ip link show <T1_ROUTED_PARENT> | grep -E "ether|mtu"
   redis-cli -n 4 HGET "PORT|<T0_PORTCHANNEL_PARENT>" mtu
   redis-cli -n 4 HGET "PORT|<T1_ROUTED_PARENT>" mtu
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   ```

   Record the DUT MAC, parent MTU, original breakout modes, and platform MTU.

2. **Recreate and verify the live T0 PortChannel path**

   Remove live member `InterfaceName`:

   ```text
   sudo config portchannel member del PortChannel101 InterfaceName
   ```

   Break out `<T0_PORTCHANNEL_PARENT>` and start the recreated children:

   ```text
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   ```

   Add `<T0_CHILD1>` back to `PortChannel101`:

   ```text
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   ```

   Verify live T0 traffic:

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces portchannel
   show interfaces status | grep -E "^ +(<T0_CHILD1>|<T0_CHILD2>|<T0_CHILD3>|<T0_CHILD4>) "
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ```

3. **Recreate and verify the live T1 routed path**

   Break out `<T1_ROUTED_PARENT>` and start the recreated children:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   ```

   Reapply the original routed IP configuration:

   ```text
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

   Verify T1 traffic and BGP:

   ```text
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show ip interface
   show ipv6 interface
   show ip route 10.0.0.1/32
   show ip bgp summary
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   All `64` T1 neighbors must remain `Established`.

4. **Verify child MAC and MTU metadata**

   Verify child MAC and MTU values:

   ```text
   DUT_MAC=$(redis-cli -n 4 HGET "DEVICE_METADATA|localhost" mac)
   echo "DUT_MAC=$DUT_MAC"

   for p in <T0_CHILD1> <T0_CHILD2> <T0_CHILD3> <T0_CHILD4> <T1_CHILD1> <T1_CHILD2> <T1_CHILD3> <T1_CHILD4>; do
     echo "== $p"
     ip link show $p | grep -E "ether|mtu"
     redis-cli -n 4 HMGET "PORT|$p" mtu speed alias index
   done
   ```

   The DUT MAC must be valid. Child ports should show the DUT MAC format and the platform MTU, commonly `9100`.

**T0 FDB learning and MAC move**

   Run this step only if `Vlan1000` is available on the DUT.

1. **Add the test children to `Vlan1000`**

   ```text
   sudo config vlan member add -u 1000 <T0_CHILD2>
   sudo config vlan member add -u 1000 <T0_CHILD3>
   ```

   Configure the matching peer/fanout ports as untagged VLAN `1000` members.

2. **Verify the VLAN setup**

   ```text
   show vlan brief
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan1000|<T0_CHILD2>"
   redis-cli -n 4 HGETALL "VLAN_MEMBER|Vlan1000|<T0_CHILD3>"
   ping -c 5 -I Vlan1000 192.168.0.2
   ```

3. **Clear and confirm the FDB baseline**

   ```text
   sonic-clear fdb all
   show mac
   show mac | grep "00:11:22:33:44"
   ```

   The test MAC range must not be present before learning.

4. **Send 10 test frames from the peer port of `<T0_CHILD2>`**

   ```text
   sudo python3 -c "from scapy.all import *; [sendp(Ether(src='00:11:22:33:44:%02x'%i, dst='ff:ff:ff:ff:ff:ff')/ARP(op=1, hwsrc='00:11:22:33:44:%02x'%i, psrc='192.168.100.%d'%(100+i), pdst='192.168.0.1'), iface='<T0_PEER_IF2>', verbose=0) for i in range(1,11)]"
   ```

5. **Verify MAC learning**

   ```text
   show mac | grep "00:11:22:33:44"
   show mac | grep -c "00:11:22:33:44"
   redis-cli -n 6 KEYS "FDB_TABLE|Vlan1000:*"
   redis-cli -n 6 HGETALL "FDB_TABLE|Vlan1000:00:11:22:33:44:01"
   ```

   Ten entries must be learned on `<T0_CHILD2>` in VLAN `1000`.

6. **Move MAC `00:11:22:33:44:01` to `<T0_CHILD3>`**

   ```text
   sudo python3 -c "from scapy.all import *; sendp(Ether(src='00:11:22:33:44:01', dst='ff:ff:ff:ff:ff:ff')/ARP(op=1, hwsrc='00:11:22:33:44:01', psrc='192.168.100.101', pdst='192.168.0.1'), iface='<T0_PEER_IF3>', verbose=0)"
   ```

7. **Verify the MAC move**

   ```text
   show mac | grep "00:11:22:33:44:01"
   show mac | grep -c "00:11:22:33:44"
   redis-cli -n 6 HGETALL "FDB_TABLE|Vlan1000:00:11:22:33:44:01"
   ```

   The moved MAC must point to `<T0_CHILD3>` and the total must remain `10`.

**FDB aging and flush behavior**

1. **Set a short aging time**

   The FDB aging time is set through the swss `fdb_aging_time` switch attribute, the method used by `tests/fdb/test_fdb_mac_expire.py`.

   ```text
   docker cp swss:/etc/swss/config.d/switch.json /tmp/switch.json.orig
   grep fdb_aging_time /tmp/switch.json.orig
   cp /tmp/switch.json.orig /tmp/switch.json
   sed -i 's/"fdb_aging_time": *"[^"]*"/"fdb_aging_time": "60"/' /tmp/switch.json
   docker cp /tmp/switch.json swss:/etc/swss/config.d/switch.json
   docker exec swss bash -c "swssconfig /etc/swss/config.d/switch.json"
   docker exec swss grep fdb_aging_time /etc/swss/config.d/switch.json
   ```

   Record the original value from `/tmp/switch.json.orig`; the last command must show `60`.

2. **Wait for and verify MAC aging**

   ```text
   show mac | grep "00:11:22:33:44"
   ```

   The test MAC entries should be removed.

3. **Restore the original aging time**

   ```text
   docker cp /tmp/switch.json.orig swss:/etc/swss/config.d/switch.json
   docker exec swss bash -c "swssconfig /etc/swss/config.d/switch.json"
   docker exec swss grep fdb_aging_time /etc/swss/config.d/switch.json
   ```

   The `fdb_aging_time` value must match the original recorded in `/tmp/switch.json.orig`.

4. **Relearn the 10 test MACs**

   ```text
   sudo python3 -c "from scapy.all import *; [sendp(Ether(src='00:11:22:33:44:%02x'%i, dst='ff:ff:ff:ff:ff:ff')/ARP(op=1, hwsrc='00:11:22:33:44:%02x'%i, psrc='192.168.100.%d'%(100+i), pdst='192.168.0.1'), iface='<T0_PEER_IF2>', verbose=0) for i in range(1,11)]"
   ```

5. **Flush entries of `<T0_CHILD2>`**

   ```text
   sonic-clear fdb port <T0_CHILD2>
   show mac | grep "00:11:22:33:44"
   ```

6. **Flush FDB entries in `Vlan1000`**

   ```text
   sonic-clear fdb vlan Vlan1000
   show mac
   redis-cli -n 6 KEYS "FDB_TABLE|Vlan1000:*"
   ```

**Stale FDB cleanup after a breakout mode change**

1. **Relearn test MACs and change the T0 parent mode**

   Send the same 10 test frames from the peer port of `<T0_CHILD2>` as in the T0 learning step, then change the mode:

   ```text
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_2x400G>" -f -y
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   ```

2. **Check STATE_DB, ASIC_DB, and logs**

   ```text
   show mac
   redis-cli -n 6 KEYS "FDB_TABLE|*"
   redis-cli -n 1 KEYS "ASIC_STATE:SAI_OBJECT_TYPE_FDB_ENTRY:*" | wc -l
   show logging | grep -iE "fdb|mac" | tail -20
   ```

   No FDB entry may refer to removed T0 children or removed PortChannel members.

3. **Restore T0 to `4x200G[100G]`**

   ```text
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   ```

**T1 routed and isolated-VLAN variant**

   Use this step instead of the T0 FDB steps if the T1-only variant is required.

1. **Verify routed neighbor state**

   ```text
   show mac
   show arp
   show ndp
   redis-cli -n 6 KEYS "FDB_TABLE|*"
   ```

   The routed peer should appear in ARP/NDP, not in FDB.

2. **Create isolated VLAN `200`**

   ```text
   sudo config vlan add 200
   sudo config vlan member add -u 200 <T1_CHILD2>
   ```

   Configure the matching peer/fanout port as an untagged VLAN `200` member.

3. **Send 10 test MAC frames**

   ```text
   sudo python3 -c "from scapy.all import *; [sendp(Ether(src='00:11:22:33:44:%02x'%i, dst='ff:ff:ff:ff:ff:ff')/ARP(op=1, hwsrc='00:11:22:33:44:%02x'%i, psrc='192.168.200.%d'%(100+i), pdst='192.168.200.1'), iface='<T1_PEER_IF2>', verbose=0) for i in range(1,11)]"
   ```

4. **Verify VLAN isolation**

   ```text
   show mac
   redis-cli -n 6 KEYS "FDB_TABLE|Vlan200:*"
   redis-cli -n 6 KEYS "FDB_TABLE|*"
   show arp
   ```

   Ten test MACs must appear on `<T1_CHILD2>` in VLAN `200`; the routed peer must remain in ARP/NDP.

5. **Change the T1 parent mode**

   ```text
   sudo config vlan member del 200 <T1_CHILD2>
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_2x400G>" -f -y
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   ```

6. **Verify stale-entry cleanup**

   ```text
   show mac
   show arp
   redis-cli -n 6 KEYS "FDB_TABLE|*"
   ```

   No entry may refer to removed `<T1_CHILD2>`.

7. **Restore T1 to `4x200G[100G]`**

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   ```

**Cleanup: restore MAC aging, VLAN membership, and the original topology**

1. **Restore MAC aging**

   If the original value was not already restored, restore it from the saved copy, then remove the temporary files:

   ```text
   docker cp /tmp/switch.json.orig swss:/etc/swss/config.d/switch.json
   docker exec swss bash -c "swssconfig /etc/swss/config.d/switch.json"
   docker exec swss grep fdb_aging_time /etc/swss/config.d/switch.json
   rm -f /tmp/switch.json /tmp/switch.json.orig
   ```

2. **Remove temporary VLAN membership**

   ```text
   sudo config vlan member del 1000 <T0_CHILD2>
   sudo config vlan member del 1000 <T0_CHILD3>
   sudo config vlan del 200
   ```

   Remove `Vlan200` only if this test created it.

3. **Restore T0 live `PortChannel101`**

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '<T0_ORIGINAL_MODE>' -f -y
   sudo config interface startup InterfaceName
   sudo config portchannel member add PortChannel101 InterfaceName
   sudo config interface breakout <T0_FANOUT_PARENT> '<T0_FANOUT_ORIGINAL_MODE>' -f -y
   ```

4. **Restore T1 routed state**

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '<T1_ORIGINAL_MODE>' -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config interface breakout <T1_FANOUT_PARENT> '<T1_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Reapply original T1 IP/IPv6/BGP configuration if required.

5. **Save and verify the restored topology**

   ```text
   sudo config save -y
   show interfaces breakout current-mode
   show interfaces portchannel
   show ip bgp summary
   show mac
   redis-cli -n 4 HGET "DEVICE_METADATA|localhost" mac
   redis-cli -n 4 HGET "PORT|<T0_PORTCHANNEL_PARENT>" mtu
   redis-cli -n 4 HGET "PORT|<T1_ROUTED_PARENT>" mtu
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ping -c 5 10.0.0.1
   ```

#### Expected result

- The DUT and breakout-child MAC/MTU metadata is valid.
- T0 learns 10 MACs, moves one MAC between children, ages entries, and removes entries by port/VLAN flush.
- No stale FDB or ASIC FDB entry refers to removed children.
- T1 routed interfaces use ARP/NDP, not test FDB entries.
- T1 VLAN `200` entries are isolated to the recreated VLAN child and removed after mode change.
- T0 `PortChannel101` is restored with `InterfaceName`.
- All `64` T1 BGP sessions remain `Established`.
- The physical and fanout parent modes are restored to their original values.

### Test Case # 52 - Reload, reboot, upgrade, container restart and factory reset with breakout child (T0 and T1)

**Topology:** T0 and T1 live topology  
**Breakout mode:** `4x200G[100G]`  
**Purpose:** Verify that breakout configuration and live L3 state survive reload, reboot, image upgrade, and container restart, and assess supported factory-reset modes and configuration recovery.

#### Prerequisites

- Image upgrade and factory reset are disruptive. Run only in an approved maintenance window on a compatible testbed.
- Keep serial-console or KVM access available and confirm a tested recovery plan before rebooting, upgrading, or factory-resetting the DUT.
- Back up the configuration and record original DUT/fanout breakout modes, live T0 PortChannel state, T1 routed IPv4/IPv6 and BGP configuration, software image, and all live BGP sessions.
- Run state checks from the sonic-mgmt controller. Store baseline state and ConfigDB backup files on the controller because `/tmp` is lost after reboot and `/home` may be removed by factory reset.
- Preserve live T0 uplinks and all `64` T1 BGP sessions; ensure management access can be recovered after each reset flavor.

#### Test setup

- T0:
  - Live PortChannel: `PortChannel101`.
  - Live member: `InterfaceName`.
  - Physical parent: `<T0_PORTCHANNEL_PARENT>`.
  - Fanout parent: `<T0_FANOUT_PARENT>`.
  - Recreated children: `<T0_CHILD1>`–`<T0_CHILD4>`.
  - Live peer: `10.0.0.57`, AS `64600`.
- T1:
  - Routed interface: `<T1_ROUTED_INTERFACE>`.
  - Physical parent: `<T1_ROUTED_PARENT>`.
  - Fanout parent: `<T1_FANOUT_PARENT>`.
  - Recreated children: `<T1_CHILD1>`–`<T1_CHILD4>`.
  - Live reference peer: `10.0.0.1`, AS `65200`.
  - All `64` T1 BGP sessions must remain `Established`.

#### Test procedure

1. **Record and verify the live T0/T1 topology and original modes**

   ```text
   show interfaces portchannel
   redis-cli -n 4 KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   show ip bgp summary
   ping -c 5 10.0.0.57

   show ip route 10.0.0.1/32
   show ip interface
   show ipv6 interface
   show ip bgp neighbors 10.0.0.1
   ping -c 5 10.0.0.1

   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   ```

   Confirm that `<T0_PORTCHANNEL_PARENT>` is the parent of `InterfaceName` and `<T1_ROUTED_PARENT>` is the parent of `<T1_ROUTED_INTERFACE>`.

2. **Prepare the live T0 breakout path**

   ```text
   sudo config portchannel member del PortChannel101 InterfaceName
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config portchannel member add PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   ```

3. **Prepare the live T1 routed breakout path**

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV4_ADDRESS>/<PREFIX>
   sudo config interface ip add <T1_ROUTED_INTERFACE> <T1_IPV6_ADDRESS>/<PREFIX>
   ```

4. **Verify live traffic before saving the baseline**

   ```text
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces breakout current-mode <T1_ROUTED_PARENT>
   show interfaces portchannel
   show ip interface
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

5. **Save the baseline state on the DUT and controller**

   Run these commands from the DUT:

   ```text
   sudo config save -y
   grep -c "BREAKOUT_CFG" /etc/sonic/config_db.json
   show version
   sonic-installer list
   show interfaces breakout current-mode
   show ip bgp summary
   ```

   Run this command from the sonic-mgmt controller. It records the state after each test step:

   ```text
   ssh admin@<DUT_MGMT_IP> 'show interfaces breakout current-mode; redis-cli -n 4 HGETALL "BREAKOUT_CFG|<T0_PORTCHANNEL_PARENT>"; redis-cli -n 4 HGETALL "BREAKOUT_CFG|<T1_ROUTED_PARENT>"; show interfaces status | grep -E "<T0_CHILD1>|<T0_CHILD2>|<T0_CHILD3>|<T0_CHILD4>|<T1_CHILD1>|<T1_CHILD2>|<T1_CHILD3>|<T1_CHILD4>"; show interfaces portchannel; show ip interfaces; show ip bgp summary | grep -E "Established|Active|Idle|Connect"; ping -c 5 10.0.0.57 | grep -o "[0-9]*% packet loss"; ping -c 5 10.0.0.1 | grep -o "[0-9]*% packet loss"' > state_before.txt

   scp admin@<DUT_MGMT_IP>:/etc/sonic/config_db.json ./config_db_before.json
   ```

   Keep `state_before.txt` and `config_db_before.json` on the controller.

   To compare later steps, use:

   ```text
   ssh admin@<DUT_MGMT_IP> 'show interfaces breakout current-mode; redis-cli -n 4 HGETALL "BREAKOUT_CFG|<T0_PORTCHANNEL_PARENT>"; redis-cli -n 4 HGETALL "BREAKOUT_CFG|<T1_ROUTED_PARENT>"; show interfaces status | grep -E "<T0_CHILD1>|<T0_CHILD2>|<T0_CHILD3>|<T0_CHILD4>|<T1_CHILD1>|<T1_CHILD2>|<T1_CHILD3>|<T1_CHILD4>"; show interfaces portchannel; show ip interfaces; show ip bgp summary | grep -E "Established|Active|Idle|Connect"; ping -c 5 10.0.0.57 | grep -o "[0-9]*% packet loss"; ping -c 5 10.0.0.1 | grep -o "[0-9]*% packet loss"' > state_<STEP>.txt

   diff state_before.txt state_<STEP>.txt
   ```

   Differences in BGP uptime or counters are acceptable. Breakout mode, child ports, PortChannel, routed IP, peer state, and packet loss must match.

6. **Run non-disruptive state-preservation checks**

**Config reload**

   Run:

   ```text
   sudo config reload -y
   ```

   Wait for containers and system health:

   ```text
   docker ps
   show system-health summary
   ```

   Set `STEP=reload`, run the controller state command, and compare:

   ```text
   diff state_before.txt state_reload.txt
   ```

   Expected: live breakout modes remain `4x200G[100G]`; live PortChannel and routed configuration return; T0 uplinks remain established; and all `64` T1 BGP sessions return to `Established`.

**Cold reboot**

   Run:

   ```text
   sudo reboot
   ```

   Wait for SSH to return, then verify:

   ```text
   docker ps
   show system-health summary
   show interfaces breakout current-mode
   show interfaces portchannel
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.1
   ```

   Set `STEP=reboot`, capture the controller state, and compare:

   ```text
   diff state_before.txt state_reboot.txt
   ```

**Container restart**

   Use a container that is safe to restart, such as `lldp` or `snmp`. Do not restart `swss` or `syncd` unless the test explicitly requires them.

   Check available containers:

   ```text
   docker images
   docker ps
   ```

   Pull a newer image only if an upgrade is part of the maintenance window:

   ```text
   sudo docker pull <REGISTRY>/<IMAGE>:<TAG>
   ```

   Restart the selected container:

   ```text
   sudo systemctl restart lldp
   ```

   Verify:

   ```text
   docker ps
   docker exec lldp supervisorctl status
   show interfaces breakout current-mode
   show interfaces portchannel
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.1
   ```

   Set `STEP=container`, capture the controller state, and compare:

   ```text
   diff state_before.txt state_container.txt
   ```

7. **Test image upgrade and breakout persistence**

   Record the original and target images:

   ```text
   show version
   sonic-installer list
   ```

   Install a compatible image that supports dynamic breakout:

   ```text
   sudo sonic-installer install -y <IMAGE_URL_OR_PATH>
   sonic-installer list
   ```

   Reboot into the new image:

   ```text
   sudo reboot
   ```

   After SSH returns, verify:

   ```text
   show version
   show interfaces breakout current-mode
   show interfaces portchannel
   show ip interface
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ping -c 5 10.0.0.1
   show logging | grep -i db_migrator | tail -20
   ```

   Set `STEP=upgrade`, capture the controller state, and compare:

   ```text
   diff state_before.txt state_upgrade.txt
   ```

   The upgraded image must preserve `4x200G[100G]` breakout modes, live `PortChannel101` membership and traffic, `<T1_ROUTED_INTERFACE>` IP/route, and all T1 BGP sessions.

8. **Test factory-reset flavors and restore configuration**

   Factory reset is disruptive. Run each flavor separately and restore the DUT between runs.

   **Run one flavor**

   Run only the selected flavor:

   ```text
   sudo reset-factory keep-all-config
   ```

   or:

   ```text
   sudo reset-factory only-config
   ```

   or:

   ```text
   sudo reset-factory keep-basic
   ```

   or:

   ```text
   sudo reset-factory
   ```

   After the DUT returns, use the console if SSH is unavailable.

   **Inspect factory-reset state**

   ```text
   show interfaces breakout current-mode
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<T0_PORTCHANNEL_PARENT>"
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|<T1_ROUTED_PARENT>"
   show interfaces status | grep -E "Ethernet(0|2|4|6)"
   show vlan brief
   show interfaces portchannel
   show ip interfaces
   ls /etc/sonic
   docker ps
   ```

   Interpret results by flavor: `keep-all-config` should preserve configuration; `only-config` resets configuration while retaining logs/files; `keep-basic` retains basic configuration while removing logs/files; default `reset-factory` removes test configuration, logs, and files as defined by the image.

   **Restore configuration after a reset**

   Recover management access:

   ```text
   config load_minigraph -y
   ```

   Upload the saved configuration from the controller:

   ```text
   scp ./config_db_before.json admin@<DUT_MGMT_IP>:/tmp/config_db_before.json
   ```

   On the DUT:

   ```text
   sudo cp /tmp/config_db_before.json /etc/sonic/config_db.json
   sudo config reload -y
   ```

   Verify:

   ```text
   show interfaces breakout current-mode
   show interfaces status
   show interfaces portchannel
   show ip interface
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.1
   ```

   If configuration cannot be restored from `config_db.json`, recreate it manually:

   ```text
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>

   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   ```

   Then reapply the T0 and T1 variant configuration and verify again.

   Set `STEP=restored`, capture state, and compare:

   ```text
   diff state_before.txt state_restored.txt
   ```

9. **Restore the original software image**

   If the DUT was upgraded, return to the original image:

   ```text
   sonic-installer list
   sudo sonic-installer set-default <ORIGINAL_IMAGE>
   sudo reboot
   ```

   Verify after reboot:

   ```text
   show version
   show interfaces breakout current-mode
   show interfaces portchannel
   show ip bgp summary
   ```

10. **Restore the original topology and perform final cleanup**

   Remove T1 test neighbor if one was created:

   ```text
   vtysh -c "configure terminal" -c "router bgp <DUT_ASN>" -c "no neighbor 10.0.0.1 remote-as <PEER_ASN>"
   ```

   Run this only if the T1 test neighbor was not part of the live `64` BGP sessions.

   Restore T0 live `PortChannel101`:

   ```text
   sudo config portchannel member del PortChannel101 <T0_CHILD1>
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> '<T0_ORIGINAL_MODE>' -f -y
   sudo config interface startup InterfaceName
   sudo config portchannel member add PortChannel101 InterfaceName
   sudo config interface breakout <T0_FANOUT_PARENT> '<T0_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Restore T1 live routed interface:

   ```text
   sudo config interface breakout <T1_ROUTED_PARENT> '<T1_ORIGINAL_MODE>' -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config interface breakout <T1_FANOUT_PARENT> '<T1_FANOUT_ORIGINAL_MODE>' -f -y
   ```

   Reapply the original T1 IP/IPv6/BGP configuration if required.

   Save and verify:

   ```text
   sudo config save -y
   show interfaces breakout current-mode
   show interfaces portchannel
   show ip interface
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.59
   ping -c 5 10.0.0.61
   ping -c 5 10.0.0.63
   ping -c 5 10.0.0.1
   ping -c 5 10.0.0.33
   ping -c 5 10.0.0.127
   ```

   Remove controller state files:

   ```text
   rm -f state_*.txt config_db_before.json
   ```

#### Expected result

- Reload, reboot, container restart, and image upgrade preserve breakout modes and live L3 configuration.
- T0 `PortChannel101` remains operational and T0 live uplinks remain established.
- T1 routed state remains operational and all `64` BGP sessions remain established.
- `keep-all-config` preserves breakout and test configuration.
- A factory reset with configuration removal returns the DUT to its default breakout mode and removes test VLAN/PortChannel/IP/BGP entries.
- Configuration restoration recreates `4x200G[100G]` breakout state and live traffic successfully.
- Final cleanup restores `InterfaceName`, `<T1_ROUTED_INTERFACE>`, both physical parents, and both fanout parents to their original modes.

### Test Case # 53 - VLAN sub-interface on breakout child, L3 forwarding and L2 isolation (T0 and T1)

**Topology:** T0 and T1 live topology; run the applicable variant only.  
**Breakout mode:** `4x200G[100G]`  
**Purpose:** Verify tagged IPv4/IPv6 forwarding, L2 isolation, MTU inheritance, and breakout dependency behavior for a VLAN sub-interface on a breakout child.

#### Prerequisites

- This test modifies live T0/T1 breakout state and adds temporary routed/VLAN sub-interfaces. Run only on an approved testbed or maintenance window with out-of-band access and a recovery plan.
- Record the original DUT/fanout breakout modes, `PortChannel101` membership, T1 routed IPv4/IPv6 and BGP configuration, and all live T0/T1 sessions before making changes.
- Confirm `InterfaceName` is a live member of `PortChannel101`, identify the physical T0/T1 parents, and verify all `64` T1 BGP sessions are `Established` before proceeding.
- Use a dedicated breakout child that is not a PortChannel member or VLAN member for `<SUB>`. Do not use `PortChannel101`, `Vlan100`, or `<T1_ROUTED_INTERFACE>` as the sub-interface parent.
- Confirm the peer interfaces, VLAN-capable test paths, and sibling link are available. Preserve original configuration until restoration and traffic checks succeed.

#### Test setup

- DUT breakout test mode: `4x200G[100G]`.
- DUT final restoration mode: `1x800G[400G]`.
- Sub-interface: `<SUB>` = `<PARENT_CHILD>.10` with VLAN ID `10`.
- DUT IPv4/IPv6: `10.10.10.1/24`, `2001:db8:10::1/64`.
- Peer IPv4/IPv6: `10.10.10.2/24`, `2001:db8:10::2/64`.
- Sibling routed child: `<SIBLING_CHILD>` = `<T0_CHILD2>` or `<T1_CHILD2>`.
- Peer sibling address: `172.16.4.0/31`; DUT sibling address: `172.16.4.1/31`.
- `<PEER_IF>` is the peer interface connected to `<PARENT_CHILD>`.
- `<PEER_IF4>` is the peer interface connected to `<SIBLING_CHILD>`.
- On Linux peers, VLAN sub-interface commands use `<PEER_IF>.10`.
- Do not place a breakout child that has a sub-interface directly under `PortChannel101` or under a VLAN member set.

#### Test procedure

1. **Record the live topology and current mode**

   On the DUT:

   ```bash
   show interfaces breakout current-mode
   show interfaces status
   show ip interfaces
   show ipv6 interfaces
   show vlan brief
   show interfaces portchannel
   show ip bgp summary
   redis-cli -n 4 KEYS 'VLAN_SUB_INTERFACE|*'
   ```

   Confirm the live T0 state:
   - `PortChannel101` exists and is `Up`.
   - `InterfaceName` is a live member of `PortChannel101`.
   - The live T0 peer addresses `10.0.0.57`, `10.0.0.59`, `10.0.0.61`, and `10.0.0.63` are reachable where applicable.
   - Peer `10.0.0.57` uses AS `64600`; the DUT uses AS `65100`.

   Confirm the live T1 state:
   - `<T1_ROUTED_INTERFACE>` is routed and has its live peer configuration.
   - `10.0.0.1` is reachable and belongs to AS `65200`.
   - `show ip bgp summary` shows all `64` expected sessions, and none is administratively disabled.

2. **Prepare the live T0 topology**

   For the T0 VLAN variant:
   - Select `<T0_PORTCHANNEL_PARENT>` and `<T0_FANOUT_PARENT>` from the live T0 topology.
   - Temporarily remove only the live dependencies required for breakout:

     ```bash
     sudo config portchannel member del PortChannel101 <T0_PORTCHANNEL_PARENT>
     sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_4x200G>" -f -y
     sudo config interface startup <T0_CHILD1>
     sudo config interface startup <T0_CHILD2>
     sudo config interface startup <T0_CHILD3>
     sudo config interface startup <T0_CHILD4>
     sudo config interface breakout <T0_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
     ```

   - Set `<PARENT_CHILD>` = `<T0_CHILD1>`.
   - Set `<SIBLING_CHILD>` = `<T0_CHILD2>`.
   - Leave `InterfaceName` out of `PortChannel101` until cleanup unless the live topology requires it as a recreated member.
   - Ensure `<PARENT_CHILD>` is not in `PortChannel101` or in a VLAN member set.

   For the T0 PortChannel variant:
   - Break out `<T0_PORTCHANNEL_PARENT>` and recreate the children.
   - Keep `InterfaceName` removed from `PortChannel101` before changing breakout.
   - Set `<PARENT_CHILD>` = one recreated child that is dedicated to the sub-interface test, for example `<T0_CHILD1>`.
   - Set `<SIBLING_CHILD>` = another recreated child, for example `<T0_CHILD2>`.
   - Re-add `InterfaceName` to `PortChannel101` only after the live parent/children are recreated, if `InterfaceName` is a recreated child and the topology permits it:

     ```bash
     sudo config portchannel member add PortChannel101 <T0_CHILD1>
     show interfaces portchannel
     ```

   - Do not use `PortChannel101` itself as `<SUB>`.
   - Do not put `<PARENT_CHILD>` in `PortChannel101` while testing its `.10` sub-interface.

3. **Prepare the live T1 topology**

   If testing T1, break out `<T1_ROUTED_PARENT>` and configure the fanout:

   ```bash
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup <T1_CHILD1>
   sudo config interface startup <T1_CHILD2>
   sudo config interface startup <T1_CHILD3>
   sudo config interface startup <T1_CHILD4>
   sudo config interface breakout <T1_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   ```

   Set `<PARENT_CHILD>` = `<T1_CHILD1>` and `<SIBLING_CHILD>` = `<T1_CHILD2>`.

   Preserve `<T1_ROUTED_INTERFACE>` and all live T1 routed/BGP configuration. Confirm that all `64` T1 BGP sessions remain present and established before proceeding:

   ```bash
   show ip bgp summary
   show ip bgp neighbors
   ```

4. **Verify breakout and prepare the sibling link**

   Verify the breakout state:

   ```bash
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces status
   ```

   Use `<T1_ROUTED_PARENT>` instead when running the T1 variant.

   Configure the sibling routed child on the DUT and peer:

   ```bash
   sudo config interface startup <SIBLING_CHILD>
   sudo config interface ip add <SIBLING_CHILD> 172.16.4.1/31
   ping -c 5 172.16.4.0
   ```

   On the peer, configure `<PEER_IF4>` with `172.16.4.0/31` and verify `172.16.4.1`.

   Start a sibling reachability monitor:

   ```bash
   nohup ping -i 0.2 172.16.4.0 > /tmp/ping_sibling.txt 2>&1 &
   ```

5. **Create and verify the VLAN sub-interface**

   Set the DUT sub-interface name:

   ```bash
   SUB=<PARENT_CHILD>.10
   ```

   Remove only test-incompatible dependencies from `<PARENT_CHILD>`:

   ```bash
   sudo config interface startup <PARENT_CHILD>
   sudo config subinterface add <PARENT_CHILD>.10 10
   sudo config interface ip add <PARENT_CHILD>.10 10.10.10.1/24
   sudo config interface ip add <PARENT_CHILD>.10 2001:db8:10::1/64
   ```

   Do not use `PortChannel101`, `Vlan100`, or `<T1_ROUTED_INTERFACE>` as `<SUB>` for this case.

   Create the matching peer sub-interface:

   ```bash
   sudo ip link add link <PEER_IF> name <PEER_IF>.10 type vlan id 10
   sudo ip addr replace 10.10.10.2/24 dev <PEER_IF>.10
   sudo ip -6 addr replace 2001:db8:10::2/64 dev <PEER_IF>.10
   sudo ip link set <PEER_IF>.10 up
   ```

   Verify the sub-interface:

   ```bash
   show subinterfaces status
   ip link show <PARENT_CHILD>.10
   show ip interfaces
   redis-cli -n 4 HGETALL "VLAN_SUB_INTERFACE|<PARENT_CHILD>.10"
   ```

6. **Verify tagged L3 forwarding**

   Run IPv4 and IPv6 reachability tests:

   ```bash
   ping -c 5 10.10.10.2
   ping6 -c 5 2001:db8:10::2
   ping -c 5 -s 1400 10.10.10.2
   ```

   Capture an ICMP frame on the peer physical interface:

   ```bash
   sudo tcpdump -nn -e -i <PEER_IF> -c 5 'vlan 10 and icmp'
   ```

   Confirm that the frame carries VLAN tag `10`.

   Verify counters and preserve live state:

   ```bash
   show interfaces counters -i <PARENT_CHILD>
   show interfaces counters -i <SIBLING_CHILD>
   show ip bgp summary
   show interfaces portchannel
   ```

7. **Verify untagged behavior and L2 isolation**

   For the untagged test, remove or bypass the peer `.10` interface and send ARP to `10.10.10.1`:

   ```bash
   sudo arping -I <PEER_IF> -c 3 10.10.10.1
   ```

   The DUT must not reply to the untagged request.

   Restore `<PEER_IF>.10`, send a tagged broadcast/ARP, and capture on the sibling peer:

   ```bash
   sudo tcpdump -nn -e -i <PEER_IF4> -c 5 -w /tmp/sibling.pcap 'vlan 10'
   sudo arping -I <PEER_IF>.10 -c 5 10.10.10.200
   ```

   Confirm that no VLAN 10 frame appears on `<PEER_IF4>` and that `<SIBLING_CHILD>` does not receive VLAN 10 traffic:

   ```bash
   tcpdump -nn -e -r /tmp/sibling.pcap 'vlan 10'
   portstat -i <SIBLING_CHILD>
   ```

8. **Verify administrative state and MTU inheritance**

   Shut down the sub-interface:

   ```bash
   sudo config interface shutdown <PARENT_CHILD>.10
   show subinterfaces status
   ping -c 3 10.10.10.2
   ping -c 3 172.16.4.0
   ```

   The sub-interface reachability must fail, while the sibling link remains reachable.

   Start the sub-interface:

   ```bash
   sudo config interface startup <PARENT_CHILD>.10
   wait_until 30 2 'ping -c 1 -W 1 10.10.10.2'
   ping -c 5 10.10.10.2
   ping -c 3 172.16.4.0
   ```

   Compare the sub-interface and parent MTU:

   ```bash
   ip link show <PARENT_CHILD>.10 | grep mtu
   ip link show <PARENT_CHILD> | grep mtu
   ```

   Both MTU values must match, for example `9100`.

9. **Verify breakout dependency while the sub-interface exists**

   Attempt to change the breakout parent to `2x400G[200G]` without force:

   ```bash
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_2x400G>" -y
   echo $?
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   redis-cli -n 4 KEYS 'VLAN_SUB_INTERFACE|*'
   ```

   Use `<T1_ROUTED_PARENT>` for the T1 variant.

   Record the result:
   - Preferred result: the command is rejected and the sub-interface remains in ConfigDB and in the kernel.
   - Image-dependent result: the command succeeds only after removing the sub-interface.
   - In no case may the sub-interface remain attached to a removed child port as a stale entry.

10. **Remove the sub-interface before changing breakout mode**

   Remove the DUT sub-interface addresses and sub-interface:

   ```bash
   sudo config interface ip remove <PARENT_CHILD>.10 10.10.10.1/24
   sudo config interface ip remove <PARENT_CHILD>.10 2001:db8:10::1/64
   sudo config subinterface del <PARENT_CHILD>.10
   ```

   If `config subinterface del` is unavailable, remove the ConfigDB entry directly:

   ```bash
   redis-cli -n 4 DEL "VLAN_SUB_INTERFACE|<PARENT_CHILD>.10"
   ```

   Remove the peer sub-interface:

   ```bash
   sudo ip link del <PEER_IF>.10
   ```

   Verify that the sub-interface is gone:

   ```bash
   show subinterfaces status
   redis-cli -n 4 KEYS 'VLAN_SUB_INTERFACE|*'
   ip link show <PARENT_CHILD>.10
   ```

   Change the breakout mode only after cleanup:

   ```bash
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_2x400G>" -f -y
   show interfaces breakout current-mode <T0_PORTCHANNEL_PARENT>
   show interfaces status
   ```

   Use `<T1_ROUTED_PARENT>` for the T1 variant.

11. **Clean up and restore the live topology**

   Stop the sibling ping monitor and inspect loss:

   ```bash
   pkill -SIGINT ping
   tail -3 /tmp/ping_sibling.txt
   ```

   Remove the temporary sibling routed link:

   ```bash
   sudo config interface ip remove <SIBLING_CHILD> 172.16.4.1/31
   ```

   Remove `172.16.4.0/31` from `<PEER_IF4>`.

   Restore T0 live state:

   ```bash
   sudo config interface breakout <T0_PORTCHANNEL_PARENT> "<DUT_KEY_1x800G>" -f -y
   sudo config interface breakout <T0_FANOUT_PARENT> "<FANOUT_KEY_1x800G>" -f -y
   sudo config portchannel member add PortChannel101 InterfaceName
   sudo config interface startup InterfaceName
   sudo config save -y
   ```

   Restore T1 live state:

   ```bash
   sudo config interface breakout <T1_ROUTED_PARENT> "<DUT_KEY_1x800G>" -f -y
   sudo config interface breakout <T1_FANOUT_PARENT> "<FANOUT_KEY_1x800G>" -f -y
   sudo config interface startup <T1_ROUTED_INTERFACE>
   sudo config save -y
   ```

   Run final live-state checks:

   ```bash
   show interfaces breakout current-mode
   show interfaces status
   show vlan brief
   show interfaces portchannel
   show ip bgp summary
   ping -c 5 10.0.0.57
   ping -c 5 10.0.0.1
   redis-cli -n 4 KEYS 'VLAN_SUB_INTERFACE|*'
   rm -f /tmp/ping_sibling.txt /tmp/sibling.pcap
   ```

#### Expected result

- `<PARENT_CHILD>.10` is `up/up` with VLAN `10` and exists in ConfigDB.
- IPv4, IPv6, and 1400-byte pings have zero loss.
- Peer captures show frames carrying VLAN tag `10`.
- Untagged ARP receives no reply.
- Tagged traffic does not appear on `<SIBLING_CHILD>` or `<PEER_IF4>`.
- Shutting down `<PARENT_CHILD>.10` stops sub-interface ping but does not stop the sibling ping.
- Starting `<PARENT_CHILD>.10` restores forwarding; sub-interface MTU equals the breakout-child MTU.
- A breakout mode change is rejected while the sub-interface exists or leaves no stale sub-interface entry.
- Removing the sub-interface before the mode change allows breakout configuration to succeed.
- T0 `PortChannel101` and live InterfaceName membership are restored; live T0 peers remain reachable.
- T1 `<T1_ROUTED_INTERFACE>` remains usable and all `64` BGP sessions remain established.
- Final physical and fanout modes are `1x800G[400G]`, with no VLAN 10 sub-interface left behind.

### Test Case # 54 - QoS/buffer on breakout child (T0 and T1)
#### Prerequisites

- Select a supported breakout-capable DUT parent and its mapped SONiC fanout parent; neither may be a management or reserved port.
- Use an approved maintenance window or isolated testbed. Record the original DUT/fanout breakout modes, cable lengths, QoS/PFC settings, interface membership, and operational status before making changes.
- Use the provisioned T0 VLAN/PortChannel or T1 routed path. Do not modify deployment-provided ARISTA peer configuration or disturb unrelated live links and BGP sessions.
- Confirm the platform/image supports the QoS SAI test harness and RPC syncd image before enabling `--qos_swap_syncd`; have a restoration path if RPC syncd setup fails.

#### Test setup

- DUT parent: `<InterfaceName>`; four breakout children: `<child1>` through `<child4>`.
- Fanout parent and mapped children: `<FanoutInterface>` and `<FanoutChild1>` through `<FanoutChild4>`.
- Initial mode: `4x200G[100G]`; transition mode: `2x400G[200G]`; recorded original mode: `<OriginalMode>`.
- Select one existing test path and its peer address: T0 VLAN, T0 PortChannel, or T1 routed. Use the existing addressing and peer configuration from the testbed.
- Record baseline output for `show interfaces status`, `show interfaces breakout current-mode <InterfaceName>`, `show queue counters <child>`, and the relevant CONFIG_DB QoS/buffer entries.
- For RPC coverage, use the supported QoS SAI test-runner and PTF topology. The repository QoS SAI harness supports `--qos_swap_syncd=true`; its fixtures swap in RPC syncd, create the SAI RPC SSH tunnel, and restore the default syncd/remove the tunnel during teardown.

#### Test procedure

1. **Apply and verify the initial breakout**

   Remove only DUT-side bindings that prevent breakout, then apply `4x200G[100G]` to the DUT parent and mapped SONiC fanout parent. Start the generated children on both devices, restore recorded cable-length metadata where applicable, and verify the mode and child interfaces with `show interfaces breakout current-mode <InterfaceName>` and `show interfaces status`.

2. **Establish the selected test path**

   Configure one DUT child at a time using the existing T0 VLAN, T0 PortChannel, or T1 routed setup. Pair it with the corresponding fanout child and verify peer reachability with `ping -c 5 <PEER_IP>`. For T1, also verify the expected BGP session remains `Established`. Do not create a second active test path or change peer-side production configuration.

3. **Configure and inspect QoS and buffers**

   On the selected child, run `sudo config qos reload --ports <child>` when supported by the image. Enable the requested PFC asymmetric setting only if supported and record its original value before changing it:

   ```text
   sudo pfc config asymmetric on <child>
   show pfc asymmetric <child>
   redis-cli -n 4 HGETALL "PORT_QOS_MAP|<child>"
   redis-cli -n 4 KEYS "BUFFER_PG|<child>|*"
   redis-cli -n 4 KEYS "BUFFER_QUEUE|<child>|*"
   ```

   Send DSCP-marked traffic through the selected test path (for example, `ping -Q 0x68 -c 20 <PEER_IP>` where supported). Verify that the expected queue counter increments with `show queue counters <child>`, and save the CONFIG_DB and ASIC queue-object baseline for comparison.

4. **Exercise QoS through syncd RPC**

   Run the topology-approved QoS SAI regression selection from `tests/qos/test_qos_sai.py` with `--qos_swap_syncd=true` on a supported testbed. Confirm in the test log that the RPC syncd/tunnel fixtures set up and tear down, and that the selected SAI QoS traffic and counter assertions pass. Do not manually replace the syncd container while the test harness is managing it. If the platform or image does not support this mode, record the RPC portion as not run and continue the regular QoS/buffer checks.

5. **Transition to the alternate breakout mode**

   Stop test traffic and remove only the temporary DUT child bindings that prevent reconfiguration. Apply `2x400G[200G]` on the DUT parent and mapped fanout parent, then start the resulting children and verify the new mode and interface list. Keep the approved live-peer protections in place throughout the transition.

6. **Verify cleanup of removed children and recreation of QoS state**

   Confirm the removed children are absent from `show interfaces status` and have no stale `PORT_QOS_MAP`, `BUFFER_PG`, or `BUFFER_QUEUE` entries in CONFIG_DB. Check queue counters and ASIC queue-object associations against the saved baseline; do not infer per-port cleanup from a global queue count alone. Start the recreated 400G children, reload QoS if supported, and verify their QoS/buffer entries and queue counters. Re-establish the same test path on one child and repeat peer reachability and DSCP-marked traffic checks.

7. **Restore the testbed**

   Stop test traffic; remove only test-created VLAN/PortChannel/IP bindings; restore the original PFC setting, DUT/fanout breakout modes, cable lengths, memberships, and QoS configuration. Save configuration only if required by the approved test procedure. Verify original connectivity, T0 LACP/VLAN state or T1 BGP state, and that the QoS SAI harness has restored default syncd and removed its RPC tunnel.

#### Expected result

- The selected breakout children have the expected QoS, buffer, and PFC state; DSCP-marked traffic reaches the peer and increments the mapped queue counter.
- In RPC-enabled runs, the QoS SAI harness establishes its syncd RPC path, completes the selected SAI QoS checks, and restores the default syncd/tunnel state during teardown. Unsupported RPC environments are explicitly recorded as not run, not as a pass.
- After the breakout transition, removed children have no stale CONFIG_DB QoS/buffer entries, queue counters, or ASIC queue associations; recreated 400G children receive valid QoS/buffer state and forward the test traffic.
- Cleanup restores the recorded DUT/fanout modes, memberships, PFC/QoS settings, and original T0/T1 connectivity without changes to deployment-provided peer configuration.

### Test Case # 55 - Service health (monit, containers, procdockerstatsd) during breakout child flap (T0 and T1)
#### Prerequisites

- Use a supported breakout-capable DUT port and its mapped fanout port in an approved testbed or maintenance window. The procedure intentionally interrupts the selected link 20 times.
- Record the original DUT and fanout breakout modes, cable lengths, port memberships, service/container state, and the selected peer path before making changes.
- Select one path only: the existing T0 VLAN, T0 PortChannel, or T1 routed path. Do not modify deployment-provided peer configuration or unrelated live links/BGP sessions.
- Ensure service logs and system-health commands are available on the image; obtain approval before saving configuration or changing BGP configuration.

#### Test setup

- DUT parent: `<InterfaceName>`; breakout children: `<child1>` through `<child4>`; fanout parent: `<FanoutInterface>`.
- Fanout child corresponding to the flapped DUT child: `<FanoutChild>`; flapped DUT child: `<PORT>`; neighbor address: `<PEER_IP>`.
- Breakout mode during test: `4x200G[100G]`; original DUT and fanout modes: `<DUT_ORIGINAL_MODE>` and `<FANOUT_ORIGINAL_MODE>`.
- Test path and values:
  - T0 VLAN: use the existing VLAN/path; `<PORT>` is the selected VLAN member child and `<PEER_IP>` is its existing peer address.
  - T0 PortChannel: use the existing PortChannel and LACP configuration; `<PORT>` is its selected child member and `<PEER_IP>` is the peer address.
  - T1 routed: use the existing routed child and peer; `<PORT>` is the selected child and `<PEER_IP>` is the routed peer address.
- Run commands on the DUT unless a command is explicitly identified as running on the fanout or peer.

#### Test procedure

1. **Apply and verify breakout**

   Remove only the existing DUT-side bindings that prevent breakout, then apply `4x200G[100G]` to `<InterfaceName>` and the matching mode to `<FanoutInterface>`. Start the four DUT and corresponding fanout children. Verify the mode with `show interfaces breakout current-mode <InterfaceName>` and confirm the children are present in `show interfaces status`. Restore recorded cable-length metadata where applicable.

2. **Select and validate the test path**

   Configure or restore only the selected testbed path using its existing T0 VLAN, T0 PortChannel, or T1 routed setup. Set `<PORT>` to the child carrying that path and pair it with `<FanoutChild>`. Verify `ping -c 5 <PEER_IP>`. For T0 PortChannel, verify `show interfaces portchannel` reports the expected LACP state; for T1, verify the expected BGP session is `Established`. Do not add a second test path.

3. **Capture service and traffic baselines**

   Capture service health and container start times. The start time is used to detect container restarts because SONiC containers are restarted by `systemd`:

   ```text
   sudo monit summary | tee /tmp/monit_before.txt
   sudo monit status | head -40
   show feature status | tee /tmp/feature_before.txt
   show feature autorestart | tee /tmp/autorestart_before.txt
   docker ps --format '{{.Names}} {{.Status}}' | sort | tee /tmp/docker_before.txt
   docker inspect -f '{{.Name}} {{.State.StartedAt}}' $(docker ps -q) | sort | tee /tmp/started_before.txt
   docker exec lldp supervisorctl status
   docker exec lldp cat /etc/supervisor/critical_processes
   systemctl show procdockerstatsd -p ActiveState -p SubState
   redis-cli -n 6 KEYS "DOCKER_STATS|*" | wc -l
   redis-cli -n 6 KEYS "PROCESS_STATS|*" | wc -l
   redis-cli -n 6 HGETALL "PROCESS_STATS|<pid>" | tee /tmp/pstats_before.txt
   show system-health summary
   ```

   Set `<pid>` to a key returned by `redis-cli -n 6 KEYS "PROCESS_STATS|*" | head -1`. Start continuous reachability monitoring and save its process ID: `nohup ping -i 0.2 <PEER_IP> > /tmp/ping_flap.txt 2>&1 & echo $! > /tmp/ping_flap.pid`.

4. **Flap the child 20 times**

   Record each flap and wait for link recovery before the next cycle:

   ```text
   for i in $(seq 20); do
     echo "flap $i $(date -u +%FT%T)"
     sudo config interface shutdown <PORT>
     wait_until 30 2 'redis-cli -n 0 HGET "PORT_TABLE:<PORT>" oper_status | grep -qx down' || { echo "flap $i FAILED: link did not go down"; break; }
     sudo config interface startup <PORT>
     wait_until 60 5 'redis-cli -n 0 HGET "PORT_TABLE:<PORT>" oper_status | grep -qx up && ping -c 1 -W 1 <PEER_IP>' || { echo "flap $i FAILED: link did not recover"; break; }
   done | tee /tmp/flap_loop.txt
   ```

   After every cycle, confirm neighbor recovery. For T1, verify BGP returns to `Established`; for T0 PortChannel, verify LACP returns to `Up`. After the final flap, poll until monit reports no failing service and the neighbor has recovered (timeout 60 seconds) before collecting service results:

   ```text
   wait_until 60 5 '! sudo monit summary | grep -qiE "not ok|fail|error|stopped|timeout|does not exist" && { show interfaces portchannel | grep -q "LACP(A)(Up)" || show ip bgp neighbors <PEER_IP> | grep -q "BGP state = Established"; }'
   ```

5. **Compare service health and traffic with baseline**

   ```text
   sudo monit summary | tee /tmp/monit_after.txt
   sudo monit summary | grep -iE "not ok|fail|error|stopped|timeout|does not exist"
   show feature status | diff /tmp/feature_before.txt -
   show feature autorestart | diff /tmp/autorestart_before.txt -
   docker ps --format '{{.Names}} {{.State}}' | sort | diff /tmp/docker_before.txt -
   docker inspect -f '{{.Name}} {{.State.StartedAt}}' $(docker ps -q) | sort | diff /tmp/started_before.txt -
   systemctl show procdockerstatsd -p ActiveState -p SubState
   redis-cli -n 6 KEYS "DOCKER_STATS|*" | wc -l
   redis-cli -n 6 KEYS "PROCESS_STATS|*" | wc -l
   redis-cli -n 6 HGETALL "PROCESS_STATS|<pid>" | diff /tmp/pstats_before.txt -
   show system-health summary
   sudo grep 'ERR monit' /var/log/syslog | tail -20
   show logging | grep -iE "monit|container_checker|critical_process|procdockerstatsd" | tail -30
   kill -SIGINT "$(cat /tmp/ping_flap.pid)"; tail -3 /tmp/ping_flap.txt
   ```

   The `PROCESS_STATS` diff is expected to show refreshed values (for example, an update time); the other baseline diffs and error searches should be empty. If `<pid>` no longer exists, select another current key and record it.

6. **Verify breakout and neighbor state**

   Confirm `show interfaces breakout current-mode <InterfaceName>` still reports `4x200G[100G]`, `redis-cli -n 4 HGETALL "BREAKOUT_CFG|<InterfaceName>"` is consistent with that mode, and all four children are `up/up`. Check the selected VLAN membership, PortChannel/LACP state, or T1 BGP state, then run `ping -c 5 <PEER_IP>`.

7. **Restore the testbed and remove temporary files**

   Remove only test-created VLAN/PortChannel/IP/BGP configuration, if any; restore original DUT and fanout breakout modes, cable lengths, memberships, and service-related settings. Do not remove pre-existing peer configuration. Save configuration only if required by the approved test procedure. Verify original connectivity and then remove test artifacts:

   ```text
   rm -f /tmp/monit_before.txt /tmp/monit_after.txt /tmp/feature_before.txt /tmp/autorestart_before.txt /tmp/docker_before.txt /tmp/started_before.txt /tmp/pstats_before.txt /tmp/ping_flap.txt /tmp/ping_flap.pid /tmp/flap_loop.txt
   ```

#### Expected result

- All 20 shutdown/startup cycles complete, and the neighbor recovers after each flap. T1 BGP returns to `Established` after each flap; T0 PortChannel LACP returns to `Up`.
- `monit` reports all services OK with no error matches; containers remain `Up` with unchanged start times; `show feature status` and `show feature autorestart` are unchanged; `procdockerstatsd` remains `active` and `running`.
- `DOCKER_STATS` and `PROCESS_STATS` contain entries and show refreshed values, `show system-health summary` reports `OK`, and no `monit` or `container_checker` alert is logged.
- The breakout mode remains `4x200G[100G]` throughout the flap test, all four children return `up/up`, and the selected VLAN, PortChannel, or BGP relationship remains intact.
- Cleanup restores the recorded DUT/fanout modes and original T0/T1 connectivity without altering deployment-provided peer configuration.

### Test Case # 56 - SRv6 uN SID, static route and dataplane forwarding through a breakout child (T0 and T1)
#### Prerequisites

- Use a supported SRv6-capable DUT and mapped fanout in an approved testbed or maintenance window. The case includes link flaps, a configuration reload, and breakout mode changes.
- Record the original DUT/fanout breakout modes, cable lengths, VLAN/PortChannel/routed configuration, and peer addresses. Ensure a recovery path is available before `config reload` or changing breakout mode.
- Select one path: T0 VLAN, T0 PortChannel, or T1 routed. Do not modify deployment-provided peer configuration or unrelated live links/BGP sessions.
- Confirm the image supports the SRv6 uN action, SAI programming, IPv6 forwarding, Scapy on the peer, and (for the T0 VLAN case) VLAN proxy ARP/NDP.
- Commands run on the DUT unless explicitly identified as running on the fanout or peer. Do not apply temporary test addresses to the peer when an existing testbed path is available.

#### Test setup

- DUT parent: `InterfaceName`; breakout children: `Ethernet0`, `Ethernet2`, `Ethernet4`, and `Ethernet6`; matching fanout parent: `<FANOUT_PORT>`.
- Egress path: `<L3_IF>` is `Vlan100`, the live `PortChannel101`, or `InterfaceName`; `<PORT>` is the corresponding egress child (`Ethernet0` or `Ethernet2`).
- Ingress path: `Ethernet4`, connected through the fanout to a test-owned PTF host (`<PEER_IF4>`). The DUT/PTF-host address pair on `Ethernet4` is test-owned and removed at cleanup. `<PEER_IF>` is a capture-only PTF/fanout port for the child carrying `<PORT>`. The ARISTA peer is never configured, and nothing is injected from it.
- `<PEER_IPV6>` is the deployment-provided live neighbor IPv6 address (`fc00::72` for T0 PortChannel, `fc00::2` for T1 routed, or the existing neighbor for T0 VLAN); `<DUT_MAC>` is the DUT MAC address of `Ethernet4` (obtain with `ip link show Ethernet4`). Record original DUT and fanout breakout modes for restoration.
- Test SID: locator `fcbb:bbbb:1::/48`, local uN SID `fcbb:bbbb:1::/48`, and next uSID route `fcbb:bbbb:2::/48`. Test traffic destination: `fcbb:bbbb:1:2::`.

#### Test procedure

1. **Apply and verify breakout**

   Apply `4x200G[100G]` to DUT parent `InterfaceName` and mapped fanout parent `<FANOUT_PORT>`. Start the four DUT and fanout children, restore recorded cable-length metadata where applicable, and verify the mode with `show interfaces breakout current-mode Ethernet0` and the child states with `show interfaces status`.

2. **Configure and validate the selected IPv6 path**

   Configure only the selected variant and its existing peer mapping:

   - **T0 VLAN:** configure VLAN 100 as in `SETUP-T0-VLAN` (section 6.3), with `Vlan100` using `192.168.100.1/24` and `2001:db8:100::1/64`; set `<PEER_IPV6>` to the existing peer address, `<L3_IF>` to `Vlan100`, and `<PORT>` to `InterfaceName`.
   - **T0 PortChannel:** use the live `PortChannel101` as in `SETUP-T0-PO` (section 6.3): record and remove its original member, add `Ethernet2` as the member, and restore the live DUT addresses `10.0.0.56/31` and `fc00::71/126`; set `<PEER_IPV6>` and `<PORT>` to `Ethernet2`.
   - **T1 routed:** configure `InterfaceName` as in `SETUP-T1` (section 6.3), with the live DUT addresses `10.0.0.0/31` and `fc00::1/126`; set `<PEER_IPV6>` to `fc00::2`, `<L3_IF>` and `<PORT>` to `Ethernet0`.

   Configure ingress child `Ethernet4` with a test-owned DUT/PTF-host pair (DUT `172.16.4.1/31` and `2001:db8:4::1/127`; PTF host `172.16.4.0/31` and `2001:db8:4::`). These addresses exist only on the DUT child and the PTF host. Verify `ping6 -c 5 <PEER_IPV6>` and `ping6 -c 5 2001:db8:4::` before proceeding.

3. **Configure and verify the locator and uN SID**

   Following `test_srv6_static_config.py::test_uN_config`, create the locator and SID, then verify FRR, APPL_DB, and ASIC_DB programming:

   ```text
   sonic-db-cli CONFIG_DB HSET "SRV6_MY_LOCATORS|loc1" prefix fcbb:bbbb:1:: func_len 0
   sonic-db-cli CONFIG_DB HSET "SRV6_MY_SIDS|loc1|fcbb:bbbb:1::/48" action uN decap_dscp_mode pipe
   wait_until 30 2 'vtysh -c "show running-config" | grep -q "sid fcbb:bbbb:1::/48 locator loc1 behavior uN" && sonic-db-cli APPL_DB hget "SRV6_MY_SID_TABLE:32:16:0:0:fcbb:bbbb:1::" action | grep -qx uN'
   vtysh -c "show running-config" | grep -E "locator loc1|sid fcbb:bbbb:1::/48 locator loc1 behavior uN"
   sonic-db-cli APPL_DB hget "SRV6_MY_SID_TABLE:32:16:0:0:fcbb:bbbb:1::" action
   redis-cli -n 1 KEYS "ASIC_STATE:SAI_OBJECT_TYPE_MY_SID_ENTRY:*"
   ```

4. **Install the uSID and blackhole routes**

   Following `test_srv6_dataplane.py` and `test_srv6_vlan_forwarding.py`, configure the route toward the next uSID through the selected variant and a blackhole route for the rest of the block:

   ```text
   sonic-db-cli CONFIG_DB HSET "STATIC_ROUTE|default|fcbb:bbbb:2::/48" nexthop <PEER_IPV6> ifname <L3_IF>
   sonic-db-cli CONFIG_DB HSET "STATIC_ROUTE|default|fcbb:bbbb::/32" blackhole true
   show ipv6 route fcbb:bbbb:2::/48
   show ipv6 route fcbb:bbbb::/32
   ```

   For T0 VLAN only, enable and verify VLAN proxy ARP/NDP: `sudo config vlan proxy_arp 100 enabled` and `sonic-db-cli CONFIG_DB HGET "VLAN_INTERFACE|Vlan100" proxy_arp`.

5. **Verify uSID dataplane forwarding**

   On the capture-only port `<PEER_IF>`, capture the shifted packet:

   ```text
   sudo tcpdump -nn -e -i <PEER_IF> -c 5 ip6 and dst fcbb:bbbb:2::
   ```

   On the PTF host connected to `Ethernet4`, send five packets to `fcbb:bbbb:1:2::`:

   ```text
   sudo python3 -c "from scapy.all import *; sendp(Ether(dst='<DUT_MAC>')/IPv6(src='2001:db8:4::', dst='fcbb:bbbb:1:2::', hlim=64)/ICMPv6EchoRequest(), iface='<PEER_IF4>', count=5)"
   ```

   Verify the packets arrive on `<PEER_IF>` with destination `fcbb:bbbb:2::` and hop limit decremented by one. Check `show interfaces counters -i Ethernet4,<PORT>` for the expected ingress and egress increments. Optionally repeat with an SRH using `IPv6ExtHdrSegmentRouting(addresses=['fcbb:bbbb:2::'], segleft=0)` after the IPv6 header.

6. **Verify forwarding recovery after an egress flap**
   

    Shut down `<PORT>` and poll until the port is operationally down and the route `fcbb:bbbb:2::/48` is no longer installed (inactive or removed), timeout 30 seconds:

    ```text
    sudo config interface shutdown <PORT>
    wait_until 30 2 'redis-cli -n 0 HGET "PORT_TABLE:<PORT>" oper_status | grep -qx down && ! vtysh -c "show ipv6 route fcbb:bbbb:2::/48" | grep -q "installed"'
    ```

    Repeat the traffic from step 5 and verify no packet arrives on `<PEER_IF>`. Start `<PORT>` and poll until the port is operationally up (for T0 PortChannel, also LACP `Up`) and the route is installed again, timeout 60 seconds:

    ```text
    sudo config interface startup <PORT>
    wait_until 60 5 'redis-cli -n 0 HGET "PORT_TABLE:<PORT>" oper_status | grep -qx up && vtysh -c "show ipv6 route fcbb:bbbb:2::/48" | grep -q "installed"'
    # T0 PortChannel only:
    wait_until 60 5 'show interfaces portchannel | grep -q "LACP(A)(Up)"'
    ```

    Verify `ping6 -c 5 <PEER_IPV6>`, then repeat the traffic and confirm forwarding resumes. Confirm the ASIC SID entry remains present with `redis-cli -n 1 KEYS "ASIC_STATE:SAI_OBJECT_TYPE_MY_SID_ENTRY:*"`.

   ```text
   wait_until 30 5 'redis-cli -n 0 EXISTS "ROUTE_TABLE:fcbb:bbbb:2::/48" | grep -qx 0'
   wait_until 60 5 'redis-cli -n 0 HGET "PORT_TABLE:<PORT>" oper_status | grep -qx up && ping6 -c 1 -W 1 <PEER_IPV6> && redis-cli -n 0 EXISTS "ROUTE_TABLE:fcbb:bbbb:2::/48" | grep -qx 1'
   ```

7. **Verify persistence across configuration reload**

   In the approved maintenance window, run `sudo config save -y`, then `sudo config reload -y` and wait for the DUT to recover (up to 180 seconds). Start any down children, verify `show interfaces breakout current-mode InterfaceName` reports `4x200G[100G]`, then repeat the SID checks from step 3 and dataplane forwarding from step 5.

8. **Verify route and SID behavior across child recreation**

   Remove the selected variant's test IP configuration and membership as needed, then change the DUT parent to `2x400G[200G]`. Verify `fcbb:bbbb:2::/48` is not installed while the route's egress child is absent, while the SID and both `STATIC_ROUTE|default|fcbb:bbbb:*` CONFIG_DB entries remain. Restore `4x200G[100G]`, start the children, reapply the same variant setup from step 2, and verify the route is installed and traffic from step 5 forwards again:

   ```text
   sudo config interface breakout InterfaceName "<DUT_KEY_2x400G>" -f -y
   show ipv6 route fcbb:bbbb:2::/48
   redis-cli -n 4 KEYS "STATIC_ROUTE|default|fcbb:bbbb:*"
   sudo config interface breakout InterfaceName "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup InterfaceName
   sudo config interface startup Ethernet2
   sudo config interface startup Ethernet4
   sudo config interface startup Ethernet6
   ```

9. **Remove test configuration and restore the topology**

   Delete the test SID and locator and the two test static routes. For T0 VLAN, remove the proxy ARP/NDP setting created for this test. Remove only test-created IP/VLAN configuration, including the test-owned IPv4/IPv6 addresses on `Ethernet4` and on the PTF host; for T0 PortChannel, remove the test member from `PortChannel101` and restore its recorded original member and IP (do not delete it). Restore the recorded DUT and fanout breakout modes, cable lengths, and memberships. Save only if required by the approved test procedure, then verify original connectivity and confirm no test-created `SRV6_*` or `STATIC_ROUTE|default|fcbb:*` entries remain.

   ```text
   sonic-db-cli CONFIG_DB DEL "SRV6_MY_SIDS|loc1|fcbb:bbbb:1::/48"
   sonic-db-cli CONFIG_DB DEL "SRV6_MY_LOCATORS|loc1"
   sonic-db-cli CONFIG_DB DEL "STATIC_ROUTE|default|fcbb:bbbb:2::/48"
   sonic-db-cli CONFIG_DB DEL "STATIC_ROUTE|default|fcbb:bbbb::/32"
   # T0 VLAN only, if this test added the setting:
   sonic-db-cli CONFIG_DB HDEL "VLAN_INTERFACE|Vlan100" proxy_arp
   # Remove only addresses and memberships created for this test:
   sudo config interface ip remove Ethernet4 172.16.4.1/31
   sudo config interface ip remove Ethernet4 2001:db8:4::1/127
   sudo config interface breakout InterfaceName '<DUT_ORIGINAL_MODE>' -f -y
   sudo config interface breakout <FANOUT_PORT> '<FANOUT_ORIGINAL_MODE>' -f -y
   show interfaces breakout current-mode InterfaceName
   sudo config save -y  # only when required by the approved test procedure
   ```

#### Expected result

- FRR, APPL_DB, and ASIC_DB show the locator and uN SID; the next-uSID route is installed through `<L3_IF>` and the block blackhole route is present.
- Five test packets are forwarded from `Ethernet4` through `<PORT>` with the destination shifted to `fcbb:bbbb:2::` and hop limit decremented by one.
- While `<PORT>` is down, the route is inactive and no packet is forwarded; after startup, the route and forwarding recover while the SID entry remains programmed.
- After configuration reload, the breakout mode, SID, routes, and dataplane forwarding recover. After child recreation, the egress route is absent while its child is absent and is restored when the child and test path are recreated.
- Cleanup removes the test-created SRv6/static-route configuration and restores recorded DUT/fanout settings and original T0/T1 connectivity without changing deployment-provided peer configuration.

### Test Case # 57 - MPLS pop, swap and push through breakout children (T1 and T0 PortChannel)
#### Prerequisites

- Use a supported MPLS-capable DUT and mapped fanout in an approved testbed or maintenance window. The procedure changes breakout modes, MPLS state, and routed/PortChannel configuration.
- Record the original DUT/fanout breakout modes, cable lengths, interface addresses, memberships, and MPLS state before making changes.
- Select T1 routed or T0 PortChannel. The repository `tests/mpls/test_mpls.py` suite runs on T1; T0 PortChannel is image dependent. T0 VLAN is not applicable because a VLAN interface does not carry MPLS labels.
- Confirm the image supports `config interface mpls` and that Scapy/tcpdump are available on the peer devices. Keep deployment-provided peer configuration unchanged.

#### Test setup

- DUT parent: `InterfaceName`; breakout children: `Ethernet0`, `Ethernet2`, `Ethernet4`, and `Ethernet6`; matching fanout parent: `<FANOUT_PORT>`.
- Ingress interface `<SRC_IF>`: `InterfaceName` for T1 or the live `PortChannel101` for T0 PortChannel. `<SRC_PEER>` is the deployment-provided live peer IPv4 address (`10.0.0.1` for T1, `10.0.0.57` for T0).
- Egress interface: `Ethernet4`, connected through the fanout to a test-owned PTF host (`<PEER_IF4>`). `<DST_PEER>` is the PTF host's test-owned address (`172.16.4.0`); the `172.16.4.0/31` DUT/PTF-host pair is created for this test and removed at cleanup. `<PEER_IF>` is a PTF capture/injection port for the child carrying `<SRC_IF>` (raw Scapy frames and tcpdump only, no IP configuration). The ARISTA peer is never configured, and nothing is injected from it.
- `<DUT_MAC>` is the DUT MAC address of `InterfaceName`, obtained with `ip link show Ethernet0`. Record the original DUT and fanout breakout modes for restoration.
- Use MPLS labels `1000001` (incoming/pushed) and `1000002` (swap result), and the test IP destination `192.168.0.1`.

#### Test procedure

1. **Apply and verify breakout**

   Apply `4x200G[100G]` to DUT parent `InterfaceName` and mapped fanout parent `<FANOUT_PORT>`. Start the four DUT and fanout children, restore recorded cable-length metadata where applicable, and verify the mode with `show interfaces breakout current-mode Ethernet0` and child status with `show interfaces status`.

2. **Configure the routed or PortChannel path**

   Configure only the selected variant:

   - **T1 routed:** apply `SETUP-T1` (section 6.3), assign the live DUT address `10.0.0.0/31` to `InterfaceName`, set `<SRC_IF>` to `Ethernet0`, and `<SRC_PEER>` to `10.0.0.1`.
   - **T0 PortChannel:** use the live `PortChannel101` as in `SETUP-T0-PO` (section 6.3): record and remove its original member, add `InterfaceName` as its member, restore `10.0.0.56/31`, set `<SRC_IF>` to `PortChannel101`, and `<SRC_PEER>` to `10.0.0.57`.

   Configure egress child `Ethernet4` with `172.16.4.1/31`; set `<DST_PEER>` to `172.16.4.0`. Verify `ping -c 5 <SRC_PEER>` and `ping -c 5 <DST_PEER>`.

3. **Enable and verify MPLS**

   Enable MPLS on `<SRC_IF>` and `Ethernet4`, then verify the ConfigDB state and kernel MPLS input setting:

   ```text
   sudo config interface mpls add <SRC_IF>
   sudo config interface mpls add Ethernet4
   redis-cli -n 4 HGETALL "INTERFACE|Ethernet4"
   # For T0 PortChannel, inspect PORTCHANNEL_INTERFACE|PortChannel101.
   sysctl net.mpls.conf.Ethernet4.input
   ```

   Confirm the MPLS field is `enable` on the ingress and egress interfaces and `net.mpls.conf.Ethernet4.input` is `1`.

4. **Verify MPLS pop**

   Following `test_pop_label` and `configs/label_pop_routes.j2`, install the label routes in SWSS and verify APPL_DB/ASIC_DB programming:

   ```text
   cat > /tmp/label_pop_routes.json <<'EOF'
   [
     {"LABEL_ROUTE_TABLE:1000001": {"nexthop": "<DST_PEER>", "ifname": "Ethernet4", "mpls_pop": "1", "weight": "1"}, "OP": "SET"},
     {"LABEL_ROUTE_TABLE:1000003": {"nexthop": "<SRC_PEER>", "ifname": "<SRC_IF>", "mpls_pop": "1", "weight": "1"}, "OP": "SET"}
   ]
   EOF
   docker exec -i swss swssconfig /dev/stdin < /tmp/label_pop_routes.json
   redis-cli -n 0 HGETALL "LABEL_ROUTE_TABLE:1000001"
   redis-cli -n 1 KEYS "ASIC_STATE:SAI_OBJECT_TYPE_INSEG_ENTRY:*"
   ```

   On `<PEER_IF4>`, capture `sudo tcpdump -nn -e -i <PEER_IF4> -c 3 icmp`. On `<PEER_IF>`, send three MPLS packets with label `1000001`:

   ```text
   sudo python3 -c "from scapy.all import *; sendp(Ether(dst='<DUT_MAC>')/MPLS(label=1000001, ttl=64)/IP(src='10.10.10.1', dst='10.10.10.2')/ICMP(), iface='<PEER_IF>', count=3)"
   ```

   Verify the frames on `<PEER_IF4>` have no MPLS header. Remove both label routes using `OP` `DEL` as in `configs/label_del_routes.j2` before continuing.

5. **Verify MPLS swap**

   Following `test_swap_label` and `configs/label_swap_routes.j2`, recreate `LABEL_ROUTE_TABLE:1000001` with `mpls_nh` `swap1000002` and `mpls_pop` `1`, then send the same three label-1000001 packets from step 4. Verify the egress frames on `<PEER_IF4>` carry MPLS label `1000002` and the TTL is decremented by one. Remove the label routes before continuing.

6. **Verify MPLS push**

   Following `test_push_label` and `configs/label_push_routes.j2`, install an IP route with a push label:

   ```text
   echo '{"ROUTE_TABLE:192.168.0.1": {"nexthop": "<DST_PEER>", "ifname": "Ethernet4", "mpls_nh": "push1000001", "weight": "1"}, "OP": "SET"}' > /tmp/label_push_routes.json
   docker exec -i swss swssconfig /dev/stdin < /tmp/label_push_routes.json
   ```

   On `<PEER_IF>`, send three IP packets to `192.168.0.1`:

   ```text
   sudo python3 -c "from scapy.all import *; sendp(Ether(dst='<DUT_MAC>')/IP(src='10.10.10.1', dst='192.168.0.1', ttl=64)/ICMP(), iface='<PEER_IF>', count=3)"
   ```

   Verify the frames on `<PEER_IF4>` carry MPLS label `1000001` and the IP TTL is decremented by one. Remove `ROUTE_TABLE:192.168.0.1` with `OP` `DEL`.

7. **Verify forwarding recovery after egress flap**

   
   Reinstall the swap route from step 5. Shut down `Ethernet4`, poll until `redis-cli -n 0 HGET "PORT_TABLE:Ethernet4" oper_status` is `down` (timeout 30 seconds), and resend the swap traffic; verify no frame arrives on `<PEER_IF4>` while the route remains in APPL_DB (`redis-cli -n 0 HGETALL "LABEL_ROUTE_TABLE:1000001"`). Start `Ethernet4`, poll until it is oper `up` and `ping -c 1 -W 1 <DST_PEER>` succeeds (timeout 60 seconds), verify `ping -c 5 <DST_PEER>`, and resend the traffic. Confirm the swapped frames are forwarded again.

   ```text
   wait_until 30 5 'redis-cli -n 0 HGET "PORT_TABLE:Ethernet4" oper_status | grep -qx down'
   wait_until 60 5 'redis-cli -n 0 HGET "PORT_TABLE:Ethernet4" oper_status | grep -qx up && ping -c 1 -W 1 <DST_PEER>'
   ```

8. **Verify MPLS state after child recreation**

   Remove any remaining label routes, disable MPLS on `<SRC_IF>` and `Ethernet4`, and remove the test address from `Ethernet4`. Change the parent to `2x400G[200G]`, check that removed child entries have no stale MPLS field, then restore `4x200G[100G]` and start all four children. Verify the recreated `Ethernet4` has no MPLS field by default:

   ```text
   sudo config interface mpls remove <SRC_IF>
   sudo config interface mpls remove Ethernet4
   sudo config interface ip remove Ethernet4 172.16.4.1/31
   sudo config interface breakout InterfaceName "<DUT_KEY_2x400G>" -f -y
   show interfaces breakout current-mode InterfaceName
   redis-cli -n 4 KEYS "INTERFACE|Ethernet*"
   sudo config interface breakout InterfaceName "<DUT_KEY_4x200G>" -f -y
   sudo config interface startup InterfaceName
   sudo config interface startup Ethernet2
   sudo config interface startup Ethernet4
   sudo config interface startup Ethernet6
   redis-cli -n 4 HGETALL "INTERFACE|Ethernet4"
   ```

9. **Remove test configuration and restore topology**

   Remove any remaining label/IP routes, disable MPLS on the test interfaces, remove test-created PortChannel membership/IP configuration, and restore the recorded DUT/fanout breakout modes, cable lengths, and memberships. Save only if required by the approved test procedure. Confirm no test label routes remain and the original path is operational; remove temporary route files.

   ```text
   sudo config interface mpls remove <SRC_IF>
   sudo config interface mpls remove Ethernet4
   sudo config interface ip remove Ethernet4 172.16.4.1/31
   # T1 routed: restore the recorded live address on the original routed interface; do not leave 10.0.0.0/31 on a test child.
   # T0 PortChannel: remove the test member, then restore the recorded original member and 10.0.0.56/31. Do not delete PortChannel101.
   sudo config portchannel member del PortChannel101 InterfaceName
   sudo config interface breakout InterfaceName '<DUT_ORIGINAL_MODE>' -f -y
   sudo config interface breakout <FANOUT_PORT> '<FANOUT_ORIGINAL_MODE>' -f -y
   show interfaces breakout current-mode InterfaceName
   redis-cli -n 0 KEYS "LABEL_ROUTE_TABLE:*"
   rm -f /tmp/label_pop_routes.json /tmp/label_push_routes.json
   ```

#### Expected result

- MPLS is enabled on the selected ingress and `Ethernet4` egress; the MPLS input setting is enabled on the egress.
- Pop: label `1000001` is programmed in APPL_DB/ASIC_DB and egress frames have no MPLS header.
- Swap: egress frames carry label `1000002` with TTL decremented by one. Push: egress frames carry label `1000001` and the IP TTL is decremented by one.
- With `Ethernet4` down, traffic is not forwarded and the swap route remains in APPL_DB; forwarding resumes after startup.
- After child recreation, removed interfaces have no stale MPLS state and the recreated child has MPLS disabled by default.
- Cleanup removes test label routes and restores the recorded DUT/fanout modes and original T0/T1 connectivity without changing deployment-provided peer configuration.

### Test Case # 58 - VRF create, bind, isolation, attributes and unbind on a breakout child T0
#### Prerequisites

- Use a supported VRF-capable DUT and mapped fanout in an approved testbed or maintenance window. The procedure changes breakout modes, addresses, VRF bindings, and route attributes.
- Record the original DUT/fanout breakout modes, cable lengths, VLAN/PortChannel/routed addresses, existing VRFs, and peer connectivity before making changes.
- Select one path: T0 VLAN, T0 PortChannel, or T1 routed. Do not modify deployment-provided peer configuration or unrelated live links/BGP sessions.
- Confirm the image supports VRFs, source-MAC and TTL attributes, and the required `redis-cli`, `vtysh`, Scapy, and `tcpdump` commands.
- Create `Vrf1` and `Vrf2` only if they do not already exist. Do not delete pre-existing VRFs or configuration during cleanup.

#### Test setup

- DUT parent: `InterfaceName`; breakout children: `Ethernet0`, `Ethernet2`, `Ethernet4`, and `Ethernet6`; matching fanout parent: `<FANOUT_PORT>`.
- `<L3_IF>` is the interface bound to `Vrf1`: `Vlan100`, the live `PortChannel101`, or `InterfaceName`. `<PEER_IF>` is a PTF capture/injection port for the selected path (tcpdump and raw Scapy only; the ARISTA peer is never configured or used to inject). `<PEER_IP>` is the neighbor on that path: `192.168.100.2` for T0 VLAN, or the deployment-provided live peer `10.0.0.57` (T0 PortChannel, DUT `10.0.0.56/31`) / `10.0.0.1` (T1, DUT `10.0.0.0/31`). `<L3_CIDR>` is the matching DUT address.
- `Ethernet4` is the secondary path in `Vrf2`, and `Ethernet6` is a second `Vrf1` path for the TTL test. Each connects through the fanout to a test-owned PTF host (`<PEER_IF4>` and `<PEER_IF6>`) with test-owned addresses `172.16.4.0/31` and `172.16.6.0/31`. These addresses are removed at cleanup.
- Record the selected path's existing IP/prefix and whether `Vrf1`/`Vrf2` already exist. These values determine which temporary configuration cleanup is permitted.

#### Test procedure

1. **Apply and verify breakout**

   Apply `4x200G[100G]` to DUT parent `InterfaceName` and mapped fanout parent `<FANOUT_PORT>`. Start the four DUT and fanout children, restore recorded cable-length metadata where applicable, and verify the mode with `show interfaces breakout current-mode Ethernet0` and child status with `show interfaces status`.

2. **Create and bind the VRFs**

   Create `Vrf1` and configure the selected path. Binding an interface to a VRF may flush its IP address, so add the recorded test IP after binding:

   - **T0 VLAN:** apply `SETUP-T0-VLAN` (section 6.3), create VLAN 100 and add `InterfaceName` as an untagged member; create `Vrf1`, bind `Vlan100` to it, and configure `192.168.100.1/24`.
   - **T0 PortChannel:** use the live `PortChannel101` as in `SETUP-T0-PO` (section 6.3): record and remove its original member, add `Ethernet2` as the member; create `Vrf1`, bind `PortChannel101`, and configure `10.0.0.56/31` and `fc00::71/126`.
   - **T1 routed:** apply `SETUP-T1` (section 6.3), create `Vrf1`, bind `InterfaceName`, and configure `10.0.0.0/31` and `fc00::1/126`.

   For T0 PortChannel and T1, the live BGP session on `<L3_IF>` leaves `Established` while the interface is in `Vrf1`; this is expected, and it must return to `Established` after the original binding is restored.

   Create `Vrf2` if needed and bind `Ethernet4` to it with `172.16.4.1/31`. Bind `Ethernet6` to `Vrf1` with `172.16.6.1/31`. Verify reachability to `<PEER_IP>`, `172.16.4.0`, and `172.16.6.0` from their respective VRFs.

3. **Verify VRF objects and bindings**

   Check the kernel, ConfigDB, APPL_DB, and ASIC_DB representations and confirm `<L3_IF>` is bound to `Vrf1`:

   ```text
   show vrf
   ip link show Vrf1
   ip link show <L3_IF> | grep master
   redis-cli -n 4 HGETALL "VRF|Vrf1"
   redis-cli -n 0 KEYS "VRF_TABLE:*"
   redis-cli -n 0 HGETALL "INTF_TABLE:<L3_IF>"
   redis-cli -n 1 KEYS "*VIRTUAL_ROUTER*"
   show ip interfaces
   ```

   Confirm `Vrf1` and `Vrf2` are present, `<L3_IF>` has `master Vrf1`, the interface table has `vrf_name Vrf1`, and ASIC_DB contains the default and test virtual routers.

4. **Verify neighbors, routes, and default-VRF isolation**

   Run the VRF reachability checks and add a test route in `Vrf1`:

   ```text
   ping -c 5 -I Vrf1 <PEER_IP>
   ping -c 5 -I Vrf2 172.16.4.0
   ip neigh show vrf Vrf1
   ping -c 3 <PEER_IP>
   vtysh -c "configure terminal" -c "ip route 10.60.0.0/24 172.16.6.0 vrf Vrf1"
   show ip route vrf Vrf1
   show ip route vrf Vrf2
   ```

   The ping to `<PEER_IP>` without `-I Vrf1` is expected to fail in the default VRF. For T1, also inspect `show ip bgp vrf Vrf1 summary` if a neighbor is configured in `Vrf1`.

5. **Verify isolation between VRFs**

   Confirm cross-VRF pings fail and no connected route leaks between `Vrf1` and `Vrf2`:

   ```text
   ping -c 3 -I Vrf1 172.16.4.0
   ping -c 3 -I Vrf2 <PEER_IP>
   ip route show vrf Vrf1 | grep 172.16.4
   ip route show vrf Vrf2 | grep -E "10\.0\.0\.|192\.168\.100"
   ```

6. **Verify the VRF source-MAC attribute**

   Set the source MAC for `Vrf1`, capture traffic on `<PEER_IF>`, and confirm the frames use the configured address while `Vrf2` continues using the default router MAC:

   ```text
   sudo redis-cli -n 4 HSET "VRF|Vrf1" src_mac 00:12:34:56:78:9a
   redis-cli -n 4 HGET "VRF|Vrf1" src_mac
   ```

   On the peer, run `sudo tcpdump -nn -e -i <PEER_IF> -c 3 icmp`; on the DUT run `ping -c 3 -I Vrf1 <PEER_IP>`. Then run `ping -c 3 -I Vrf2 172.16.4.0` and verify its source MAC remains the default router MAC. Remove the temporary attribute with `sudo redis-cli -n 4 HDEL "VRF|Vrf1" src_mac`.

7. **Verify TTL handling in the VRF**

   Set the `Vrf1` TTL action to `drop`, capture on `<PEER_IF6>`, and send packets from the peer of `<PEER_IF>` toward `10.60.0.1` using TTL 1 and TTL 2:

   ```text
   sudo redis-cli -n 4 HSET "VRF|Vrf1" ttl_action drop
   sudo python3 -c "from scapy.all import *; sendp(Ether(dst='<DUT_MAC>')/IP(src='<PEER_IP>', dst='10.60.0.1', ttl=1)/ICMP(), iface='<PEER_IF>', count=3)"
   sudo python3 -c "from scapy.all import *; sendp(Ether(dst='<DUT_MAC>')/IP(src='<PEER_IP>', dst='10.60.0.1', ttl=2)/ICMP(), iface='<PEER_IF>', count=3)"
   ```

   Capture with `sudo tcpdump -nn -i <PEER_IF6> -c 3 icmp`: TTL-1 traffic is dropped, while TTL-2 traffic is forwarded with TTL 1. Set `ttl_action` to `forward`, resend TTL-1 packets, and verify they are forwarded. Remove the temporary attribute with `sudo redis-cli -n 4 HDEL "VRF|Vrf1" ttl_action`.

8. **Verify unbind, rebind, and VRF deletion**

   Unbind `<L3_IF>` from `Vrf1`, verify its IP address and neighbors are flushed, then restore its test address in the default VRF and confirm reachability. Bind it to `Vrf1` again, restore its test address, and verify `ping -c 5 -I Vrf1 <PEER_IP>` succeeds. Remove the test address from `Ethernet4`, unbind it, and delete `Vrf2` only if this test created it. Verify only the expected VRF remains.

9. **Verify breakout change with a bound child**

   Change the parent to `2x400G[200G]` while `Vrf1` exists. Verify the removed child no longer has a `vrf_name` entry, `Vrf1` remains present, and `ip link show Vrf1` succeeds. Restore `4x200G[100G]`, start the four children, then repeat the selected-path binding and route/reachability checks. Confirm the recreated child is in the default VRF until it is explicitly bound.

10. **Remove test configuration and restore topology**

   Remove only the test-created route, IP addresses (including the PTF-host addresses), bindings, and VRFs; restore the recorded VLAN/PortChannel/routed setup, including the original `PortChannel101` member and IP and the live BGP session, DUT/fanout breakout modes, cable lengths, and memberships. Do not delete pre-existing VRFs or peer configuration. Save configuration only if required by the approved test procedure, then verify the original path and absence of test-created VRF objects.

#### Expected result

- `Vrf1` and `Vrf2` are represented in the kernel, ConfigDB, APPL_DB, and ASIC_DB; `<L3_IF>` is bound to `Vrf1`.
- VRF-scoped peer reachability works, default-VRF reachability to the `Vrf1` peer fails as expected, and the test route is present only in `Vrf1`.
- Cross-VRF reachability and route leakage are absent.
- `Vrf1` traffic uses the configured source MAC while `Vrf2` retains the default router MAC. TTL-1 packets are dropped with `ttl_action drop`, TTL-2 packets are forwarded, and TTL-1 packets are forwarded with `ttl_action forward`.
- Unbinding flushes the interface IP/neighbors; default-VRF reachability returns after the test address is restored, and VRF reachability returns after rebinding. A VRF survives breakout child recreation, while a recreated child defaults to the default VRF.
- Cleanup removes only test-created state and restores the recorded DUT/fanout modes and original T0/T1 connectivity without changing deployment-provided peer configuration.

### Test Case # 59 - VXLAN tunnel, VLAN-VNI map and VNET decap over breakout (T0 and T1)
This case uses an 800G DUT/fanout parent split into exactly two 400G children with the `2x400G[200G]` breakout mode. It follows the VXLAN decapsulation flow: `Ethernet4` is the VXLAN underlay child and `InterfaceName` is the overlay-side child (or the member of the live `PortChannel101` for the T0 PortChannel variant).
#### Prerequisites

- Use a supported VXLAN/VNET-capable DUT and mapped fanout with an 800G breakout-capable parent in an approved testbed or maintenance window. The procedure changes breakout modes, routes, tunnel/VNET state, and interface configuration.
- Record the original DUT/fanout breakout modes, cable lengths, VLAN/PortChannel/routed addresses, loopback address, and existing tunnel/VNET state before testing.
- Select the applicable path: T0 VLAN for VLAN-to-VNI decapsulation, T0 PortChannel or T1 routed for VNET decapsulation. T0 VLAN is not used for the VNET-bound interface variant.
- Confirm platform support before running each subtest: repository VNET decapsulation is supported only on Cisco-8000 and Mellanox ASICs; the T0 route-leak variant is Mellanox-specific.
- Do not modify deployment-provided peer configuration or unrelated live links/BGP sessions. Restore only test-created state and preserve pre-existing VXLAN/VNET entries.

#### Test setup

- DUT 800G parent: `InterfaceName`; breakout mode: `2x400G[200G]`; breakout children: `Ethernet0` and `Ethernet4`; matching fanout parent: `<FANOUT_PORT>` with matching fanout children `<FANOUT_CHILD0>` and `<FANOUT_CHILD4>`.
- `<LO_IP>` is the DUT `Loopback0` IPv4 address. `<DUT_MAC>` is the DUT MAC address of underlay child `Ethernet4` (obtain with `ip link show Ethernet4`).
- Underlay child: `Ethernet4`, connected through the fanout to a test-owned PTF host (`<PEER_IF4>`). DUT address `172.16.4.1/31`, PTF-host address `172.16.4.0/31`; both are created for this test and removed at cleanup. The ARISTA peer is never configured.
- Overlay path: T0 VLAN uses `Vlan100` and `InterfaceName`; T0 PortChannel uses the live `PortChannel101` with `Ethernet0`; T1 routed uses `Ethernet0`. `<PEER_IF>` is a PTF capture/injection port (tcpdump and raw Scapy only) for the overlay child. `<L3_IF>` is `Vlan100`, `PortChannel101`, or `Ethernet0` as applicable.
- Live overlay addressing: `<DUT_L3_CIDR>` and `<OVERLAY_HOST>` are `10.0.0.56/31` and `10.0.0.57` (T0 PortChannel) or `10.0.0.0/31` and `10.0.0.1` (T1 routed).
- `<PEER_MAC>` is the MAC address of the peer connected to the overlay path. Record which tunnel/VNET/route objects pre-exist so cleanup does not delete unrelated configuration.

#### Test procedure

1. **Apply and verify breakout**

   Configure the 800G DUT parent and mapped fanout parent in the requested two-way breakout mode. This is the primary breakout configuration for this test (not `4x200G[100G]`):

   ```text
   sudo config interface breakout InterfaceName "<DUT_KEY_2x400G>" -f -y
   sudo config interface startup InterfaceName
   sudo config interface startup Ethernet4
   sudo config interface breakout <FANOUT_PORT> "<FANOUT_KEY_2x400G>" -f -y
   sudo config interface startup <FANOUT_CHILD0>
   sudo config interface startup <FANOUT_CHILD4>
   show interfaces breakout current-mode InterfaceName
   show interfaces status | grep -E "Ethernet(0|4) "
   redis-cli -n 4 HGETALL "BREAKOUT_CFG|InterfaceName"
   ```

   Verify the DUT and fanout each show `2x400G[200G]`, exactly two 400G children are present and operational, and the original cable-length metadata is restored where applicable.

2. **Configure the selected overlay path and underlay**

   Configure only the selected variant:

   - **T0 VLAN:** apply `SETUP-T0-VLAN` (section 6.3), create VLAN 100, add `InterfaceName` as an untagged member, and configure `Vlan100` with `192.168.100.1/24`; the overlay host is `192.168.100.2`.
   - **T0 PortChannel:** use the live `PortChannel101` as in `SETUP-T0-PO` (section 6.3): record and remove its original member, add overlay child `InterfaceName`, and restore `10.0.0.56/31`; set `<L3_IF>` to `PortChannel101` and the overlay host to `10.0.0.57`.
   - **T1 routed:** apply `SETUP-T1` (section 6.3), configure `InterfaceName` with the live address `10.0.0.0/31`; set `<L3_IF>` to `Ethernet0` and the overlay host to `10.0.0.1`.

   Configure `Ethernet4` with `172.16.4.1/31` and verify `ping -c 5 172.16.4.0`. Record the original interface configuration for cleanup.

3. **Set the VXLAN UDP port**

   Following `vxlan_switch.j2`, set the switch VXLAN port in SWSS and allow the change to take effect:

   ```text
   echo '[{"SWITCH_TABLE:switch": {"vxlan_port": "4789"}, "OP": "SET"}]' > /tmp/vxlan.switch.json
   docker cp /tmp/vxlan.switch.json swss:/vxlan.switch.json
   docker exec swss sh -c "swssconfig /vxlan.switch.json"
   wait_until 30 2 'sonic-db-cli APPL_DB HGET "SWITCH_TABLE:switch" vxlan_port | grep -qx 4789'
   ```

4. **Verify T0 VLAN VXLAN decapsulation**

   For T0 VLAN only, following `test_vxlan_decap.py`, create the tunnel and map VLAN 100 to VNI 436 (base VNI 336 plus VLAN ID 100), then verify the ConfigDB/ASIC_DB objects:

   ```text
   echo '{"VXLAN_TUNNEL": {"tlVxlan": {"src_ip": "<LO_IP>", "dst_ip": "8.8.8.8"}}}' > /tmp/vxlan_db.tunnel.json
   echo '{"VXLAN_TUNNEL_MAP": {"tlVxlan|mapVlan100": {"vni": 436, "vlan": "Vlan100"}}}' > /tmp/vxlan_db.maps.json
   sonic-cfggen -j /tmp/vxlan_db.tunnel.json --write-to-db
   sonic-cfggen -j /tmp/vxlan_db.maps.json --write-to-db
   redis-cli -n 4 HGETALL "VXLAN_TUNNEL|tlVxlan"
   redis-cli -n 4 HGETALL "VXLAN_TUNNEL_MAP|tlVxlan|mapVlan100"
   show vxlan interface
   redis-cli -n 1 KEYS "ASIC_STATE:SAI_OBJECT_TYPE_TUNNEL*"
   ```

   On the peer of `<PEER_IF>`, capture `sudo tcpdump -nn -e -i <PEER_IF> -c 3 icmp`. On the peer of `Ethernet4`, send three VXLAN packets with outer source `8.8.8.8`, destination `<LO_IP>`, and VNI 436:

   ```text
   sudo python3 -c "from scapy.all import *; sendp(Ether(dst='<DUT_MAC>')/IP(src='8.8.8.8', dst='<LO_IP>')/UDP(sport=1234, dport=4789)/VXLAN(vni=436)/Ether(dst='<PEER_MAC>', src='00:11:22:33:44:55')/IP(src='192.168.100.50', dst='192.168.100.2')/ICMP(), iface='<PEER_IF4>', count=3)"
   ```

   Verify the inner frames appear on `<PEER_IF>` without the VXLAN header. Repeat with VNI 437, which has no map, and verify no frame is forwarded.

5. **Verify T0 PortChannel/T1 VNET decapsulation**

   For T0 PortChannel or T1 only, following `test_vnet_vxlan.py` and `test_vnet_decap.py`, create VNET `Vnet1`, bind `<L3_IF>`, and configure its neighbor:

   ```text
   cat > /tmp/vnet_cfg.json <<'EOF'
   {"VXLAN_TUNNEL": {"tunnel_v4": {"src_ip": "<LO_IP>"}},
    "VNET": {"Vnet1": {"vxlan_tunnel": "tunnel_v4", "vni": "10001", "peer_list": ""}}}
   EOF
   sudo config load /tmp/vnet_cfg.json -y
   sudo config interface ip remove <L3_IF> <DUT_L3_CIDR>
   redis-cli -n 4 HSET "<INTERFACE_TABLE>|<L3_IF>" vnet_name Vnet1
   sudo config interface ip add <L3_IF> <DUT_L3_CIDR>
   redis-cli -n 4 HSET "NEIGH|<L3_IF>|<OVERLAY_HOST>" family IPv4
   show vnet brief
   show vnet interfaces
   show vnet neighbors
   ```

   `<INTERFACE_TABLE>` is `INTERFACE` for T1 or `PORTCHANNEL_INTERFACE` for T0 PortChannel. Binding the live interface to `Vnet1` drops its BGP session until the original binding is restored at cleanup. Capture on `<PEER_IF>` with `sudo tcpdump -nn -e -i <PEER_IF> -c 3 icmp`; from the PTF host of `Ethernet4`, send three VXLAN packets with VNI 10001 carrying an inner packet for `<OVERLAY_HOST>`:

   ```text
   sudo python3 -c "from scapy.all import *; sendp(Ether(dst='<DUT_MAC>')/IP(src='8.8.8.8', dst='<LO_IP>')/UDP(sport=1234, dport=4789)/VXLAN(vni=10001)/Ether(dst='<DUT_MAC>', src='00:11:22:33:44:55')/IP(src='10.99.0.1', dst='<OVERLAY_HOST>')/ICMP(), iface='<PEER_IF4>', count=3)"
   ```

   Verify the decapsulated inner packets appear on `<PEER_IF>`. Record that this VNET decapsulation test is not applicable on unsupported ASICs.

6. **Verify T0 VNET route-leak behavior**

   On Mellanox T0 only, following `test_vnet_route_leak.py`, create `VNET_ROUTE_TUNNEL_TABLE:Vnet1:100.1.1.1/32` with endpoint `200.0.0.1`, verify it with `show vnet routes all`, and check each BGP neighbor using `show ip bgp neighbor <NEIGHBOR> advertised-routes`. Confirm `100.1.1.1/32` is not advertised, then remove the test route with `OP` `DEL`:

   ```text
   cat > /tmp/vnet_route.json <<'EOF'
   [{"VNET_ROUTE_TUNNEL_TABLE:Vnet1:100.1.1.1/32": {"endpoint": "200.0.0.1"}, "OP": "SET"}]
   EOF
   docker exec -i swss swssconfig /dev/stdin < /tmp/vnet_route.json
   show vnet routes all
   # Verify no BGP neighbor advertises 100.1.1.1/32.
   ```

   After the check, change the route operation to `DEL` and apply it through `swssconfig` before continuing.

7. **Verify forwarding recovery after overlay-child flap**

   
   Set `<PORT>` to `InterfaceName` for all variants (for T0 PortChannel, this is the `PortChannel101` member). Shut down `<PORT>`, poll until `redis-cli -n 0 HGET "PORT_TABLE:<PORT>" oper_status` is `down` (timeout 30 seconds), and resend the applicable packet from step 4 or 5; verify no frame appears on `<PEER_IF>`. Start `<PORT>`, poll until it is oper `up` (and, for T0 PortChannel, `LACP(A)(Up)`) (timeout 60 seconds), resend the packet, and verify forwarding resumes. Confirm the configured tunnel (`tlVxlan` or `tunnel_v4`) remains unchanged.

   ```text
   wait_until 30 5 'redis-cli -n 0 HGET "PORT_TABLE:<PORT>" oper_status | grep -qx down'
   wait_until 60 5 'redis-cli -n 0 HGET "PORT_TABLE:<PORT>" oper_status | grep -qx up'
   ```

8. **Verify overlay behavior after child recreation**

   Remove only the test VNET binding and IP/neighbor for the selected routed or PortChannel path, or the test VLAN membership for T0 VLAN. Temporarily return both 800G parents to single-port mode to remove the two breakout children:

   ```text
   sudo config interface breakout InterfaceName "<DUT_KEY_1x800G>" -f -y
   sudo config interface breakout <FANOUT_PORT> "<FANOUT_KEY_1x800G>" -f -y
   ```

   Verify the tunnel/map remain in ConfigDB and inspect `show vxlan interface`. Recreate the requested breakout and start both children on each device:

   ```text
   sudo config interface breakout InterfaceName "<DUT_KEY_2x400G>" -f -y
   sudo config interface startup InterfaceName
   sudo config interface startup Ethernet4
   sudo config interface breakout <FANOUT_PORT> "<FANOUT_KEY_2x400G>" -f -y
   sudo config interface startup <FANOUT_CHILD0>
   sudo config interface startup <FANOUT_CHILD4>
   ```

   Reapply the selected path and VNET binding if applicable, then repeat the corresponding packet check from step 4 or 5.

9. **Remove test configuration and restore topology**

   Remove test-created VNET route, tunnel, tunnel map, VNET binding, neighbor, VLAN/PortChannel/IP configuration, and VXLAN switch override. Restore the recorded DUT/fanout breakout modes, cable lengths, and memberships. Do not delete pre-existing objects. Save only if required by the approved test procedure, verify original connectivity, and confirm test-created `VXLAN_TUNNEL`, `VXLAN_TUNNEL_MAP`, `VNET`, and `VNET_ROUTE_TUNNEL_TABLE` entries are absent.

   ```text
   # Remove only objects created by this test/variant.
   redis-cli -n 4 DEL "VXLAN_TUNNEL_MAP|tlVxlan|mapVlan100"
   redis-cli -n 4 DEL "VXLAN_TUNNEL|tlVxlan"
   redis-cli -n 4 DEL "NEIGH|<L3_IF>|<OVERLAY_HOST>"
   redis-cli -n 4 HDEL "<INTERFACE_TABLE>|<L3_IF>" vnet_name
   redis-cli -n 4 DEL "VNET|Vnet1"
   redis-cli -n 4 DEL "VXLAN_TUNNEL|tunnel_v4"
   sudo config interface ip remove Ethernet4 172.16.4.1/31
   sudo config interface breakout InterfaceName '<DUT_ORIGINAL_MODE>' -f -y
   sudo config interface breakout <FANOUT_PORT> '<FANOUT_ORIGINAL_MODE>' -f -y
   show interfaces breakout current-mode InterfaceName
   rm -f /tmp/vxlan_db.tunnel.json /tmp/vxlan_db.maps.json /tmp/vxlan.switch.json /tmp/vnet_cfg.json /tmp/vnet_route.json
   ```

#### Expected result

- The DUT and mapped fanout 800G parents are configured in `2x400G[200G]` mode, with exactly two operational 400G children: `InterfaceName` and `Ethernet4` on the DUT.
- For T0 VLAN, `tlVxlan` and `mapVlan100` are present in ConfigDB, a tunnel object is programmed in ASIC_DB, VNI 436 traffic is decapsulated and forwarded as an inner frame, and unmapped VNI 437 traffic is dropped.
- For supported T0 PortChannel/T1 VNET runs, `Vnet1`, its interface binding, and neighbor are present; VNI 10001 traffic is decapsulated and the inner packet is forwarded on `<PEER_IF>`.
- On the supported Mellanox T0 route-leak variant, `100.1.1.1/32` is not advertised to BGP neighbors.
- The selected overlay path stops forwarding while `<PORT>` is down and recovers after startup; tunnel and VNET configuration remain intact. After child recreation, retained tunnel/VNET state works again when the interface path is restored.
- Cleanup removes only test-created VXLAN/VNET state and restores recorded DUT/fanout modes and original T0/T1 connectivity without changing deployment-provided peer configuration.

### Test case # 60 - VXLAN overlay ECMP routes, underlay ECMP, BFD, CRM and route advertisement over breakout children (T1 and T0 PortChannel)
**Topology:** T1; T0 PortChannel where supported (image dependent). T0 VLAN is not applicable.
**Breakout mode:** `4x200G[100G]`
**Purpose:** Verify VNET tunnel routes with two endpoints whose underlay paths use breakout children, including underlay ECMP, BFD, CRM usage, route advertisement, child flap/recreation, and cleanup. This follows `test_vxlan_ecmp.py` (`Test_VxLAN_underlay_ecmp`, `Test_VxLAN_ecmp_create`).

#### Prerequisites

- Use a supported T1 topology, or a T0 PortChannel image that supports this scenario. Do not run the T0 VLAN variant.
- Confirm the DUT and mapped fanout ports support the requested breakout mode and record their original breakout modes for cleanup.
- Confirm the underlay peers and overlay peer are available, and identify the BGP neighbor and profile required for route-advertisement checks.
- Identify any existing VXLAN, VNET, route, IP, or PortChannel configuration that must be preserved; use test-owned entries for this procedure.

#### Test setup

- Underlay paths: `InterfaceName` (or the live `PortChannel101` with member `Ethernet0` for T0 PortChannel) and `Ethernet2`.
- Overlay VNET interface: `Ethernet4`. `Ethernet6` is not used.
- `<DUT_MAC>`: MAC address from `ip link show Ethernet4 | grep link/ether`.
- `<UL_IF>`: `InterfaceName` for T1 or the live `PortChannel101` for T0 PortChannel. `<LO_IP>`: the address of `Loopback0`.
- Underlay peers: `<UL_PEER>` on `<UL_IF>` is the deployment-provided live peer (`10.0.0.1` for T1 with DUT `10.0.0.0/31`; `10.0.0.57` for T0 with DUT `10.0.0.56/31`; the DUT address is `<UL_DUT_CIDR>`). The second underlay path on `Ethernet2` goes through the fanout to a test-owned PTF host at `172.16.2.0` (DUT `172.16.2.1/31`), removed at cleanup. Tunnel endpoints: `200.0.0.1` and `200.0.0.2`. The ARISTA peer is never configured; `<PEER_IF>`, `<PEER_IF4>` and the capture points are PTF/fanout ports used for tcpdump and raw Scapy only.
- Overlay peer interface: `<PEER_IF4>`. Set `<PEER_IF>` to the peer-facing interface used for each underlay capture; set `<PROFILE>` and `<NEIGHBOR>` for the BGP advertisement check.
- Record `<FANOUT_PORT>`, `<DUT_ORIGINAL_MODE>`, and the fanout port's original mode before changing breakout.

#### Test procedure

1. Apply breakout mode on the DUT and the fanout: `sudo config interface breakout InterfaceName "<DUT_KEY_4x200G>" -f -y`, then `sudo config interface startup Ethernet0` (repeat for `Ethernet2`, `Ethernet4`, `Ethernet6`); `sudo config interface breakout <FANOUT_PORT> "<FANOUT_KEY_4x200G>" -f -y` (on the fanout); verify with `show interfaces breakout current-mode Ethernet0` and `show interfaces status`.
2. Configure the underlay and the neighbors:
   - T1 routed (apply `SETUP-T1`, 6.3): ensure `InterfaceName` carries the live `10.0.0.0/31`; `sudo config interface ip add Ethernet2 172.16.2.1/31`.
   - T0 PortChannel (apply `SETUP-T0-PO`, 6.3): on the live `PortChannel101`, record and remove its original member, `sudo config portchannel member add PortChannel101 InterfaceName`, restore `sudo config interface ip add PortChannel101 10.0.0.56/31`; `sudo config interface ip add Ethernet2 172.16.2.1/31`.
   - Peers: `<UL_PEER>` on `<UL_IF>` and the PTF host `172.16.2.0` on `Ethernet2`; `ping -c 5 <UL_PEER>`, `ping -c 5 172.16.2.0`.
   - Underlay ECMP route to the endpoints `200.0.0.1` and `200.0.0.2`: `vtysh -c "configure terminal" -c "ip route 200.0.0.0/24 <UL_PEER>" -c "ip route 200.0.0.0/24 172.16.2.0"`; `show ip route 200.0.0.1` (two nexthops).
3. Create the VXLAN tunnel and the VNET (the JSON of `create_vxlan_tunnel` and `create_vnets`) and bind `Ethernet4` to it:

   ```text
   cat > /tmp/vnet_ecmp.json <<'EOF'
   {"VXLAN_TUNNEL": {"tunnel_v4": {"src_ip": "<LO_IP>"}},
    "VNET": {"Vnet-0": {"vxlan_tunnel": "tunnel_v4", "vni": "10000", "peer_list": "", "advertise_prefix": "false", "overlay_dmac": "<OVERLAY_DMAC>"}}}
   EOF
   sudo config load /tmp/vnet_ecmp.json -y
   redis-cli -n 4 HSET "INTERFACE|Ethernet4" vnet_name Vnet-0
   sudo config interface ip add Ethernet4 172.16.4.1/31
   redis-cli -n 4 HSET "NEIGH|Ethernet4|172.16.4.0" family IPv4
   show vnet brief
   ```

4. Create the tunnel route with two endpoints in the SWSS container (JSON of `create_single_route`; add `"endpoint_monitor": "200.0.0.1,200.0.0.2"` for the BFD variant):

   ```text
   cat > /tmp/vnet_route.json <<'EOF'
   [{"VNET_ROUTE_TUNNEL_TABLE:Vnet-0:100.1.1.1/32": {"endpoint": "200.0.0.1,200.0.0.2"}, "OP": "SET"}]
   EOF
   docker exec -i swss swssconfig /dev/stdin < /tmp/vnet_route.json
   show vnet routes all
   redis-cli -n 0 KEYS "VNET_ROUTE_TUNNEL_TABLE:*"
   ```

5. Send overlay traffic with different source ports (`test_vxlan_random_hash`, `test_vxlan_varying_src_ip`) and capture the VXLAN packets on both underlay paths: on the peer of `InterfaceName` and the peer of `Ethernet2` `sudo tcpdump -nn -i <PEER_IF> -c 20 udp port 4789`; on the peer of `Ethernet4`:

   ```text
   sudo python3 -c "from scapy.all import *; [sendp(Ether(dst='<DUT_MAC>')/IP(src='172.16.4.0', dst='100.1.1.1')/UDP(sport=1000+i, dport=2000)/Raw(b'x'*20), iface='<PEER_IF4>') for i in range(100)]"
   ```

   The captured packets have the outer destination `200.0.0.1` or `200.0.0.2`, UDP port `4789`, VNI `10000` and the inner packet to `100.1.1.1`. Both underlay children carry packets (ECMP); `show interfaces counters -i InterfaceName,Ethernet2,Ethernet4`.
6. Underlay child flap (`test_vxlan_underlay_ecmp`, `test_underlay_portchannel_shutdown`, `test_vxlan_ecmp_switchover`): `sudo config interface shutdown Ethernet2`, poll until `redis-cli -n 0 HGET "PORT_TABLE:Ethernet2" oper_status` is `down` (timeout 30 seconds), `show ip route 200.0.0.1` (one nexthop), repeat step 5 (all packets leave on `<UL_IF>`, no loss to the tunnel route: `show vnet routes all` is unchanged); `sudo config interface startup Ethernet2`, poll until `Ethernet2` is oper `up` and `ping -c 1 -W 1 172.16.2.0` succeeds (timeout 60 seconds), `ping -c 5 172.16.2.0`, `show ip route 200.0.0.1` (two nexthops), repeat step 5 (both paths again). BFD variant: `show bfd summary` (the endpoint `200.0.0.2` is `Down` while the path is down and `Up` after it) and, for TSA (`test_vxlan_bfd_tsa.py`), `sudo TSA` and `sudo TSB`, `show vnet routes all` (the endpoint is withdrawn in TSA and restored with TSB).
7. Modify the route (`test_vxlan_modify_route_different_endpoint`, `test_vxlan_remove_all_route`): set the route with one endpoint (`"endpoint": "200.0.0.1"`, `OP` `SET`), repeat step 5 (all packets use `200.0.0.1`); remove it (`OP` `DEL`, `show vnet routes all` has no `100.1.1.1/32`, `redis-cli -n 0 KEYS "VNET_ROUTE_TUNNEL_TABLE:*"` is empty), repeat step 5 (no VXLAN packet); create it again.
8. CRM (`test_vxlan_crm.py`): `crm config polling interval 1`; `crm show resources all | grep -E "ipv4_route|nexthop_group|nexthop_group_member"` before and after the creation of 100 routes (a loop of `VNET_ROUTE_TUNNEL_TABLE:Vnet-0:100.1.<i>.1/32` with the endpoints of step 4 loaded with `swssconfig`); the `used` counters increase and return to the first values after the `DEL` of the routes.
9. Route advertisement (`test_vxlan_route_advertisement.py`, `test_vnet_bgp_route_precedence.py`, T1): add `"adv_prefix": "100.1.0.0/24"` and `"profile": "<PROFILE>"` to the route of step 4 (the profile with a BGP community is defined in `BGP_PROFILE_TABLE`); `vtysh -c "show ip bgp 100.1.0.0/24"`; `show ip bgp neighbor <NEIGHBOR> advertised-routes` (the prefix with the community); `sudo config interface shutdown <both underlay children>` (the endpoints are down: the advertised prefix is withdrawn with BFD) and `startup` (it returns).
10. Recreate the underlay child: `sudo config interface ip remove <UL_IF> <UL_DUT_CIDR>` (T0 PortChannel: remove the member `sudo config portchannel member del PortChannel101 InterfaceName` after the IP removal; keep `PortChannel101` itself); `sudo config interface breakout Ethernet0 "<DUT_KEY_2x400G>" -f -y`; `show ip route 200.0.0.1` (one nexthop through `Ethernet2`); `show vnet routes all` (the route has the two endpoints); repeat step 5 (all packets use `Ethernet2`); restore `sudo config interface breakout Ethernet0 "<DUT_KEY_4x200G>" -f -y`, `sudo config interface startup` on the four children, apply the underlay of step 2 again, and repeat step 5 (both paths again).
11. Cleanup: `docker exec -i swss swssconfig /dev/stdin <<< '[{"VNET_ROUTE_TUNNEL_TABLE:Vnet-0:100.1.1.1/32": {}, "OP": "DEL"}]'`; `redis-cli -n 4 DEL "NEIGH|Ethernet4|172.16.4.0"`; `sudo config interface ip remove Ethernet4 172.16.4.1/31`; `redis-cli -n 4 HDEL "INTERFACE|Ethernet4" vnet_name`; `redis-cli -n 4 DEL "VNET|Vnet-0"`; `redis-cli -n 4 DEL "VXLAN_TUNNEL|tunnel_v4"`; `vtysh -c "configure terminal" -c "no ip route 200.0.0.0/24 <UL_PEER>" -c "no ip route 200.0.0.0/24 172.16.2.0"`; remove the test IPs and restore the live underlay (`sudo config interface ip remove <UL_IF> <UL_DUT_CIDR>`, `sudo config interface ip remove Ethernet2 172.16.2.1/31`; for T0 PortChannel `sudo config portchannel member del PortChannel101 InterfaceName`, then restore the recorded original member and `10.0.0.56/31`; do not delete `PortChannel101`; for T1 restore the recorded live address on the original routed interface); `sudo config interface breakout Ethernet0 "<DUT_KEY_1x800G>" -f -y`; `sudo config save -y`; `show interfaces breakout current-mode Ethernet0`; `rm -f /tmp/vnet_ecmp.json /tmp/vnet_route.json`; restore the fanout port: `sudo config interface breakout <FANOUT_PORT> "<FANOUT_KEY_1x800G>" -f -y` (on the fanout, use the original mode of the fanout).

#### Expected result

- Step 2: `show ip route 200.0.0.1` has two nexthops.
- Step 4: `show vnet routes all` lists `100.1.1.1/32` with both endpoints.
- Step 5: VXLAN packets (UDP 4789, VNI 10000) leave on both underlay children, and the sum of packets observed on the two children equals the number sent.
- Step 6: With one underlay child down, all packets use the other child without losing the VNET route; both children are used again after `startup`. For the BFD variant, endpoint state follows the path. For TSA, the endpoint is withdrawn in TSA and restored with TSB.
- Step 7: Traffic follows the configured endpoint list and stops after the route is removed.
- Step 8: CRM counters increase when routes are added and return to their initial values after route removal.
- Step 9: The prefix is advertised with the configured community while an endpoint is up and withdrawn when all endpoints are down.
- Step 10: While `InterfaceName` is removed, traffic uses `Ethernet2` and the VNET route remains; ECMP returns after the child is recreated.
- After cleanup, no test-created `VNET`, `VXLAN_TUNNEL`, or `VNET_ROUTE_TUNNEL_TABLE` entry remains, and the DUT and fanout breakout modes are restored to their recorded original values.

### Test case # 61 - T0 LAG/MCLAG hashing and failover over breakout children

**Topology:** T0 PortChannel with the existing live T0 path as the protected baseline. Run MCLAG checks only when the T0 peer/fanout topology already provides a supported MCLAG domain; otherwise mark MCLAG-specific checks **NOT APPLICABLE** and report only LAG coverage.
**Breakout mode:** `4x200G[100G]`, following the T0 breakout path used in Test Case #15.
**Purpose:** Verify that T0 breakout children can be members of a multi-member LAG, that flows hash across active members, and that forwarding recovers after member failover; verify MCLAG state/failover when the existing T0 peer topology supports it.

#### Prerequisites

- Run only on an approved T0 testbed or maintenance window with out-of-band access and a documented recovery plan. Follow the baseline capture and restoration pattern in Test Case #15, but select a dedicated isolated test parent that is not the physical parent of live `InterfaceName`, is not a management/reserved port, and does not carry production traffic.
- Preserve live `PortChannel101`, peer `10.0.0.57` (AS `64600`), the DUT AS, and all deployment-provided peer configuration as required by Test Cases #15 and #17. Use an explicitly designated, test-owned T0 PortChannel and only isolated links for hash/failover operations.
- Confirm the platform/image supports `4x200G[100G]` and LACP. For MCLAG coverage, confirm that the selected T0 peer/fanout path is already provisioned as an MCLAG domain and that its documented health commands are available. Do not create, modify, or remove the deployed MCLAG domain or peer link.
- Select at least two breakout children that are independently connected to the designated T0 test LAG/peer path. Record physical-to-child/fanout mappings, original breakout modes, PortChannel membership, VLAN/IP configuration, LACP state, MCLAG domain state, and peer-link state.
- Confirm the test PortChannel has at least two active members so hash distribution can be observed. Confirm the peer/traffic-generator configuration is pre-provisioned and compatible with the T0 LAG/MCLAG mode; do not change peer configuration as part of this test.
- Define the accepted failover interruption/loss threshold before starting. Use enough distinct flow tuples to exercise the platform's configured hash keys; do not require equal packet counts per member.
- Save all original state. Do not create, modify, or remove unrelated MCLAG domains, peer links, VLANs, or production PortChannels.

#### Test setup

- T0 DUT AS: `65100`; protected live PortChannel: `PortChannel101`; live member: `InterfaceName`; live peer: `10.0.0.57`, AS `64600` (baseline values from Test Case #15).
- DUT physical parent: `<T0_TEST_PARENT>`; matching SONiC fanout parent: `<T0_FANOUT_PARENT>`; breakout children: `<T0_CHILD1>`–`<T0_CHILD4>`; matching fanout children: `<FANOUT_CHILD1>`–`<FANOUT_CHILD4>`.
- Test-owned multi-member LAG: `<T0_TEST_LAG>`; its mapped peer/traffic-generator ports and pre-provisioned MCLAG LAG/domain (if applicable): `<T0_PEER_PORTS>` / `<T0_PEER_LAG>` / `<MCLAG_DOMAIN>` / `<PEER_LINK>`. Peer-side test LAG/MCLAG configuration must be provisioned and approved before this procedure; do not change it during the test.
- Use the testbed's approved T0 VLAN/PortChannel traffic path and existing peer addresses; do not move or reconfigure the live `PortChannel101` IP/BGP state.
- Approved maximum failover interruption/loss: `<MAX_INTERRUPTION>` / `<MAX_PACKET_LOSS>`.
- Record the platform-specific MCLAG status command and the traffic-generator/PTF test used.

#### Test procedure

1. **Record and validate baseline**

   ```text
   show interfaces portchannel
   show ip interface
   show ip bgp summary | grep 10.0.0.57
   ping -c 5 10.0.0.57
   show interfaces breakout
   show interfaces breakout current-mode <T0_TEST_PARENT>
   show interfaces breakout current-mode <T0_FANOUT_PARENT>
   sonic-db-cli CONFIG_DB KEYS "PORTCHANNEL_MEMBER|PortChannel101|*"
   sonic-db-cli CONFIG_DB KEYS "PORTCHANNEL_MEMBER|<T0_TEST_LAG>|*"
   sonic-db-cli APPL_DB KEYS "LAG_MEMBER_TABLE:<T0_TEST_LAG>:*"
   ```

   Confirm `InterfaceName` is still the expected live `PortChannel101` member and that the T0 peer remains `Established`. Record MCLAG state using the T0 platform's documented status command (for example, `show mclag brief` only if supported). If the selected T0 topology has no MCLAG domain, mark MCLAG-specific checks **NOT APPLICABLE**; do not treat ordinary LACP status as MCLAG coverage.

2. **Break out the isolated test parents and create the test LAG**

   Following Test Case #15, verify the T0 test parent's and mapped fanout parent's advertised modes, then remove only test-owned LAG dependencies that block breakout. Do not remove or alter the protected `PortChannel101` member. Break out only the isolated test links and start the resulting children:

   ```text
   sudo config interface breakout <T0_TEST_PARENT> "<DUT_KEY_4x200G>" -f -y
   sudo config interface breakout <T0_FANOUT_PARENT> "<FANOUT_KEY_4x200G>" -f -y
   sudo config interface startup <T0_CHILD1>
   sudo config interface startup <T0_CHILD2>
   sudo config interface startup <T0_CHILD3>
   sudo config interface startup <T0_CHILD4>
   sudo config interface startup <FANOUT_CHILD1>
   sudo config interface startup <FANOUT_CHILD2>
   sudo config interface startup <FANOUT_CHILD3>
   sudo config interface startup <FANOUT_CHILD4>
   ```

   Following the multi-member PortChannel pattern in Test Case #31, add at least two mapped DUT children to the test-owned LAG and configure the corresponding peer/fanout side only if it is test-owned and approved. Do not change the live peer's deployment-provided PortChannel/MCLAG configuration:

   ```text
   sudo config portchannel add <T0_TEST_LAG>
   sudo config portchannel member add <T0_TEST_LAG> <T0_CHILD1>
   sudo config portchannel member add <T0_TEST_LAG> <T0_CHILD2>
   sudo config portchannel member add <T0_TEST_LAG> <T0_CHILD3>
   sudo config portchannel member add <T0_TEST_LAG> <T0_CHILD4>
   ```

   Do not assume a universal CLI syntax for creating an MCLAG domain; this case verifies an already-provisioned T0 MCLAG path and preserves its domain/peer-link configuration.

3. **Verify LAG/MCLAG membership and baseline forwarding**

   ```text
   show interfaces portchannel | grep -E "<T0_TEST_LAG> "
   show interfaces portchannel | grep -E "PortChannel101 "
   show interfaces status
   sonic-db-cli CONFIG_DB KEYS "PORTCHANNEL_MEMBER|<T0_TEST_LAG>|*"
   sonic-db-cli APPL_DB KEYS "LAG_MEMBER_TABLE:<T0_TEST_LAG>:*"
   ```

   Verify all expected breakout children are attached and active, LACP is synchronized, and the pre-existing T0 MCLAG domain/peer link is healthy where applicable. Confirm the protected `PortChannel101` and peer `10.0.0.57` remain operational. Generate a baseline bidirectional test flow and confirm end-to-end forwarding before hash/failover testing.

4. **Verify hash distribution across active breakout members**

   Capture a starting counter snapshot, send a sustained set of flows with distinct source/destination IP addresses and transport ports using the approved traffic generator/PTF test in both directions, then capture the ending snapshot:

   ```text
   # Before traffic
   show interfaces counters -i <T0_CHILD1>,<T0_CHILD2>,<T0_CHILD3>,<T0_CHILD4>
   show interfaces portchannel | grep -E "<T0_TEST_LAG> "

   # After traffic
   show interfaces counters -i <T0_CHILD1>,<T0_CHILD2>,<T0_CHILD3>,<T0_CHILD4>
   show interfaces portchannel | grep -E "<T0_TEST_LAG> "
   ```

   Compare counter deltas per member. Verify that every active member carries traffic over the multi-flow sample and that aggregate traffic/flow loss remains within the pre-approved limits. Record the flow tuples, configured hash policy, counter deltas, and any platform-specific reason a member may not be selected. Do not require an even split for a finite sample.

5. **Verify single-member failover and recovery**

   Keep the multi-flow traffic running. Shut down one active breakout child, verify traffic remains available over surviving member(s), then restore the child:

    ```text
   sudo config interface shutdown <T0_CHILD1>
   show interfaces portchannel | grep -E "(<T0_TEST_LAG>|PortChannel101) "
   show interfaces counters -i <T0_CHILD2>,<T0_CHILD3>,<T0_CHILD4>

   sudo config interface startup <T0_CHILD1>
   show interfaces portchannel | grep -E "(<T0_TEST_LAG>|PortChannel101) "
   ```

   Record interruption and packet loss against the limits defined before testing. Confirm the recovered child rejoins LACP, the protected live T0 peer remains reachable, and the MCLAG domain remains healthy where applicable.

6. **Verify MCLAG peer-side failover where supported**

   Run only if this T0 testbed has a pre-provisioned dual-homed MCLAG peer and a test-owned way to withdraw one MCLAG-side test leg. Keep traffic active and disable only the test-owned leg using the approved platform procedure; never shut down the deployment peer link or modify live `PortChannel101`. Verify forwarding continues over the surviving MCLAG peer leg within the approved loss threshold, then restore the test leg and verify MCLAG/LACP convergence. If this controlled action is unavailable or unsafe, record **NOT RUN** with the reason; do not infer MCLAG failover from a single LAG-member flap.

7. **Restore and verify baseline**

   Stop test traffic, remove only test-created LAG/VLAN/IP state, restore the T0 DUT/fanout parents and saved test LAG membership, then verify the baseline from Test Case #15: `InterfaceName` is restored to `PortChannel101`, peer `10.0.0.57` is reachable/Established, and the original fanout VLAN/LAG state is present. Verify the pre-existing MCLAG domain/peer-link state where applicable. Do not remove or recreate deployment-provided MCLAG objects or alter the live peer configuration.

#### Expected result

- T0 breakout children join the intended multi-member test LAG; membership tables agree with CLI-reported state. The live `PortChannel101` baseline remains intact or is restored exactly as in Test Case #15.
- Where the T0 topology has a pre-existing MCLAG domain, its peer-link/domain remains healthy and the test LAG's MCLAG-side state agrees with the platform's documented status output. Otherwise, MCLAG checks are explicitly **NOT APPLICABLE**.
- Distinct flows are distributed across active members in accordance with the configured hash policy; all active members carry traffic in the sample, without requiring an exactly equal split.
- A single child/member failure preserves forwarding through surviving members, and the recovered child rejoins the LAG/MCLAG cleanly.
- In the optional T0 MCLAG peer-side failover, forwarding continues over the surviving peer leg within the pre-approved interruption/loss limits and service recovers after restoration.
- Cleanup restores saved T0 breakout/LAG state, live `PortChannel101`, peer reachability, and any pre-existing MCLAG/peer-link state without changing deployment-provided configuration.


#### HLD rationale and scope

The [SONiC dynamic port breakout HLD](https://github.com/sonic-net/SONiC/blob/master/doc/dynamic-port-breakout/sonic-dynamic-port-breakout-HLD.md), under **Port breakout workflow additions**, describes the CMIS path as consuming subport/lane information supplied through static configuration (for example, `port_config.ini` or mini-graph), after which `xcvrd` assigns host lanes and runs the CMIS FSM. It calls dynamic CLI configuration for that workflow a future enhancement and does not specify the exact CLI error. Accordingly, run this negative test only on a lab image/platform expected to reject the request; it verifies rejection and daemon responsiveness without assuming a particular error string. Skip it when dynamic CMIS CLI support is enabled or the platform's behavior is not known to be safe to test.
