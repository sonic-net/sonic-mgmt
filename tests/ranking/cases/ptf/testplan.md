# Published performance and scale cases

This release contains 48 cases. Resource-scale/stress scenarios are P0; pure
counter timing, ECMP operation latency and route-flap performance scenarios
are P2. Functional/capability test cases are not shipped.

The capability capture and reporting framework is retained independently.

## Measurement behavior

Capacity probes report successfully created objects. They stop at the planned
workload limit or after ten consecutive `SAI_STATUS_INSUFFICIENT_RESOURCES`
responses. Other SAI errors remain test failures. Fixed CRUD, route-flap,
MTU checks, and cleanup still require their operations to succeed.

Route fill-rate measurements retain the original planned workload as the
denominator. The IPv6 ECMP probe uses a fixed random seed and varies flow
fields to exercise the hash. Next-hop creation throughput accumulates the
next-hop calls separately from neighbor creation; compare historical results
only when the timing method matches.

| Module | Cases | P0 | P2 |
| --- | ---: | ---: | ---: |
| `ext_sai_counter_stress_test` | 7 | 0 | 7 |
| `ext_sai_l2_scale_test` | 3 | 3 | 0 |
| `ext_sai_l3_ecmp_scale_test` | 10 | 6 | 4 |
| `ext_sai_l3_neighbor_scale_test` | 3 | 3 | 0 |
| `ext_sai_l3_nexthop_scale_test` | 3 | 3 | 0 |
| `ext_sai_l3_route_scale_test` | 20 | 20 | 0 |
| `ext_sai_l3_scale_base` | 2 | 2 | 0 |

## ext_sai_counter_stress_test

| Case | Priority |
| --- | --- |
| `ext_sai_counter_stress_test.CollectACLCountersTest` | P2 |
| `ext_sai_counter_stress_test.CollectPGCountersTest` | P2 |
| `ext_sai_counter_stress_test.CollectPGWaterMarkCountersTest` | P2 |
| `ext_sai_counter_stress_test.CollectPolicerCountersTest` | P2 |
| `ext_sai_counter_stress_test.CollectPortCountersTest` | P2 |
| `ext_sai_counter_stress_test.CollectQueueCountersTest` | P2 |
| `ext_sai_counter_stress_test.CollectQueueWaterMarkCountersTest` | P2 |

## ext_sai_l2_scale_test

| Case | Priority |
| --- | --- |
| `ext_sai_l2_scale_test.L2FdbBurstTest` | P0 |
| `ext_sai_l2_scale_test.L2FdbStressTest` | P0 |
| `ext_sai_l2_scale_test.L2VlanStressTest` | P0 |

## ext_sai_l3_ecmp_scale_test

| Case | Priority |
| --- | --- |
| `ext_sai_l3_ecmp_scale_test.L3IPv4EcmpMemberOperPerformanceTest` | P2 |
| `ext_sai_l3_ecmp_scale_test.L3IPv4EcmpRouteFlapTest` | P2 |
| `ext_sai_l3_ecmp_scale_test.L3IPv4MaxEcmpGroupScaleTest` | P0 |
| `ext_sai_l3_ecmp_scale_test.L3IPv4MaxEcmpMemberPerGroupScaleTest` | P0 |
| `ext_sai_l3_ecmp_scale_test.L3IPv4MaxRouteEcmpScaleTest` | P0 |
| `ext_sai_l3_ecmp_scale_test.L3IPv6EcmpMemberOperPerformanceTest` | P2 |
| `ext_sai_l3_ecmp_scale_test.L3IPv6EcmpRouteFlapTest` | P2 |
| `ext_sai_l3_ecmp_scale_test.L3IPv6MaxEcmpGroupScaleTest` | P0 |
| `ext_sai_l3_ecmp_scale_test.L3IPv6MaxEcmpMemberPerGroupScaleTest` | P0 |
| `ext_sai_l3_ecmp_scale_test.L3IPv6MaxRouteEcmpScaleTest` | P0 |

## ext_sai_l3_neighbor_scale_test

| Case | Priority |
| --- | --- |
| `ext_sai_l3_neighbor_scale_test.L3NeighborTableScaleIPv4Test` | P0 |
| `ext_sai_l3_neighbor_scale_test.L3NeighborTableScaleIPv6Test` | P0 |
| `ext_sai_l3_neighbor_scale_test.L3NeighborTableScaleTest` | P0 |

## ext_sai_l3_nexthop_scale_test

| Case | Priority |
| --- | --- |
| `ext_sai_l3_nexthop_scale_test.L3IPv4IPv6NexthopScaleTest` | P0 |
| `ext_sai_l3_nexthop_scale_test.L3IPv4NexthopScaleTest` | P0 |
| `ext_sai_l3_nexthop_scale_test.L3IPv6NexthopScaleTest` | P0 |

## ext_sai_l3_route_scale_test

| Case | Priority |
| --- | --- |
| `ext_sai_l3_route_scale_test.L3IPv4IPv6MixSingleHopScale1Test` | P0 |
| `ext_sai_l3_route_scale_test.L3IPv4IPv6MixSingleHopScale2Test` | P0 |
| `ext_sai_l3_route_scale_test.L3IPv4SingleHopMixScale1Test` | P0 |
| `ext_sai_l3_route_scale_test.L3IPv4SingleHopMixScale2Test` | P0 |
| `ext_sai_l3_route_scale_test.L3IPv4SingleHopScaleIterate1Test` | P0 |
| `ext_sai_l3_route_scale_test.L3IPv4SingleHopScaleIterate2Test` | P0 |
| `ext_sai_l3_route_scale_test.L3IPv4SingleHopScaleIterate4Test` | P0 |
| `ext_sai_l3_route_scale_test.L3IPv4SingleHopScaleMask16Test` | P0 |
| `ext_sai_l3_route_scale_test.L3IPv4SingleHopScaleMask24Test` | P0 |
| `ext_sai_l3_route_scale_test.L3IPv4SingleHopScaleMask26Test` | P0 |
| `ext_sai_l3_route_scale_test.L3IPv4SingleHopScaleMask32Test` | P0 |
| `ext_sai_l3_route_scale_test.L3IPv4SingleHopScaleSetTest` | P0 |
| `ext_sai_l3_route_scale_test.L3IPv6SingleHopMixScale1Test` | P0 |
| `ext_sai_l3_route_scale_test.L3IPv6SingleHopScaleIterate1Test` | P0 |
| `ext_sai_l3_route_scale_test.L3IPv6SingleHopScaleIterate2Test` | P0 |
| `ext_sai_l3_route_scale_test.L3IPv6SingleHopScaleIterate4Test` | P0 |
| `ext_sai_l3_route_scale_test.L3IPv6SingleHopScaleMask48Test` | P0 |
| `ext_sai_l3_route_scale_test.L3IPv6SingleHopScaleMask56Test` | P0 |
| `ext_sai_l3_route_scale_test.L3IPv6SingleHopScaleMask64Test` | P0 |
| `ext_sai_l3_route_scale_test.L3IPv6SingleHopScaleSetTest` | P0 |

## ext_sai_l3_scale_base

| Case | Priority |
| --- | --- |
| `ext_sai_l3_scale_base.L3SubIntfScaleTest` | P0 |
| `ext_sai_l3_scale_base.L3VrfScaleTest` | P0 |
