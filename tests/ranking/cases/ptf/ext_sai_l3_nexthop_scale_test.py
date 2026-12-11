# Copyright (c) 2025 Clounix (Shanghai) Technology Limited.
#
#    Licensed under the Apache License, Version 2.0 (the "License"); you may
#    not use this file except in compliance with the License. You may obtain
#    a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
#
#    THIS CODE IS PROVIDED ON AN *AS IS* BASIS, WITHOUT WARRANTIES OR
#    CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT
#    LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS
#    FOR A PARTICULAR PURPOSE, MERCHANTABILITY OR NON-INFRINGEMENT.
#
#    See the Apache Version 2.0 License for specific language governing
#    permissions and limitations under the License.


from sai_thrift.sai_headers import *
from ptf.testutils import *
from sai_base_test import *
import time
import random
import ipaddress
import itertools
import math
import statistics
from ext_sai_l3_scale_base import SaiHelperScaleL3

class SaiHelperScaleNexthop(SaiHelperScaleL3):
    """
    Base class for nexthop table scale and performance tests.
    Provides common nexthop bulk add/delete and traffic verification methods.
    """

    # Route prefix address range configuration - for route table entries
    ROUTE_PREFIX_IPV4_START = "192.168.1.0"  # Route prefix start: 192.168.1.0/24
    ROUTE_PREFIX_IPV4_NETWORK = "192.168.0.0/16"  # Route prefix network segment

    ROUTE_PREFIX_IPV6_START = "2001:db8:100::"  # Route prefix start: 2001:db8:100::/64
    ROUTE_PREFIX_IPV6_NETWORK = "2001:db8:100::/64"  # Route prefix network segment

    # Nexthop IP address range configuration - for nexthop table entries
    NEXTHOP_IPV4_START = "10.1.1.1"  # Nexthop IP start: 10.1.1.1
    NEXTHOP_IPV4_NETWORK = "10.1.0.0/16"  # Nexthop IP network segment

    NEXTHOP_IPV6_START = "2001:db8:1::1"  # Nexthop IP start: 2001:db8:1::1
    NEXTHOP_IPV6_NETWORK = "2001:db8:1::/64"  # Nexthop IP network segment
    NEXTHOP_DST_MAC = "00:11:22:33:44:55"

    def _get_default_port_bridge_port_map(self):
        """Map physical port OIDs to existing default 1Q bridge ports."""
        attr = sai_thrift_get_switch_attribute(
            self.client, default_1q_bridge_id=True)
        bridge_id = attr['default_1q_bridge_id']
        if bridge_id == SAI_NULL_OBJECT_ID:
            return {}
        count = (getattr(self, 'system_port_no', 0)
                 + getattr(self, 'active_ports_no', 0) + 1) or 512
        attr = sai_thrift_get_bridge_attribute(
            self.client, bridge_oid=bridge_id,
            port_list=sai_thrift_object_list_t(idlist=[], count=count))
        port_to_bp = {}
        for bp in attr['port_list'].idlist:
            bp_attr = sai_thrift_get_bridge_port_attribute(
                self.client, bp, port_id=True)
            pid = bp_attr.get('port_id')
            if pid:
                port_to_bp[pid] = bp
        print(f"Found {len(port_to_bp)} existing default PORT bridge ports")
        return port_to_bp

    def setUp(self):
        """
        Setup test environment with router interfaces and VLANs.
        Creates PORT and VLAN type RIFs for neighbor testing.
        """
        # Initialize lists for proper cleanup
        self.port_rif_list = []
        self.vlan_rif_list = []
        self.created_vlans = []
        self.created_bridge_ports = []
        self.created_vlan_members = []
        self.created_rifs = []
        self._nexthop_entries = []
        self._nexthop_routes = []
        self._nexthop_error_count = 0
        self._nexthop_cleanup_errors = []
        super(SaiHelperScaleNexthop, self).setUp()
        self.skip_syslog_verify = True

        # 1. Create RIF VLANs (VLAN IDs 1000-2999)
        self.rif_vlan_list = []
        for i in range(1000, 3000):
            vlan_id = sai_thrift_create_vlan(self.client, vlan_id=i)
            self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
            if vlan_id == SAI_NULL_OBJECT_ID:
                raise Exception(f"Failed to create VLAN {i}")
            self.rif_vlan_list.append(vlan_id)
            self.created_vlans.append(vlan_id)
        print(f"Created {len(self.rif_vlan_list)} RIF VLANs.")

        # 2. Reuse Broadcom's default PORT bridge ports when present.
        self.rif_port_bp_list = []
        port_to_bp = self._get_default_port_bridge_port_map()
        for i in range(16, 24):
            port_oid = self.port_list[i]
            port_bp = port_to_bp.get(port_oid)
            if port_bp is None:
                port_bp = sai_thrift_create_bridge_port(
                    self.client,
                    port_id=port_oid,
                    type=SAI_BRIDGE_PORT_TYPE_PORT,
                    admin_state=True)
                self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
                if port_bp == SAI_NULL_OBJECT_ID:
                    raise Exception(
                        f"Failed to create bridge port {i} "
                        f"(port_oid={port_oid:#x}, "
                        f"sai_status={self.status()})")
                self.created_bridge_ports.append(port_bp)
            else:
                print(f"Reusing default bridge port for port {i} "
                      f"(port_oid={port_oid:#x}, bp={port_bp:#x})")
            self.rif_port_bp_list.append(port_bp)
        print(f"Prepared {len(self.rif_port_bp_list)} RIF bridge ports.")

        # 3. Create VLAN members for RIF VLANs
        self.rif_vlan_member_list = []
        for vlan in self.rif_vlan_list:
            for bp in self.rif_port_bp_list:
                member = sai_thrift_create_vlan_member(
                    self.client,
                    vlan_id=vlan,
                    bridge_port_id=bp,
                    vlan_tagging_mode=SAI_VLAN_TAGGING_MODE_TAGGED)
                self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
                if member == SAI_NULL_OBJECT_ID:
                    raise Exception("Failed to create VLAN member")
                self.rif_vlan_member_list.append(member)
                self.created_vlan_members.append(member)
        print(f"Created {len(self.rif_vlan_member_list)} RIF VLAN members.")

        # 4. Create RIFs for PORT and VLAN types
        # PORT type RIFs (ports 0-7)
        for port_idx in range(0, 8):
            rif = sai_thrift_create_router_interface(
                self.client,
                type=SAI_ROUTER_INTERFACE_TYPE_PORT,
                virtual_router_id=self.default_vrf,
                port_id=self.port_list[port_idx])
            self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
            self.assertNotEqual(rif, SAI_NULL_OBJECT_ID)
            self.port_rif_list.append(rif)
            self.rif_list.append(rif)
            self.created_rifs.append(rif)
        print(f"Created {len(self.port_rif_list)} PORT RIFs.")

        # VLAN type RIFs (2000 vlans, VLAN IDs 1000-2999)
        for vlan_oid in self.rif_vlan_list:
            rif = sai_thrift_create_router_interface(
                self.client,
                type=SAI_ROUTER_INTERFACE_TYPE_VLAN,
                virtual_router_id=self.default_vrf,
                vlan_id=vlan_oid)
            self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
            self.assertNotEqual(rif, SAI_NULL_OBJECT_ID)
            self.vlan_rif_list.append(rif)
            self.rif_list.append(rif)
            self.created_rifs.append(rif)
        print(f"Created {len(self.vlan_rif_list)} VLAN RIFs.")

    def tearDown(self):
        """
        Cleanup test environment in reverse order of creation.
        Removes VLAN members, bridge ports, router interfaces, and VLANs.
        """
        print("Cleaning up test environment...")
        cleanup_errors = list(self._nexthop_cleanup_errors)
        for route in list(self._nexthop_routes):
            try:
                status = sai_thrift_remove_route_entry(self.client, route)
                self.assertEqual(status, SAI_STATUS_SUCCESS)
                self._nexthop_routes.remove(route)
                if route in self.created_route_entries:
                    self.created_route_entries.remove(route)
            except Exception as e:
                cleanup_errors.append(f"route {route}: {e}")
        for nh in self._nexthop_entries:
            if nh.get('nh_id') is not None:
                try:
                    status = sai_thrift_remove_next_hop(self.client, nh['nh_id'])
                    self.assertEqual(status, SAI_STATUS_SUCCESS)
                    nh['nh_id'] = None
                except Exception as e:
                    cleanup_errors.append(f"next hop {nh['ip']}: {e}")
            if nh.get('nh_id') is None and nh.get('nbr_entry') is not None:
                try:
                    status = sai_thrift_remove_neighbor_entry(self.client, nh['nbr_entry'])
                    self.assertEqual(status, SAI_STATUS_SUCCESS)
                    nh['nbr_entry'] = None
                except Exception as e:
                    cleanup_errors.append(f"neighbor {nh['ip']}: {e}")
        for objects, remove in (
                (self.created_rifs, sai_thrift_remove_router_interface),
                (self.created_vlan_members, sai_thrift_remove_vlan_member),
                (self.created_bridge_ports, sai_thrift_remove_bridge_port),
                (self.created_vlans, sai_thrift_remove_vlan)):
            for oid in list(reversed(objects)):
                try:
                    status = remove(self.client, oid)
                    self.assertEqual(status, SAI_STATUS_SUCCESS)
                    objects.remove(oid)
                    if remove == sai_thrift_remove_router_interface and oid in self.rif_list:
                        self.rif_list.remove(oid)
                except Exception as e:
                    cleanup_errors.append(f"{remove.__name__} {oid}: {e}")
        for error in cleanup_errors:
            print(f"Cleanup failed: {error}")
        try:
            super(SaiHelperScaleNexthop, self).tearDown()
        finally:
            self.assertEqual(len(cleanup_errors), 0,
                             f"Next-hop environment cleanup failed: {cleanup_errors[:5]}")


    def _generate_route_prefixes_ipv4(self, count):
        """
        Generate IPv4 route prefix list

        Args:
            count: Number of route prefixes to generate

        Returns:
            list: IPv4 route prefix list, format as "192.168.x.0/24"
        """
        start_ip = ipaddress.IPv4Address(self.ROUTE_PREFIX_IPV4_START)
        prefixes = []

        for i in range(count):
            # Generate format: 192.168.x.0/24, where x increments
            # Example: 192.168.1.0/24, 192.168.2.0/24, 192.168.3.0/24, ...
            current_ip = start_ip + (i * 256)  # Each prefix is separated by 256 addresses
            prefixes.append(f"{current_ip}/24")

        return prefixes

    def _generate_route_prefixes_ipv6(self, count):
        """
        Generate IPv6 route prefix list

        Args:
            count: Number of route prefixes to generate

        Returns:
            list: IPv6 route prefix list, format as "2001:db8:100::x/64"
        """
        start_ip = ipaddress.IPv6Address(self.ROUTE_PREFIX_IPV6_START)
        prefixes = []

        for i in range(count):
            # Generate format: 2001:db8:100::x/64, where x increments
            # Example: 2001:db8:100::/64, 2001:db8:101::/64, 2001:db8:102::/64, ...
            current_ip = start_ip + (i * (2**64))  # Each prefix is separated by 2^64 addresses
            prefixes.append(f"{current_ip}/64")

        return prefixes

    def _generate_nexthop_ips_ipv4(self, count):
        """
        Generate IPv4 nexthop IP address list

        Args:
            count: Number of nexthop IPs to generate

        Returns:
            list: IPv4 nexthop IP address list, format as "10.1.x.y"
        """
        start_ip = ipaddress.IPv4Address(self.NEXTHOP_IPV4_START)
        ips = []

        for i in range(count):
            # Generate format: 10.1.x.y, where x and y increment
            # Example: 10.1.1.1, 10.1.1.2, 10.1.1.3, ..., 10.1.2.1, ...
            current_ip = start_ip + i
            ips.append(str(current_ip))

        return ips

    def _generate_nexthop_ips_ipv6(self, count):
        """
        Generate IPv6 nexthop IP address list

        Args:
            count: Number of nexthop IPs to generate

        Returns:
            list: IPv6 nexthop IP address list, format as "2001:db8:1::x"
        """
        start_ip = ipaddress.IPv6Address(self.NEXTHOP_IPV6_START)
        ips = []

        for i in range(count):
            # Generate format: 2001:db8:1::x, where x increments
            # Example: 2001:db8:1::1, 2001:db8:1::2, 2001:db8:1::3, ...
            current_ip = start_ip + i
            ips.append(str(current_ip))

        return ips

    def _create_nexthops(self, nexthop_entries):
        probe = CapacityProbe()
        failures = []
        sai_time = 0.0
        successful_entries = []
        self._nexthop_entries = nexthop_entries
        for nh in nexthop_entries:
            nh['nh_id'] = None
            nh['nbr_entry'] = None
        for nh in nexthop_entries:
            failure = {'ip': nh['ip'], 'rif': nh['rif'], 'operation': 'neighbor_create'}
            try:
                nbr_entry = sai_thrift_neighbor_entry_t(
                    switch_id=self.switch_id, rif_id=nh['rif'],
                    ip_address=sai_ipaddress(nh['ip']))
                status = sai_thrift_create_neighbor_entry(
                    self.client, nbr_entry, dst_mac_address=self.NEXTHOP_DST_MAC)
                failure['status'] = status
                if status == SAI_STATUS_SUCCESS:
                    nh['nbr_entry'] = nbr_entry
                    failure['operation'] = 'nexthop_create'
                    t0 = time.perf_counter()
                    try:
                        nh_id = sai_thrift_create_next_hop(
                            self.client, type=nh['type'],
                            router_interface_id=nh['rif'], ip=sai_ipaddress(nh['ip']))
                        status = self.status()
                        failure.update(status=status, nh_id=nh_id)
                        if status == SAI_STATUS_SUCCESS and (
                                not isinstance(nh_id, int) or nh_id == SAI_NULL_OBJECT_ID):
                            status = SAI_STATUS_FAILURE
                            failure['error'] = 'Successful next-hop create returned an invalid OID'
                            failure['status'] = status
                        if status == SAI_STATUS_SUCCESS:
                            nh['nh_id'] = nh_id
                            successful_entries.append(nh)
                    finally:
                        sai_time += time.perf_counter() - t0
            except Exception as e:
                status = SAI_STATUS_FAILURE
                failure['error'] = str(e)
            if status != SAI_STATUS_SUCCESS:
                failures.append(failure)
                if nh['nbr_entry'] is not None:
                    try:
                        cleanup_status = sai_thrift_remove_neighbor_entry(
                            self.client, nh['nbr_entry'])
                        self.assertEqual(cleanup_status, SAI_STATUS_SUCCESS)
                        nh['nbr_entry'] = None
                    except Exception as e:
                        error = {'ip': nh['ip'], 'operation': 'neighbor_remove', 'error': str(e)}
                        self._nexthop_cleanup_errors.append(error)
                        print(f"Cleanup failed: {error}")
            if probe.observe(status):
                break

        success_count = probe.successful_count
        self._nexthop_error_count += probe.error_count
        perf = success_count / sai_time if sai_time > 0 else 0.0
        details = dict(probe.details(), scenario=self._scenario, failures=failures,
                       cleanup_errors=list(self._nexthop_cleanup_errors))
        has_errors = probe.error_count or self._nexthop_cleanup_errors
        print(f"Next-hop creation: {probe.details()}, performance: {perf:.2f} next hops/s")
        for failure in failures[:5]:
            print(f"Failed next-hop creation: {failure}")
        self.record_spec("nexthop_scale", "create", count=success_count,
                         actual_value=round(perf, 2),
                         result="ERROR" if has_errors else None,
                         duration=round(sai_time, 3), extra=details)
        for version, spec_name in ((4, "ipv4_nexthop"), (6, "ipv6_nexthop")):
            if self._scenario != 'mixed' and self._scenario != f'ipv{version}':
                continue
            count = sum(1 for nh in successful_entries
                        if ipaddress.ip_address(nh['ip']).version == version)
            self.record_spec(spec_name, "", count=count, actual_value=count,
                             result="ERROR" if has_errors else None, extra=details)
        return success_count

    def _remove_nexthops(self, nexthop_entries):
        removed_count = 0
        attempted_count = 0
        sai_time = 0.0
        failures = []
        for nh in nexthop_entries:
            if nh.get('nh_id') is not None:
                attempted_count += 1
                t0 = time.perf_counter()
                try:
                    status = sai_thrift_remove_next_hop(self.client, nh['nh_id'])
                    self.assertEqual(status, SAI_STATUS_SUCCESS)
                    nh['nh_id'] = None
                    removed_count += 1
                except Exception as e:
                    failures.append({'ip': nh['ip'], 'operation': 'nexthop_remove', 'error': str(e)})
                sai_time += time.perf_counter() - t0
            if nh.get('nh_id') is None and nh.get('nbr_entry') is not None:
                try:
                    status = sai_thrift_remove_neighbor_entry(self.client, nh['nbr_entry'])
                    self.assertEqual(status, SAI_STATUS_SUCCESS)
                    nh['nbr_entry'] = None
                except Exception as e:
                    failures.append({'ip': nh['ip'], 'operation': 'neighbor_remove', 'error': str(e)})
        self._nexthop_cleanup_errors.extend(failures)
        perf = removed_count / sai_time if sai_time > 0 else 0.0
        self.record_spec("nexthop_scale", "remove", count=removed_count,
                         actual_value=round(perf, 2),
                         result="ERROR" if self._nexthop_cleanup_errors else None,
                         duration=round(sai_time, 3),
                         extra={"scenario": self._scenario, "total_count": attempted_count,
                                "error_count": len(self._nexthop_cleanup_errors),
                                "failures": self._nexthop_cleanup_errors})
        for failure in failures[:5]:
            print(f"Cleanup failed: {failure}")

    def _verify_traffic(self, route_entries):
        # Pseudo code: should be implemented according to PTF/SAI environment
        # Send packets from PORT16, verify received on expected egress port
        pass

    def get_all_rif_list(self):
        return self.port_rif_list + self.vlan_rif_list

class L3IPv4NexthopScaleTest(SaiHelperScaleNexthop):
    """
    IPv4 Nexthop table scale and performance test
    """
    def setUp(self):
        super().setUp()
        self.bulk_size = 1000
        # Skip syslog verify for this test
        self.skip_syslog_verify = True


    def runTest(self):
        """
        Test IPv4 nexthop scale.

        This test performs the following steps:
        1. Determines the maximum number of nexthops the device supports.
        2. Creates the maximum number of nexthops, each associated with a random RIF.
        3. Prepares route entries, each pointing to a randomly selected nexthop.
        4. Performs bulk creation and removal of the routes.
        5. Cleans up all created nexthops.
        6. Verifies that all nexthop resources are correctly released.
        """
        print("\n==== L3IPv4NexthopScaleTest Start ====")
        self._scenario = "ipv4"

        # Routes here are only a vehicle for the nexthop test; the base bulk
        # Route helpers also record self._spec_name; the registry hides this
        # auxiliary measurement from the report.
        self._spec_name = "nexthop_route_scale"

        # Step 1: Determine the test scale based on available device resources.
        initial_nh_count = sai_thrift_get_switch_attribute(
            self.client, available_ipv4_nexthop_entry=True)['available_ipv4_nexthop_entry']
        available_route_count = sai_thrift_get_switch_attribute(
            self.client, available_ipv4_route_entry=True)['available_ipv4_route_entry']
        available_neighbor_count = sai_thrift_get_switch_attribute(
            self.client, available_ipv4_neighbor_entry=True)['available_ipv4_neighbor_entry']


        nexthop_count_to_test = min(initial_nh_count,
                                    available_neighbor_count)
        route_count_to_test = min(nexthop_count_to_test, available_route_count)

        print(f"Device supports {initial_nh_count} IPv4 nexthop entries.")
        print(f"Testing with {nexthop_count_to_test} nexthops and {route_count_to_test} routes.")

        # Step 2: Generate and create nexthop entries.
        nexthop_ips = self._generate_nexthop_ips_ipv4(nexthop_count_to_test)
        rif_list = self.get_all_rif_list()
        nexthop_entries = []
        for ip in nexthop_ips:
            nexthop_entries.append({
                'type': SAI_NEXT_HOP_TYPE_IP,
                'rif': random.choice(rif_list),
                'ip': ip
            })

        success_count = self._create_nexthops(nexthop_entries)
        route_count_to_test = min(success_count, available_route_count)
        print(f"Successfully created {success_count} nexthops.")

        # Step 3: Prepare route entries, associating each route with a random nexthop.
        route_prefixes = self.generate_ipv4_prefixes(24, start_ip="192.168.0.0", count=route_count_to_test)

        self.route_nh_map.clear()
        route_entries = []

        nexthop_oid_list = [
            nh['nh_id'] for nh in nexthop_entries
            if isinstance(nh.get('nh_id'), int)
            and nh['nh_id'] != SAI_NULL_OBJECT_ID]

        if not nexthop_oid_list:
            print("Warning: No nexthops were created. Skipping route operations.")
        else:
            print("Associating routes with random nexthops...")
            for prefix in route_prefixes:
                selected_nh_oid = random.choice(nexthop_oid_list)

                route_entry = sai_thrift_route_entry_t(
                    vr_id=self.default_vrf,
                    destination=sai_ipprefix(prefix)
                )
                route_entries.append(route_entry)
                self.route_nh_map[prefix] = {'nh': selected_nh_oid}
            print(f"Constructed {len(route_entries)} route entries.")

        try:
            # Step 4: Bulk create and then remove routes if any were prepared.
            if route_entries:
                setup_routes = self.created_route_entries
                self.created_route_entries = []
                try:
                    create_perf, created_count = self.bulk_create_routes(route_entries, self.bulk_size)
                    if created_count != len(route_entries):
                        self.record_spec(self._spec_name, "create", count=created_count,
                                         actual_value=round(create_perf, 2), result="ERROR",
                                         extra={"scenario": self._scenario,
                                                "total_count": len(route_entries),
                                                "fail_count": len(route_entries) - created_count})
                    self.assertEqual(created_count, len(route_entries),
                                     "Auxiliary route creation failed, including resource failures")
                finally:
                    try:
                        if self.created_route_entries:
                            remove_perf = self.bulk_remove_routes(
                                list(self.created_route_entries), self.bulk_size)
                            if self.created_route_entries:
                                self.record_spec(self._spec_name, "remove", count=0,
                                                 actual_value=round(remove_perf, 2), result="ERROR",
                                                 extra={"scenario": self._scenario,
                                                        "fail_count": len(self.created_route_entries)})
                            self.assertEqual(len(self.created_route_entries), 0,
                                             "Auxiliary route cleanup failed")
                    finally:
                        self._nexthop_routes = list(self.created_route_entries)
                        setup_routes.extend(self.created_route_entries)
                        self.created_route_entries = setup_routes
        finally:
            # Step 5: Clean up all created nexthops to ensure resource release.
            self._remove_nexthops(nexthop_entries)
            print(f"Finished cleanup of {success_count} created nexthops.")

        self.assertEqual(self._nexthop_error_count, 0, "Next-hop probe encountered non-resource errors")
        self.assertEqual(len(self._nexthop_cleanup_errors), 0,
                         f"Next-hop cleanup failed: {self._nexthop_cleanup_errors[:5]}")

        # Step 6: Verify nexthop resource recovery.
        final_nh_count = sai_thrift_get_switch_attribute(
            self.client, available_ipv4_nexthop_entry=True)['available_ipv4_nexthop_entry']
        print(f"Available IPv4 nexthop entries after cleanup: {final_nh_count}")
        self.assertEqual(final_nh_count, initial_nh_count, 
                         f"Nexthop resource leak detected: initial={initial_nh_count}, final={final_nh_count}")

        print("==== L3IPv4NexthopScaleTest End ====")

    def tearDown(self):
        super(L3IPv4NexthopScaleTest, self).tearDown()


class L3IPv6NexthopScaleTest(SaiHelperScaleNexthop):
    """
    IPv6 Nexthop table scale and performance test
    """
    def setUp(self):
        super().setUp()
        self.bulk_size = 1000
        # Skip syslog verify for this test
        self.skip_syslog_verify = True


    def runTest(self):
        """
        Test IPv6 nexthop scale.

        This test performs the following steps:
        1. Determines the maximum number of nexthops the device supports.
        2. Creates the maximum number of nexthops, each associated with a random RIF.
        3. Prepares route entries, each pointing to a randomly selected nexthop.
        4. Performs bulk creation and removal of the routes.
        5. Cleans up all created nexthops.
        6. Verifies that all nexthop resources are correctly released.
        """
        print("\n==== L3IPv6NexthopScaleTest Start ====")
        self._scenario = "ipv6"

        # Routes here are only a vehicle for the nexthop test; the base bulk
        # Route helpers also record self._spec_name; the registry hides this
        # auxiliary measurement from the report.
        self._spec_name = "nexthop_route_scale"

        # Step 1: Determine the test scale based on available device resources.
        initial_nh_count = sai_thrift_get_switch_attribute(
            self.client, available_ipv6_nexthop_entry=True)['available_ipv6_nexthop_entry']
        available_route_count = sai_thrift_get_switch_attribute(
            self.client, available_ipv6_route_entry=True)['available_ipv6_route_entry']
        available_neighbor_count = sai_thrift_get_switch_attribute(
            self.client, available_ipv6_neighbor_entry=True)['available_ipv6_neighbor_entry']


        nexthop_count_to_test = min(initial_nh_count,
                                    available_neighbor_count)
        route_count_to_test = min(nexthop_count_to_test, available_route_count)

        print(f"Device supports {initial_nh_count} IPv6 nexthop entries.")
        print(f"Testing with {nexthop_count_to_test} nexthops and {route_count_to_test} routes.")

        # Step 2: Generate and create nexthop entries.
        nexthop_ips = self._generate_nexthop_ips_ipv6(nexthop_count_to_test)
        rif_list = self.get_all_rif_list()
        nexthop_entries = []
        for ip in nexthop_ips:
            nexthop_entries.append({
                'type': SAI_NEXT_HOP_TYPE_IP,
                'rif': random.choice(rif_list),
                'ip': ip
            })

        success_count = self._create_nexthops(nexthop_entries)
        route_count_to_test = min(success_count, available_route_count)
        print(f"Successfully created {success_count} nexthops.")

        # Step 3: Prepare route entries, associating each route with a random nexthop.
        route_prefixes = self.generate_ipv6_prefixes(64, start_ip="2001:db8::", count=route_count_to_test)

        self.route_nh_map.clear()
        route_entries = []

        nexthop_oid_list = [
            nh['nh_id'] for nh in nexthop_entries
            if isinstance(nh.get('nh_id'), int)
            and nh['nh_id'] != SAI_NULL_OBJECT_ID]

        if not nexthop_oid_list:
            print("Warning: No nexthops were created. Skipping route operations.")
        else:
            print("Associating routes with random nexthops...")
            for prefix in route_prefixes:
                selected_nh_oid = random.choice(nexthop_oid_list)

                route_entry = sai_thrift_route_entry_t(
                    vr_id=self.default_vrf,
                    destination=sai_ipprefix(prefix)
                )
                route_entries.append(route_entry)
                self.route_nh_map[prefix] = {'nh': selected_nh_oid}
            print(f"Constructed {len(route_entries)} route entries.")

        try:
            # Step 4: Bulk create and then remove routes if any were prepared.
            if route_entries:
                setup_routes = self.created_route_entries
                self.created_route_entries = []
                try:
                    create_perf, created_count = self.bulk_create_routes(route_entries, self.bulk_size)
                    if created_count != len(route_entries):
                        self.record_spec(self._spec_name, "create", count=created_count,
                                         actual_value=round(create_perf, 2), result="ERROR",
                                         extra={"scenario": self._scenario,
                                                "total_count": len(route_entries),
                                                "fail_count": len(route_entries) - created_count})
                    self.assertEqual(created_count, len(route_entries),
                                     "Auxiliary route creation failed, including resource failures")
                finally:
                    try:
                        if self.created_route_entries:
                            remove_perf = self.bulk_remove_routes(
                                list(self.created_route_entries), self.bulk_size)
                            if self.created_route_entries:
                                self.record_spec(self._spec_name, "remove", count=0,
                                                 actual_value=round(remove_perf, 2), result="ERROR",
                                                 extra={"scenario": self._scenario,
                                                        "fail_count": len(self.created_route_entries)})
                            self.assertEqual(len(self.created_route_entries), 0,
                                             "Auxiliary route cleanup failed")
                    finally:
                        self._nexthop_routes = list(self.created_route_entries)
                        setup_routes.extend(self.created_route_entries)
                        self.created_route_entries = setup_routes
        finally:
            # Step 5: Clean up all created nexthops to ensure resource release.
            self._remove_nexthops(nexthop_entries)
            print(f"Finished cleanup of {success_count} created nexthops.")

        self.assertEqual(self._nexthop_error_count, 0, "Next-hop probe encountered non-resource errors")
        self.assertEqual(len(self._nexthop_cleanup_errors), 0,
                         f"Next-hop cleanup failed: {self._nexthop_cleanup_errors[:5]}")

        # Step 6: Verify nexthop resource recovery.
        final_nh_count = sai_thrift_get_switch_attribute(
            self.client, available_ipv6_nexthop_entry=True)['available_ipv6_nexthop_entry']
        print(f"Available IPv6 nexthop entries after cleanup: {final_nh_count}")
        self.assertEqual(final_nh_count, initial_nh_count,
                         f"Nexthop resource leak detected: initial={initial_nh_count}, final={final_nh_count}")

        print("==== L3IPv6NexthopScaleTest End ====")

    def tearDown(self):
        super(L3IPv6NexthopScaleTest, self).tearDown()

class L3IPv4IPv6NexthopScaleTest(SaiHelperScaleNexthop):
    """
    IPv4+IPv6 Nexthop table scale and performance test
    """
    def setUp(self):
        super().setUp()
        self.bulk_size = 1000
        # Skip syslog verify for this test
        self.skip_syslog_verify = True


    def runTest(self):
        """
        Test mixed IPv4 and IPv6 nexthop scale.

        This test performs the following steps:
        1. Determines the test scale, using half of the available nexthop resources for each IP version.
        2. Creates the calculated number of IPv4 and IPv6 nexthops.
        3. Prepares a mixed list of IPv4 and IPv6 route entries, each pointing to a random nexthop.
        4. Performs bulk creation and removal of the mixed routes.
        5. Cleans up all created nexthops.
        6. Verifies that all nexthop resources for both IP versions are correctly released.
        """
        print("\n==== L3IPv4IPv6NexthopScaleTest Start ====")
        self._scenario = "mixed"

        # Routes here are only a vehicle for the nexthop test; the base bulk
        # Route helpers also record self._spec_name; the registry hides this
        # auxiliary measurement from the report.
        self._spec_name = "nexthop_route_scale"

        # Step 1: Determine the test scale for both IPv4 and IPv6.
        initial_ipv4_nh_count = sai_thrift_get_switch_attribute(
            self.client, available_ipv4_nexthop_entry=True)['available_ipv4_nexthop_entry']
        initial_ipv6_nh_count = sai_thrift_get_switch_attribute(
            self.client, available_ipv6_nexthop_entry=True)['available_ipv6_nexthop_entry']


        available_ipv4_neighbor = sai_thrift_get_switch_attribute(
            self.client, available_ipv4_neighbor_entry=True)['available_ipv4_neighbor_entry']
        available_ipv6_neighbor = sai_thrift_get_switch_attribute(
            self.client, available_ipv6_neighbor_entry=True)['available_ipv6_neighbor_entry']

        # Use half of the available nexthops for each IP version to avoid resource exhaustion.
        ipv4_nexthop_count_to_test = min(
            initial_ipv4_nh_count // 2, available_ipv4_neighbor)
        ipv6_nexthop_count_to_test = min(
            initial_ipv6_nh_count // 2, available_ipv6_neighbor)

        ipv4_route_count_to_test = min(ipv4_nexthop_count_to_test, self.init_ipv4_route_count)
        ipv6_route_count_to_test = min(ipv6_nexthop_count_to_test, self.init_ipv6_route_count)

        print(f"Testing with {ipv4_nexthop_count_to_test} IPv4 nexthops and {ipv4_route_count_to_test} IPv4 routes.")
        print(f"Testing with {ipv6_nexthop_count_to_test} IPv6 nexthops and {ipv6_route_count_to_test} IPv6 routes.")

        # Step 2: Generate and create both IPv4 and IPv6 nexthop entries.
        nexthop_ips_v4 = self._generate_nexthop_ips_ipv4(ipv4_nexthop_count_to_test)
        nexthop_ips_v6 = self._generate_nexthop_ips_ipv6(ipv6_nexthop_count_to_test)

        rif_list = self.get_all_rif_list()
        all_nexthop_entries = []
        for ip in nexthop_ips_v4:
            all_nexthop_entries.append({'type': SAI_NEXT_HOP_TYPE_IP, 'rif': random.choice(rif_list), 'ip': ip})
        for ip in nexthop_ips_v6:
            all_nexthop_entries.append({'type': SAI_NEXT_HOP_TYPE_IP, 'rif': random.choice(rif_list), 'ip': ip})

        success_count = self._create_nexthops(all_nexthop_entries)
        successful_ipv4 = [nh['nh_id'] for nh in all_nexthop_entries
                           if nh.get('nh_id') is not None and ':' not in nh['ip']]
        successful_ipv6 = [nh['nh_id'] for nh in all_nexthop_entries
                           if nh.get('nh_id') is not None and ':' in nh['ip']]
        ipv4_route_count_to_test = min(len(successful_ipv4), self.init_ipv4_route_count)
        ipv6_route_count_to_test = min(len(successful_ipv6), self.init_ipv6_route_count)
        print(f"Successfully created {success_count} mixed nexthops.")

        # Step 3: Prepare mixed route entries with random nexthop assignment.
        route_prefixes_v4 = self.generate_ipv4_prefixes(24, start_ip="192.168.0.0", count=ipv4_route_count_to_test)
        route_prefixes_v6 = self.generate_ipv6_prefixes(64, start_ip="2001:db8::", count=ipv6_route_count_to_test)
        all_route_prefixes = route_prefixes_v4 + route_prefixes_v6

        self.route_nh_map.clear()
        route_entries = []

        nexthop_oid_list = [
            nh['nh_id'] for nh in all_nexthop_entries
            if isinstance(nh.get('nh_id'), int)
            and nh['nh_id'] != SAI_NULL_OBJECT_ID]

        if not nexthop_oid_list:
            print("Warning: No nexthops were created. Skipping route operations.")
        else:
            print("Associating routes with random nexthops...")
            for prefix in all_route_prefixes:
                selected_nh_oid = random.choice(
                    successful_ipv6 if ':' in prefix else successful_ipv4)
                route_entry = sai_thrift_route_entry_t(vr_id=self.default_vrf, destination=sai_ipprefix(prefix))
                route_entries.append(route_entry)
                self.route_nh_map[prefix] = {'nh': selected_nh_oid}
            print(f"Constructed {len(route_entries)} mixed route entries.")

        try:
            # Step 4: Bulk create and then remove routes if any were prepared.
            if route_entries:
                setup_routes = self.created_route_entries
                self.created_route_entries = []
                try:
                    create_perf, created_count = self.bulk_create_routes(route_entries, self.bulk_size)
                    if created_count != len(route_entries):
                        self.record_spec(self._spec_name, "create", count=created_count,
                                         actual_value=round(create_perf, 2), result="ERROR",
                                         extra={"scenario": self._scenario,
                                                "total_count": len(route_entries),
                                                "fail_count": len(route_entries) - created_count})
                    self.assertEqual(created_count, len(route_entries),
                                     "Auxiliary route creation failed, including resource failures")
                finally:
                    try:
                        if self.created_route_entries:
                            remove_perf = self.bulk_remove_routes(
                                list(self.created_route_entries), self.bulk_size)
                            if self.created_route_entries:
                                self.record_spec(self._spec_name, "remove", count=0,
                                                 actual_value=round(remove_perf, 2), result="ERROR",
                                                 extra={"scenario": self._scenario,
                                                        "fail_count": len(self.created_route_entries)})
                            self.assertEqual(len(self.created_route_entries), 0,
                                             "Auxiliary route cleanup failed")
                    finally:
                        self._nexthop_routes = list(self.created_route_entries)
                        setup_routes.extend(self.created_route_entries)
                        self.created_route_entries = setup_routes
        finally:
            # Step 5: Clean up all created nexthops to ensure resource release.
            self._remove_nexthops(all_nexthop_entries)
            print(f"Finished cleanup of {success_count} created nexthops.")

        self.assertEqual(self._nexthop_error_count, 0, "Next-hop probe encountered non-resource errors")
        self.assertEqual(len(self._nexthop_cleanup_errors), 0,
                         f"Next-hop cleanup failed: {self._nexthop_cleanup_errors[:5]}")

        # Step 6: Verify resource recovery for both IP versions.
        final_ipv4_nh_count = sai_thrift_get_switch_attribute(
            self.client, available_ipv4_nexthop_entry=True)['available_ipv4_nexthop_entry']
        final_ipv6_nh_count = sai_thrift_get_switch_attribute(
            self.client, available_ipv6_nexthop_entry=True)['available_ipv6_nexthop_entry']

        print(f"Available IPv4 nexthop entries after cleanup: {final_ipv4_nh_count}")
        print(f"Available IPv6 nexthop entries after cleanup: {final_ipv6_nh_count}")

        self.assertEqual(final_ipv4_nh_count, initial_ipv4_nh_count,
                         f"IPv4 Nexthop resource leak: initial={initial_ipv4_nh_count}, final={final_ipv4_nh_count}")
        self.assertEqual(final_ipv6_nh_count, initial_ipv6_nh_count,
                         f"IPv6 Nexthop resource leak: initial={initial_ipv6_nh_count}, final={final_ipv6_nh_count}")

        print("==== L3IPv4IPv6NexthopScaleTest End ====")

    def tearDown(self):
        super(L3IPv4IPv6NexthopScaleTest, self).tearDown()

