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
#
# The below software in this distribution may have been modified
# by Centec . All Centec Modifications
# are copyright © Centec(Suzhou) Technology Limited.
#

"""
SAI L3 Scale Test Base Module
Provides topology configuration and common test methods for L3 scale testing
"""

from sai_thrift.sai_headers import *
from ptf.testutils import *
from sai_base_test import *
import time
import random
import ipaddress
import paramiko
import os
import re
import threading
import math

class SaiHelperScaleL3(PlatformSaiHelper):
    """Large-scale route test topology base class
    Configuration description:
    1. Use 17 ports (Port0-Port16)
    2. Create 8 sub-interfaces for each of the first 16 ports (VLAN 100-800)
    3. Configure IPv4/IPv6 routes, neighbors and next hops for each sub-interface
    4. Record all configurations in dictionaries for test case usage
    """
    SAI_TIMING_SSH_HOST = os.environ.get('SAI_TIMING_SSH_HOST', '').strip()
    SAI_TIMING_SSH_USER = os.environ.get('SAI_TIMING_SSH_USER', '').strip()
    SAI_TIMING_SSH_PASSWORD = os.environ.get('SAI_TIMING_SSH_PASSWORD', '')
    SAI_TIMING_CONTAINER = os.environ.get('SAI_TIMING_CONTAINER', '').strip()
    _TIMING_CONTAINER_PATTERN = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]*\Z')

    def setUp(self):
        super(SaiHelperScaleL3, self).setUp()
        self.expected_load_factor = 0.85  # Expected load factor 85%

        self.support_route_bulk_api = True
        self.timestamp_type = 'L3'
        print(f"\n  Bulk route API support: {self.support_route_bulk_api}\n")

        # Get current configurable IPv4 and IPv6 route counts
        self.init_ipv4_route_count = sai_thrift_get_switch_attribute(
            self.client, available_ipv4_route_entry=True)['available_ipv4_route_entry']
        self.init_ipv6_route_count = sai_thrift_get_switch_attribute(
            self.client, available_ipv6_route_entry=True)['available_ipv6_route_entry']
        print("Available IPv4 route entries: {}".format(self.init_ipv4_route_count) + ", IPv6 route entries: {}".format(self.init_ipv6_route_count))

        self.record_spec("ipv4_prefix", "", count=0,
                         actual_value=self.init_ipv4_route_count)
        self.record_spec("ipv6_prefix", "", count=0,
                         actual_value=self.init_ipv6_route_count)

        self.bulk_sizes = [4000, 8000, 16000, 20000, 32000]  # Bulk size list to test
        self.load_factor_bulk_size = 20000  # Bulk size for load factor test

        # Initialize configuration dictionaries
        self.sub_port_map = {}    # {port_id: [sub_port_id_list]}
        self.rif_info = {}        # {rif_id: {'port': port_id, 'vlan': vlan_id}}
        self.nh_v4_dict = {}      # {nh_index: {'port': port_id, 'ip': ipv4, 'rif': rif_id, 'nh': nh_id, 'mac': mac, 'vlan': vlan}}
        self.nh_v6_dict = {}      # {nh_index: {'port': port_id, 'ip': ipv6, 'rif': rif_id, 'nh': nh_id}}
        self.rif_list = []
        self.route_nh_map = {}
        self.subif_vlan_list = []
        self.created_route_entries = []
        self._spec_name = "ipv4_route_scale"

        try:
            if 'test_case' in self.test_params:
                if self.test_params['test_case'] == 'Counter':
                    print("counter stress test in ptf64 env")
                    # self._create_counter_topology()
                else:
                    self._create_topology()
            else:
                self._create_topology()

        except Exception as e:
            self.tearDown()
            raise Exception(f"Failed to create topology: {e}")

        self.ssh = None
        self._ssh_ready = False
        timing_inputs = (
            self.SAI_TIMING_SSH_HOST,
            self.SAI_TIMING_SSH_USER,
            self.SAI_TIMING_SSH_PASSWORD,
            self.SAI_TIMING_CONTAINER,
        )
        if (all(timing_inputs) and self._TIMING_CONTAINER_PATTERN.fullmatch(
                self.SAI_TIMING_CONTAINER)):
            try:
                self.ssh = paramiko.SSHClient()
                self.ssh.load_system_host_keys()
                self.ssh.set_missing_host_key_policy(paramiko.RejectPolicy())
                self.ssh.connect(
                    self.SAI_TIMING_SSH_HOST,
                    username=self.SAI_TIMING_SSH_USER,
                    password=self.SAI_TIMING_SSH_PASSWORD,
                    timeout=5,
                    banner_timeout=5,
                    auth_timeout=5,
                )
                self._ssh_ready = True
                print("[SSH] SAI-side timing enabled for {} (container: {})".format(
                    self.SAI_TIMING_SSH_HOST, self.SAI_TIMING_CONTAINER))
            except Exception as _e:
                print(f"[SSH] Failed to connect, SAI-side timing disabled: {_e}")
                if self.ssh is not None:
                    self.ssh.close()
                self.ssh = None
        else:
            print("[SSH] SAI-side timing disabled; explicit host, user, "
                  "password, and container inputs are required")

    def _create_topology(self):
        """Create large-scale route test topology"""
        print("Creating large-scale L3 topology...")
        self.subif_vlan_list = [100, 200, 300, 400, 500, 600, 700, 800]

        nh_idx_v4 = 0  # IPv4 next hop index
        nh_idx_v6 = 0  # IPv6 next hop index

        # Iterate through the first 16 ports
        for port_idx in range(0, 16):
            port = self.port_list[port_idx]
            self.sub_port_map[port] = []

            # Create 8 sub-interfaces for each port
            for vlan in self.subif_vlan_list:
                # Create sub-interface
                sub_port = sai_thrift_create_router_interface(
                    self.client,
                    type=SAI_ROUTER_INTERFACE_TYPE_SUB_PORT,
                    port_id=port,
                    virtual_router_id=self.default_vrf,
                    admin_v4_state=True,
                    admin_v6_state=True,
                    outer_vlan_id=vlan)
                self.assertNotEqual(sub_port, SAI_NULL_OBJECT_ID)
                self.rif_list.append(sub_port)

                self.sub_port_map[port].append(sub_port)
                self.rif_info[sub_port] = {
                    'port': port_idx,
                    'vlan': vlan
                }

                # Configure IPv4 routes, neighbors and next hops
                ipv4_addr = f"10.{port_idx}.{vlan//100}.1"
                mac_addr = f"00:11:22:33:{port_idx:02x}:{vlan//100:02x}"

                # Create neighbor
                nbr_entry = sai_thrift_neighbor_entry_t(
                    rif_id=sub_port,
                    ip_address=sai_ipaddress(ipv4_addr))
                sai_thrift_create_neighbor_entry(
                    self.client,
                    nbr_entry,
                    dst_mac_address=mac_addr)

                # Create next hop
                nhop = sai_thrift_create_next_hop(
                    self.client,
                    type=SAI_NEXT_HOP_TYPE_IP,
                    router_interface_id=sub_port,
                    ip=sai_ipaddress(ipv4_addr))
                self.assertNotEqual(nhop, SAI_NULL_OBJECT_ID)

                self.nh_v4_dict[nh_idx_v4] = {
                    'port': port_idx,
                    'ip': ipv4_addr,
                    'rif': sub_port,
                    'nh': nhop,
                    'mac': mac_addr,
                    'vlan': vlan
                }
                nh_idx_v4 += 1

                # Configure IPv6 routes, neighbors and next hops
                ipv6_addr = f"2001:{port_idx}:{vlan}::1"

                # Create neighbor
                nbr_entry = sai_thrift_neighbor_entry_t(
                    rif_id=sub_port,
                    ip_address=sai_ipaddress(ipv6_addr))
                sai_thrift_create_neighbor_entry(
                    self.client,
                    nbr_entry,
                    dst_mac_address=mac_addr)

                # Create next hop
                nhop = sai_thrift_create_next_hop(
                    self.client,
                    type=SAI_NEXT_HOP_TYPE_IP,
                    router_interface_id=sub_port,
                    ip=sai_ipaddress(ipv6_addr))
                self.assertNotEqual(nhop, SAI_NULL_OBJECT_ID)

                self.nh_v6_dict[nh_idx_v6] = {
                    'port': port_idx,
                    'ip': ipv6_addr,
                    'rif': sub_port,
                    'nh': nhop,
                    'mac': mac_addr,
                    'vlan': vlan
                }
                nh_idx_v6 += 1

        print("Topology creation completed")
        print(f"   Sub-interfaces: {len(self.rif_info)}")
        print(f"   IPv4 next-hops: {len(self.nh_v4_dict)}")
        print(f"   IPv6 next-hops: {len(self.nh_v6_dict)}")
    
    def _create_counter_topology(self):
        """Create large-scale counter test topology"""
        print("Creating large-scale L3 topology...")
        nh_idx_v4 = 0  # IPv4 next hop index

        # Iterate through the first 16 ports
        for port_idx in range(0, 128):

            port = self.port_list[port_idx]
            print(f"port {port} index{port_idx}")
            port_rif = sai_thrift_create_router_interface(
                self.client,
                type=SAI_ROUTER_INTERFACE_TYPE_PORT,
                virtual_router_id=self.default_vrf,
                port_id=port)
            self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
            setattr(self, "port%s_rif" % port_idx, port_rif)
            self.rif_list.append(port_rif)


            # Configure IPv4 routes, neighbors and next hops
            ipv4_addr = f"10.{port_idx}.{port_idx//100}.1"
            mac_addr = f"00:11:22:33:{port_idx:02x}:{port_idx//100:02x}"

            # Create neighbor
            nbr_entry = sai_thrift_neighbor_entry_t(
                rif_id=port_rif,
                ip_address=sai_ipaddress(ipv4_addr))
            sai_thrift_create_neighbor_entry(
                self.client,
                nbr_entry,
                dst_mac_address=mac_addr)

            # Create next hop
            nhop = sai_thrift_create_next_hop(
                self.client,
                type=SAI_NEXT_HOP_TYPE_IP,
                router_interface_id=port_rif,
                ip=sai_ipaddress(ipv4_addr))
            self.assertNotEqual(nhop, SAI_NULL_OBJECT_ID)

            ip_addr_subnet = f"10.10.{port_idx}.0/24"
            route_entry = sai_thrift_route_entry_t(
            vr_id=self.default_vrf, destination=sai_ipprefix(
                ip_addr_subnet))
            sai_thrift_create_route_entry(self.client, route_entry,
                                        next_hop_id=nhop)

            self.nh_v4_dict[nh_idx_v4] = {
                'port': port_idx,
                'rif':port_rif,
                'ip': ip_addr_subnet,
                'nh': nhop
            }
            nh_idx_v4 += 1

        print("Topology creation completed")
        print(f"   router-interfaces: {len(self.rif_list)}")
        print(f"   IPv4 next-hops: {len(self.nh_v4_dict)}")


    def tearDown(self):
        """Clean up tracked routes before topology, attempting all removals."""
        print("\nCleaning up large-scale L3 topology...")
        cleanup_errors = []
        try:
            objects = [
                ('route', sai_thrift_remove_route_entry, route)
                for route in reversed(self.created_route_entries)
            ]
            for nh_dict in (self.nh_v4_dict, self.nh_v6_dict):
                for nh_info in nh_dict.values():
                    nbr_entry = sai_thrift_neighbor_entry_t(
                        rif_id=nh_info['rif'],
                        ip_address=sai_ipaddress(nh_info['ip']))
                    objects.append(('next hop', sai_thrift_remove_next_hop,
                                    nh_info['nh']))
                    objects.append(('neighbor', sai_thrift_remove_neighbor_entry,
                                    nbr_entry))
            objects.extend(
                ('router interface', sai_thrift_remove_router_interface, rif_id)
                for rif_id in self.rif_info)
            for label, remover, obj in objects:
                try:
                    status = remover(self.client, obj)
                    self.assertEqual(status, SAI_STATUS_SUCCESS,
                                     f"Failed to remove {label}: {status}")
                    if label == 'route':
                        self.created_route_entries.remove(obj)
                except Exception as e:
                    cleanup_errors.append(f"{label}: {e}")
                    print(f"[FAIL] L3 topology cleanup {label}: {e}")
        except Exception as e:
            cleanup_errors.append(str(e))
            print(f"[FAIL] L3 topology cleanup failed: {e}")
        finally:
            if getattr(self, 'ssh', None):
                try:
                    self.ssh.close()
                except Exception as e:
                    cleanup_errors.append(f"Timing connection cleanup: {e}")
            if cleanup_errors:
                self.mark_test_fail('; '.join(cleanup_errors))
            super(SaiHelperScaleL3, self).tearDown()
        self.assertFalse(cleanup_errors, '; '.join(cleanup_errors))
        print("Topology cleanup completed")

    def _calc_and_report_perf(self, op_type, total_count, success_count,
                             fail_count, total_time, sai_time):
        """Calculate and report performance metrics with consistent formatting"""
        overall_perf = success_count / total_time if total_time > 0 else 0.0
        sai_perf = success_count / sai_time if sai_time > 0 else 0.0
        sai_ratio = sai_time / total_time * 100 if total_time > 0 else 0.0

        # Use status indicators
        if fail_count == 0:
            # Success case - don't show failure count
            print(f"   [PASS] Result: {success_count} routes {op_type}, time: {total_time:.3f}s")
        else:
            # Failure case - show failure count
            print(f"   [FAIL] Result: {success_count} routes {op_type}, {fail_count} failures, time: {total_time:.3f}s")

        print(f"   Overall performance: {overall_perf:.0f} routes/s")
        print(f"   SAI performance: {sai_perf:.0f} routes/s (ratio: {sai_ratio:.1f}%)")

        self.assertEqual(
            fail_count, 0,
            f"Failed to {op_type.rstrip('d')} {fail_count} routes")

        """
        overall_perf means py perf test result
        sai_perf     means sai api perf result
        """
        return sai_perf

    def get_timetxt(self):
        if not self._ssh_ready or self.ssh is None:
            return None
        file_name = f'/tmp/{self.timestamp_type}_test_result_log'
        cmd = f"docker exec {self.SAI_TIMING_CONTAINER} tail -n 4 {file_name} | grep 'Total' | cut -d ' ' -f9"
        try:
            stdin, stdout, stderr = self.ssh.exec_command(cmd, timeout=10)
            timesa = stdout.read().decode().strip()
            return timesa if timesa else None
        except Exception as _e:
            print(f"[SSH] get_timetxt failed: {_e}")
            return None

    def remove_timetxt(self):
        if not self._ssh_ready or self.ssh is None:
            return
        file_name = f'/tmp/{self.timestamp_type}_test_result_log'
        cmd = f"docker exec {self.SAI_TIMING_CONTAINER} sh -c 'rm -rf {file_name}'"
        try:
            stdin, stdout, stderr = self.ssh.exec_command(cmd, timeout=10)
            time.sleep(2)
        except Exception as _e:
            print(f"[SSH] remove_timetxt failed: {_e}")

    def _read_sai_api_time(self):
        """Read cumulative SAI API time (us) from saiserver container.

        Returns None when SSH channel is unavailable or read fails. Callers
        should fall back to local wall-clock timing.
        """
        if not self._ssh_ready or self.ssh is None:
            return None
        try:
            raw = self.get_timetxt()
            if not raw:
                return None
            return int(raw)
        except Exception as _e:
            print(f"[SSH] Failed to read SAI API time, falling back: {_e}")
            return None

    @staticmethod
    def _calc_sai_elapsed(time1, time2, fallback):
        """Compute elapsed SAI-side time in seconds.

        Returns (time2 - time1) / 1e6 when both samples are valid and
        non-wrapping. Otherwise returns `fallback` (typically the local
        wall-clock measurement) and logs a single line so users know the
        timing is approximate.
        """
        if time1 is not None and time2 is not None and time2 >= time1:
            return (time2 - time1) / 1000000
        print("[SSH] SAI-side timing unavailable, using local wall-clock timing")
        return fallback

    def _report_counter_perf(self, port_count, sai_time):
        """Calculate and report performance metrics with consistent formatting"""
        self.assertGreater(port_count, 0, "No counters available for measurement")
        self.assertTrue(math.isfinite(sai_time) and sai_time > 0,
                        "Counter duration must be finite and positive")
        overall_perf = sai_time / port_count


        print(f"   Overall performance: {overall_perf:.5f} s/")
        return overall_perf

    def print_time_result(self, result, title="Performance Test Results"):
        """Print performance test result summary

        Args:
            results: Test result dictionary
            title: Test title
        """
        print(f"\n{'='*80}")
        print(f"{title:^80}")
        print(f"{'='*80}")

    
        print(f"{'Count':<12} {'sai_real_time(s)':<15} {'ptf_time(s)':<15} {'perf(s/)':<15}")
        print(f"{'-'*57}")

        # Display performance data 
 
        count = result.get('count', 0)
        sai_real_time = result.get('sai_real_time', 0)
        ptf_time = result.get('ptf_time', 0)
        perf = result.get('perf', 0)

        print(f"{count:<12} {sai_real_time:<15.4f} {ptf_time:<15.4f} {perf:<15.5f}")

        print(f"{'-'*57}")
        # Performance baseline validation section
        
        expected_perf = getattr(self, 'expected_perf', None)
        if expected_perf:
            print(f"\n{'Performance Validation':^80}")
            print(f"{'Expected Performance: ' + str(expected_perf) + ' s':^80}")
            print(f"{'-'*80}")

            print(f"Average Performance:")
            if sai_real_time > 0:
                status = "PASS" if expected_perf >= sai_real_time else "WARNING"
                print(f"get stats: {sai_real_time:.2f} s - {status}")

        print(f"{'='*80}")

    def _prepare_nh_list(self, route_list):
        """Prepare next hop mappings for route entries"""
        nh_list = []
        for route in route_list:
            prefix = self.get_route_prefix(route)
            route_info = self.route_nh_map.get(prefix)

            if route_info is None:
                raise ValueError(f"Route mapping not found for {prefix}")

            nh_list.append(route_info['nh'])
        return nh_list

    def generate_ipv4_prefixes(self, prefix_len, start_ip="0.0.0.0", step=1, count=None):
        """Generate IPv4 prefix sequence with specified single mask

        Generate prefix sequence using ipaddress library for more efficient
        and readable IP address generation. Excludes 127.*.*.* prefixes as
        they are reserved for loopback.

        Args:
            prefix_len (int): Network mask length (16, 24, 26, 32, etc.)
            start_ip (str): Starting IP address (default: "0.0.0.0")
            step (int): Address increment between routes (default: 1)
            count (int): Number of prefixes to generate (default: self.total_routes)

        Returns:
            list: List of prefix strings in CIDR notation

        Examples:
            # Generate /16 prefixes: ["0.0.0.0/16", "0.1.0.0/16", "0.2.0.0/16", ...]
            generate_ipv4_prefixes(16, "0.0.0.0", 1)

            # Generate /24 prefixes: ["100.0.0.0/24", "100.0.1.0/24", "100.0.2.0/24", ...]
            generate_ipv4_prefixes(24, "100.0.0.0", 1)

            # Generate /32 prefixes: ["100.0.0.1/32", "100.0.0.2/32", "100.0.0.3/32", ...]
            generate_ipv4_prefixes(32, "100.0.0.1", 1)
        """
        if count is None:
            count = getattr(self, 'total_routes', 1000)

        print(f"\nGenerating {count} IPv4 /{prefix_len} prefixes (start: {start_ip}, step: {step})")

        prefix_list = []

        # Convert base IP to integer for calculation
        base_addr_int = ipaddress.IPv4Address(start_ip)._ip

        # Calculate address increment based on mask length
        if prefix_len == 32:
            # For /32 routes, each route is a single host address
            addr_increment = step
        else:
            # For network routes, calculate the address span of each network
            host_bits = 32 - prefix_len
            net_size = 2 ** host_bits  # Number of addresses in each network
            addr_increment = net_size * step

        # Generate prefixes
        gen_count = 0
        attempt = 0
        max_attempts = count * 10  # Prevent infinite loop

        while gen_count < count and attempt < max_attempts:
            # Calculate current address
            curr_addr_int = base_addr_int + (attempt * addr_increment)

            # Check if address is valid (not exceeding IPv4 range)
            if curr_addr_int > 0xFFFFFFFF:  # 255.255.255.255
                break

            curr_addr = ipaddress.IPv4Address(curr_addr_int)

            # Skip 127.*.*.* addresses (loopback range)
            if curr_addr._ip >> 24 == 127:  # Check if first octet is 127
                attempt += 1
                continue

            # Create network with specified mask
            network = ipaddress.IPv4Network(f"{curr_addr}/{prefix_len}", strict=False)
            prefix = str(network)

            prefix_list.append(prefix)
            gen_count += 1
            attempt += 1

        # Calculate end address for display
        if prefix_list:
            end_addr_int = base_addr_int + ((attempt - 1) * addr_increment)
            if end_addr_int <= 0xFFFFFFFF:
                end_addr = ipaddress.IPv4Address(end_addr_int)
                print(f"Generated {len(prefix_list)} IPv4 /{prefix_len} prefixes (range: {start_ip} - {end_addr})")
            else:
                print(f"Generated {len(prefix_list)} IPv4 /{prefix_len} prefixes (start: {start_ip})")
        else:
            print(f"Generated {len(prefix_list)} IPv4 /{prefix_len} prefixes")

        return prefix_list

    def generate_ipv6_prefixes(self, prefix_len, start_ip="1000::", step=1, count=None):
        """Generate IPv6 prefix sequence with specified single mask

        Generate prefix sequence using ipaddress library for more efficient
        and readable IPv6 address generation.

        Args:
            prefix_len (int): Network mask length (48, 56, 64, 128, etc.)
            start_ip (str): Starting IPv6 address (default: "1000::")
            step (int): Address increment between routes (default: 1)
            count (int): Number of prefixes to generate (default: self.total_routes)

        Returns:
            list: List of prefix strings in CIDR notation

        Examples:
            # Generate /48 prefixes: ["1000::/48", "1000:0:1::/48", "1000:0:2::/48", ...]
            generate_ipv6_prefixes(48, "1000::", 1)

            # Generate /56 prefixes: ["1000::/56", "1000:0:0:100::/56", "1000:0:0:200::/56", ...]
            generate_ipv6_prefixes(56, "1000::", 1)

            # Generate /64 prefixes: ["1000::/64", "1000:0:0:1::/64", "1000:0:0:2::/64", ...]
            generate_ipv6_prefixes(64, "1000::", 1)
        """
        if count is None:
            count = getattr(self, 'total_routes', 1000)

        print(f"\nGenerating {count} IPv6 /{prefix_len} prefixes (start: {start_ip}, step: {step})")

        prefix_list = []

        # Convert base IP to integer for calculation
        base_addr_int = ipaddress.IPv6Address(start_ip)._ip

        # Calculate address increment based on mask length
        if prefix_len == 128:
            # For /128 routes, each route is a single host address
            addr_increment = step
        else:
            # For network routes, calculate the address span of each network
            host_bits = 128 - prefix_len
            net_size = 2 ** host_bits  # Number of addresses in each network
            addr_increment = net_size * step

        # Generate prefixes
        for i in range(count):
            # Calculate current address
            curr_addr_int = base_addr_int + (i * addr_increment)
            curr_addr = ipaddress.IPv6Address(curr_addr_int)

            # Create network with specified mask
            network = ipaddress.IPv6Network(f"{curr_addr}/{prefix_len}", strict=False)
            prefix = str(network)

            prefix_list.append(prefix)

        # Calculate end address for display
        end_addr_int = base_addr_int + ((count - 1) * addr_increment)
        end_addr = ipaddress.IPv6Address(end_addr_int)

        print(f"Generated {len(prefix_list)} IPv6 /{prefix_len} prefixes (range: {start_ip} - {end_addr})")
        return prefix_list


    def create_routes_from_prefixes(self, prefix_list):
        """Create SAI route entries from mixed IPv4/IPv6 prefix list and build route-nexthop mapping

        Takes a list of IPv4 and/or IPv6 prefixes and creates corresponding SAI route entries.
        Automatically detects IP version for each prefix and uses appropriate next hop dictionary.
        Each route is assigned a randomly selected next hop from the corresponding IP version pool,
        and the mapping relationship is stored in route_nh_map for later use.

        Args:
            prefix_list (list): List of mixed prefix strings in CIDR notation
                               e.g., ["10.0.0.0/24", "2001:db8::/48", "10.0.1.0/24", "2001:db8:1::/48"]

        Returns:
            list: List of SAI route entry objects

        Side Effects:
            Updates self.route_nh_map with prefix -> next hop mappings

        Raises:
            ValueError: If no prefixes provided or required next hops are not available
        """
        if not prefix_list:
            print("Empty prefix list provided")
            return []

        # Check availability of next hop dictionaries
        has_ipv4_nh = hasattr(self, 'nh_v4_dict') and self.nh_v4_dict
        has_ipv6_nh = hasattr(self, 'nh_v6_dict') and self.nh_v6_dict

        if not has_ipv4_nh and not has_ipv6_nh:
            raise ValueError("No IPv4 or IPv6 next hops available. Please ensure topology is created first.")

        # Separate prefixes by IP version and validate availability
        ipv4_prefixes = []
        ipv6_prefixes = []

        for prefix in prefix_list:
            is_ipv6 = ':' in prefix
            if is_ipv6:
                if not has_ipv6_nh:
                    raise ValueError(f"IPv6 prefix '{prefix}' found but no IPv6 next hops available. Please ensure IPv6 topology is created.")
                ipv6_prefixes.append(prefix)
            else:
                if not has_ipv4_nh:
                    raise ValueError(f"IPv4 prefix '{prefix}' found but no IPv4 next hops available. Please ensure IPv4 topology is created.")
                ipv4_prefixes.append(prefix)

        # Initialize next hop indices
        ipv4_nh_indices = list(self.nh_v4_dict.keys()) if has_ipv4_nh else []
        ipv6_nh_indices = list(self.nh_v6_dict.keys()) if has_ipv6_nh else []

        print(f"\nCreating {len(prefix_list)} SAI route entries from mixed prefix list:")
        if ipv4_prefixes:
            print(f"  - IPv4 routes: {len(ipv4_prefixes)}")
        if ipv6_prefixes:
            print(f"  - IPv6 routes: {len(ipv6_prefixes)}")

        route_list = []

        # Process each prefix individually
        for prefix in prefix_list:
            is_ipv6 = ':' in prefix

            if is_ipv6:
                # Handle IPv6 prefix
                nh_idx = random.choice(ipv6_nh_indices)
                nh = self.nh_v6_dict[nh_idx]['nh']
                ip_version = "IPv6"
            else:
                # Handle IPv4 prefix
                nh_idx = random.choice(ipv4_nh_indices)
                nh = self.nh_v4_dict[nh_idx]['nh']
                ip_version = "IPv4"

            # Debug: print route generation info (commented out for performance)
            #print(f"Creating route {prefix} -> nh_idx {nh_idx} -> port {self.nh_v4_dict[nh_idx]['port']} mac {self.nh_v4_dict[nh_idx]['mac']} vlan {self.nh_v4_dict[nh_idx]['vlan']}")

            # Store route-to-nexthop mapping
            self.route_nh_map[prefix] = {
                'nh': nh,
                'nh_idx': nh_idx
            }

            # Create SAI route entry
            route_entry = sai_thrift_route_entry_t(
                vr_id=self.default_vrf,
                destination=sai_ipprefix(prefix))
            route_list.append(route_entry)

        print(f"Created {len(route_list)} SAI route entries with random next hop assignments")
        return route_list


    def get_route_prefix(self, route):
        """Extract prefix string from route.destination

        Convert route destination to prefix string format for use as dictionary key.
        Supports both IPv4 and IPv6 route entries created via sai_ipprefix().

        Input format examples:
            IPv4: sai_thrift_route_entry_t(
                switch_id=None,
                vr_id=216172782113783808,
                destination=sai_thrift_ip_prefix_t(
                    addr_family=0,
                    addr=sai_thrift_ip_addr_t(ip4='0.66.0.0', ip6=None),
                    mask=sai_thrift_ip_addr_t(ip4='255.255.0.0', ip6=None)
                )
            )

            IPv6: sai_thrift_route_entry_t(
                switch_id=None,
                vr_id=216172782113783808,
                destination=sai_thrift_ip_prefix_t(
                    addr_family=1,
                    addr=sai_thrift_ip_addr_t(ip4=None, ip6='1000::'),
                    mask=sai_thrift_ip_addr_t(ip4=None, ip6='ffff:ffff:ffff:0000:0000:0000:0000:0000')
                )
            )

        Output format examples:
            IPv4: '0.66.0.0/16'
            IPv6: '1000::/48'

        Args:
            route: Route entry object with destination attribute

        Returns:
            str: Prefix string in CIDR notation
        """
        destination = route.destination

        # Handle IPv4 (addr_family=0)
        if destination.addr_family == 0:
            addr = destination.addr.ip4
            mask = destination.mask.ip4
            # Convert IPv4 mask to prefix length using ipaddress
            mask_int = int(ipaddress.IPv4Address(mask))
            prefix_len = bin(mask_int).count('1')
            return f"{addr}/{prefix_len}"
        # Handle IPv6 (addr_family=1)
        elif destination.addr_family == 1:
            addr = destination.addr.ip6
            mask = destination.mask.ip6
            # Convert IPv6 mask to prefix length using ipaddress
            mask_int = int(ipaddress.IPv6Address(mask))
            prefix_len = bin(mask_int).count('1')
            return f"{addr}/{prefix_len}"
        # Fallback for unexpected format
        return str(destination)

    def bulk_create_routes(self, route_list, bulk_size):
        """Measure fixed route create workload and retain every confirmed object."""
        total_count = len(route_list)
        if not total_count:
            return 0.0, 0
        self.assertGreater(bulk_size, 0, "Bulk size must be positive")
        nh_list = self._prepare_nh_list(route_list)
        time1 = self._read_sai_api_time()
        start_time = time.perf_counter()
        sai_time = 0.0
        success_count = 0
        fail_count = 0
        failures = []
        for offset in range(0, total_count, bulk_size):
            batch = route_list[offset:offset + bulk_size]
            statuses = []
            batch_start = time.perf_counter()
            try:
                result = sai_thrift_bulk_create_route_entry(
                    self.client, batch, [1] * len(batch),
                    SAI_BULK_OP_ERROR_MODE_IGNORE_ERROR,
                    next_hop_id=nh_list[offset:offset + len(batch)])
                statuses = result if isinstance(result, (list, tuple)) else self.status()
                if not isinstance(statuses, (list, tuple)):
                    statuses = []
                    raise ValueError("Bulk operation returned no entry statuses")
                self.assertEqual(len(statuses), len(batch), "Incomplete bulk entry statuses")
            except Exception as error:
                failures.append(str(error))
                print(f"[FAIL] Bulk route operation: {error}")
            finally:
                sai_time += time.perf_counter() - batch_start
            # Every submitted entry has completed, including tail successes.
            for route, status in zip(batch, statuses):
                if status == SAI_STATUS_SUCCESS:
                    success_count += 1
                    self.created_route_entries.append(route)
                else:
                    fail_count += 1
            fail_count += max(0, len(batch) - len(statuses))
        total_time = time.perf_counter() - start_time
        time2 = self._read_sai_api_time()
        sai_api_time = self._calc_sai_elapsed(time1, time2, sai_time)
        perf = success_count / total_time if total_time > 0 else 0.0
        self.record_spec(self._spec_name, "create", count=success_count,
                         actual_value=round(perf, 2),
                         result="ERROR" if fail_count or failures else None,
                         duration=round(total_time, 3),
                         extra={"total_count": total_count, "fail_count": fail_count,
                                "bulk_size": bulk_size, "failures": failures})
        self._calc_and_report_perf(
            "created", total_count, success_count, fail_count, total_time, sai_api_time)
        self.assertFalse(failures, f"Bulk route operation failed: {failures}")
        return perf, success_count

    def bulk_create_routes_load_factor(self, route_list, bulk_size,
                                       scenario=None):
        """Probe capacity, accounting for every submitted batch entry."""
        total_count = len(route_list)
        self.assertGreater(total_count, 0, "No routes supplied for capacity probe")
        self.assertGreater(bulk_size, 0, "Capacity bulk size must be positive")
        probe = CapacityProbe()
        exhausted = False
        attempted_count = 0
        families = {
            'ipv4': {'planned_count': 0, 'attempted_count': 0,
                     'successful_count': 0, 'resource_failure_count': 0,
                     'error_count': 0},
            'ipv6': {'planned_count': 0, 'attempted_count': 0,
                     'successful_count': 0, 'resource_failure_count': 0,
                     'error_count': 0},
        }
        for route in route_list:
            family = 'ipv6' if route.destination.addr_family == 1 else 'ipv4'
            families[family]['planned_count'] += 1
        self._route_capacity_details = {
            'planned_count': total_count,
            'fill_denominator': {
                family: counters['planned_count']
                for family, counters in families.items() if counters['planned_count']},
            'fill_denominator_basis': 'original_planned_routes_per_family',
            'shared_fill_formula': 'mean_of_populated_family_fill_percentages',
            'bulk_size': bulk_size, 'scenario': scenario,
            'ipv4': families['ipv4'], 'ipv6': families['ipv6'],
        }
        try:
            nh_list = self._prepare_nh_list(route_list)
            batch_attrs = [1] * bulk_size
            for i in range(0, total_count, bulk_size):
                batch = route_list[i:i + bulk_size]
                attempted_count += len(batch)
                for route in batch:
                    family = ('ipv6' if route.destination.addr_family == 1
                              else 'ipv4')
                    families[family]['attempted_count'] += 1
                statuses = sai_thrift_bulk_create_route_entry(
                    self.client, batch, batch_attrs[:len(batch)],
                    SAI_BULK_OP_ERROR_MODE_IGNORE_ERROR,
                    next_hop_id=nh_list[i:i + len(batch)])
                if not isinstance(statuses, (list, tuple)):
                    raise ValueError("Bulk capacity probe returned no entry statuses")
                # Do not break within a submitted batch: later successes must
                # remain tracked even after ten consecutive resource failures.
                for route, status in zip(batch, statuses):
                    family = ('ipv6' if route.destination.addr_family == 1
                              else 'ipv4')
                    exhausted = probe.observe(status) or exhausted
                    if status == SAI_STATUS_SUCCESS:
                        self.created_route_entries.append(route)
                        families[family]['successful_count'] += 1
                    elif status == SAI_STATUS_INSUFFICIENT_RESOURCES:
                        families[family]['resource_failure_count'] += 1
                    else:
                        families[family]['error_count'] += 1
                        print(f"[FAIL] Capacity create {self.get_route_prefix(route)}: "
                              f"status {status}")
                self.assertEqual(len(statuses), len(batch),
                                 "Incomplete bulk capacity entry statuses")
                if exhausted or probe.error_count:
                    break
        except Exception as e:
            self._route_capacity_details['exception'] = str(e)
            print(f"[FAIL] Bulk route capacity probe failed: {e}")
            raise
        finally:
            self._route_capacity_details.update(probe.details())
            self._route_capacity_details['attempted_count'] = attempted_count
            self._route_capacity_details['unknown_status_count'] = (
                attempted_count - probe.attempted_count)
            if exhausted:
                self._route_capacity_details['stop_reason'] = 'resource_exhausted'
            if probe.error_count or 'exception' in self._route_capacity_details:
                self._route_capacity_details['stop_reason'] = 'error'
            print(f"Route capacity ledger: {self._route_capacity_details}")

        self.assertEqual(probe.error_count, 0,
                         "Non-resource error during route capacity probe")
        fill_spec = self._spec_name.replace('_route_scale', '_route_fill_rate')
        # Preserve mixed shared-capacity accounting: each address family is
        # normalized by its original plan, then their fill rates are averaged.
        family_fills = [
            counters['successful_count'] / counters['planned_count'] * 100.0
            for counters in families.values() if counters['planned_count']
        ]
        fill_pct = round(sum(family_fills) / len(family_fills), 2)
        passed = fill_pct >= self.expected_load_factor * 100
        expected_text = f'{self.expected_load_factor * 100:g}%'
        print(f"Shared route fill: {fill_pct:.2f}% "
              f"(mean of family fills against original plans; "
              f"{probe.successful_count} created, {total_count} planned), "
              f"expected fill: {expected_text} - {'PASS' if passed else 'WARNING'}")
        return passed, probe.successful_count

    def loop_create_routes_load_factor(self, route_list, scenario=None):
        """Probe capacity with single-entry creates; never relax CRUD helpers."""
        total_count = len(route_list)
        self.assertGreater(total_count, 0, "No routes supplied for capacity probe")
        probe = CapacityProbe()
        exhausted = False
        attempted_count = 0
        families = {
            'ipv4': {'planned_count': 0, 'attempted_count': 0,
                     'successful_count': 0, 'resource_failure_count': 0,
                     'error_count': 0},
            'ipv6': {'planned_count': 0, 'attempted_count': 0,
                     'successful_count': 0, 'resource_failure_count': 0,
                     'error_count': 0},
        }
        for route in route_list:
            family = 'ipv6' if route.destination.addr_family == 1 else 'ipv4'
            families[family]['planned_count'] += 1
        self._route_capacity_details = {
            'planned_count': total_count,
            'fill_denominator': {
                family: counters['planned_count']
                for family, counters in families.items() if counters['planned_count']},
            'fill_denominator_basis': 'original_planned_routes_per_family',
            'shared_fill_formula': 'mean_of_populated_family_fill_percentages',
            'mode': 'loop', 'scenario': scenario,
            'ipv4': families['ipv4'], 'ipv6': families['ipv6'],
        }
        try:
            nh_list = self._prepare_nh_list(route_list)
            for route, nh_id in zip(route_list, nh_list):
                family = 'ipv6' if route.destination.addr_family == 1 else 'ipv4'
                attempted_count += 1
                families[family]['attempted_count'] += 1
                status = sai_thrift_create_route_entry(
                    self.client, route, next_hop_id=nh_id)
                exhausted = probe.observe(status)
                if status == SAI_STATUS_SUCCESS:
                    self.created_route_entries.append(route)
                    families[family]['successful_count'] += 1
                elif status == SAI_STATUS_INSUFFICIENT_RESOURCES:
                    families[family]['resource_failure_count'] += 1
                else:
                    families[family]['error_count'] += 1
                    print(f"[FAIL] Capacity create {self.get_route_prefix(route)}: "
                          f"status {status}")
                if exhausted or probe.error_count:
                    break
        except Exception as e:
            self._route_capacity_details['exception'] = str(e)
            print(f"[FAIL] Loop route capacity probe failed: {e}")
            raise
        finally:
            self._route_capacity_details.update(probe.details())
            self._route_capacity_details['attempted_count'] = attempted_count
            self._route_capacity_details['unknown_status_count'] = (
                attempted_count - probe.attempted_count)
            if probe.error_count or 'exception' in self._route_capacity_details:
                self._route_capacity_details['stop_reason'] = 'error'
            print(f"Route capacity ledger: {self._route_capacity_details}")

        self.assertEqual(probe.error_count, 0,
                         "Non-resource error during route capacity probe")
        fill_spec = self._spec_name.replace('_route_scale', '_route_fill_rate')
        # Preserve mixed shared-capacity accounting: each address family is
        # normalized by its original plan, then their fill rates are averaged.
        family_fills = [
            counters['successful_count'] / counters['planned_count'] * 100.0
            for counters in families.values() if counters['planned_count']
        ]
        fill_pct = round(sum(family_fills) / len(family_fills), 2)
        passed = fill_pct >= self.expected_load_factor * 100
        expected_text = f'{self.expected_load_factor * 100:g}%'
        print(f"Shared route fill: {fill_pct:.2f}% "
              f"(mean of family fills against original plans; "
              f"{probe.successful_count} created, {total_count} planned), "
              f"expected fill: {expected_text} - {'PASS' if passed else 'WARNING'}")
        return passed, probe.successful_count

    def loop_create_routes(self, route_list):
        """Create routes one by one using a loop and measure performance
        Args:
            route_list: List of routes to create
        Returns:
            tuple: (perf, success_count) - Performance metrics and number of successfully created routes
        """
        print(f"\nCreating {len(route_list)} routes (loop)...")
        if not route_list:
            return 0.0, 0

        # Automatically prepare nh_list, keep consistent with bulk_create_routes
        try:
            nh_list = self._prepare_nh_list(route_list)
        except ValueError as e:
            print(f"ERROR: {e}")
            return 0.0, 0

        # Initialize tracking variables
        time1 = self._read_sai_api_time()
        sai_api_time = 0.0

        total_count = len(route_list)
        success_count = 0
        fail_count = 0
        start_time = time.perf_counter()
        sai_api_total_time = 0

        for i in range(total_count):
            route_entry = route_list[i]
            nh_id = nh_list[i]
            sai_api_start_time = time.perf_counter()
            status = sai_thrift_create_route_entry(self.client, route_entry, next_hop_id=nh_id)
            sai_api_total_time += (time.perf_counter() - sai_api_start_time)

            if status == SAI_STATUS_SUCCESS:
                success_count += 1
                self.created_route_entries.append(route_entry)
            else:
                fail_count += 1
                print(f"   [FAIL] Failed to create route {self.get_route_prefix(route_entry)}, status: {status}")
        total_time = time.perf_counter() - start_time

        # Get sai api time
        time2 = self._read_sai_api_time()
        sai_api_time = self._calc_sai_elapsed(time1, time2, sai_api_total_time)

        """
            sai_api_total_time :time used in python
            sai_api_time       :time used in C
        """
        perf = self._calc_and_report_perf("created", total_count, success_count, fail_count, total_time, sai_api_time)
        self.record_spec(self._spec_name, "create", count=success_count,
                         actual_value=round(perf, 2),
                         duration=round(total_time, 3),
                         extra={"total_count": total_count,
                                "fail_count": fail_count,
                                "mode": "loop"})
        return perf, success_count

    def bulk_get_routes(self, route_list, bulk_size):
        """Bulk get routes and verify next hop information

        Randomly select 1000 routes from the input route_list, get their attributes and verify next hop information.

        Args:
            route_list: List of route entries to verify
            bulk_size: Bulk operation size (not used in this implementation)
        """
        print(f"\n[BULK GET] - Verifying next hop information")

        # Randomly select 1000 routes for verification
        test_count = min(1000, len(route_list))
        test_routes = random.sample(route_list, test_count)
        print(f"Selected {len(test_routes)} routes for verification")

        # Prepare query parameters
        get_status = [SAI_STATUS_SUCCESS] * len(test_routes)
        attr_count = [1] * len(test_routes)
        nh_get = [True] * len(test_routes)
        get_pass = True

        try:
            # Get route attributes
            attrs = sai_thrift_bulk_get_route_entry_attribute(
                self.client,
                test_routes,
                attr_count,
                SAI_BULK_OP_ERROR_MODE_IGNORE_ERROR,
                get_status,
                next_hop_id=nh_get)

            # Verify results
            success_count = 0
            failed_routes = []

            for i, route in enumerate(test_routes):
                route_prefix = self.get_route_prefix(route)
                # Check if attribute retrieval was successful
                if get_status[i] != SAI_STATUS_SUCCESS:
                    failed_routes.append((route_prefix, f"Failed to get attributes: {get_status[i]}"))
                    continue

                # Check if route exists in mapping table
                if route_prefix not in self.route_nh_map:
                    failed_routes.append((route_prefix, "Not found in route_nh_map"))
                    continue

                # Verify next hop information
                recorded_nh = self.route_nh_map[route_prefix]['nh']
                actual_nh = attrs[i]['next_hop_id']

                if recorded_nh == actual_nh:
                    success_count += 1
                else:
                    failed_routes.append((route_prefix, f"Next hop mismatch: recorded={recorded_nh}, actual={actual_nh}"))

            # Print verification results
            print(f"   [INFO] Next hop verification summary:")
            print(f"      Total routes verified: {len(test_routes)}")
            print(f"      Successfully verified: {success_count}")

            if failed_routes:
                get_pass = False
                print(f"      Failed routes: {len(failed_routes)}")
                for route, reason in failed_routes[:5]:  # Show first 5 failures
                    print(f"         Failed route: {route} -> {reason}")
                if len(failed_routes) > 5:
                    print(f"         ... and {len(failed_routes) - 5} more failures")

            # Verify all routes were successfully verified
            self.assertEqual(success_count, len(test_routes),
                           f"Not all routes were verified successfully: {success_count}/{len(test_routes)}")
        except Exception as e:
            print(f"   [ERROR] Bulk get operation failed: {str(e)}")
            get_pass = False
            raise
        return get_pass

    def loop_get_routes(self, route_list):
        """Get routes one by one using a loop and verify next hop information

        Randomly select 1000 routes from the input route_list, get their attributes and verify next hop information.

        Args:
            route_list: List of route entries to verify
        """
        print(f"\n[LOOP GET] - Verifying next hop information")

        # Randomly select 1000 routes for verification
        test_count = min(1000, len(route_list))
        test_routes = random.sample(route_list, test_count)
        print(f"Selected {len(test_routes)} routes for verification")

        success_count = 0
        failed_routes = []
        get_pass = True

        for i, route in enumerate(test_routes):
            route_prefix = self.get_route_prefix(route)
            try:
                attrs = sai_thrift_get_route_entry_attribute(self.client, route, next_hop_id=True)
                if not attrs:
                    failed_routes.append((route_prefix, "Failed to get attributes"))
                    continue
                if route_prefix not in self.route_nh_map:
                    failed_routes.append((route_prefix, "Not found in route_nh_map"))
                    continue
                recorded_nh = self.route_nh_map[route_prefix]['nh']
                actual_nh = attrs['next_hop_id']
                if recorded_nh == actual_nh:
                    success_count += 1
                else:
                    failed_routes.append((route_prefix, f"Next hop mismatch: recorded={recorded_nh}, actual={actual_nh}"))
            except Exception as e:
                get_pass = False
                failed_routes.append((route_prefix, f"Exception: {str(e)}"))

        # Print verification results
        print(f"   [INFO] Next hop verification summary:")
        print(f"      Total routes verified: {len(test_routes)}")
        print(f"      Successfully verified: {success_count}")

        if failed_routes:
            get_pass = False
            print(f"      Failed routes: {len(failed_routes)}")
            for route, reason in failed_routes[:5]:  # Show first 5 failures
                print(f"         Failed route: {route} -> {reason}")
            if len(failed_routes) > 5:
                print(f"         ... and {len(failed_routes) - 5} more failures")

        # Verify all routes were successfully verified
        self.assertEqual(success_count, len(test_routes),
                         f"Not all routes were verified successfully: {success_count}/{len(test_routes)}")
        return get_pass

    def bulk_remove_routes(self, route_list, bulk_size):
        """Measure fixed route remove workload and retain every confirmed object."""
        route_list = list(self.created_route_entries or route_list)
        total_count = len(route_list)
        if not total_count:
            return 0.0
        self.assertGreater(bulk_size, 0, "Bulk size must be positive")
        time1 = self._read_sai_api_time()
        start_time = time.perf_counter()
        sai_time = 0.0
        success_count = 0
        fail_count = 0
        failures = []
        removed_route_ids = set()
        try:
            for offset in range(0, total_count, bulk_size):
                batch = route_list[offset:offset + bulk_size]
                statuses = []
                batch_start = time.perf_counter()
                try:
                    result = sai_thrift_bulk_remove_route_entry(
                        self.client, batch, SAI_BULK_OP_ERROR_MODE_IGNORE_ERROR)
                    statuses = result if isinstance(result, (list, tuple)) else self.status()
                    if not isinstance(statuses, (list, tuple)):
                        statuses = []
                        raise ValueError("Bulk operation returned no entry statuses")
                    self.assertEqual(len(statuses), len(batch), "Incomplete bulk entry statuses")
                except Exception as error:
                    failures.append(str(error))
                    print(f"[FAIL] Bulk route operation: {error}")
                finally:
                    sai_time += time.perf_counter() - batch_start
                # Every submitted entry has completed, including tail successes.
                for route, status in zip(batch, statuses):
                    if status == SAI_STATUS_SUCCESS:
                        success_count += 1
                        removed_route_ids.add(id(route))
                    else:
                        fail_count += 1
                fail_count += max(0, len(batch) - len(statuses))
        finally:
            total_time = time.perf_counter() - start_time
            self.created_route_entries[:] = [
                route for route in self.created_route_entries
                if id(route) not in removed_route_ids]
        time2 = self._read_sai_api_time()
        sai_api_time = self._calc_sai_elapsed(time1, time2, sai_time)
        perf = success_count / total_time if total_time > 0 else 0.0
        self.record_spec(self._spec_name, "remove", count=success_count,
                         actual_value=round(perf, 2),
                         result="ERROR" if fail_count or failures else None,
                         duration=round(total_time, 3),
                         extra={"total_count": total_count, "fail_count": fail_count,
                                "bulk_size": bulk_size, "failures": failures})
        self._calc_and_report_perf(
            "removed", total_count, success_count, fail_count, total_time, sai_api_time)
        self.assertFalse(failures, f"Bulk route operation failed: {failures}")
        return perf

    def loop_remove_routes(self, route_list):
        """Remove routes one by one using a loop and measure performance
        Args:
            route_list: List of routes to remove
        Returns:
            Performance metrics (routes per second)
        """
        print(f"\n[LOOP REMOVE]")
        if self.created_route_entries:
            to_remove_route_entries = self.created_route_entries
        else:
            to_remove_route_entries = route_list
        total_count = len(to_remove_route_entries)
        if total_count == 0:
            return 0.0

        time1 = self._read_sai_api_time()
        sai_api_time = 0.0
        
        success_count = 0
        fail_count = 0
        start_time = time.perf_counter()
        sai_api_total_time = 0

        deleted_indices = set()

        for i in range(total_count):
            route_entry = to_remove_route_entries[i]
            sai_api_start_time = time.perf_counter()
            status = sai_thrift_remove_route_entry(self.client, route_entry)
            sai_api_total_time += (time.perf_counter() - sai_api_start_time)

            if status == SAI_STATUS_SUCCESS:
                success_count += 1
                deleted_indices.add(i)
            else:
                fail_count += 1

        if self.created_route_entries and deleted_indices:
            self.created_route_entries[:] = [
                route for idx, route in enumerate(self.created_route_entries)
                if idx not in deleted_indices
            ]

        total_time = time.perf_counter() - start_time
        
        # Get sai api time
        time2 = self._read_sai_api_time()
        sai_api_time = self._calc_sai_elapsed(time1, time2, sai_api_total_time)
        
        """
            sai_api_total_time :time used in python
            sai_api_time       :time used in C
        """
        
        perf = self._calc_and_report_perf("removed", total_count, success_count, fail_count, total_time, sai_api_time)
        self.record_spec(self._spec_name, "remove", count=success_count,
                         actual_value=round(perf, 2),
                         duration=round(total_time, 3),
                         extra={"total_count": total_count,
                                "fail_count": fail_count,
                                "mode": "loop"})
        return perf

    def bulk_set_routes(self, route_list, bulk_size):
        """Measure fixed route set workload and retain every confirmed object."""
        total_count = len(route_list)
        if not total_count:
            return 0.0
        self.assertGreater(bulk_size, 0, "Bulk size must be positive")
        nh_list = self._prepare_nh_list(route_list)
        time1 = self._read_sai_api_time()
        start_time = time.perf_counter()
        sai_time = 0.0
        success_count = 0
        fail_count = 0
        failures = []
        for offset in range(0, total_count, bulk_size):
            batch = route_list[offset:offset + bulk_size]
            statuses = []
            batch_start = time.perf_counter()
            try:
                result = sai_thrift_bulk_set_route_entry_attribute(
                    self.client, batch, SAI_BULK_OP_ERROR_MODE_IGNORE_ERROR,
                    next_hop_id=nh_list[offset:offset + len(batch)])
                statuses = result if isinstance(result, (list, tuple)) else self.status()
                if not isinstance(statuses, (list, tuple)):
                    statuses = []
                    raise ValueError("Bulk operation returned no entry statuses")
                self.assertEqual(len(statuses), len(batch), "Incomplete bulk entry statuses")
            except Exception as error:
                failures.append(str(error))
                print(f"[FAIL] Bulk route operation: {error}")
            finally:
                sai_time += time.perf_counter() - batch_start
            # Every submitted entry has completed, including tail successes.
            for route, status in zip(batch, statuses):
                if status == SAI_STATUS_SUCCESS:
                    success_count += 1
                else:
                    fail_count += 1
            fail_count += max(0, len(batch) - len(statuses))
        total_time = time.perf_counter() - start_time
        time2 = self._read_sai_api_time()
        sai_api_time = self._calc_sai_elapsed(time1, time2, sai_time)
        perf = success_count / total_time if total_time > 0 else 0.0
        self.record_spec(self._spec_name, "set", count=success_count,
                         actual_value=round(perf, 2),
                         result="ERROR" if fail_count or failures else None,
                         duration=round(total_time, 3),
                         extra={"total_count": total_count, "fail_count": fail_count,
                                "bulk_size": bulk_size, "failures": failures})
        self._calc_and_report_perf(
            "updated", total_count, success_count, fail_count, total_time, sai_api_time)
        self.assertFalse(failures, f"Bulk route operation failed: {failures}")
        return perf

    def loop_set_routes(self, route_list):
        """Set routes one by one using a loop and measure performance
        Args:
            route_list: List of routes to update
        Returns:
            Performance metrics (routes per second)
        """
        print(f"\nUpdating {len(route_list)} routes (loop)...")
        if not route_list:
            return 0.0

        # Automatically prepare nh_list, keep consistent with bulk_set_routes
        try:
            nh_list = self._prepare_nh_list(route_list)
        except ValueError as e:
            print(f"ERROR: {e}")
            return 0.0

        total_count = len(route_list)
        success_count = 0
        fail_count = 0

        time1 = self._read_sai_api_time()
        sai_api_time = 0.0

        start_time = time.perf_counter()
        sai_api_total_time = 0
        for i in range(total_count):
            route_entry = route_list[i]
            new_nh = nh_list[i]
            sai_api_start_time = time.perf_counter()
            status = sai_thrift_set_route_entry_attribute(self.client, route_entry, next_hop_id=new_nh)
            sai_api_total_time += (time.perf_counter() - sai_api_start_time)

            if status == SAI_STATUS_SUCCESS:
                success_count += 1
            else:
                fail_count += 1
                print(f"   [FAIL] Failed to update route {self.get_route_prefix(route_entry)}, status: {status}")
        total_time = time.perf_counter() - start_time
        
        # Get sai api time
        time2 = self._read_sai_api_time()
        sai_api_time = self._calc_sai_elapsed(time1, time2, sai_api_total_time)
        
        """
            sai_api_total_time :time used in python
            sai_api_time       :time used in C
        """
        
        perf = self._calc_and_report_perf("updated", total_count, success_count, fail_count, total_time, sai_api_time)
        self.record_spec(self._spec_name, "set", count=success_count,
                         actual_value=round(perf, 2),
                         duration=round(total_time, 3),
                         extra={"total_count": total_count,
                                "fail_count": fail_count,
                                "mode": "loop"})
        return perf

    def create_routes(self, route_list, bulk_size):
        if self.support_route_bulk_api:
            return self.bulk_create_routes(route_list, bulk_size)
        else:
            return self.loop_create_routes(route_list)

    def remove_routes(self, route_list, bulk_size):
        if self.support_route_bulk_api:
            return self.bulk_remove_routes(route_list, bulk_size)
        else:
            return self.loop_remove_routes(route_list)

    def set_routes(self, route_list, bulk_size):
        if self.support_route_bulk_api:
            return self.bulk_set_routes(route_list, bulk_size)
        else:
            return self.loop_set_routes(route_list)

    def get_routes(self, route_list, bulk_size):
        if self.support_route_bulk_api:
            return self.bulk_get_routes(route_list, bulk_size)
        else:
            return self.loop_get_routes(route_list)

    def create_routes_load_factor(self, route_list, bulk_size, scenario=None):
        if self.support_route_bulk_api:
            return self.bulk_create_routes_load_factor(
                route_list, bulk_size, scenario=scenario)
        else:
            return self.loop_create_routes_load_factor(route_list, scenario=scenario)

    def find_longest_prefix_match(self, route_str):
        """
        Find the longest prefix match for a given route string (e.g. '100.0.0.0/24' or '1000::/48').

        Args:
            route_str (str): Route prefix in CIDR notation.

        Returns:
            tuple: (matched_route, prefix_len, nh_idx) or (None, 0, None)
        """
        try:
            network = ipaddress.ip_network(route_str, strict=False)
            prefix = str(network.network_address)
            prefix_len = network.prefixlen
            is_ipv6 = isinstance(network, ipaddress.IPv6Network)
            route_dict = self.route_nh_map

            if not is_ipv6:
                # IPv4: from /32 down to prefix_len
                for plen in range(32, prefix_len - 1, -1):
                    prefix_str = f"{prefix}/{plen}"
                    if prefix_str in route_dict:
                        nh_idx = route_dict[prefix_str]['nh_idx']
                        return prefix_str, plen, nh_idx
            else:
                # IPv6: from /128 down to prefix_len
                for plen in range(128, prefix_len - 1, -1):
                    prefix_str = f"{prefix}/{plen}"
                    if prefix_str in route_dict:
                        nh_idx = route_dict[prefix_str]['nh_idx']
                        return prefix_str, plen, nh_idx
            return None, 0, None

        except Exception:
            return None, 0, None

    def verify_traffic(self):
        """Verify route forwarding correctness by sending test packets."""
        print(f"\n[TRAFFIC VERIFICATION]")
        verify_pass = True
        test_count = min(100, len(self.route_nh_map))
        if test_count == 0:
            print("No routes to verify.")
            return verify_pass

        sampled_routes = random.sample(list(self.route_nh_map.keys()), test_count)
        print(f"Selected {test_count} routes for testing:")

        success_count = 0
        failed_routes = []
        ipv4_tested = 0
        ipv6_tested = 0
        dev_port16 = getattr(self, "dev_port16")
        nh_v4_dict = self.nh_v4_dict
        nh_v6_dict = self.nh_v6_dict

        def build_ipv4_pkt(prefix, mac, vlan):
            pkt = simple_tcp_packet(
                eth_dst=ROUTER_MAC,
                eth_src='00:22:22:22:22:22',
                ip_dst=prefix,
                ip_src='192.168.0.1',
                ip_id=105,
                ip_ttl=64,
                pktlen=100)
            exp_pkt = simple_tcp_packet(
                eth_dst=mac,
                eth_src=ROUTER_MAC,
                dl_vlan_enable=True,
                vlan_vid=vlan,
                ip_dst=prefix,
                ip_src='192.168.0.1',
                ip_id=105,
                ip_ttl=63,
                pktlen=104)
            return pkt, exp_pkt

        def build_ipv6_pkt(prefix, mac, vlan):
            pkt = simple_tcpv6_packet(
                eth_dst=ROUTER_MAC,
                eth_src='00:22:22:22:22:22',
                ipv6_dst=prefix,
                ipv6_src='2001:db8::1',
                ipv6_hlim=64,
                pktlen=100)
            exp_pkt = simple_tcpv6_packet(
                eth_dst=mac,
                eth_src=ROUTER_MAC,
                dl_vlan_enable=True,
                vlan_vid=vlan,
                ipv6_dst=prefix,
                ipv6_src='2001:db8::1',
                ipv6_hlim=63,
                pktlen=104)
            return pkt, exp_pkt

        for route_str in sampled_routes:
            try:
                network = ipaddress.ip_network(route_str, strict=False)
                prefix = str(network.network_address)
                original_prefix_len = network.prefixlen
                is_ipv6 = isinstance(network, ipaddress.IPv6Network)

                matched_route, matched_prefix_len, nh_idx = self.find_longest_prefix_match(route_str)
                nh_dict = nh_v6_dict if is_ipv6 else nh_v4_dict
                if nh_idx not in nh_dict:
                    print(f"   [SKIP] Route: {route_str} -> Next hop {nh_idx} not found")
                    continue

                port_index = nh_dict[nh_idx]['port']
                port = getattr(self, f"dev_port{port_index}")
                mac = nh_dict[nh_idx]['mac']
                vlan = nh_dict[nh_idx]['vlan']

                if original_prefix_len != matched_prefix_len:
                    print(f"   [TEST] Route: {route_str} -> Matched: {matched_route} -> Forwarding: port{port_index} (MAC: {mac}, VLAN: {vlan})")

                if is_ipv6:
                    pkt, exp_pkt = build_ipv6_pkt(prefix, mac, vlan)
                    ipv6_tested += 1
                else:
                    pkt, exp_pkt = build_ipv4_pkt(prefix, mac, vlan)
                    ipv4_tested += 1

                send_packet(self, dev_port16, pkt)
                verify_packet(self, exp_pkt, port)
                success_count += 1

            except Exception as e:
                verify_pass = False
                route_type = "IPv6" if 'is_ipv6' in locals() and is_ipv6 else "IPv4"
                print(f"   [Error] Route: {route_str} -> Exception: {type(e).__name__}: {e}")
                failed_routes.append({
                    'route': route_str,
                    'route_type': route_type,
                    'reason': f'{type(e).__name__}: {e}'
                })

        print(f"   [INFO] Traffic verification summary: IPv4: {ipv4_tested}, IPv6: {ipv6_tested}, Total: {ipv4_tested + ipv6_tested}")

        if failed_routes:
            print(f"   [FAIL] Result: {success_count}/{test_count} passed ({len(failed_routes)} failed)")
            for failed in failed_routes[:5]:
                print(f"      Failed {failed['route_type']} route: {failed['route']} - {failed['reason']}")
            if len(failed_routes) > 5:
                print(f"      ... and {len(failed_routes) - 5} more failures")
        else:
            print(f"   [PASS] Result: {success_count}/{test_count} passed")

        if success_count != test_count:
            verify_pass = False
            print(f"Not all routes were verified successfully: {success_count}/{test_count}")
        return verify_pass

    def update_routes_nexthop(self, route_list):
        """
        For each route in route_list, assign a new random next hop and update self.route_nh_map.
        This is useful for testing route attribute update (set) operations.

        Args:
            route_list (list): List of SAI route entry objects
        """
        if not route_list:
            print("Empty route list provided")
            return

        # Check next hop dictionaries
        has_ipv4_nh = hasattr(self, 'nh_v4_dict') and self.nh_v4_dict
        has_ipv6_nh = hasattr(self, 'nh_v6_dict') and self.nh_v6_dict

        if not has_ipv4_nh and not has_ipv6_nh:
            raise ValueError("No IPv4 or IPv6 next hops available. Please ensure topology is created first.")

        ipv4_nh_indices = list(self.nh_v4_dict.keys()) if has_ipv4_nh else []
        ipv6_nh_indices = list(self.nh_v6_dict.keys()) if has_ipv6_nh else []

        for route in route_list:
            prefix = self.get_route_prefix(route)
            # Determine if the route is IPv6
            is_ipv6 = False
            if hasattr(route.destination, 'addr_family') and route.destination.addr_family == 1:
                is_ipv6 = True

            if is_ipv6:
                if not ipv6_nh_indices:
                    raise ValueError(f"IPv6 route {prefix} but no IPv6 next hops available.")
                nh_idx = random.choice(ipv6_nh_indices)
                nh = self.nh_v6_dict[nh_idx]['nh']
            else:
                if not ipv4_nh_indices:
                    raise ValueError(f"IPv4 route {prefix} but no IPv4 next hops available.")
                nh_idx = random.choice(ipv4_nh_indices)
                nh = self.nh_v4_dict[nh_idx]['nh']

            # Update route_nh_map
            self.route_nh_map[prefix] = {
                'nh': nh,
                'nh_idx': nh_idx
            }
        print(f"Updated nexthop for {len(route_list)} routes in route_nh_map.")

    def print_performance_results(self, results, title="Performance Test Results"):
        """Print performance test result summary for a single result dict.

        Args:
            results: dict with keys 'create', 'remove', and optionally 'set'.
            title: Test title.
        Returns:
            bool: True if all performance items PASS, else False.
        """
        print(f"\n{'='*80}")
        print(f"{title:^80}")
        print(f"{'='*80}")
        has_set = 'set' in results
        if has_set:
            print(f"{'Create(r/s)':<20}{'Set(r/s)':<20}{'Remove(r/s)':<20}")
            print(f"{'-'*60}")
            print(f"{results.get('create', 0):<20.2f}{results.get('set', 0):<20.2f}{results.get('remove', 0):<20.2f}")
            print(f"{'-'*60}")
        else:
            print(f"{'Create(r/s)':<20}{'Remove(r/s)':<20}")
            print(f"{'-'*40}")
            print(f"{results.get('create', 0):<20.2f}{results.get('remove', 0):<20.2f}")
            print(f"{'-'*40}")
        expected_perf = getattr(self, 'expected_perf', None)
        all_pass = True
        if expected_perf:
            print(f"\n{'Performance Validation':^80}")
            print(f"{'Expected Performance: ' + str(expected_perf) + ' r/s':^80}")
            print(f"{'-'*80}")
            print(f"Average Performance:")
            if results.get('create', 0) > 0:
                status = "PASS" if results.get('create', 0) >= expected_perf else "WARNING"
                print(f"Create: {results.get('create', 0):.2f} r/s - {status}")
                if status != "PASS":
                    all_pass = False
            if results.get('remove', 0) > 0:
                status = "PASS" if results.get('remove', 0) >= expected_perf else "WARNING"
                print(f"Remove: {results.get('remove', 0):.2f} r/s - {status}")
                if status != "PASS":
                    all_pass = False
            if has_set and results.get('set', 0) > 0:
                status = "PASS" if results.get('set', 0) >= expected_perf else "WARNING"
                print(f"Set: {results.get('set', 0):.2f} r/s - {status}")
                if status != "PASS":
                    all_pass = False
        print(f"{'='*80}")
        return all_pass

class L3RouteScaleTestBase(SaiHelperScaleL3):
    """Route scale test base class

    Provides common functionality for large-scale route testing including:
    - Bulk route operations (create, get, set, remove)
    - Performance measurement and validation
    - Traffic forwarding verification
    - Test result reporting
    """

    def setUp(self):
        super(L3RouteScaleTestBase, self).setUp()
        if self._l3_scale_stats_thread_enabled:
            self.start_stats_thread()

        cls_name = self.__class__.__name__
        has_v4 = 'IPv4' in cls_name
        has_v6 = 'IPv6' in cls_name
        if has_v4 and has_v6:
            self._spec_name = "ipv4_ipv6_route_scale"
        elif has_v6:
            self._spec_name = "ipv6_route_scale"
        else:
            self._spec_name = "ipv4_route_scale"

    def tearDown(self):
        if getattr(self, '_l3_scale_stats_thread_enabled', False):
            self.stop_stats_thread()
        super(L3RouteScaleTestBase, self).tearDown()

    def execute_crud_test(self, route_entries):
        """Execute complete CRUD operation test, supporting both bulk and loop modes.

        Args:
            route_entries: List of route entries to test.

        Returns:
            tuple: (average create performance, average remove performance, get_pass and verify_pass)
        """
        print(f"\n{'='*60}")
        print(f"  CRUD TEST")
        print(f"{'='*60}")

        # Record initial route count for later verification
        init_v4_count = sai_thrift_get_switch_attribute(
            self.client, available_ipv4_route_entry=True)['available_ipv4_route_entry']
        init_v6_count = sai_thrift_get_switch_attribute(
            self.client, available_ipv6_route_entry=True)['available_ipv6_route_entry']

        curd_pass = True
        if self.support_route_bulk_api:
            # Bulk branch: iterate over self.bulk_sizes
            perf_table = {}  # Store {bulk_size: {'create': ..., 'remove': ...}}
            for bulk_size in self.bulk_sizes:
                print(f"\n{'-'*40}\n[Bulk Size: {bulk_size}]")
                try:
                    # 1. Create
                    create_perf, success_route_cnt = self.bulk_create_routes(route_entries, bulk_size)
                    # 2. Get
                    get_pass = self.bulk_get_routes(route_entries, bulk_size)
                    # 3. Verify traffic
                    verify_pass = self.verify_traffic()
                    # 4. Remove
                    remove_perf = self.bulk_remove_routes(route_entries, bulk_size)
                    perf_table[bulk_size] = {'create': create_perf, 'remove': remove_perf}
                    # 5. Verify both IPv4 and IPv6 route count is restored
                    final_v4_count = sai_thrift_get_switch_attribute(
                        self.client, available_ipv4_route_entry=True)['available_ipv4_route_entry']
                    final_v6_count = sai_thrift_get_switch_attribute(
                        self.client, available_ipv6_route_entry=True)['available_ipv6_route_entry']
                    self.assertEqual(final_v4_count, init_v4_count,
                        f"IPv4 route count not restored: initial {init_v4_count} != final {final_v4_count}")
                    self.assertEqual(final_v6_count, init_v6_count,
                        f"IPv6 route count not restored: initial {init_v6_count} != final {final_v6_count}")
                    print(f"curd_pass: {curd_pass}, get_pass: {get_pass}, verify_pass: {verify_pass}")
                    curd_pass =  curd_pass and get_pass and verify_pass
                except Exception as e:
                    print(f"[ERROR] Exception during bulk size {bulk_size} test: {e}")
                    curd_pass = False
                    continue

            # Print performance table
            print("\n" + "="*80)
            print(f"{'Bulk CRUD Performance Test Results':^80}")
            print("="*80)
            print(f"{'Bulk Size':<12}{'Create(r/s)':<16}{'Remove(r/s)':<16}")
            print("-"*44)
            for bulk_size in perf_table:
                print(f"{bulk_size:<12}{perf_table[bulk_size]['create']:<16.2f}{perf_table[bulk_size]['remove']:<16.2f}")
            print("-"*44)

            avg_create_perf = sum(item['create'] for item in perf_table.values()) / len(perf_table) if perf_table else 0
            avg_remove_perf = sum(item['remove'] for item in perf_table.values()) / len(perf_table) if perf_table else 0
        else:
            # Loop branch: only run once
            try:
                # 1. Create
                create_perf, success_route_cnt = self.loop_create_routes(route_entries)
                # 2. Get
                get_pass = self.loop_get_routes(route_entries)
                # 3. Verify traffic
                verify_pass = self.verify_traffic()
                # 4. Remove
                remove_perf = self.loop_remove_routes(route_entries)
                # 5. Verify both IPv4 and IPv6 route count is restored
                final_v4_count = sai_thrift_get_switch_attribute(
                    self.client, available_ipv4_route_entry=True)['available_ipv4_route_entry']
                final_v6_count = sai_thrift_get_switch_attribute(
                    self.client, available_ipv6_route_entry=True)['available_ipv6_route_entry']
                self.assertEqual(final_v4_count, init_v4_count,
                    f"IPv4 route count not restored: initial {init_v4_count} != final {final_v4_count}")
                self.assertEqual(final_v6_count, init_v6_count,
                    f"IPv6 route count not restored: initial {init_v6_count} != final {final_v6_count}")
                avg_create_perf = create_perf
                avg_remove_perf = remove_perf
                curd_pass =  curd_pass and get_pass and verify_pass
            except Exception as e:
                print(f"[ERROR] Exception during loop mode test: {e}")
                avg_create_perf = 0
                avg_remove_perf = 0
                curd_pass = False

        return avg_create_perf, avg_remove_perf, curd_pass

    def execute_set_test(self, route_entries):
        """Execute complete set operation test, supporting both bulk and loop modes.

        Args:
            route_entries: List of route entries to test.

        Returns:
            tuple: (average create performance, average set performance, average remove performance)
        """
        print(f"\n{'='*60}")
        print(f"  SET TEST")
        print(f"{'='*60}")
        set_pass = True

        # Record initial route count for later verification
        init_v4_count = sai_thrift_get_switch_attribute(
            self.client, available_ipv4_route_entry=True)['available_ipv4_route_entry']
        init_v6_count = sai_thrift_get_switch_attribute(
            self.client, available_ipv6_route_entry=True)['available_ipv6_route_entry']

        if self.support_route_bulk_api:
            # Bulk branch: iterate over self.bulk_sizes
            perf_table = {}  # Store {bulk_size: {'create': ..., 'remove': ..., 'set': ...}}
            for bulk_size in self.bulk_sizes:
                print(f"\n{'-'*40}\n[Bulk Size: {bulk_size}]")
                try:
                    # 1. Create
                    create_perf, success_route_cnt = self.bulk_create_routes(route_entries, bulk_size)
                    # update route_nh_map
                    self.update_routes_nexthop(route_entries)
                    # 2. Set
                    set_perf = self.bulk_set_routes(route_entries, bulk_size)
                    # 3. Get
                    get_pass = self.bulk_get_routes(route_entries, bulk_size)
                    # 3. Verify traffic
                    verify_pass = self.verify_traffic()
                    # 4. Remove
                    remove_perf = self.bulk_remove_routes(route_entries, bulk_size)
                    perf_table[bulk_size] = {'create': create_perf, 'set': set_perf, 'remove': remove_perf}
                    # 5. Verify both IPv4 and IPv6 route count is restored
                    final_v4_count = sai_thrift_get_switch_attribute(
                        self.client, available_ipv4_route_entry=True)['available_ipv4_route_entry']
                    final_v6_count = sai_thrift_get_switch_attribute(
                        self.client, available_ipv6_route_entry=True)['available_ipv6_route_entry']
                    self.assertEqual(final_v4_count, init_v4_count,
                        f"IPv4 route count not restored: initial {init_v4_count} != final {final_v4_count}")
                    self.assertEqual(final_v6_count, init_v6_count,
                        f"IPv6 route count not restored: initial {init_v6_count} != final {final_v6_count}")
                    print(f"set_pass: {set_pass}, get_pass: {get_pass}, verify_pass: {verify_pass}")
                    set_pass = set_pass and get_pass and verify_pass
                except Exception as e:
                    print(f"[ERROR] Exception during bulk size {bulk_size} set test: {e}")
                    set_pass = False
                    continue
            print(f"set_pass: {set_pass}")
            # Print performance table (Bulk Set)
            print("\n" + "="*80)
            print(f"{'Bulk Set Performance Test':^80}")
            print("="*80)
            print(f"{'Bulk Size':<12}{'Create(r/s)':<16}{'Remove(r/s)':<16}{'Set(r/s)':<16}")
            print("-"*54)
            for bulk_size in perf_table:
                print(f"{bulk_size:<12}{perf_table[bulk_size]['create']:<16.2f}{perf_table[bulk_size]['remove']:<16.2f}{perf_table[bulk_size]['set']:<16.2f}")
            print("-"*54)

            avg_create_perf = sum(item['create'] for item in perf_table.values()) / len(perf_table) if perf_table else 0
            avg_set_perf = sum(item['set'] for item in perf_table.values()) / len(perf_table) if perf_table else 0
            avg_remove_perf = sum(item['remove'] for item in perf_table.values()) / len(perf_table) if perf_table else 0
        else:
            # Loop branch: only run once
            try:
                # 1. Create
                create_perf, success_route_cnt = self.loop_create_routes(route_entries)
                # update route_nh_map
                self.update_routes_nexthop(route_entries)
                # 2. Set
                set_perf = self.loop_set_routes(route_entries)
                # 3. Get
                get_pass = self.loop_get_routes(route_entries)
                # 3. Verify traffic
                verify_pass = self.verify_traffic()
                # 4. Remove
                remove_perf = self.loop_remove_routes(route_entries)
                # 5. Verify both IPv4 and IPv6 route count is restored
                final_v4_count = sai_thrift_get_switch_attribute(
                    self.client, available_ipv4_route_entry=True)['available_ipv4_route_entry']
                final_v6_count = sai_thrift_get_switch_attribute(
                    self.client, available_ipv6_route_entry=True)['available_ipv6_route_entry']
                self.assertEqual(final_v4_count, init_v4_count,
                    f"IPv4 route count not restored: initial {init_v4_count} != final {final_v4_count}")
                self.assertEqual(final_v6_count, init_v6_count,
                    f"IPv6 route count not restored: initial {init_v6_count} != final {final_v6_count}")
                avg_create_perf = create_perf
                avg_set_perf = set_perf
                avg_remove_perf = remove_perf
                set_pass = set_pass and get_pass and verify_pass
            except Exception as e:
                print(f"[ERROR] Exception during loop mode set test: {e}")
                avg_create_perf = 0
                avg_set_perf = 0
                avg_remove_perf = 0
                set_pass = False

        print(f"avg_create_perf: {avg_create_perf}, avg_set_perf: {avg_set_perf}, avg_remove_perf: {avg_remove_perf}, set_pass: {set_pass}")
        return avg_create_perf, avg_set_perf, avg_remove_perf, set_pass

    def _record_route_fill_rate(self, route_entries, success_route_cnt,
                                order=None):
        """Record shared fill against the original plan, not the attempted subset."""
        total = len(route_entries)
        if total <= 0:
            return
        fill_pct = round(success_route_cnt / total * 100.0, 2)
        fill_spec = self._spec_name.replace('_route_scale', '_route_fill_rate')
        extra = dict(getattr(self, '_route_capacity_details', {}))
        extra.update({'planned_count': total, 'fill_denominator': total,
                      'fill_denominator_basis': 'original_planned_routes',
                      'success_route_cnt': success_route_cnt,
                      'scenario': order})
        if order:
            extra['order'] = order
        family_fills = []
        family_denominators = {}
        for family in ('ipv4', 'ipv6'):
            counters = extra.get(family, {})
            planned = counters.get('planned_count', 0)
            if planned:
                family_fill = counters['successful_count'] / planned * 100.0
                family_fills.append(family_fill)
                family_denominators[family] = planned
                counters['fill_pct'] = round(family_fill, 2)
                print(f"{family.upper()} fill: {family_fill:.2f}% "
                      f"({counters['successful_count']}/{planned} planned, "
                      f"{counters['attempted_count']} attempted)")
        if family_fills:
            fill_pct = round(sum(family_fills) / len(family_fills), 2)
        if len(family_fills) == 2:
            extra.update({'fill_denominator': family_denominators,
                          'fill_denominator_basis': 'original_planned_routes_per_family',
                          'shared_fill_formula': 'mean_of_ipv4_and_ipv6_fill_percentages'})
        failed = bool(extra.get('error_count') or extra.get('exception')
                      or extra.get('unknown_status_count'))
        self.record_spec(
            fill_spec, '', count=extra.get('attempted_count', 0),
            actual_value=fill_pct, result='ERROR' if failed else None,
            extra=extra)

    def execute_load_factor_test(self, route_entries, order=None):
        """Probe capacity, then clean up and strictly check resource recovery."""
        print(f"\n{'='*60}\n  LOAD FACTOR TEST\n{'='*60}")
        self.assertFalse(self.created_route_entries,
                         "Previous route workload was not cleaned up")
        init_v4_count = sai_thrift_get_switch_attribute(
            self.client, available_ipv4_route_entry=True)['available_ipv4_route_entry']
        init_v6_count = sai_thrift_get_switch_attribute(
            self.client, available_ipv6_route_entry=True)['available_ipv6_route_entry']
        load_factor_pass = False
        success_route_cnt = 0
        failure = None
        self._route_capacity_details = {}
        try:
            load_factor_pass, success_route_cnt = self.create_routes_load_factor(
                route_entries, self.load_factor_bulk_size, scenario=order)
        except Exception as e:
            failure = e
            self._route_capacity_details.setdefault('exception', str(e))
            print(f"[FAIL] Route capacity test failed: {e}")
        finally:
            success_route_cnt = self._route_capacity_details.get(
                'successful_count', success_route_cnt)
            try:
                self._record_route_fill_rate(route_entries, success_route_cnt, order)
            except Exception as e:
                failure = failure if failure is not None else e
                print(f"[FAIL] Route capacity reporting failed: {e}")
            try:
                # Never pass the uncreated plan to a remover when no route
                # succeeded; cleanup covers only confirmed created entries.
                if self.created_route_entries:
                    self.remove_routes([], self.load_factor_bulk_size)
                self.assertFalse(self.created_route_entries,
                                 "Capacity routes remain after cleanup")
            except Exception as e:
                failure = failure if failure is not None else e
                print(f"[FAIL] Route capacity cleanup failed: {e}")
            try:
                final_v4_count = sai_thrift_get_switch_attribute(
                    self.client, available_ipv4_route_entry=True)['available_ipv4_route_entry']
                final_v6_count = sai_thrift_get_switch_attribute(
                    self.client, available_ipv6_route_entry=True)['available_ipv6_route_entry']
                self.assertEqual(final_v4_count, init_v4_count,
                                 "IPv4 route count not restored after capacity probe")
                self.assertEqual(final_v6_count, init_v6_count,
                                 "IPv6 route count not restored after capacity probe")
            except Exception as e:
                failure = failure if failure is not None else e
                print(f"[FAIL] Route capacity resource recovery failed: {e}")
        if failure is not None:
            raise failure
        return load_factor_pass, success_route_cnt

    def _port_stats_thread_runner(self):
        PORT_STAT_COUNTER = [
            SAI_PORT_STAT_PFC_1_RX_PKTS,
            SAI_PORT_STAT_PFC_1_TX_PKTS,
            SAI_PORT_STAT_IF_IN_MULTICAST_PKTS,
            SAI_PORT_STAT_IF_IN_MEMORY_DISCARDS,
            SAI_PORT_STAT_IF_IN_BROADCAST_PKTS,
            SAI_PORT_STAT_IF_OUT_ERRORS,
            SAI_PORT_STAT_IF_IN_ERRORS,
            SAI_PORT_STAT_IF_OUT_OCTETS,
            SAI_PORT_STAT_IF_OUT_QLEN,
            SAI_PORT_STAT_IF_IN_DISCARDS,
            SAI_PORT_STAT_IF_OUT_UCAST_PKTS,
            SAI_PORT_STAT_IF_IN_NON_UCAST_PKTS,
            SAI_PORT_STAT_IF_IN_UCAST_PKTS,
            SAI_PORT_STAT_IF_OUT_NON_UCAST_PKTS,
            SAI_PORT_STAT_IP_IN_NON_UCAST_PKTS,
            SAI_PORT_STAT_IF_IN_OCTETS,
            SAI_PORT_STAT_IP_OUT_NON_UCAST_PKTS,
            SAI_PORT_STAT_IF_OUT_DISCARDS,
            SAI_PORT_STAT_IPV6_IN_UCAST_PKTS,
            SAI_PORT_STAT_IF_OUT_MEMORY_DISCARDS,
            SAI_PORT_STAT_IF_IN_PIPELINE_DISCARDS,
            SAI_PORT_STAT_IF_OUT_PIPELINE_DISCARDS,
            SAI_PORT_STAT_IF_OUT_BROADCAST_PKTS,
            SAI_PORT_STAT_IF_OUT_MULTICAST_PKTS,
            SAI_PORT_STAT_IPV6_IN_NON_UCAST_PKTS,
            SAI_PORT_STAT_IPV6_OUT_NON_UCAST_PKTS,
            SAI_PORT_STAT_ECN_MARKED_PACKETS,
            SAI_PORT_STAT_IPV6_OUT_UCAST_PKTS,
            SAI_PORT_STAT_IF_IN_UNKNOWN_PROTOS,
            SAI_PORT_STAT_IP_IN_UCAST_PKTS,
            SAI_PORT_STAT_IP_OUT_UCAST_PKTS]

        if get_platform() == 'clx':
            PORT_STAT_COUNTER.remove(SAI_PORT_STAT_IF_IN_PIPELINE_DISCARDS)
            PORT_STAT_COUNTER.remove(SAI_PORT_STAT_IF_OUT_PIPELINE_DISCARDS)

        while not getattr(self, '_stats_thread_stop', False):
            try:
                for port in self.port_list:
                    self.client2.sai_thrift_get_port_stats(port, PORT_STAT_COUNTER)
                time.sleep(1)
            except Exception as e:
                print(f"[ERROR] Exception in stats_thread: {e}")
                time.sleep(1)

    def _tm_stats_thread_runner(self):
        PG_WATERMARK_STAT_COUNTER = [
            SAI_INGRESS_PRIORITY_GROUP_STAT_XOFF_ROOM_WATERMARK_BYTES,
            SAI_INGRESS_PRIORITY_GROUP_STAT_SHARED_WATERMARK_BYTES
            ]

        attr = sai_thrift_get_switch_attribute(self.client,
                                        number_of_active_ports=True)
        self.assertNotEqual(attr["number_of_active_ports"], 0)
        self.assertNotEqual(attr["SAI_SWITCH_ATTR_NUMBER_OF_ACTIVE_PORTS"], 0)
        active_ports = attr["number_of_active_ports"]

        attr = sai_thrift_get_switch_attribute(
            self.client,
            port_list=sai_thrift_object_list_t(idlist=[], count=active_ports))
        self.assertNotEqual(attr["port_list"].count, 0)
        self.assertNotEqual(attr["SAI_SWITCH_ATTR_PORT_LIST"].count, 0)
        self.ingress_priority_group_list = []
        self.ingress_priority_group_list_pop_id = []
        self.ingress_priority_group_list_news = []

        for port in self.port_list:
            try:
                attr = sai_thrift_get_port_attribute(
                            self.client2,
                            port,
                            number_of_ingress_priority_groups=True)
                number_of_pg = attr['number_of_ingress_priority_groups']

                attr = sai_thrift_get_port_attribute(
                            self.client2, port,
                            ingress_priority_group_list=sai_thrift_object_list_t(idlist=[], count=number_of_pg))
                self.assertEqual(attr['ingress_priority_group_list'].count,
                                number_of_pg)

                self.ingress_priority_group_list.extend(attr['ingress_priority_group_list'].idlist)

            except Exception as e:
                print(f"get port {port} pg list fail {str(e)}")

        for i, pg_id in enumerate(self.ingress_priority_group_list):
            try:
                self.client2.sai_thrift_get_ingress_priority_group_stats(pg_id,PG_WATERMARK_STAT_COUNTER)
                self.assertEqual(self.status(), SAI_STATUS_SUCCESS)

            except Exception as e:
                print(f"get unsupported priority group {pg_id} {str(e)}")
                self.ingress_priority_group_list_pop_id.append(pg_id)

        self.ingress_priority_group_list_news = [x for x in self.ingress_priority_group_list if x not in self.ingress_priority_group_list_pop_id]

        while not getattr(self, '_stats_thread_stop', False):
            for i, pg_id in enumerate(self.ingress_priority_group_list_news):
                try:
                    self.client2.sai_thrift_get_ingress_priority_group_stats(pg_id,PG_WATERMARK_STAT_COUNTER)
                except Exception as e:
                    print(f"get priority group {i} {pg_id} stats fail {str(e)}")
            time.sleep(1)

    def start_stats_thread(self):
        self._stats_thread_stop = False
        self.stats_thread = threading.Thread(target=self._port_stats_thread_runner, daemon=True)
        self.stats_thread.start()
        time.sleep(1)
        print("\nStats thread started")

    def stop_stats_thread(self):
        self._stats_thread_stop = True
        if getattr(self, 'stats_thread', None) is not None:
            self.stats_thread.join(timeout=3)
            self.stats_thread = None
        print("\nStats thread stopped")


class L3VrfScaleTest(SaiHelperScaleL3):
    """
    VRF scale and resource recovery test (optimized, using SaiHelperScaleL3 methods)
    """
    def runTest(self):
        self.skip_syslog_verify = True
        print("\n==== L3VrfScaleTest Start ====")
        # Keep auxiliary multi-VRF CRUD measurements separate from route scale.
        self._spec_name = 'vrf_route_scale'
        max_vrf = sai_thrift_get_switch_attribute(
            self.client, max_virtual_routers=True)['max_virtual_routers']
        self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
        # This post-setup baseline includes the unchanged 128-NH topology.
        available_routes_before = sai_thrift_get_switch_attribute(
            self.client, available_ipv4_route_entry=True)['available_ipv4_route_entry']
        self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
        VRF_RESERVE = 10
        ROUTES_PER_VRF = 32
        ROUTE_BULK_SIZE = 10000
        planned_vrf_count = max_vrf - VRF_RESERVE
        self.assertGreater(planned_vrf_count, 0, "No VRF capacity workload available")
        print(f"Reported VRF capability: {max_vrf}; planned new VRFs: {planned_vrf_count}")
        print(f"Available IPv4 routes after setup: {available_routes_before}")
        self.vrf_list = []
        probe = CapacityProbe()
        attempted_count = 0
        capacity_error = None
        cleanup_errors = []
        try:
            try:
                for _ in range(planned_vrf_count):
                    attempted_count += 1
                    vrf = sai_thrift_create_virtual_router(self.client)
                    status = self.status()
                    # Track every returned object before any assertion can fail.
                    if isinstance(vrf, int) and vrf != SAI_NULL_OBJECT_ID:
                        self.vrf_list.append(vrf)
                    exhausted = probe.observe(status)
                    if status == SAI_STATUS_SUCCESS:
                        self.assertTrue(isinstance(vrf, int) and vrf != SAI_NULL_OBJECT_ID,
                                        "Successful VRF create returned an invalid object ID")
                    elif status == SAI_STATUS_INSUFFICIENT_RESOURCES:
                        self.assertEqual(vrf, SAI_NULL_OBJECT_ID,
                                         "Resource failure returned a VRF object")
                    else:
                        self.fail(f"VRF capacity create failed with status {status}")
                    if exhausted:
                        break
            except Exception as e:
                capacity_error = str(e)
                print(f"[FAIL] VRF capacity probe failed: {e}")
                raise
            finally:
                details = probe.details()
                details.update({'planned_count': planned_vrf_count,
                                'attempted_count': attempted_count,
                                'unknown_status_count': attempted_count - probe.attempted_count,
                                'reported_max': max_vrf,
                                'created_vrf_count': len(self.vrf_list),
                                'scenario': 'capacity'})
                if capacity_error:
                    details.update({'exception': capacity_error, 'stop_reason': 'error'})
                self.record_spec(
                    'vrf', '', count=attempted_count,
                    actual_value=len(self.vrf_list),
                    result='ERROR' if capacity_error else None,
                    extra=details)
                print(f"VRF capacity ledger: {details}")

            # Only created VRFs and the existing default VRF receive the fixed
            # 32-route workload. Route resource failures are never capacity stops.
            vrf_list_for_test = self.vrf_list + [self.default_vrf]
            route_count = len(vrf_list_for_test) * ROUTES_PER_VRF
            prefixes = self.generate_ipv4_prefixes(
                24, start_ip='100.0.0.0', step=1, count=route_count)
            self.assertEqual(len(prefixes), route_count,
                             "Incomplete fixed per-VRF route workload")
            route_entries = []
            self.route_dict = {vrf: [] for vrf in vrf_list_for_test}
            for vrf_idx, vrf in enumerate(vrf_list_for_test):
                for prefix in prefixes[vrf_idx * ROUTES_PER_VRF:
                                       (vrf_idx + 1) * ROUTES_PER_VRF]:
                    route = sai_thrift_route_entry_t(
                        switch_id=self.switch_id, vr_id=vrf,
                        destination=sai_ipprefix(prefix))
                    self.route_dict[vrf].append(route)
                    route_entries.append(route)
            self.route_nh_map = {}
            self.create_routes_from_prefixes(prefixes)
            _, created_count = self.create_routes(route_entries, ROUTE_BULK_SIZE)
            self.assertEqual(created_count, route_count,
                             "Fixed per-VRF route workload was not fully created")
            self.remove_routes(route_entries, ROUTE_BULK_SIZE)
            print(f"Created and removed {route_count} routes across "
                  f"{len(vrf_list_for_test)} VRFs")
        finally:
            try:
                if self.created_route_entries:
                    self.remove_routes([], ROUTE_BULK_SIZE)
                self.assertFalse(self.created_route_entries,
                                 "VRF workload routes remain after cleanup")
            except Exception as e:
                cleanup_errors.append(f"VRF route cleanup: {e}")
                print(f"[FAIL] VRF route cleanup failed: {e}")
            for vrf in list(reversed(self.vrf_list)):
                try:
                    status = sai_thrift_remove_virtual_router(self.client, vrf)
                    self.assertEqual(status, SAI_STATUS_SUCCESS,
                                     f"Failed to remove VRF {vrf}: {status}")
                    self.vrf_list.remove(vrf)
                except Exception as e:
                    cleanup_errors.append(f"VRF {vrf} cleanup: {e}")
                    print(f"[FAIL] VRF cleanup failed: {e}")
            try:
                max_vrf_after = sai_thrift_get_switch_attribute(
                    self.client, max_virtual_routers=True)['max_virtual_routers']
                self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
                # max_virtual_routers is capability, not available VRF usage.
                self.assertEqual(max_vrf_after, max_vrf,
                                 "Reported VRF capability changed")
                available_routes_after = sai_thrift_get_switch_attribute(
                    self.client, available_ipv4_route_entry=True)['available_ipv4_route_entry']
                self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
                self.assertEqual(available_routes_after, available_routes_before,
                                 "IPv4 route resources not restored to post-setup baseline")
            except Exception as e:
                cleanup_errors.append(f"VRF resource recovery: {e}")
                print(f"[FAIL] VRF resource recovery failed: {e}")
            self.assertFalse(cleanup_errors, '; '.join(cleanup_errors))
            print("==== L3VrfScaleTest End ====")

    def tearDown(self):
        super(L3VrfScaleTest, self).tearDown()

class L3SubIntfScaleTest(PlatformSaiHelper):
    """
    Sub interface scale and resource recovery test (optimized)
    """
    def runTest(self):
        self.skip_syslog_verify = True
        print("==== L3SubIntfScaleTest Start ====")
        PORT_COUNT = 16
        OTHER_PORT_COUNT = PORT_COUNT - 1
        VLAN_COUNT = 10
        SAME_PORT_RIF_COUNT = 1000
        OTHER_PORT_RIF_COUNT = 3000
        VRF_COUNT = OTHER_PORT_RIF_COUNT // (OTHER_PORT_COUNT * VLAN_COUNT) + 1
        vlan_base = 1000
        resources_before = sai_thrift_get_switch_attribute(
            self.client, available_ipv4_route_entry=True,
            available_ipv6_route_entry=True)
        self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
        rif_list = []
        vrf_list = []
        cleanup_errors = []
        vrf_probe = CapacityProbe()
        vrf_attempted_count = 0
        vrf_error = None
        try:
            try:
                for _ in range(VRF_COUNT):
                    vrf_attempted_count += 1
                    vrf = sai_thrift_create_virtual_router(self.client)
                    status = self.status()
                    if isinstance(vrf, int) and vrf != SAI_NULL_OBJECT_ID:
                        vrf_list.append(vrf)
                    exhausted = vrf_probe.observe(status)
                    if status == SAI_STATUS_SUCCESS:
                        self.assertTrue(isinstance(vrf, int) and vrf != SAI_NULL_OBJECT_ID,
                                        "Successful VRF create returned an invalid object ID")
                    elif status == SAI_STATUS_INSUFFICIENT_RESOURCES:
                        self.assertEqual(vrf, SAI_NULL_OBJECT_ID,
                                         "Resource failure returned a VRF object")
                    else:
                        self.fail(f"Sub-interface VRF create failed: {status}")
                    if exhausted:
                        break
            except Exception as e:
                vrf_error = str(e)
                print(f"[FAIL] Sub-interface VRF capacity probe failed: {e}")
                raise
            finally:
                details = vrf_probe.details()
                details.update({'planned_count': VRF_COUNT,
                                'attempted_count': vrf_attempted_count,
                                'unknown_status_count': vrf_attempted_count - vrf_probe.attempted_count,
                                'created_vrf_count': len(vrf_list),
                                'scenario': 'sub_interface_topology'})
                if vrf_error:
                    details.update({'exception': vrf_error, 'stop_reason': 'error'})
                self.record_spec(
                    'vrf', '', count=vrf_attempted_count,
                    actual_value=len(vrf_list),
                    result='ERROR' if vrf_error else None,
                    extra=details)
                print(f"Sub-interface VRF ledger: {details}")
            self.assertTrue(vrf_list, "No VRFs available for sub-interface workload")

            # Build candidates only from successfully created VRFs. The report
            # retains the original 4000-RIF plan even if fewer VRFs are available.
            rif_configs = [
                (self.port_list[0], vrf_list[0], vlan)
                for vlan in range(vlan_base, vlan_base + SAME_PORT_RIF_COUNT)
            ]
            for vrf_idx, vrf in enumerate(vrf_list[1:], start=1):
                vrf_vlan_base = vlan_base + vrf_idx * VLAN_COUNT
                rif_configs.extend(
                    (self.port_list[port_idx], vrf, vlan)
                    for port_idx in range(1, PORT_COUNT)
                    for vlan in range(vrf_vlan_base, vrf_vlan_base + VLAN_COUNT))
            rif_probe = CapacityProbe()
            rif_attempted_count = 0
            same_port_success_count = 0
            rif_error = None
            try:
                # One probe spans both port distributions; only success resets
                # consecutive resource failures, never a change of port/VRF.
                for port, vrf, vlan in rif_configs:
                    rif_attempted_count += 1
                    rif = sai_thrift_create_router_interface(
                        self.client, type=SAI_ROUTER_INTERFACE_TYPE_SUB_PORT,
                        port_id=port, virtual_router_id=vrf,
                        admin_v4_state=True, admin_v6_state=True,
                        outer_vlan_id=vlan)
                    status = self.status()
                    if isinstance(rif, int) and rif != SAI_NULL_OBJECT_ID:
                        rif_list.append(rif)
                    exhausted = rif_probe.observe(status)
                    if status == SAI_STATUS_SUCCESS:
                        self.assertTrue(isinstance(rif, int) and rif != SAI_NULL_OBJECT_ID,
                                        "Successful RIF create returned an invalid object ID")
                        if port == self.port_list[0]:
                            same_port_success_count += 1
                    elif status == SAI_STATUS_INSUFFICIENT_RESOURCES:
                        self.assertEqual(rif, SAI_NULL_OBJECT_ID,
                                         "Resource failure returned a RIF object")
                    else:
                        self.fail(f"Sub-interface capacity create failed: {status}")
                    if exhausted:
                        break
            except Exception as e:
                rif_error = str(e)
                print(f"[FAIL] Sub-interface capacity probe failed: {e}")
                raise
            finally:
                details = rif_probe.details()
                details.update({
                    'planned_count': SAME_PORT_RIF_COUNT + OTHER_PORT_RIF_COUNT,
                    'candidate_count': len(rif_configs),
                    'attempted_count': rif_attempted_count,
                    'unknown_status_count': rif_attempted_count - rif_probe.attempted_count,
                    'created_rif_count': len(rif_list),
                    'same_port_success_count': same_port_success_count,
                    'other_port_success_count': rif_probe.successful_count - same_port_success_count,
                    'scenario': 'sub_port_capacity'})
                if rif_error:
                    details.update({'exception': rif_error, 'stop_reason': 'error'})
                self.record_spec(
                    'router_interface', '', count=rif_attempted_count,
                    actual_value=len(rif_list),
                    result='ERROR' if rif_error else None,
                    extra=details)
                print(f"Sub-interface capacity ledger: {details}")
            self.assertTrue(rif_list, "No sub-interfaces available for MTU workload")

            # MTU set/get is functional validation, never a capacity exception.
            for mtu in [1000, 9000]:
                for rif in rif_list:
                    status = sai_thrift_set_router_interface_attribute(
                        self.client, rif, mtu=mtu)
                    self.assertEqual(status, SAI_STATUS_SUCCESS,
                                     f"MTU set failed for RIF {rif}: {status}")
                    rif_attr = sai_thrift_get_router_interface_attribute(
                        self.client, router_interface_oid=rif, mtu=True)
                    self.assertEqual(self.status(), SAI_STATUS_SUCCESS,
                                     f"MTU get failed for RIF {rif}")
                    self.assertEqual(rif_attr['mtu'], mtu,
                                     f"MTU set/get mismatch for RIF {rif}")
            print("MTU set/get verified for all created sub interfaces.")
        finally:
            for label, objects, remover in (
                    ('RIF', rif_list, sai_thrift_remove_router_interface),
                    ('VRF', vrf_list, sai_thrift_remove_virtual_router)):
                for obj in list(reversed(objects)):
                    try:
                        status = remover(self.client, obj)
                        self.assertEqual(status, SAI_STATUS_SUCCESS,
                                         f"Failed to remove {label} {obj}: {status}")
                        objects.remove(obj)
                    except Exception as e:
                        cleanup_errors.append(f"{label} {obj}: {e}")
                        print(f"[FAIL] Sub-interface cleanup failed: {e}")
            try:
                resources_after = sai_thrift_get_switch_attribute(
                    self.client, available_ipv4_route_entry=True,
                    available_ipv6_route_entry=True)
                self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
                for resource in ('available_ipv4_route_entry',
                                 'available_ipv6_route_entry'):
                    self.assertEqual(resources_after[resource], resources_before[resource],
                                     f"Sub-interface resource not restored: {resource}")
            except Exception as e:
                cleanup_errors.append(f"Resource recovery: {e}")
                print(f"[FAIL] Sub-interface resource recovery failed: {e}")
            self.assertFalse(cleanup_errors, '; '.join(cleanup_errors))
            print("==== L3SubIntfScaleTest End ====")

    def tearDown(self):
        super(L3SubIntfScaleTest, self).tearDown()
