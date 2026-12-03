# Copyright (c) 2025 Centec Technology Limited.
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
#    The below software in this distribution may have been modified by
#    Clounix (Shanghai) Technology Limited. All Clounix Modifications
#    are copyright © Clounix (Shanghai) Technology Limited.
#


"""
SAI Counter Stress Test  Module
"""

from sai_thrift.sai_headers import *
from ptf.testutils import *
from sai_base_test import *
import time
import random
import ipaddress
import math
from collections import namedtuple
from unittest import SkipTest
from ext_sai_l3_scale_base import SaiHelperScaleL3


def _counter_acl_table_size(asic_type, size):
    # TD5 rejects SIZE; retain the workload while letting its SDK allocate the table.
    return {} if asic_type == 'TD5' else {'size': size}


class CollectPortCountersTest(SaiHelperScaleL3):

    def setUp(self):
        super(CollectPortCountersTest, self).setUp()
        self.expected_perf = 0.1
        self.counter_error_count = 0
        self.timestamp_type = 'stats'

    def runTest(self):
        print("Starting port counter test...")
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


        attr = sai_thrift_get_switch_attribute(self.client,
                                        number_of_active_ports=True)
        print(attr)
        self.assertNotEqual(attr["number_of_active_ports"], 0)
        self.assertNotEqual(attr["SAI_SWITCH_ATTR_NUMBER_OF_ACTIVE_PORTS"], 0)
        active_ports = attr["number_of_active_ports"]

        attr = sai_thrift_get_switch_attribute(
            self.client,
            port_list=sai_thrift_object_list_t(idlist=[], count=active_ports))
        print(attr)
        self.assertNotEqual(attr["port_list"].count, 0)
        self.assertNotEqual(attr["SAI_SWITCH_ATTR_PORT_LIST"].count, 0)

        result = {}
        test_count = 10
        test_time = [] 
        for i in range(test_count):
            time1 = self._read_sai_api_time()
            sai_time = 0.0
            real_time = 0.0
            for port in self.port_list:
                try:
                    batch_start = time.perf_counter()
                    stats = sai_thrift_get_port_stats(self.client, port, PORT_STAT_COUNTER)
                    self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
                    self.assertGreaterEqual(len(stats), len(PORT_STAT_COUNTER))
                    batch_end = time.perf_counter()
                    sai_time += (batch_end - batch_start)
                except Exception as e:
                    self.counter_error_count += 1
                    print(f"get port {port} stats fail {str(e)}")
            # print(f"ptf time {sai_time} s")

            time2 = self._read_sai_api_time()
            real_time = self._calc_sai_elapsed(time1, time2, sai_time)
            self.assertTrue(math.isfinite(real_time) and real_time > 0,
                            "Counter duration must be finite and positive")
            test_time.append(real_time)
            
            print(f"sai real time {real_time} s ")
        print(f"sai test time {test_time} s ")
        real_time = sum(test_time)/len(test_time)
        print(f"sai average test time {real_time} s ")
        
        perf = self._report_counter_perf( active_ports ,real_time)

        self.record_spec("port_counter_read", "read", count=active_ports,
                         actual_value=round(real_time * 1000, 3),
                         result="ERROR" if self.counter_error_count else None,
                         duration=round(real_time, 3),
                         extra={"error_count": self.counter_error_count})

        result = {
            'count': len(self.port_list),
            'sai_real_time':real_time,
            'ptf_time':sai_time,
            'perf':perf
        }

        self.print_time_result(result, f"get  {len(self.port_list)} port counter Test result")

        # self.remove_timetxt()
        self.assertEqual(self.counter_error_count, 0, "Counter operations failed")
        print("\tok")



class CollectQueueCountersTest(SaiHelperScaleL3):
    

    def setUp(self):
        super(CollectQueueCountersTest, self).setUp()
        self.expected_perf = 0.1
        self.queue_list = []
        self.queue_list_pop_id = []
        self.queue_list_new = []
        self.counter_error_count = 0
        self.timestamp_type = 'stats'

    def runTest(self):
        print("Starting queue counter test...")
        QUEUE_STAT_COUNTER = [
            SAI_QUEUE_STAT_WRED_ECN_MARKED_PACKETS,
            SAI_QUEUE_STAT_PIPELINE_DROPPED_PACKETS,
            SAI_QUEUE_STAT_MEMORY_DROPPED_PACKETS,
            SAI_QUEUE_STAT_BYTES,
            SAI_QUEUE_STAT_PACKETS]

        if get_platform() == 'clx':
            QUEUE_STAT_COUNTER.remove(SAI_QUEUE_STAT_PIPELINE_DROPPED_PACKETS)
            QUEUE_STAT_COUNTER.remove(SAI_QUEUE_STAT_MEMORY_DROPPED_PACKETS)


        attr = sai_thrift_get_switch_attribute(self.client,
                                        number_of_active_ports=True)
        print(attr)
        self.assertNotEqual(attr["number_of_active_ports"], 0)
        self.assertNotEqual(attr["SAI_SWITCH_ATTR_NUMBER_OF_ACTIVE_PORTS"], 0)
        active_ports = attr["number_of_active_ports"]

        attr = sai_thrift_get_switch_attribute(
            self.client,
            port_list=sai_thrift_object_list_t(idlist=[], count=active_ports))
        print(attr)
        self.assertNotEqual(attr["port_list"].count, 0)
        self.assertNotEqual(attr["SAI_SWITCH_ATTR_PORT_LIST"].count, 0)


        attr = sai_thrift_get_switch_attribute(self.client,
                                        number_of_queues=True)
        print(attr)
        self.assertNotEqual(attr["number_of_queues"], 0)
        self.assertNotEqual(attr["SAI_SWITCH_ATTR_NUMBER_OF_QUEUES"], 0)
        port_queue_num = attr["number_of_queues"]

        for port in self.port_list:
            try:
                attr = sai_thrift_get_port_attribute(
                    self.client, port, qos_number_of_queues=True)
                qos_number_of_queues = attr['qos_number_of_queues']

                sai_list = sai_thrift_u32_list_t(count=20, uint32list=[])
                attr = sai_thrift_get_port_attribute(
                    self.client, port, qos_queue_list=sai_list)
                self.assertEqual(
                    attr['qos_queue_list'].count,
                    qos_number_of_queues)

                self.queue_list.extend(attr['qos_queue_list'].idlist)

            except Exception as e:
                self.counter_error_count += 1
                print(f"get port {port} queue_list fail {str(e)}")

        for i,queue_id in enumerate(self.queue_list):
            try:             
                stats = sai_thrift_get_queue_stats(self.client, queue_id, QUEUE_STAT_COUNTER)
                self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
                self.assertGreaterEqual(len(stats), len(QUEUE_STAT_COUNTER))

            except Exception as e:
                self.counter_error_count += 1
                print(f"get queue {queue_id} stats fail {str(e)}")
                self.queue_list_pop_id.append(queue_id)
        
        self.queue_list_new = [x for x in self.queue_list if x not in self.queue_list_pop_id]
        self.assertTrue(self.queue_list_new, "No queue counters available for measurement")

        result = {}
        test_count = 10
        test_time = [] 
        for i in range(test_count):        
            time1 = self._read_sai_api_time()
            sai_time = 0.0
            real_time = 0.0
            for queue_id in self.queue_list_new:
                try:
                    batch_start = time.perf_counter()
                    stats = sai_thrift_get_queue_stats(self.client, queue_id, QUEUE_STAT_COUNTER)
                    self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
                    self.assertGreaterEqual(len(stats), len(QUEUE_STAT_COUNTER))
                    batch_end = time.perf_counter()
                    sai_time += (batch_end - batch_start)
                except Exception as e:
                    self.counter_error_count += 1
                    print(f"get queue {queue_id} stats fail {str(e)}")
        
            # print(f"ptf time {sai_time} s")

            time2 = self._read_sai_api_time()
            real_time = self._calc_sai_elapsed(time1, time2, sai_time)

            print(f"sai real time {real_time} s ")
            self.assertTrue(math.isfinite(real_time) and real_time > 0,
                            "Counter duration must be finite and positive")
            test_time.append(real_time)
        
        print(f"sai test time {test_time} s ")
        real_time = sum(test_time)/len(test_time)
        print(f"sai average test time {real_time} s ")        

        perf = self._report_counter_perf( len(self.queue_list_new) ,real_time)

        self.record_spec("queue_counter_read", "read",
                         count=len(self.queue_list_new),
                         actual_value=round(real_time * 1000, 3),
                         result="ERROR" if self.counter_error_count else None,
                         duration=round(real_time, 3),
                         extra={"error_count": self.counter_error_count})

        result = {
            'count': len(self.queue_list_new),
            'sai_real_time':real_time,
            'ptf_time':sai_time,
            'perf':perf
        }
        
        self.print_time_result(result, f"get  {len(self.queue_list_new)} queue counter Test result")
        self.assertEqual(self.counter_error_count, 0, "Counter operations failed")
        print("\tok")



class CollectQueueWaterMarkCountersTest(SaiHelperScaleL3):
    

    def setUp(self):
        super(CollectQueueWaterMarkCountersTest, self).setUp()
        self.expected_perf = 0.1
        self.queue_list = []
        self.queue_list_pop_id = []
        self.queue_list_new = []
        self.counter_error_count = 0
        self.timestamp_type = 'stats'

    def runTest(self):
        print("Starting queue WaterMark counter test...")
        QUEUE_WATERMARK_STAT_COUNTER = [
            SAI_QUEUE_STAT_WATERMARK_BYTES]
        
        attr = sai_thrift_get_switch_attribute(self.client,
                                        number_of_active_ports=True)
        print(attr)
        self.assertNotEqual(attr["number_of_active_ports"], 0)
        self.assertNotEqual(attr["SAI_SWITCH_ATTR_NUMBER_OF_ACTIVE_PORTS"], 0)
        active_ports = attr["number_of_active_ports"]

        attr = sai_thrift_get_switch_attribute(
            self.client,
            port_list=sai_thrift_object_list_t(idlist=[], count=active_ports))
        print(attr)
        self.assertNotEqual(attr["port_list"].count, 0)
        self.assertNotEqual(attr["SAI_SWITCH_ATTR_PORT_LIST"].count, 0)


        attr = sai_thrift_get_switch_attribute(self.client,
                                        number_of_queues=True)
        print(attr)
        self.assertNotEqual(attr["number_of_queues"], 0)
        self.assertNotEqual(attr["SAI_SWITCH_ATTR_NUMBER_OF_QUEUES"], 0)

        for port in self.port_list:
            try:
                attr = sai_thrift_get_port_attribute(
                    self.client, port, qos_number_of_queues=True)
                qos_number_of_queues = attr['qos_number_of_queues']

                sai_list = sai_thrift_u32_list_t(count=20, uint32list=[])
                attr = sai_thrift_get_port_attribute(
                    self.client, port, qos_queue_list=sai_list)
                self.assertEqual(
                    attr['qos_queue_list'].count,
                    qos_number_of_queues)

                self.queue_list.extend(attr['qos_queue_list'].idlist)

            except Exception as e:
                self.counter_error_count += 1
                print(f"get port {port}queue_list fail {str(e)}")
        for i,queue_id in enumerate(self.queue_list):
            try:             
                stats = sai_thrift_get_queue_stats(self.client, queue_id, QUEUE_WATERMARK_STAT_COUNTER)
                self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
                self.assertGreaterEqual(len(stats), len(QUEUE_WATERMARK_STAT_COUNTER))

            except Exception as e:
                self.counter_error_count += 1
                print(f"get queue {queue_id} stats fail {str(e)}")
                self.queue_list_pop_id.append(queue_id)
        
        self.queue_list_new = [x for x in self.queue_list if x not in self.queue_list_pop_id]
        self.assertTrue(self.queue_list_new, "No queue counters available for measurement")
        result = {}
        test_count = 10
        test_time = [] 
        for i in range(test_count):
      
            time1 = self._read_sai_api_time()

            sai_read_time = 0.0
            real_read_time = 0.0
            for queue_id in self.queue_list_new:
                try:
                    batch_start = time.perf_counter()
                    stats = sai_thrift_get_queue_stats(self.client, queue_id, QUEUE_WATERMARK_STAT_COUNTER)
                    self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
                    self.assertGreaterEqual(len(stats), len(QUEUE_WATERMARK_STAT_COUNTER))
                    batch_end = time.perf_counter()
                    sai_read_time += (batch_end - batch_start)
                except Exception as e:
                    self.counter_error_count += 1
                    print(f"get queue {queue_id} stats fail {str(e)}")
            # print(f" ptf_read_time {sai_read_time} s")

            time2 = self._read_sai_api_time()
            real_read_time = self._calc_sai_elapsed(time1, time2, sai_read_time)
            self.assertTrue(math.isfinite(real_read_time) and real_read_time > 0,
                            "Counter duration must be finite and positive")
            test_time.append(real_read_time)
            print(f"sai real read time {real_read_time} s ")
        print(f"sai test time {test_time} s ")
        real_read_time = sum(test_time)/len(test_time)
        print(f"sai average test time {real_read_time} s ")

        perf = self._report_counter_perf( len(self.queue_list_new) ,real_read_time)

        self.record_spec("queue_watermark_counter_read", "read",
                         count=len(self.queue_list_new),
                         actual_value=round(real_read_time * 1000, 3),
                         result="ERROR" if self.counter_error_count else None,
                         duration=round(real_read_time, 3),
                         extra={"error_count": self.counter_error_count})

        result = {
            'count': len(self.queue_list_new),
            'sai_real_time':real_read_time,
            'ptf_time':sai_read_time,
            'perf':perf
        }

        self.print_time_result(result, f"get  {len(self.queue_list_new)}queue WaterMark counter Test result")

        result = {}
        test_count = 10
        test_time = [] 
        for i in range(test_count):

            time1 = self._read_sai_api_time()
            real_clear_time = 0.0
            sai_clear_time = 0.0
            for queue_id in self.queue_list_new:
                try:
                    batch_start = time.perf_counter()
                    status = sai_thrift_clear_queue_stats(self.client, queue_id, QUEUE_WATERMARK_STAT_COUNTER)
                    self.assertEqual(status, SAI_STATUS_SUCCESS)
                    batch_end = time.perf_counter()
                    sai_clear_time += (batch_end - batch_start)
                except Exception as e:
                    self.counter_error_count += 1
                    print(f"get queue {queue_id} stats fail {str(e)}")

            # print(f"ptf clear time {sai_clear_time} s")
            time2 = self._read_sai_api_time()
            real_clear_time = self._calc_sai_elapsed(time1, time2, sai_clear_time)
            self.assertTrue(math.isfinite(real_clear_time) and real_clear_time > 0,
                            "Counter duration must be finite and positive")
            test_time.append(real_clear_time)
            print(f"sai real clear time {real_clear_time} s ")

        print(f"sai test time {test_time} s ")
        real_clear_time = sum(test_time)/len(test_time)
        print(f"sai average test time {real_clear_time} s ")

        perf = self._report_counter_perf(len(self.queue_list_new) ,(real_read_time+real_clear_time))

        # "clear" here is the full read+clear cycle per queue, matching the
        # existing perf computation and the registry description.
        self.record_spec("queue_watermark_counter_read", "clear",
                         count=len(self.queue_list_new),
                         actual_value=round(
                             (real_read_time + real_clear_time) * 1000, 3),
                         result="ERROR" if self.counter_error_count else None,
                         duration=round(real_read_time + real_clear_time, 3),
                         extra={"error_count": self.counter_error_count})

        result = {
            'count': len(self.queue_list_new),
            'sai_real_time':(real_read_time+real_clear_time),
            'ptf_time':(sai_clear_time+sai_read_time),
            'perf':perf
        }

        self.print_time_result(result, f"read and clear {len(self.queue_list_new)} queue WaterMark counter Test result")

        self.remove_timetxt()
        self.assertEqual(self.counter_error_count, 0, "Counter operations failed")
        print("\tok")


class CollectPGCountersTest(SaiHelperScaleL3):
    

    def setUp(self):
        super(CollectPGCountersTest, self).setUp()
        self.expected_perf = 0.1
        self.ingress_priority_group_list = []
        self.ingress_priority_group_list_pop_id = []
        self.ingress_priority_group_list_new = []
        self.counter_error_count = 0
        self.timestamp_type = 'stats'

    def runTest(self):
        print("Starting PG counter test...")
        PG_STAT_COUNTER = [
            SAI_INGRESS_PRIORITY_GROUP_STAT_PACKETS,
            SAI_INGRESS_PRIORITY_GROUP_STAT_DROPPED_PACKETS]

        if get_platform() == 'clx':
            PG_STAT_COUNTER.remove(SAI_INGRESS_PRIORITY_GROUP_STAT_PACKETS)

        attr = sai_thrift_get_switch_attribute(self.client,
                                        number_of_active_ports=True)
        print(attr)
        self.assertNotEqual(attr["number_of_active_ports"], 0)
        self.assertNotEqual(attr["SAI_SWITCH_ATTR_NUMBER_OF_ACTIVE_PORTS"], 0)
        active_ports = attr["number_of_active_ports"]

        attr = sai_thrift_get_switch_attribute(
            self.client,
            port_list=sai_thrift_object_list_t(idlist=[], count=active_ports))
        print(attr)
        self.assertNotEqual(attr["port_list"].count, 0)
        self.assertNotEqual(attr["SAI_SWITCH_ATTR_PORT_LIST"].count, 0)

        for port in self.port_list:
            try:
                attr = sai_thrift_get_port_attribute(
                            self.client,
                            port,
                            number_of_ingress_priority_groups=True)
                number_of_pg = attr['number_of_ingress_priority_groups']

                attr = sai_thrift_get_port_attribute(
                            self.client, port,
                            ingress_priority_group_list=sai_thrift_object_list_t(idlist=[], count=number_of_pg))
                self.assertEqual(attr['ingress_priority_group_list'].count,
                                number_of_pg)

                self.ingress_priority_group_list.extend(attr['ingress_priority_group_list'].idlist)

            except SkipTest:
                self.assertEqual(self.counter_error_count, 0,
                                 "Counter operations failed before unsupported response")
                raise
            except Exception as e:
                self.counter_error_count += 1
                print(f"get port {port} pg list fail {str(e)}")
        for i,pg_id in enumerate(self.ingress_priority_group_list):
            try:             
                stats = sai_thrift_get_ingress_priority_group_stats(self.client, pg_id, PG_STAT_COUNTER)
                self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
                self.assertGreaterEqual(len(stats), len(PG_STAT_COUNTER))

            except SkipTest:
                self.assertEqual(self.counter_error_count, 0,
                                 "Counter operations failed before unsupported response")
                raise
            except Exception as e:
                self.counter_error_count += 1
                print(f"get priority group {pg_id} stats fail {str(e)}")
                self.ingress_priority_group_list_pop_id.append(pg_id)
        
        self.ingress_priority_group_list_news = [x for x in self.ingress_priority_group_list if x not in self.ingress_priority_group_list_pop_id]
        self.assertTrue(self.ingress_priority_group_list_news,
                        "No ingress priority group counters available for measurement")

        result = {}
        test_count = 10
        test_time = [] 
        for i in range(test_count):
            time1 = self._read_sai_api_time()
            sai_time = 0.0
            real_time = 0.0
            for pg_id in self.ingress_priority_group_list_news:
                try:
                    batch_start = time.perf_counter()
                    stats = sai_thrift_get_ingress_priority_group_stats(self.client, pg_id, PG_STAT_COUNTER)
                    self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
                    self.assertGreaterEqual(len(stats), len(PG_STAT_COUNTER))
                    batch_end = time.perf_counter()
                    sai_time += (batch_end - batch_start)
                except Exception as e:
                    self.counter_error_count += 1
                    print(f"get priority group {pg_id} stats fail {str(e)}")
        

            # print(f"ptf time {sai_time} s")
            
            time2 = self._read_sai_api_time()
            real_time = self._calc_sai_elapsed(time1, time2, sai_time)
            self.assertTrue(math.isfinite(real_time) and real_time > 0,
                            "Counter duration must be finite and positive")
            test_time.append(real_time)
            print(f"sai real time {real_time} s ")

        print(f"sai test time {test_time} s ")
        real_time = sum(test_time)/len(test_time)
        print(f"sai average test time {real_time} s ")

        perf = self._report_counter_perf( len( self.ingress_priority_group_list_news) ,real_time)

        self.record_spec("pg_counter_read", "read",
                         count=len(self.ingress_priority_group_list_news),
                         actual_value=round(real_time * 1000, 3),
                         result="ERROR" if self.counter_error_count else None,
                         duration=round(real_time, 3),
                         extra={"error_count": self.counter_error_count})

        result = {
            'count': len( self.ingress_priority_group_list_news),
            'sai_real_time':real_time,
            'ptf_time':sai_time,
            'perf':perf
        }

        self.print_time_result(result, f"get {len( self.ingress_priority_group_list_news)} ingress priority group counter Test result")

        self.assertEqual(self.counter_error_count, 0, "Counter operations failed")
        print("\tok")

class CollectPGWaterMarkCountersTest(SaiHelperScaleL3):
    

    def setUp(self):
        super(CollectPGWaterMarkCountersTest, self).setUp()
        self.expected_perf = 0.1
        self.ingress_priority_group_list = []
        self.ingress_priority_group_list_pop_id = []
        self.ingress_priority_group_list_new = []
        self.counter_error_count = 0
        self.timestamp_type = 'stats'

    def runTest(self):
        print("Starting PG WaterMark counter test...")
        PG_WATERMARK_STAT_COUNTER = [
            SAI_INGRESS_PRIORITY_GROUP_STAT_XOFF_ROOM_WATERMARK_BYTES,
            SAI_INGRESS_PRIORITY_GROUP_STAT_SHARED_WATERMARK_BYTES]


        attr = sai_thrift_get_switch_attribute(self.client,
                                        number_of_active_ports=True)
        print(attr)
        self.assertNotEqual(attr["number_of_active_ports"], 0)
        self.assertNotEqual(attr["SAI_SWITCH_ATTR_NUMBER_OF_ACTIVE_PORTS"], 0)
        active_ports = attr["number_of_active_ports"]

        attr = sai_thrift_get_switch_attribute(
            self.client,
            port_list=sai_thrift_object_list_t(idlist=[], count=active_ports))
        print(attr)
        self.assertNotEqual(attr["port_list"].count, 0)
        self.assertNotEqual(attr["SAI_SWITCH_ATTR_PORT_LIST"].count, 0)

        for port in self.port_list:
            try:
                attr = sai_thrift_get_port_attribute(
                            self.client,
                            port,
                            number_of_ingress_priority_groups=True)
                number_of_pg = attr['number_of_ingress_priority_groups']

                attr = sai_thrift_get_port_attribute(
                            self.client, port,
                            ingress_priority_group_list=sai_thrift_object_list_t(idlist=[], count=number_of_pg))
                self.assertEqual(attr['ingress_priority_group_list'].count,
                                number_of_pg)

                self.ingress_priority_group_list.extend(attr['ingress_priority_group_list'].idlist)

            except Exception as e:
                self.counter_error_count += 1
                print(f"get port {port} pg list fail {str(e)}")
        for i,pg_id in enumerate(self.ingress_priority_group_list):
            try:             
                stats = sai_thrift_get_ingress_priority_group_stats(self.client, pg_id, PG_WATERMARK_STAT_COUNTER)
                self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
                self.assertGreaterEqual(len(stats), len(PG_WATERMARK_STAT_COUNTER))

            except Exception as e:
                self.counter_error_count += 1
                print(f"get priority group {pg_id} stats fail {str(e)}")
                self.ingress_priority_group_list_pop_id.append(pg_id)
        
        self.ingress_priority_group_list_news = [x for x in self.ingress_priority_group_list if x not in self.ingress_priority_group_list_pop_id]
        self.assertTrue(self.ingress_priority_group_list_news,
                        "No ingress priority group counters available for measurement")

        result = {}
        test_count = 10
        test_time = [] 
        for i in range(test_count):
            time1 = self._read_sai_api_time()

            sai_read_time = 0.0
            real_read_time = 0.0

            for pg_id in self.ingress_priority_group_list_news:
                try:
                    batch_start = time.perf_counter()
                    stats = sai_thrift_get_ingress_priority_group_stats(self.client, pg_id, PG_WATERMARK_STAT_COUNTER)
                    self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
                    self.assertGreaterEqual(len(stats), len(PG_WATERMARK_STAT_COUNTER))
                    batch_end = time.perf_counter()
                    sai_read_time += (batch_end - batch_start)
                except Exception as e:
                    self.counter_error_count += 1
                    print(f"get priority group {pg_id} stats fail {str(e)}")
        
            # print(f"ptf read  time {sai_read_time}")
            time2 = self._read_sai_api_time()
            real_read_time = self._calc_sai_elapsed(time1, time2, sai_read_time)
            self.assertTrue(math.isfinite(real_read_time) and real_read_time > 0,
                            "Counter duration must be finite and positive")
            test_time.append(real_read_time)
            print(f"sai real read time {real_read_time} s ")
        print(f"sai test time {test_time} s ")
        real_read_time = sum(test_time)/len(test_time)
        print(f"sai average test time {real_read_time} s ")

        perf = self._report_counter_perf(len(self.ingress_priority_group_list_news)  ,real_read_time)

        self.record_spec("pg_watermark_counter_read", "read",
                         count=len(self.ingress_priority_group_list_news),
                         actual_value=round(real_read_time * 1000, 3),
                         result="ERROR" if self.counter_error_count else None,
                         duration=round(real_read_time, 3),
                         extra={"error_count": self.counter_error_count})

        result = {
            'count': len(self.ingress_priority_group_list_news) ,
            'sai_real_time':real_read_time,
            'ptf_time':sai_read_time,
            'perf':perf
        }

        self.print_time_result(result, f"get {len(self.ingress_priority_group_list_news)} PG WaterMark counter Test result")
        result = {}
        test_count = 10
        test_time = [] 
        for i in range(test_count):        
            time1 = self._read_sai_api_time()
            real_clear_time = 0.0
            sai_clear_time = 0.0
            for pg_id in self.ingress_priority_group_list_news:
                try:
                    batch_start = time.perf_counter()
                    status = sai_thrift_clear_ingress_priority_group_stats(self.client, pg_id, PG_WATERMARK_STAT_COUNTER)
                    self.assertEqual(status, SAI_STATUS_SUCCESS)
                    batch_end = time.perf_counter()
                    sai_clear_time += (batch_end - batch_start)
                except Exception as e:
                    self.counter_error_count += 1
                    print(f"get priority group {pg_id} stats fail {str(e)}")

            # print(f"ptf clear time {sai_clear_time} s")
            time2 = self._read_sai_api_time()
            real_clear_time = self._calc_sai_elapsed(time1, time2, sai_clear_time)
            self.assertTrue(math.isfinite(real_clear_time) and real_clear_time > 0,
                            "Counter duration must be finite and positive")
            test_time.append(real_clear_time)
            print(f"sai real clear time {real_clear_time} s ")

        print(f"sai test time {test_time} s ")
        real_clear_time = sum(test_time)/len(test_time)
        print(f"sai average test time {real_clear_time} s ")

        perf = self._report_counter_perf(len(self.ingress_priority_group_list_news) ,(real_read_time+real_clear_time))

        # "clear" here is the full read+clear cycle per PG, matching the
        # existing perf computation and the registry description.
        self.record_spec("pg_watermark_counter_read", "clear",
                         count=len(self.ingress_priority_group_list_news),
                         actual_value=round(
                             (real_read_time + real_clear_time) * 1000, 3),
                         result="ERROR" if self.counter_error_count else None,
                         duration=round(real_read_time + real_clear_time, 3),
                         extra={"error_count": self.counter_error_count})

        result = {
            'count': len(self.ingress_priority_group_list_news),
            'sai_real_time':(real_read_time+real_clear_time),
            'ptf_time':(sai_clear_time+sai_read_time),
            'perf':perf
        }

        self.print_time_result(result, f"read and clear  {len(self.ingress_priority_group_list_news) }PG WaterMarkcounter Test result")

        self.assertEqual(self.counter_error_count, 0, "Counter operations failed")
        print("\tok")


class CollectPolicerCountersTest(SaiHelperScaleL3):
    

    def setUp(self):
        super(CollectPolicerCountersTest, self).setUp()
        self.expected_perf = 0.1
        self.counter_error_count = 0
        self.timestamp_type = 'stats'

    def runTest(self):
        self._policer_resources = {name: [] for name in (
            'entries', 'members', 'tables', 'groups', 'policers')}
        self._policer_port_bound = False
        try:
            self._run_counter_test()
        finally:
            cleanup_errors = []
            if self._policer_port_bound:
                try:
                    field = ('ingress_acl' if self.table_stage == SAI_ACL_STAGE_INGRESS
                             else 'egress_acl')
                    status = sai_thrift_set_port_attribute(
                        self.client, self.port_list[0], **{field: 0})
                    self.assertEqual(status, SAI_STATUS_SUCCESS)
                except Exception as e:
                    cleanup_errors.append(f'Policer ACL port unbind: {e}')
            for name, remover in (
                    ('entries', sai_thrift_remove_acl_entry),
                    ('members', sai_thrift_remove_acl_table_group_member),
                    ('tables', sai_thrift_remove_acl_table),
                    ('groups', sai_thrift_remove_acl_table_group),
                    ('policers', sai_thrift_remove_policer)):
                for oid in reversed(self._policer_resources[name]):
                    try:
                        status = remover(self.client, oid)
                        self.assertEqual(status, SAI_STATUS_SUCCESS)
                    except Exception as e:
                        cleanup_errors.append(f'Policer {name} {oid}: {e}')
            if cleanup_errors:
                self.mark_test_fail('; '.join(cleanup_errors))
            self.assertFalse(cleanup_errors, '; '.join(cleanup_errors))

    def _run_counter_test(self):
        print("Starting Policer counter test...")
        POLICER_STAT_COUNTER = [
            SAI_POLICER_STAT_PACKETS,
            SAI_POLICER_STAT_ATTR_BYTES,
            SAI_POLICER_STAT_GREEN_PACKETS,
            SAI_POLICER_STAT_GREEN_BYTES,
            SAI_POLICER_STAT_YELLOW_PACKETS,
            SAI_POLICER_STAT_YELLOW_BYTES,
            SAI_POLICER_STAT_RED_PACKETS,
            SAI_POLICER_STAT_RED_BYTES]

        self.table_stage = (SAI_ACL_STAGE_INGRESS if get_platform() == 'brcm'
                            else SAI_ACL_STAGE_EGRESS)
        bind_points = [SAI_ACL_BIND_POINT_TYPE_PORT]
        action_types = [SAI_ACL_ACTION_TYPE_PACKET_ACTION,SAI_ACL_ACTION_TYPE_SET_POLICER,SAI_ACL_ACTION_TYPE_COUNTER]

        bind_points_list = sai_thrift_s32_list_t(count=len(bind_points),
                                            int32list=bind_points)

        action_types_list = sai_thrift_s32_list_t(count=len(action_types),
                                                    int32list=action_types)

        self.group_type = SAI_ACL_TABLE_GROUP_TYPE_PARALLEL
        self.acl_table_group_Egr = sai_thrift_create_acl_table_group(self.client, self.table_stage,bind_points_list, self.group_type)
        if isinstance(self.acl_table_group_Egr, int) and self.acl_table_group_Egr != SAI_NULL_OBJECT_ID:
            self._policer_resources['groups'].append(self.acl_table_group_Egr)
        self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
        self.assertTrue(isinstance(self.acl_table_group_Egr, int)
                        and self.acl_table_group_Egr != SAI_NULL_OBJECT_ID)
        
        acl_table = sai_thrift_create_acl_table(
            self.client,
            acl_stage=self.table_stage,
            acl_bind_point_type_list=bind_points_list,
            acl_action_type_list=action_types_list,
            field_ip_protocol=True,
            field_acl_ip_type=True,                                
            field_src_ip=True,
            field_dst_ip=True,
            field_l4_src_port=True,
            field_l4_dst_port=True,
            field_dscp=True,
            field_ecn=True,                
            field_tcp_flags=True,  
            field_acl_ip_frag=True, 
            field_outer_vlan_id=True,                          
            field_out_port=True,
            **_counter_acl_table_size(getattr(self, 'test_params', {}).get('asic_type'), 256))
        if isinstance(acl_table, int) and acl_table != SAI_NULL_OBJECT_ID:
            self._policer_resources['tables'].append(acl_table)
        self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
        self.assertTrue(isinstance(acl_table, int) and acl_table != SAI_NULL_OBJECT_ID)

        L3Egr_group_member_priority = 100
        #Create L3Egr_acl_table as ACL table group member
        L3Egr_acl_table_group_member = sai_thrift_create_acl_table_group_member(
            self.client,
            self.acl_table_group_Egr,
            acl_table,
            L3Egr_group_member_priority)
        if isinstance(L3Egr_acl_table_group_member, int) and L3Egr_acl_table_group_member != SAI_NULL_OBJECT_ID:
            self._policer_resources['members'].append(L3Egr_acl_table_group_member)
        self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
        self.assertTrue(isinstance(L3Egr_acl_table_group_member, int)
                        and L3Egr_acl_table_group_member != SAI_NULL_OBJECT_ID)

        mode_list = [SAI_POLICER_MODE_SR_TCM]
        cir_list = [10,12,14,16,18]
        pir_list = [20,22,24,26,28]
        cbs_list = [40]
        pbs_list = [60]     

        TestCase = namedtuple(
            "TestCase", ["mode", "meter_type", "color_source","cir","pir","pbs","cbs"])

        test_cases = [
            TestCase(mode, meter_type, color_source,cir,pir,pbs,cbs)
            for mode in mode_list
            for meter_type in range(SAI_METER_TYPE_BYTES + 1)
            for color_source in range(SAI_POLICER_COLOR_SOURCE_AWARE + 1)
            for cir in cir_list
            for pir in pir_list
            for cbs in cbs_list
            for pbs in pbs_list]
        
        action_list = [SAI_PACKET_ACTION_DROP]
        counter_packet_action_list = sai_thrift_s32_list_t(count=len(action_list),
                                                            int32list=action_list)

        pol_ids = self._policer_resources['policers']
        acl_entry_ids = self._policer_resources['entries']
        for test_case in test_cases:
            print("Create policer for", test_case)

            if get_platform() == 'brcm':
                pol_id = sai_thrift_create_policer(
                    self.client, mode=test_case.mode,
                    meter_type=test_case.meter_type,
                    color_source=test_case.color_source,
                    cir=test_case.cir,
                    pir=test_case.pir,
                    cbs=test_case.cbs,
                    pbs=test_case.pbs)
            else:
                pol_id = sai_thrift_create_policer(
                    self.client, mode=test_case.mode,
                    meter_type=test_case.meter_type,
                    color_source=test_case.color_source,
                    cir=test_case.cir,
                    pir=test_case.pir,
                    cbs=test_case.cbs,
                    pbs=test_case.pbs,
                    enable_counter_packet_action_list=counter_packet_action_list)

            if isinstance(pol_id, int) and pol_id != SAI_NULL_OBJECT_ID:
                pol_ids.append(pol_id)
            self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
            self.assertTrue(isinstance(pol_id, int) and pol_id != SAI_NULL_OBJECT_ID)
            print("Created policer with id:", pol_id)
        
        ip_type = SAI_ACL_IP_TYPE_IPV4ANY
        ip_type_t = sai_thrift_acl_field_data_t(
            enable=True,
            data=sai_thrift_acl_field_data_data_t(s32=ip_type),
            mask=sai_thrift_acl_field_data_mask_t(s32=-1)) 

        for i,pol_id in enumerate(pol_ids):
            print("Create ACL entry with action_set_policer")
            param = sai_thrift_acl_action_parameter_t(oid=pol_id)
            obj_acl_action_data = sai_thrift_acl_action_data_t(enable=True,parameter=param)

            src_l4_port = sai_thrift_acl_field_data_t(
                enable=True,
                data=sai_thrift_acl_field_data_data_t(u16=3000+i),
                mask=sai_thrift_acl_field_data_mask_t(u16=32767))

            acl_entry_id = sai_thrift_create_acl_entry(
                self.client, table_id=acl_table, priority=10,field_l4_src_port=src_l4_port,field_acl_ip_type=ip_type_t,
                action_set_policer=obj_acl_action_data)
            if isinstance(acl_entry_id, int) and acl_entry_id != SAI_NULL_OBJECT_ID:
                acl_entry_ids.append(acl_entry_id)
            self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
            self.assertTrue(isinstance(acl_entry_id, int) and acl_entry_id != SAI_NULL_OBJECT_ID)
        print("Bind ACL table to port")
        if self.table_stage == SAI_ACL_STAGE_INGRESS:
            status = sai_thrift_set_port_attribute(
                self.client, self.port_list[0],
                ingress_acl=self.acl_table_group_Egr)
        else:
            status = sai_thrift_set_port_attribute(
                self.client, self.port_list[0],
                egress_acl=self.acl_table_group_Egr)
        self.assertEqual(status, SAI_STATUS_SUCCESS)
        self._policer_port_bound = True

        result = {}
        
        test_count = 10
        test_time = [] 
        for i in range(test_count):        
        
            time1 = self._read_sai_api_time()
            sai_time = 0.0
            real_time = 0.0
            for i,pol_id in enumerate(pol_ids):
                try:          
                    batch_start = time.perf_counter()
                    stats = sai_thrift_get_policer_stats(self.client, pol_id, POLICER_STAT_COUNTER)
                    self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
                    self.assertGreaterEqual(len(stats), len(POLICER_STAT_COUNTER))
                    batch_end = time.perf_counter()
                    sai_time += (batch_end - batch_start)

                except Exception as e:
                    self.counter_error_count += 1
                    print(f"get policer  {pol_id}）stats fail {str(e)}")
        
            # print(f"ptf time {sai_time} s")
            
            time2 = self._read_sai_api_time()
            real_time = self._calc_sai_elapsed(time1, time2, sai_time)
            self.assertTrue(math.isfinite(real_time) and real_time > 0,
                            "Counter duration must be finite and positive")
            test_time.append(real_time)
            print(f"sai real time {real_time} s ")

        print(f"sai test time {test_time} s ")
        real_time = sum(test_time)/len(test_time)
        print(f"sai average test time {real_time} s ")

        perf = self._report_counter_perf( len(pol_ids) ,real_time)

        self.record_spec("policer_counter_read", "read", count=len(pol_ids),
                         actual_value=round(real_time * 1000, 3),
                         result="ERROR" if self.counter_error_count else None,
                         duration=round(real_time, 3),
                         extra={"error_count": self.counter_error_count})

        result = {
            'count': len(pol_ids),
            'sai_real_time':real_time,
            'ptf_time':sai_time,
            'perf':perf
        }

        self.print_time_result(result, f"get  {len(pol_ids)}policer counter Test result")

        self.assertEqual(self.counter_error_count, 0, "Counter operations failed")
        print("\tok")


class CollectACLCountersTest(SaiHelperScaleL3):  
    def setUp(self):
        super(CollectACLCountersTest, self).setUp()
        self.expected_perf = 0.1 
        self.counter_error_count = 0
        self.timestamp_type = 'stats'

    def runTest(self):
        self._acl_resources = {name: [] for name in (
            'entries', 'counters', 'members', 'tables', 'groups')}
        self._acl_port_bound = False
        try:
            self._run_counter_test()
        finally:
            cleanup_errors = []
            if self._acl_port_bound:
                try:
                    status = sai_thrift_set_port_attribute(
                        self.client, self.port_list[0], ingress_acl=0)
                    self.assertEqual(status, SAI_STATUS_SUCCESS)
                except Exception as e:
                    cleanup_errors.append(f'ACL port unbind: {e}')
            for name, remover in (
                    ('entries', sai_thrift_remove_acl_entry),
                    ('counters', sai_thrift_remove_acl_counter),
                    ('members', sai_thrift_remove_acl_table_group_member),
                    ('tables', sai_thrift_remove_acl_table),
                    ('groups', sai_thrift_remove_acl_table_group)):
                for oid in reversed(self._acl_resources[name]):
                    try:
                        status = remover(self.client, oid)
                        self.assertEqual(status, SAI_STATUS_SUCCESS)
                    except Exception as e:
                        cleanup_errors.append(f'ACL {name} {oid}: {e}')
            if cleanup_errors:
                self.mark_test_fail('; '.join(cleanup_errors))
            self.assertFalse(cleanup_errors, '; '.join(cleanup_errors))

    def _run_counter_test(self):
        print("CollectACLCountersTest()")
        COUNTER_STAT = [
            SAI_COUNTER_STAT_PACKETS,
            SAI_COUNTER_STAT_BYTES]


        group_stage = SAI_ACL_STAGE_INGRESS
        group_bind_points = [SAI_ACL_BIND_POINT_TYPE_PORT]
        group_bind_point_type_list = sai_thrift_s32_list_t(
            count=len(group_bind_points), int32list=group_bind_points)
        group_type = SAI_ACL_TABLE_GROUP_TYPE_PARALLEL

        acl_group = sai_thrift_create_acl_table_group(
            self.client,
            acl_stage=group_stage,
            acl_bind_point_type_list=group_bind_point_type_list,
            type=group_type)
        if isinstance(acl_group, int) and acl_group != SAI_NULL_OBJECT_ID:
            self._acl_resources['groups'].append(acl_group)
        self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
        self.assertTrue(isinstance(acl_group, int) and acl_group != SAI_NULL_OBJECT_ID)

        self.table_entry_num = 512
        self.egress_table_entry_num = 256


        stage = SAI_ACL_STAGE_INGRESS
        bind_point = SAI_ACL_BIND_POINT_TYPE_PORT
        
        acl_table_l3 = sai_thrift_create_acl_table(
            self.client,
            acl_stage=stage,
            acl_bind_point_type_list=sai_thrift_s32_list_t(
                count=1, int32list=[bind_point]),
            acl_action_type_list=sai_thrift_s32_list_t(
                count=2, int32list=[SAI_ACL_ACTION_TYPE_PACKET_ACTION,
                                    SAI_ACL_ACTION_TYPE_COUNTER]),
            field_l4_src_port=True, 
            field_l4_dst_port=True,
            field_acl_ip_type=True,
            field_ip_protocol=True,
            field_src_ip=True,
            field_dst_ip=True,
            field_dscp=True,
            field_ecn=True,
            field_tcp_flags=True,
            field_in_ports=True,
            field_acl_ip_frag=True,
            **_counter_acl_table_size(getattr(self, 'test_params', {}).get('asic_type'), self.table_entry_num))
        if isinstance(acl_table_l3, int) and acl_table_l3 != SAI_NULL_OBJECT_ID:
            self._acl_resources['tables'].append(acl_table_l3)
        self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
        self.assertTrue(isinstance(acl_table_l3, int) and acl_table_l3 != SAI_NULL_OBJECT_ID)
  

        if  stage == SAI_ACL_STAGE_EGRESS:
            acl_table = sai_thrift_create_acl_table(
                self.client,
                acl_stage=stage,
                acl_bind_point_type_list=sai_thrift_s32_list_t(
                    count=1, int32list=[bind_point]),
                field_l4_src_port=True,
                field_l4_dst_port=True,
                field_acl_ip_type=True,
                field_src_ip=True,
                field_dst_ip=True,
                field_dscp=True,
                field_ecn=True,
                field_tcp_flags=True,
                field_out_ports=True,
                **_counter_acl_table_size(getattr(self, 'test_params', {}).get('asic_type'), self.egress_table_entry_num))
            if isinstance(acl_table, int) and acl_table != SAI_NULL_OBJECT_ID:
                self._acl_resources['tables'].append(acl_table)
            self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
            self.assertTrue(isinstance(acl_table, int) and acl_table != SAI_NULL_OBJECT_ID)


        acl_table_group_member = sai_thrift_create_acl_table_group_member(
            self.client,
            acl_table_group_id=acl_group,
            acl_table_id=acl_table_l3,
            priority = 100)
        if isinstance(acl_table_group_member, int) and acl_table_group_member != SAI_NULL_OBJECT_ID:
            self._acl_resources['members'].append(acl_table_group_member)
        self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
        self.assertTrue(isinstance(acl_table_group_member, int)
                        and acl_table_group_member != SAI_NULL_OBJECT_ID)

        acl_entry_list = self._acl_resources['entries']
        acl_counter_list = self._acl_resources['counters']
        ip_type = SAI_ACL_IP_TYPE_IPV4ANY
        ip_type_mask = -1 

        for counter in range(0,512):

            self.l4_dst_port = random.randint(0, 4096)
            self.l4_src_port = random.randint(0, 4096)

            l4_dst_port_mask = 32759
            l4_dst_port_t = sai_thrift_acl_field_data_t(
                enable=True,
                data=sai_thrift_acl_field_data_data_t(u16=self.l4_dst_port),
                mask=sai_thrift_acl_field_data_mask_t(u16=l4_dst_port_mask))

            l4_src_port_mask = 32759
            l4_src_port_t = sai_thrift_acl_field_data_t(
                enable=True,
                data=sai_thrift_acl_field_data_data_t(u16=self.l4_src_port),
                mask=sai_thrift_acl_field_data_mask_t(u16=l4_src_port_mask))

            acl_ip_type  = sai_thrift_acl_field_data_t(
                enable=True,
                data=sai_thrift_acl_field_data_data_t(s32=ip_type),
                mask=sai_thrift_acl_field_data_mask_t(s32=ip_type_mask))


            packet_action = sai_thrift_acl_action_data_t(
                enable=True,
                parameter=sai_thrift_acl_action_parameter_t(
                    s32=SAI_PACKET_ACTION_DROP))


            acl_entry_id = sai_thrift_create_acl_entry(
                self.client,
                table_id=acl_table_l3,
                action_packet_action=packet_action,
                field_l4_dst_port=l4_dst_port_t,
                field_l4_src_port=l4_src_port_t,
                field_acl_ip_type = acl_ip_type)
            if isinstance(acl_entry_id, int) and acl_entry_id != SAI_NULL_OBJECT_ID:
                acl_entry_list.append(acl_entry_id)
            self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
            self.assertTrue(isinstance(acl_entry_id, int) and acl_entry_id != SAI_NULL_OBJECT_ID)
    

            # create ACL counter
            acl_counter_ingress = sai_thrift_create_acl_counter(
                self.client, table_id=acl_table_l3,enable_packet_count=True, enable_byte_count=True)
            if isinstance(acl_counter_ingress, int) and acl_counter_ingress != SAI_NULL_OBJECT_ID:
                acl_counter_list.append(acl_counter_ingress)
            self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
            self.assertTrue(isinstance(acl_counter_ingress, int)
                            and acl_counter_ingress != SAI_NULL_OBJECT_ID)
            action_counter_ingress = sai_thrift_acl_action_data_t(
                parameter=sai_thrift_acl_action_parameter_t(
                    oid=acl_counter_ingress),
                enable=True)
            status = sai_thrift_set_acl_entry_attribute(
                self.client, acl_entry_id,
                action_counter=action_counter_ingress)
            self.assertEqual(status, SAI_STATUS_SUCCESS)

        status = sai_thrift_set_port_attribute(
            self.client, self.port_list[0], ingress_acl=acl_group)
        self.assertEqual(status, SAI_STATUS_SUCCESS)
        self._acl_port_bound = True

        result = {}
        test_count = 10
        test_time = [] 
        for i in range(test_count):

            time1 = self._read_sai_api_time()

            sai_read_time = 0.0
            real_read_time = 0.0

            for index, acl_counter in enumerate(acl_counter_list):  

                batch_start = time.perf_counter()
                try:
                    stats = sai_thrift_get_acl_counter_attribute(
                        self.client, acl_counter, packets=True, bytes=True)
                    self.assertEqual(self.status(), SAI_STATUS_SUCCESS)
                    self.assertIn('packets', stats)
                    self.assertIn('bytes', stats)
                except Exception as e:
                    self.counter_error_count += 1
                    print(f"get ACL counter {acl_counter} stats fail {e}")
                batch_end = time.perf_counter()
                sai_read_time += (batch_end - batch_start)
            
            time2 = self._read_sai_api_time()
            real_read_time = self._calc_sai_elapsed(time1, time2, sai_read_time)
            print(f"sai read  time {real_read_time}")
            self.assertTrue(math.isfinite(real_read_time) and real_read_time > 0,
                            "Counter duration must be finite and positive")
            test_time.append(real_read_time)

        print(f"sai test time {test_time} s ")
        real_read_time = sum(test_time)/len(test_time)
        print(f"sai average test time {real_read_time} s ")

        perf = self._report_counter_perf( len(acl_counter_list) ,real_read_time)        

        self.record_spec("acl_counter_read", "read",
                         count=len(acl_counter_list),
                         actual_value=round(real_read_time * 1000, 3),
                         result="ERROR" if self.counter_error_count else None,
                         duration=round(real_read_time, 3),
                         extra={"error_count": self.counter_error_count})

        result = {
            'count': len(acl_counter_list) ,
            'sai_real_time':real_read_time,
            'ptf_time':sai_read_time,
            'perf':perf
        }
        
        self.print_time_result(result, f"get {len(acl_counter_list)} acl counter Test result")               

        self.assertEqual(self.counter_error_count, 0, "Counter operations failed")

