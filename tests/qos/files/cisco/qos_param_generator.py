import logging
import math
from tests.qos.qos_sai_base import QosSaiBase
from tests.common.cisco_data import get_device_property, get_voq_eviction_threshold_cisco, \
    get_dram_max_pds_in_a_pack
logger = logging.getLogger(__name__)


class QosParamCisco(object):
    SMALL_SMS_PLATFORMS = ["x86_64-8102_64h_o-r0"]
    DEEP_BUFFER_PLATFORMS = ["x86_64-8111_32eh_o-r0"]
    # Only specific platform/hwskus enable separate VOQs for Cisco-8000
    SEPARATE_VOQ_PLAT_SKUS = {"x86_64-8101_32fh_o-r0": ["Cisco-8101-O32",
                                                        "Cisco-8101-C64",
                                                        "Cisco-8101-O8C48",
                                                        "Cisco-8101-O8V48"],
                              "x86_64-8101_32fh_o_c01-r0": ["Cisco-8101C01-O8V48",
                                                            "Cisco-8101C01-O32",
                                                            "Cisco-8101C01-V64",
                                                            "Cisco-8101C01-C28S4",
                                                            "Cisco-8101C01-C32",
                                                            "Cisco-8101-DC-V56X16"],
                              "x86_64-88_lc0_36fh-r0": ["Cisco-88-LC0-36FH-O36"],
                              "x86_64-8102_64h_o-r0": ["Cisco-8102-C64"]}
    # VOQ-architecture ASICs only; OQ ASICs (gr2/gr2x) lack VOQs and are excluded.
    VOQ_ASICS = ["gb", "gr"]

    # gb HBM geometry: a direction offloaded to HBM uses these instead of SMS defaults.
    HBM_MAX_QUEUE_DEPTH = 687865856
    HBM_BUFFER_SIZE = 8192
    HBM_PACKET_SIZE = 8156
    # gb HBM lossless drop threshold needs only one tuning packet to match measured hardware.
    HBM_LOSSLESS_DROP_TUNING_PKTS = 1
    # gb HBM VOQ drop threshold is quantized by hardware to these HBM-block levels;
    # the drop threshold is the largest level not exceeding the computed max VOQ size.
    HBM_VOQ_THRESH_BLOCKS = [100, 200, 250, 400, 450, 600, 800,
                             1 * 1024, 8 * 1024, 20 * 1024, 31 * 1024,
                             44 * 1024, 57 * 1024, 70 * 1024, 82 * 1024]
    # A near-full HBM packet (8156) plus per-packet overhead spans two 8192 HBM blocks;
    # use 8140 so each packet occupies exactly one block for buffer-accurate accounting.
    HBM_SINGLE_BLOCK_PACKET_SIZE = 8140
    # gb HBM SQ buffer counters use statistical accounting: each packet increments the
    # counter by 1 with probability (packet_size + 36) / 8192, so buffer-pool triggers
    # need extra packets and a fixed test margin.
    HBM_SQ_ACCOUNTING_OVERHEAD_BYTES = 36
    HBM_BUFFER_POOL_MARGIN = 20
    # gb HBM queue watermark accounts for average cell utilization (~6144 of each 8192 HBM
    # buffer), not the full buffer, so the queue watermark test uses this cell/packet size.
    # Its margin comes from the VOQ threshold quantization (see hbm_voq_wmk_margin).
    HBM_Q_WMK_AVG_CELL_BYTES = 6144
    GB_SQ_ACCOUNTING_FRACTION = 0.0748125
    # Packets trimmed from the HBM egress-memory floor to cover the SQ statistical-accounting
    # inaccuracy on the backplane VOQ.
    HBM_EGR_MEM_SQ_ACCOUNTING_PKTS = 15
    # Ethernet inter-frame gap added per packet on the wire.
    ETHERNET_IFG_BYTES = 20
    # On cross-asic (topo-t2) paths the backplane port on the ingress ASIC is not deterministic:
    # flows may share one backplane port or spread across several, so the xon test needs a larger
    # dismiss margin to absorb that variability.
    T2_XON_DISMISS_PFC_PKTS = 23

    LOG_PREFIX = "QosParamCisco: "

    def __init__(self, qos_params, duthost, dutAsic, topo, bufferConfig, portSpeedCableLength,
                 egr_mem_buffer_configs=None):
        '''
        Initialize parameters all tests will use
        '''
        self.qos_params = qos_params
        self.duthost = duthost
        self.dutAsic = dutAsic
        self.bufferConfig = bufferConfig
        self.portSpeedCableLength = portSpeedCableLength
        if self.portSpeedCableLength not in self.qos_params:
            self.qos_params[self.portSpeedCableLength] = {}
        if "pkts_num_leak_out" not in self.qos_params[self.portSpeedCableLength]:
            # Provide a global default of 0 if not specified
            self.qos_params[self.portSpeedCableLength]["pkts_num_leak_out"] = 0
        self.ingress_pool_size = None
        self.ingress_pool_headroom = None
        if "ingress_lossless_pool" in self.bufferConfig["BUFFER_POOL"]:
            self.ingress_pool_size = int(self.bufferConfig["BUFFER_POOL"]["ingress_lossless_pool"]["size"])
            self.ingress_pool_headroom = int(self.bufferConfig["BUFFER_POOL"]["ingress_lossless_pool"]["xoff"])
        self.egress_pool_size = None
        if "egress_lossy_pool" in self.bufferConfig["BUFFER_POOL"]:
            self.egress_pool_size = int(self.bufferConfig["BUFFER_POOL"]["egress_lossy_pool"]["size"])
        # Find SMS size
        self.is_large_sms = duthost.facts['platform'] not in self.SMALL_SMS_PLATFORMS
        self.is_deep_buffer = duthost.facts['platform'] in self.DEEP_BUFFER_PLATFORMS
        # If t2 chassis
        self.is_t2 = duthost.facts["modular_chassis"] == "True"
        # Lossless profile attributes
        lossless_prof_name = "pg_lossless_{}_profile".format(self.portSpeedCableLength)
        lossless_prof = self.bufferConfig["BUFFER_PROFILE"][lossless_prof_name]
        # Init device parameters
        # Per-asic variable description:
        # 0: Max queue depth in bytes
        # 1: Number of packets margin for the quantized queue watermark tests.
        # 2: Bytes per buffer
        # 3: Packet size preferred by the asic to increase test stability
        # 4: Number of packets added to the pause threshold to line up with theoretical predictions
        # 5: Number of packets added to the lossless drop threshold to line up with theoretical predictions
        asic_params = {"gb": (6144000, 3072, 384, 1350, 2, 3),
                       "gr": (24576000, 18000, 384, 1350, 2, 3),
                       "gr2": (None, 2, 512, 64, 3, 4),
                       "gr2x": (None, 2, 512, 64, 3, 4),
                       "p200": (None, 1, 512, 64, 2, 2)}
        # gb can offload lossless and/or lossy traffic to HBM (e.g. on t2 chassis line
        # cards). Each offloaded direction uses the larger HBM geometry (queue depth,
        # buffer and packet sizes) while the other stays on SMS; applied per direction below.
        lossless_use_hbm = lossy_use_hbm = False
        self.asic_index = None
        self.dram_max_pds_in_a_pack = None
        if dutAsic == "gb":
            asic = self.duthost.asic_instance()
            asic_index = asic.asic_index if asic.get_asic_namespace() else None
            self.asic_index = asic_index
            lossless_use_hbm = get_device_property(self.duthost, "lossless_use_hbm", asic_index) == "True"
            lossy_use_hbm = get_device_property(self.duthost, "lossy_use_hbm", asic_index) == "True"
            self.log("HBM usage: lossless={}, lossy={}".format(lossless_use_hbm, lossy_use_hbm))
            if lossless_use_hbm or lossy_use_hbm:
                self.dram_max_pds_in_a_pack = get_dram_max_pds_in_a_pack(self.duthost, asic_index)
        # topo-t2 autogen is only supported on gb; other asics fall back to qos.yaml.
        self.topo = topo
        # Backplane (200G/1m) buffer configs of the egress ASIC and fabric/RP asic0, used to
        # generate egress memory on cross-asic paths; they live on those ASICs, not src_asic.
        self.egr_mem_buffer_configs = egr_mem_buffer_configs
        self.supports_autogen = dutAsic in asic_params and \
            (topo == "topo-any" or (topo == "topo-t2" and dutAsic == "gb"))
        if self.supports_autogen:
            # Asic dependent parameters (SMS defaults). self.buffer_size and
            # self.preferred_packet_size hold the lossless / uniform geometry; the lossy
            # equivalents default to the same and are overridden below when a direction
            # is offloaded to HBM.
            (max_queue_depth,
             self.q_wmk_margin,
             self.buffer_size,
             self.preferred_packet_size,
             self.lossless_pause_tuning_pkts,
             self.lossless_drop_tuning_pkts) = asic_params[dutAsic]
            lossy_max_queue_depth = max_queue_depth
            # SMS queue depth (pre-HBM override); used to cap the backplane PFC pause.
            self.sms_max_queue_depth = max_queue_depth
            self.lossy_buffer_size = self.buffer_size
            self.lossy_packet_size = self.preferred_packet_size
            self.sms_buffer_size = self.buffer_size
            self.lossless_use_hbm = lossless_use_hbm
            self.lossy_use_hbm = lossy_use_hbm
            # Apply HBM geometry to each gb direction offloaded to HBM.
            if lossless_use_hbm:
                max_queue_depth = self.HBM_MAX_QUEUE_DEPTH
                self.buffer_size = self.HBM_BUFFER_SIZE
                self.preferred_packet_size = self.HBM_PACKET_SIZE
                self.lossless_drop_tuning_pkts = self.HBM_LOSSLESS_DROP_TUNING_PKTS
            if lossy_use_hbm:
                lossy_max_queue_depth = self.HBM_MAX_QUEUE_DEPTH
                self.lossy_buffer_size = self.HBM_BUFFER_SIZE
                self.lossy_packet_size = self.HBM_SINGLE_BLOCK_PACKET_SIZE

            self.flow_config = self.get_expected_flow_config()
            self.dynamic_th = None

            # Calculate attempted pause threshold
            if "dynamic_th" in lossless_prof:
                dynamic_th = int(lossless_prof["dynamic_th"])
                self.dynamic_th = dynamic_th
                alpha = 2 ** dynamic_th
                if dutAsic in ["gr2", "gr2x", "p200"]:
                    attempted_pause = int((self.ingress_pool_size - self.ingress_pool_headroom) * alpha / (1. + alpha))
                else:
                    attempted_pause = alpha * self.ingress_pool_size
            elif "static_th" in lossless_prof:
                attempted_pause = int(lossless_prof["static_th"])
            else:
                assert False, "Lossless profile had no dynamic_th or static_th: {}".format(lossless_prof)

            # Calculate real lossless/lossy thresholds while accounting for maxes
            if max_queue_depth is None:
                egress_pool_reserved_buffer = {"gr2": 12 * 1024 * 1024,
                                               "gr2x": 12 * 1024 * 1024,
                                               "p200": 5 * 1024 * 1024}.get(dutAsic, 0)
                dynamic_th = int(self.bufferConfig["BUFFER_PROFILE"]["egress_lossy_profile"]["dynamic_th"])
                alpha = 2 ** dynamic_th
                profile_reserved_memory = int(self.bufferConfig["BUFFER_PROFILE"]["egress_lossy_profile"]["size"])
                theoretical_drop_thr = int(profile_reserved_memory +
                                           (self.egress_pool_size - egress_pool_reserved_buffer) * alpha / (1. + alpha))
                self.lossy_drop_bytes = (self.gr_get_hw_thr_buffs(theoretical_drop_thr // self.buffer_size, True)
                                         * self.buffer_size)
                self.log("Lossy queue drop theoretical {} adjusted to {}".format(theoretical_drop_thr,
                                                                                 self.lossy_drop_bytes))
                pre_pad_pause = attempted_pause
            else:
                self.lossy_drop_bytes = lossy_max_queue_depth
                max_drop = max_queue_depth * (1 - self.GB_SQ_ACCOUNTING_FRACTION)
                max_pause = int(max_drop - int(lossless_prof["xoff"]))
                self.log("Max pause thr bytes:       {}".format(max_pause))
                pre_pad_pause = min(attempted_pause, max_pause)

            # gb HBM lossy drops on the VOQ side, whose depth is quantized to HBM-block levels.
            if dutAsic == "gb" and self.lossy_use_hbm:
                profile_alpha = 2 ** int(self.bufferConfig["BUFFER_PROFILE"]["egress_lossy_profile"]["dynamic_th"])
                max_voq_size = min(self.egress_pool_size * profile_alpha / (profile_alpha + 1),
                                   lossy_max_queue_depth)
                max_hbm_blocks = max_voq_size / self.HBM_BUFFER_SIZE
                fitting_blocks = [t for t in self.HBM_VOQ_THRESH_BLOCKS if t <= max_hbm_blocks]
                lossy_drop_blocks = max(fitting_blocks) if fitting_blocks else min(self.HBM_VOQ_THRESH_BLOCKS)
                self.lossy_drop_bytes = lossy_drop_blocks * self.HBM_BUFFER_SIZE
                self.log("gb HBM lossy: max_hbm_blocks={}, quantized drop blocks={}, drop bytes={}".format(
                    max_hbm_blocks, lossy_drop_blocks, self.lossy_drop_bytes))

            if dutAsic in ["gr", "gr2", "gr2x", "p200"]:
                refined_pause_thr = (self.gr_get_hw_thr_buffs(pre_pad_pause // self.buffer_size) *
                                     self.buffer_size)
                self.log("{} pre-pad pause threshold changed from {} to {}".format(dutAsic, pre_pad_pause,
                                                                                   refined_pause_thr))
                pre_pad_pause = refined_pause_thr

            if dutAsic in ["gr2", "gr2x"]:
                # Has more precise HR accounting based on packet size. Calculate the real
                # number of packets and convert to what later calculations will treat as a
                # 512 buffer size.
                mini_buffer_size = 32
                overhead_mini_buffers = 2
                mini_buffers_per_packet = (self.get_buffer_occupancy(self.preferred_packet_size, mini_buffer_size) +
                                           overhead_mini_buffers)
                self.log("Calculated {} mini buffers per packet of size {}".format(mini_buffers_per_packet,
                                                                                   self.preferred_packet_size))
                mini_buffer_hr = int(int(lossless_prof["xoff"]) // mini_buffer_size)
                packets_hr = int(mini_buffer_hr // mini_buffers_per_packet)
                # Need to parametrize test with HR scaled by full buffer size so the test
                # can divide by buffer size later to get the correct packet count.
                advertised_hr = packets_hr * self.buffer_size
                pre_pad_drop = pre_pad_pause + advertised_hr
            elif dutAsic == "p200":
                # P200 uses a variant of mantissa/exponent rounding for HR thresholds.
                xoff_bytes = int(lossless_prof["xoff"])
                mantissa_len = 4
                exponent = max(xoff_bytes.bit_length() - mantissa_len, 0)
                mantissa = xoff_bytes >> exponent
                if (mantissa << exponent) < xoff_bytes:
                    mantissa += 1
                hw_hr_bytes = mantissa << exponent
                hw_hr_buffers = hw_hr_bytes // self.buffer_size
                self.log("P200 HR threshold: xoff {} bytes -> {} buffers (mantissa={}, exp={})".format(
                    xoff_bytes, hw_hr_buffers, mantissa, exponent))
                advertised_hr = hw_hr_buffers * self.buffer_size
                pre_pad_drop = pre_pad_pause + advertised_hr
            else:
                pre_pad_drop = pre_pad_pause + int(lossless_prof["xoff"])

            # Tune thresholds with padding for precise testing
            buffer_occupancy = self.get_buffer_occupancy(self.preferred_packet_size)
            self.pause_thr = pre_pad_pause + (self.lossless_pause_tuning_pkts * buffer_occupancy * self.buffer_size)
            self.lossless_drop_thr = (pre_pad_drop + (self.lossless_drop_tuning_pkts * buffer_occupancy *
                                                      self.buffer_size))

            # Hysteresis calculations depending on asic
            if dutAsic == "gb" and self.lossless_use_hbm:
                # gb HBM lossless has no hysteresis region.
                self.hysteresis_bytes = 0
            elif dutAsic in ["gr2", "gr2x", "p200"]:
                # G200X (gr2x) pg_profile_lookup.ini may lack xon_offset column.
                # Default to 0 if missing; see sonic-mgmt-auto errata for details.
                if "xon_offset" not in lossless_prof:
                    logger.warning("{} buffer profile missing xon_offset, defaulting to 0".format(dutAsic))
                xon_offset = int(lossless_prof.get("xon_offset", "0"))
                self.log("Pre-pad hysteresis bytes: {}".format(xon_offset))
                # Determine difference between pause thr and hysteresis thr.
                # Use raw pause thr for calculation.
                xon_thr = (self.gr_get_hw_thr_buffs((pre_pad_pause - xon_offset) // self.buffer_size) *
                           self.buffer_size)
                # Use padded value for precise packet determination
                self.hysteresis_bytes = self.pause_thr - xon_thr
            else:
                if self.is_deep_buffer:
                    self.reduced_pause_thr = 10 * (1024 ** 2) * (2 ** dynamic_th)
                elif self.is_large_sms:
                    self.reduced_pause_thr = 3 * (1024 ** 2)
                else:
                    self.reduced_pause_thr = 2.25 * (1024 ** 2)
                if dutAsic == "gr":
                    self.reduced_pause_thr = self.gr_get_hw_thr_buffs(self.reduced_pause_thr
                                                                      // self.buffer_size) * self.buffer_size
                self.log("Reduced pause thr bytes:   {}".format(self.reduced_pause_thr))
                self.hysteresis_bytes = int(self.pause_thr - self.reduced_pause_thr -
                                            (2 * self.buffer_size * buffer_occupancy))

            # Logging
            self.log("Attempted pause thr bytes: {}".format(attempted_pause))
            self.log("Pre-pad pause thr bytes:   {}".format(pre_pad_pause))
            self.log("Pause thr bytes:           {}".format(self.pause_thr))
            self.log("Hysteresis bytes: {}".format(self.hysteresis_bytes))
            self.log("Pre-pad drop thr bytes:    {}".format(pre_pad_drop))
            self.log("Drop thr bytes:            {}".format(self.lossless_drop_thr))
            self.config_facts = duthost.asic_instance().config_facts(source="running")["ansible_facts"]
            # DSCP value for lossy
            self.dscp_queue0 = self.get_one_dscp_from_queue(0)
            self.dscp_queue1 = self.get_one_dscp_from_queue(1)
            # DSCP, queue, weight list
            self.dscp_list, self.q_list, self.weight_list = self.get_dscp_q_weight_list()

    def get_expected_flow_config(self):
        '''
        Return the expected type of VOQs present based on the device info
        '''
        platform = self.duthost.facts['platform']
        hwsku = self.duthost.facts['hwsku']
        if self.dutAsic not in self.VOQ_ASICS:
            # Non-VOQ (OQ) ASIC: flow_config is not meaningful. Returning None
            # signals testQosSaiLossyQueueVoq to skip cleanly.
            flow_config = None
        elif platform in self.SEPARATE_VOQ_PLAT_SKUS and hwsku in self.SEPARATE_VOQ_PLAT_SKUS[platform]:
            flow_config = "separate"
        else:
            flow_config = "shared"
        return flow_config

    def get_one_dscp_from_queue(self, queue):
        '''
        Get one dscp value which is mapped to given queue
        '''
        dscp_to_tc_map = self.config_facts['DSCP_TO_TC_MAP']['AZURE']
        tc_to_queue_map = self.config_facts['TC_TO_QUEUE_MAP']['AZURE']
        queue = str(queue)
        tc_to_queue_map_keys = list(tc_to_queue_map.keys())
        tc_to_queue_map_vals = list(tc_to_queue_map.values())
        tc = None
        dscp = None
        if queue in tc_to_queue_map_vals:
            tc = tc_to_queue_map_keys[tc_to_queue_map_vals.index(queue)]
        dscp_to_tc_map_keys = list(dscp_to_tc_map.keys())
        dscp_to_tc_map_vals = list(dscp_to_tc_map.values())
        if tc is not None and tc in dscp_to_tc_map_vals:
            dscp = int(dscp_to_tc_map_keys[dscp_to_tc_map_vals.index(tc)])
        return dscp

    def get_scheduler_cfg(self):
        '''
        Get scheduler configuration
        '''
        return self.config_facts['SCHEDULER']

    def get_queue_cfg(self):
        '''
        Get queue configuration of first interface
        '''
        queue_cfg = self.config_facts['QUEUE']
        interface = list(queue_cfg.keys())[0]
        return queue_cfg[interface]

    def get_queues_from_scheduler(self, scheduler):
        '''
        Get queue list which are mapped to given scheduler
        '''
        queue_list = []
        for q, value in self.get_queue_cfg().items():
            if scheduler == value['scheduler']:
                queue_list.append(int(q))
        return queue_list

    def get_scheduler_from_queue(self, queue):
        '''
        Get scheduler for given queue
        '''
        return self.get_queue_cfg()[str(queue)]["scheduler"]

    def get_queues_on_same_scheduler(self, queue):
        '''
        Get queue list on the same scheduler for given queue
        '''
        scheduler = self.get_scheduler_from_queue(queue)
        return self.get_queues_from_scheduler(scheduler)

    def get_queue_dscp_weight_dict(self):
        q_dscp_weight_dict = {}
        scheduler_cfg = self.get_scheduler_cfg()
        for q, value in self.get_queue_cfg().items():
            queue = int(q)
            scheduler = value['scheduler']
            q_dscp_weight_dict[queue] = {}
            q_dscp_weight_dict[queue]["dscp"] = self.get_one_dscp_from_queue(queue)
            q_dscp_weight_dict[queue]["weight"] = int(scheduler_cfg[scheduler]["weight"])
        return q_dscp_weight_dict

    def get_dscp_q_weight_list(self):
        dscp_list = []
        q_list = []
        weight_list = []
        q_dscp_weight_dict = self.get_queue_dscp_weight_dict()
        for queue, value in q_dscp_weight_dict.items():
            q_list.append(queue)
            weight_list.append(value["weight"])
            dscp_list.append(value["dscp"])
        return dscp_list, q_list, weight_list

    def run(self):
        '''
        Define parameters for each test.

        Each function takes common parameters and outputs to the relevant section of the
        self.qos_params structure.
        '''
        self.__define_shared_reservation_size()
        if not self.supports_autogen:
            return self.qos_params
        self.__define_pfc_xoff_limit()
        self.__define_pfc_xon_limit()
        self.__define_egr_mem()
        self.__define_pg_shared_watermark()
        self.__define_buffer_pool_watermark()
        self.__define_q_shared_watermark()
        self.__define_q_shared_watermark_quant()
        self.__define_lossy_queue_voq()
        self.__define_lossy_queue()
        self.__define_lossless_voq()
        self.__define_q_watermark_all_ports()
        self.__define_pg_drop()
        self.__define_wm_pg_headroom()
        self.__define_wrr()
        self.__define_wrr_chg()
        self.__define_xon_hysteresis()
        self.__define_pcbb_xoff()
        return self.qos_params

    def gr_get_mantissa_exp(self, thr):
        assert thr >= 0, "Expected non-negative threshold, not {}".format(thr)
        found = False
        exp = 1
        mantissa = 0
        reduced_thr = int(thr) >> 4
        further_reduced_thr = int(thr) >> 5
        for i in range(32):
            ith_bit = 1 << i
            if further_reduced_thr < ith_bit <= reduced_thr:
                mantissa = int(thr) // ith_bit
                exp = i
                found = True
                break
        if found:
            return mantissa, exp
        return None, None

    def gr2_get_mantissa_exp(self, thr, is_lossy=False):
        mantissa_len = 5
        exponent = max(thr.bit_length() - mantissa_len, 0)
        mantissa = thr >> exponent
        if is_lossy and self.dutAsic in ["gr2", "gr2x"]:
            # gr2/gr2x lossy egress drop threshold is 1 off due to queue occupancy quantization
            mantissa += 1
        return mantissa, exponent

    def gr_get_hw_thr_buffs(self, thr, is_lossy=False):
        ''' thr must be in units of buffers '''
        if self.dutAsic == "gr":
            mantissa, exp = self.gr_get_mantissa_exp(thr)
        elif self.dutAsic in ["gr2", "gr2x", "p200"]:
            mantissa, exp = self.gr2_get_mantissa_exp(thr, is_lossy)
        else:
            assert False, "Invalid asic {} for gr_get_hw_thr_buffs".format(self.dutAsic)
        if mantissa is None or exp is None:
            raise Exception("Failed to convert thr {}".format(thr))
        hw_thr = mantissa * (2 ** exp)
        return hw_thr

    def log(self, msg):
        logger.info("{}{}".format(self.LOG_PREFIX, msg))

    def write_params(self, label, params):
        self.log("Label {} autogenerated params {}".format(label, params))
        self.qos_params[self.portSpeedCableLength][label] = params

    def get_buffer_occupancy(self, packet_size, buffer_size=None):
        if buffer_size is None:
            buffer_size = self.buffer_size
        return (packet_size + buffer_size - 1) // buffer_size

    def hbm_sq_trigger_count(self, buffer_count, packet_size):
        # An HBM SQ buffer counter increments by 1 with probability (packet_size + 36) / 8192,
        # so extra packets are needed to drive it to a given buffer threshold.
        return math.ceil(buffer_count * self.HBM_BUFFER_SIZE /
                         (packet_size + self.HBM_SQ_ACCOUNTING_OVERHEAD_BYTES))

    def get_hbm_eviction_threshold_bytes(self, traffic_class):
        # VoQ occupancy (bytes) at which the queue starts being evicted from SMS to HBM,
        # read live from the queue's VoQ CGM profile on a representative front-panel port.
        interface = list(self.config_facts['QUEUE'].keys())[0]
        return get_voq_eviction_threshold_cisco(
            self.duthost, interface, traffic_class, self.asic_index)

    def hbm_voq_wmk_margin(self, blocks):
        # The gb HBM queue watermark only reads a subset of HBM_VOQ_THRESH_BLOCKS: cgm
        # levels 8-14 map to odd indices (1, 3, ..., 13) and level 15 clamps to the last
        # entry. The queue watermark test fills the VOQ incrementally, so the measured
        # watermark snaps up through these reachable levels as it climbs from the first
        # reachable level (thresholds[1]) to the first level exceeding `blocks`. The margin
        # must cover the largest gap between adjacent reachable levels over that traversed
        # range, not just the interval containing `blocks`.
        thresholds = self.HBM_VOQ_THRESH_BLOCKS
        reachable = thresholds[1::2] + [thresholds[-1]]
        max_gap = 0
        lower = reachable[0]
        for thr in reachable[1:]:
            max_gap = max(max_gap, thr - lower)
            if blocks < thr:
                break
            lower = thr
        return max_gap

    def should_autogen(self, parametrizations):
        '''
        Determines whether to autogenerate parameters on this platform.

        Asserts:
        - 'parametrizations' is a non-empty list of qos yaml param strings.
        - All parameter strings in the list must be either
          all in the qos yaml (top-level or per-port-speed) or not present.

        Returns whether all the below requirements are satisfied:
        - ASIC was provided basic required params at __init__ time (self.supports_autogen).
        - No parameters for these tests are present in the yaml file (yaml takes priority).
        '''
        assert len(parametrizations) > 0, "Invalid should_autogen invocation with empty list"
        param_in_yaml = [(param in self.qos_params or
                          param in self.qos_params[self.portSpeedCableLength])
                         for param in parametrizations]
        assert len(set(param_in_yaml)) == 1, \
            "QOS param generator requires params {} to have same qos.yaml presence".format(parametrizations)
        autogen = self.supports_autogen and not param_in_yaml[0]
        self.log("{} for test labels {}".format(
            "Autogenerating qos" if autogen else "Using qos yaml entries instead of autogen",
            parametrizations))
        return autogen

    def __mark_skip(self, testcase, reason):
        self.qos_params[testcase] = {}
        self.qos_params[testcase]["skip"] = reason

    def __define_shared_reservation_size(self):
        if self.ingress_pool_size is None or self.ingress_pool_headroom is None:
            skip_reason = "ingress_lossless_pool not defined, nothing to test"
            self.__mark_skip("shared_res_size_1", skip_reason)
            self.__mark_skip("shared_res_size_2", skip_reason)
            return
        if self.is_large_sms:
            if self.is_deep_buffer:
                res_1 = {"dscps": [self.dscp_queue0, self.dscp_queue0,
                                   self.dscp_queue1, self.dscp_queue1,
                                   3, 4, 3, 4, 3, 4, 3],
                         "pgs": [0, 0, 0, 0, 3, 4, 3, 4, 3, 4, 3],
                         "queues": [0, 0, 1, 1, 3, 4, 3, 4, 3, 4, 3],
                         "src_port_i": [0, 1, 0, 1, 0, 0, 1, 1, 2, 2, 4],
                         "dst_port_i": [5, 6, 7, 8, 5, 5, 6, 6, 7, 7, 8],
                         "pkt_counts": [9728, 9728, 9728, 9728, 3583, 6646, 6646, 1654, 1654, 979, 1],
                         "shared_limit_bytes": 92274816}
                res_2 = {"dscps": [3, 4, 3, 4, 3, 4, 3, 4],
                         "pgs": [3, 4, 3, 4, 3, 4, 3, 4],
                         "queues": [3, 4, 3, 4, 3, 4, 3, 4],
                         "src_port_i": [0, 0, 1, 1, 2, 2, 3, 3],
                         "dst_port_i": [4, 4, 5, 5, 6, 6, 7, 7],
                         "pkt_counts": [11946, 11946, 11946, 11946, 2561, 2561, 1707, 1],
                         "shared_limit_bytes": 83886720}
            else:
                res_1 = {"dscps": [8, 8, 8, 8, 1, 1, 1, 1, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4],
                         "pgs": [0, 0, 0, 0, 0, 0, 0, 0, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4],
                         "queues": [0, 0, 0, 0, 1, 1, 1, 1, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4],
                         "src_port_i": [0, 1, 2, 3, 0, 1, 2, 3, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5],
                         "dst_port_i": [6, 7, 8, 9, 6, 7, 8, 9, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11],
                         "pkt_counts": [3822, 3822, 3822, 3822, 3822, 3822, 3822, 3822, 2595, 2595, 2595, 2595,
                                        2038, 2038, 1014, 1014, 1014, 1014, 64, 1],
                         "shared_limit_bytes": 75497472}
                res_2 = {"dscps": [3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3],
                         "pgs": [3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3],
                         "queues": [3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3],
                         "src_port_i": [0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8],
                         "dst_port_i": [9, 9, 10, 10, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6],
                         "pkt_counts": [3549, 3549, 3549, 3549, 3549, 3549, 3549, 3549, 3549, 3549, 2052, 2052,
                                        1286, 1286, 1286, 238, 1],
                         "shared_limit_bytes": 67109376}
        else:
            res_1 = {"dscps": [8, 8, 8, 8, 8, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4],
                     "pgs": [0, 0, 0, 0, 0, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4],
                     "queues": [0, 0, 0, 0, 0, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4],
                     "src_port_i": [0, 1, 2, 3, 4, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5],
                     "dst_port_i": [6, 7, 8, 9, 10, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11],
                     "pkt_counts": [3413, 3413, 3413, 3413, 3413, 2389, 2389, 2389, 1526, 1526, 1392, 415,
                                    415, 415, 415, 42, 1],
                     "shared_limit_bytes": 46661760}
            res_2 = {"dscps": [3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3],
                     "pgs": [3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3],
                     "queues": [3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3],
                     "src_port_i": [0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6],
                     "dst_port_i": [7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13],
                     "pkt_counts": [3527, 3527, 3527, 3527, 3527, 3527, 1798, 1798, 846, 687, 687, 328, 1],
                     "shared_limit_bytes": 41943552}
        try:
            self.qos_params["shared_res_size_1"].update(res_1)
            self.qos_params["shared_res_size_2"].update(res_2)
        except KeyError:
            skip_reason = "Shared Res Size Keys are not found, will be skipping test."
            self.__mark_skip("shared_res_size_1", skip_reason)
            self.__mark_skip("shared_res_size_2", skip_reason)

    def __define_pfc_xoff_limit(self):
        if not self.should_autogen(["xoff_1", "xoff_2"]):
            return
        packet_size = self.preferred_packet_size
        packet_buffs = self.get_buffer_occupancy(packet_size)
        for param_i, dscp_pg in [(1, 3), (2, 4)]:
            params = {"dscp": dscp_pg,
                      "ecn": 1,
                      "pg": dscp_pg,
                      "pkts_num_trig_pfc": self.pause_thr // self.buffer_size // packet_buffs,
                      "pkts_num_trig_ingr_drp": self.lossless_drop_thr // self.buffer_size // packet_buffs,
                      "packet_size": packet_size}
            if dscp_pg == 4:
                # Some control traffic maps to DSCP 4, increase margin.
                params["pkts_num_margin"] = 8
            self.write_params("xoff_{}".format(param_i), params)

    def __define_pfc_xon_limit(self):
        if not self.should_autogen(["xon_1", "xon_2"]):
            return
        packet_size = self.preferred_packet_size
        packet_buffs = self.get_buffer_occupancy(packet_size)
        trig_pfc = self.pause_thr // self.buffer_size // packet_buffs
        # topo-t2 xon triggers at the full pause count with a larger dismiss margin to absorb
        # non-deterministic backplane port selection on the ingress ASIC; single-asic paths
        # trigger one packet below with a minimal dismiss margin.
        if self.topo == "topo-t2":
            xon_trig_pfc = trig_pfc
            dismiss_pfc = self.T2_XON_DISMISS_PFC_PKTS
        else:
            xon_trig_pfc = trig_pfc - 1
            dismiss_pfc = 2
        for param_i, dscp_pg in [(1, 3), (2, 4)]:
            params = {"dscp": dscp_pg,
                      "ecn": 1,
                      "pg": dscp_pg,
                      "pkts_num_trig_pfc": xon_trig_pfc,
                      "pkts_num_hysteresis": self.hysteresis_bytes // self.buffer_size // packet_buffs,
                      "pkts_num_dismiss_pfc": dismiss_pfc,
                      "packet_size": packet_size}
            if self.dutAsic in ["gr2", "gr2x"]:
                params["pkts_num_margin"] = 6
            self.write_params("xon_{}".format(param_i), params)

    def __backplane_pfc_pkts(self, bufferConfig, lossless_use_hbm=False):
        # Packets needed to reach the PFC pause threshold of a 200G/1m backplane port on a
        # given ASIC, following the same gb pause logic as the constructor: the attempted
        # threshold (alpha * ingress pool, or static_th) is capped by the gb max pause and
        # padded with the pause tuning packets. bufferConfig is that ASIC's BUFFER_POOL/
        # BUFFER_PROFILE.
        if not bufferConfig:
            return None
        prof = bufferConfig.get("BUFFER_PROFILE", {}).get("pg_lossless_200000_1m_profile")
        if prof is None:
            return None
        if "dynamic_th" in prof:
            pool_ref = prof.get("pool", "ingress_lossless_pool")
            pool_name = pool_ref.strip("[]").split("|")[-1]
            pool = bufferConfig.get("BUFFER_POOL", {}).get(pool_name)
            if pool is None:
                return None
            alpha = 2 ** int(prof["dynamic_th"])
            attempted_pause = alpha * int(pool["size"])
        elif "static_th" in prof:
            attempted_pause = int(prof["static_th"])
        else:
            return None
        if lossless_use_hbm:
            # Backplane lossless PG lives in HBM, so the SMS queue depth does not cap the pause.
            pre_pad_pause = attempted_pause
        else:
            max_pause = int(self.sms_max_queue_depth * (1 - self.GB_SQ_ACCOUNTING_FRACTION) -
                            int(prof["xoff"]))
            pre_pad_pause = min(attempted_pause, max_pause)
        packet_buffs = self.get_buffer_occupancy(self.preferred_packet_size)
        pause_thr = pre_pad_pause + (self.lossless_pause_tuning_pkts * packet_buffs * self.buffer_size)
        return int(pause_thr // self.buffer_size // packet_buffs)

    def __define_egr_mem(self):
        # Egress memory only exists on cross-asic (topo-t2) paths that traverse the backplane.
        if self.topo != "topo-t2":
            return
        # The backplane pause logic (max pause cap, tuning pad) is gb-specific.
        if self.dutAsic != "gb":
            return
        if not self.should_autogen(["pkts_num_egr_mem"]):
            return
        if not self.egr_mem_buffer_configs:
            return
        # A fabric-crossing packet fills a 200G/1m backplane ingress port on the egress ASIC
        # (dst_asic) and on the fabric ASIC (RP asic0) before the source queue fills. The
        # egress memory is the packets to trigger PFC on both; it is based on the egress ASIC
        # geometry, so a single value covers both short-short and short-long paths.
        egress_cfg = self.egr_mem_buffer_configs.get("egress") or {}
        fabric_cfg = self.egr_mem_buffer_configs.get("fabric") or {}
        egress_pfc_pkts = self.__backplane_pfc_pkts(egress_cfg.get("bufferConfig"),
                                                    egress_cfg.get("lossless_use_hbm", False))
        fabric_pfc_pkts = self.__backplane_pfc_pkts(fabric_cfg.get("bufferConfig"),
                                                    fabric_cfg.get("lossless_use_hbm", False))
        if egress_pfc_pkts is None or fabric_pfc_pkts is None:
            return
        if self.lossless_use_hbm:
            # trim a fixed count for the SQ statistical-accounting inaccuracy.
            egr_mem = egress_pfc_pkts + fabric_pfc_pkts - self.HBM_EGR_MEM_SQ_ACCOUNTING_PKTS
        else:
            egr_mem = egress_pfc_pkts + fabric_pfc_pkts
        self.write_params("pkts_num_egr_mem", egr_mem)

    def __define_pg_shared_watermark(self):
        common_params = {"ecn": 1,
                         "pkts_num_fill_min": 0,
                         "pkts_num_margin": 4,
                         "packet_size": self.preferred_packet_size,
                         "cell_size": self.buffer_size}
        if self.should_autogen(["wm_pg_shared_lossless"]):
            lossless_params = common_params.copy()
            # In this context, pkts_num_trig_pfc is the maximal watermark value reachable
            # by sending lossless traffic, which includes the headroom. So the drop
            # threshold is used instead of the pause threshold.  The value passed is also
            # in units of buffers, since the final pkt send in the test divides by buffer
            # occupancy first.
            lossless_params.update({"dscp": 3,
                                    "pg": 3,
                                    "pkts_num_trig_pfc": (self.lossless_drop_thr // self.buffer_size)})
            if self.dutAsic in ["gr2", "gr2x"]:
                lossless_params["pkts_num_margin"] = 6
                lossless_params["pkts_num_margin_lower_bound"] = 3
            self.write_params("wm_pg_shared_lossless", lossless_params)
        if self.should_autogen(["wm_pg_shared_lossy"]):
            lossy_params = common_params.copy()
            lossy_packet_size = self.lossy_packet_size
            lossy_cell_size = self.lossy_buffer_size
            pkts_num_trig_egr_drp = self.lossy_drop_bytes // self.lossy_buffer_size
            if self.dutAsic == "gb" and self.lossy_use_hbm:
                # PG watermark uses statistical accounting; send full 8156 packets for
                # accurate counting. Each spans two HBM blocks, so halve the drop count.
                lossy_packet_size = self.HBM_PACKET_SIZE
                pkts_num_trig_egr_drp //= 2
            elif self.dutAsic == "gb" and self.lossless_use_hbm:
                # When only lossless is offloaded to HBM, the gb PG counter still uses HBM
                # statistical accounting for lossy. Send full 8156 packets for accurate
                # watermark and convert the SMS-cell drop threshold to a packet count.
                lossy_packet_size = self.HBM_PACKET_SIZE
                lossy_cell_size = self.HBM_BUFFER_SIZE
                packet_buffs = self.get_buffer_occupancy(lossy_packet_size, self.sms_buffer_size)
                pkts_num_trig_egr_drp = math.ceil(pkts_num_trig_egr_drp / packet_buffs)
            lossy_params.update({"dscp": self.dscp_queue0,
                                 "pg": 0,
                                 "packet_size": lossy_packet_size,
                                 "cell_size": lossy_cell_size,
                                 "pkts_num_trig_egr_drp": pkts_num_trig_egr_drp})
            if self.dutAsic in ["gr2", "gr2x"]:
                lossy_params["pkts_num_margin"] = 14
                lossy_params["pkts_num_margin_lower_bound"] = 6
            self.write_params("wm_pg_shared_lossy", lossy_params)

    def __define_buffer_pool_watermark(self):
        packet_size = self.preferred_packet_size
        packet_buffs = self.get_buffer_occupancy(packet_size)
        if self.should_autogen(["wm_buf_pool_lossless"]):
            lossless_packet_size = packet_size
            lossless_packet_buffs = packet_buffs
            pkts_num_fill_ingr_min = 0
            trig_drop_packets = self.lossless_drop_thr // self.buffer_size // lossless_packet_buffs
            if self.dutAsic == "gb" and self.lossless_use_hbm:
                # Watermark is 0 until the queue is evicted from SMS to HBM; before that
                # packets occupy whole SMS cells, so size the fill count in SMS geometry.
                lossless_packet_size = self.HBM_SINGLE_BLOCK_PACKET_SIZE
                sms_bytes_per_packet = self.get_buffer_occupancy(lossless_packet_size, self.sms_buffer_size) \
                    * self.sms_buffer_size
                pkts_num_fill_ingr_min = math.ceil(self.get_hbm_eviction_threshold_bytes(3) / sms_bytes_per_packet)
                trig_drop_buffers = self.lossless_drop_thr // self.buffer_size
                trig_drop_packets = self.hbm_sq_trigger_count(trig_drop_buffers, lossless_packet_size)
            lossless_params = {"dscp": 3,
                               "ecn": 1,
                               "pg": 3,
                               "queue": 3,
                               "pkts_num_fill_ingr_min": pkts_num_fill_ingr_min,
                               "pkts_num_trig_pfc": trig_drop_packets,
                               "cell_size": self.buffer_size,
                               "packet_size": lossless_packet_size}
            if self.dutAsic in ["gr2", "gr2x"]:
                lossless_params["pkts_num_margin"] = 8
                lossless_params["extra_cap_margin"] = 25
            if self.dutAsic == "gb":
                lossless_params["pkts_num_margin"] = self.HBM_BUFFER_POOL_MARGIN if self.lossless_use_hbm else 6
            self.write_params("wm_buf_pool_lossless", lossless_params)
        if self.should_autogen(["wm_buf_pool_lossy"]):
            lossy_packet_size = self.lossy_packet_size
            pkts_num_fill_egr_min = 0
            if self.dutAsic == "gb" and self.lossy_use_hbm:
                # Watermark is 0 until the queue is evicted from SMS to HBM; before that
                # packets occupy whole SMS cells, so size the fill count in SMS geometry.
                sms_bytes_per_packet = self.get_buffer_occupancy(lossy_packet_size, self.sms_buffer_size) \
                    * self.sms_buffer_size
                pkts_num_fill_egr_min = math.ceil(self.get_hbm_eviction_threshold_bytes(0) / sms_bytes_per_packet)
            lossy_packet_buffs = self.get_buffer_occupancy(lossy_packet_size, self.lossy_buffer_size)
            lossy_params = {"dscp": self.dscp_queue0,
                            "ecn": 1,
                            "pg": 0,
                            "queue": 0,
                            "pkts_num_trig_egr_drp":
                                self.lossy_drop_bytes // self.lossy_buffer_size // lossy_packet_buffs,
                            "pkts_num_fill_egr_min": pkts_num_fill_egr_min,
                            "cell_size": self.lossy_buffer_size,
                            "packet_size": lossy_packet_size}
            if self.dutAsic in ["gr2", "gr2x"]:
                lossy_params["pkts_num_margin"] = 8
                lossy_params["extra_cap_margin"] = 25
            if self.dutAsic == "gb":
                lossy_params["pkts_num_margin"] = 6
            self.write_params("wm_buf_pool_lossy", lossy_params)

    def __define_q_shared_watermark(self):
        if self.should_autogen(["wm_q_shared_lossless"]):
            lossless_params = {"dscp": 3,
                               "ecn": 1,
                               "queue": 3,
                               "pkts_num_fill_min": 0,
                               "pkts_num_trig_ingr_drp": self.lossless_drop_thr // self.buffer_size,
                               "pkts_num_margin": self.q_wmk_margin,
                               "cell_size": self.buffer_size}
            if self.dutAsic == "gb" and self.lossless_use_hbm:
                # HBM queue watermark counts average cell utilization (6144) per buffer and
                # quantizes to a VOQ threshold level, so derive the margin from that interval.
                lossless_params["cell_size"] = self.HBM_Q_WMK_AVG_CELL_BYTES
                lossless_params["packet_size"] = self.HBM_PACKET_SIZE
                lossless_params["pkts_num_margin"] = self.hbm_voq_wmk_margin(
                    self.lossless_drop_thr // self.buffer_size)
            self.write_params("wm_q_shared_lossless", lossless_params)
        if self.should_autogen(["wm_q_shared_lossy"]):
            lossy_params = {"dscp": self.dscp_queue0,
                            "ecn": 1,
                            "queue": 0,
                            "pkts_num_fill_min": 0,
                            "pkts_num_trig_egr_drp": self.lossy_drop_bytes // self.lossy_buffer_size,
                            "pkts_num_margin": self.q_wmk_margin,
                            "cell_size": self.lossy_buffer_size}
            if self.dutAsic == "gb" and self.lossy_use_hbm:
                # HBM queue watermark counts average cell utilization (6144) per buffer and
                # quantizes to a VOQ threshold level, so derive the margin from that interval.
                lossy_params["cell_size"] = self.HBM_Q_WMK_AVG_CELL_BYTES
                lossy_params["packet_size"] = self.HBM_Q_WMK_AVG_CELL_BYTES
                lossy_params["pkts_num_margin"] = self.hbm_voq_wmk_margin(
                    self.lossy_drop_bytes // self.lossy_buffer_size)
            if self.dutAsic in ["gr2", "gr2x"]:
                lossy_params["pkts_num_margin"] = 9
            self.write_params("wm_q_shared_lossy", lossy_params)

    def __define_q_shared_watermark_quant(self):
        quant_fill_margin = 10
        if self.should_autogen(["wm_q_shared_quant_lossless"]):
            lossless_params = {"dscp": 3,
                               "ecn": 1,
                               "queue": 3,
                               "pkts_num_fill_min": 0,
                               "fill_margin": quant_fill_margin,
                               "cell_size": self.buffer_size}
            self.write_params("wm_q_shared_quant_lossless", lossless_params)
        if self.should_autogen(["wm_q_shared_quant_lossy"]):
            lossy_params = {"dscp": self.dscp_queue0,
                            "ecn": 1,
                            "queue": 0,
                            "pkts_num_fill_min": 0,
                            "fill_margin": quant_fill_margin,
                            "cell_size": self.lossy_buffer_size}
            self.write_params("wm_q_shared_quant_lossy", lossy_params)

    def __define_lossy_queue_voq(self):
        packet_size = 64
        if self.dutAsic == "gb" and self.lossy_use_hbm:
            # HBM lossy VOQ accounting needs one-block (8140) packets, not 64B.
            packet_size = self.HBM_SINGLE_BLOCK_PACKET_SIZE
        if self.should_autogen(["lossy_queue_voq_1"]):
            params = {"dscp": self.dscp_queue0,
                      "ecn": 1,
                      "pg": 0,
                      "flow_config": self.flow_config,
                      "pkts_num_trig_egr_drp": self.lossy_drop_bytes // self.lossy_buffer_size,
                      "pkts_num_margin": 4,
                      "packet_size": packet_size,
                      "cell_size": self.lossy_buffer_size}
            self.write_params("lossy_queue_voq_1", params)
        if self.should_autogen(["lossy_queue_voq_2"]):
            params = {"dscp": self.dscp_queue0,
                      "ecn": 1,
                      "pg": 0,
                      "flow_config": "shared",
                      "pkts_num_trig_egr_drp": self.lossy_drop_bytes // self.lossy_buffer_size,
                      "pkts_num_margin": 4,
                      "packet_size": packet_size,
                      "cell_size": self.lossy_buffer_size}
            self.write_params("lossy_queue_voq_2", params)
        if self.should_autogen(["lossy_queue_voq_3"]):
            params = {"dscp": self.dscp_queue0,
                      "ecn": 1,
                      "pg": 0,
                      "pkts_num_trig_egr_drp": self.lossy_drop_bytes // self.lossy_buffer_size,
                      "pkts_num_margin": 4,
                      "packet_size": packet_size,
                      "cell_size": self.lossy_buffer_size}
            self.write_params("lossy_queue_voq_3", params)

    def __define_lossy_queue(self):
        lossy_packet_size = self.lossy_packet_size
        if self.should_autogen(["lossy_queue_1"]):
            params = {"dscp": self.dscp_queue0,
                      "ecn": 1,
                      "pg": 0,
                      "pkts_num_trig_egr_drp": self.lossy_drop_bytes // self.lossy_buffer_size,
                      "pkts_num_margin": 4,
                      "packet_size": lossy_packet_size,
                      "cell_size": self.lossy_buffer_size}
            if self.dutAsic in ["gr2", "gr2x"]:
                params["pkts_num_margin"] = 8
            self.write_params("lossy_queue_1", params)

    def __define_lossless_voq(self):
        packet_size = self.preferred_packet_size
        packet_buffs = self.get_buffer_occupancy(packet_size)
        common_params = {"ecn": 1,
                         "pkts_num_margin": 4,
                         "packet_size": packet_size,
                         "pkts_num_trig_pfc": self.pause_thr // self.buffer_size // packet_buffs}

        if self.should_autogen(["lossless_voq_1"]):
            params = common_params.copy()
            params.update({"dscp": 3,
                           "pg": 3,
                           "num_of_flows": "multiple"})
            self.write_params("lossless_voq_1", params)

        if self.should_autogen(["lossless_voq_2"]):
            params = common_params.copy()
            params.update({"dscp": 4,
                           "pg": 4,
                           "num_of_flows": "multiple"})
            self.write_params("lossless_voq_2", params)

        if self.should_autogen(["lossless_voq_3"]):
            params = common_params.copy()
            params.update({"dscp": 3,
                           "pg": 3,
                           "num_of_flows": "single"})
            self.write_params("lossless_voq_3", params)

        if self.should_autogen(["lossless_voq_4"]):
            params = common_params.copy()
            params.update({"dscp": 4,
                           "pg": 4,
                           "num_of_flows": "single"})
            self.write_params("lossless_voq_4", params)

    def __define_q_watermark_all_ports(self):
        packet_size = self.preferred_packet_size
        packet_buffs = self.get_buffer_occupancy(packet_size)
        if self.should_autogen(["wm_q_wm_all_ports"]):
            lossy_lossless_action_thr = min(self.lossy_drop_bytes, self.pause_thr)
            pkts_num_leak_out = 0
            cell_size = self.buffer_size
            margin = self.q_wmk_margin
            if self.dutAsic == "gb" and self.lossless_use_hbm:
                # HBM queue watermark reports average cell utilization (6144) per HBM block,
                # and each packet occupies exactly one block. Use 6144 as both packet and
                # cell size so one packet counts as one cell (avoids double-counting an 8140
                # packet as two cells). The watermark quantizes to a VOQ threshold level, so
                # derive the margin from that quantization interval.
                packet_size = self.HBM_Q_WMK_AVG_CELL_BYTES
                packet_buffs = self.get_buffer_occupancy(packet_size)
                cell_size = self.HBM_Q_WMK_AVG_CELL_BYTES
                margin = self.hbm_voq_wmk_margin(lossy_lossless_action_thr // self.buffer_size)
            self.log("In __define_q_watermark_all_ports, using min lossy-drop/lossless-pause threshold of {}".format(
                lossy_lossless_action_thr))
            params = {"ecn": 1,
                      "pkt_count": lossy_lossless_action_thr // self.buffer_size // packet_buffs,
                      "pkts_num_margin": margin,
                      "cell_size": cell_size,
                      "pkts_num_leak_out": pkts_num_leak_out,
                      "packet_size": packet_size}
            if self.dutAsic in ["gr2", "gr2x"]:
                # Send a burst of leakout packets to optimize runtime. Expected leakout is around 250
                params["pkts_num_leak_out"] = 200
            if self.dutAsic == "p200":
                # Watermark is quantized, functionality is validated by
                # testQosSaiQSharedWatermarkQuantized. Maintain the watermark check on all
                # ports by removing the upper bound restriction. This allows the lower
                # bound to still be validated across the device.
                params["ignore_upper_bound"] = True
            self.write_params("wm_q_wm_all_ports", params)

    def __define_pg_drop(self):
        pause_buffers = self.pause_thr // self.buffer_size
        drop_buffers = self.lossless_drop_thr // self.buffer_size
        margin = round(3 * (drop_buffers ** 0.5))
        # PGDropTest sends fixed 64-byte packets; the pause/drop thresholds are SQ buffer counts.
        packet_size = 64
        pkts_num_trig_pfc = pause_buffers
        pkts_num_trig_ingr_drp = drop_buffers
        skip_reason = None
        if self.dutAsic == "gb" and self.lossless_use_hbm:
            # HBM SQ buffer counters increment statistically (prob (packet_size + 36) / 8192 per
            # packet), so convert the pause/drop buffer counts and the margin into 64-byte packet
            # counts needed to drive the counter to each threshold.
            pkts_num_trig_pfc = self.hbm_sq_trigger_count(pause_buffers, packet_size)
            pkts_num_trig_ingr_drp = self.hbm_sq_trigger_count(drop_buffers, packet_size)
            margin = self.hbm_sq_trigger_count(margin, packet_size)
            # Reaching the drop threshold would need more 64-byte packet descriptors than a
            # single HBM VOQ can hold, so the ingress drop is unreachable and the test is skipped.
            pd_limit_per_hbm_voq = self.HBM_VOQ_THRESH_BLOCKS[-1] * self.dram_max_pds_in_a_pack
            if pkts_num_trig_ingr_drp > pd_limit_per_hbm_voq:
                skip_reason = ("pg_drop needs {} packets to trigger ingress drop, exceeding the "
                               "single HBM VOQ packet descriptor limit of {}".format(
                                   pkts_num_trig_ingr_drp, pd_limit_per_hbm_voq))
        if self.should_autogen(["pg_drop"]):
            if skip_reason is not None:
                self.log(skip_reason)
                self.write_params("pg_drop", {"skip": skip_reason})
                return
            params = {"dscp": 3,
                      "ecn": 1,
                      "pg": 3,
                      "queue": 3,
                      "pkts_num_trig_pfc": pkts_num_trig_pfc,
                      "pkts_num_trig_ingr_drp": pkts_num_trig_ingr_drp,
                      "pkts_num_margin": margin,
                      "cell_size": self.buffer_size,
                      "iterations": 100}
            self.write_params("pg_drop", params)

    def __define_wm_pg_headroom(self):
        if self.dutAsic not in ["gr2", "gr2x"]:
            self.log("Skipping wm_pg_headroom parameters, not supported on this asic.")
            return

        if self.should_autogen(["wm_pg_headroom"]):
            # The cell_size for this test is used in HR watermark calculations. For GR2/GR2X,
            # this is the packet size plus 64B.
            hr_packet_overhead_bytes = 64
            params = {"dscp": 3,
                      "ecn": 1,
                      "pg": 3,
                      "pkts_num_leak_out": 0,
                      "pkts_num_trig_pfc": self.pause_thr // self.buffer_size,
                      "pkts_num_trig_ingr_drp": (self.lossless_drop_thr // self.buffer_size) + 1,
                      "pkts_num_margin": 2,
                      "packet_size": self.preferred_packet_size,
                      "cell_size": self.preferred_packet_size + hr_packet_overhead_bytes}
            self.write_params("wm_pg_headroom", params)

    def __define_wrr(self):
        q_pkt_cnt = []
        pkt_cnt_multiplier = 470/sum(self.weight_list)
        for weight in self.weight_list:
            q_pkt_cnt.append(int(weight * pkt_cnt_multiplier))
        if self.should_autogen(["wrr"]):
            params = {"ecn": 1,
                      "dscp_list": self.dscp_list,
                      "q_list": self.q_list,
                      "q_pkt_cnt": q_pkt_cnt,
                      "limit": 160}    # new higher limit from 202511 onwards, due to changes in image.
            self.write_params("wrr", params)

    def __define_wrr_chg(self):
        q_pkt_cnt = []
        weight_list = []
        lossy_queues_chg = self.get_queues_on_same_scheduler(QosSaiBase.TARGET_LOSSY_QUEUE_SCHED)
        lossless_queues_chg = self.get_queues_on_same_scheduler(QosSaiBase.TARGET_LOSSLESS_QUEUE_SCHED)
        for queue, weight in zip(self.q_list, self.weight_list):
            if queue in lossy_queues_chg:
                weight_list.append(8)
            elif queue in lossless_queues_chg:
                weight_list.append(30)
            else:
                weight_list.append(weight)
        pkt_cnt_multiplier = 470/sum(weight_list)
        for weight in weight_list:
            q_pkt_cnt.append(int(weight * pkt_cnt_multiplier))
        if self.should_autogen(["wrr_chg"]):
            params = {"ecn": 1,
                      "dscp_list": self.dscp_list,
                      "q_list": self.q_list,
                      "q_pkt_cnt": q_pkt_cnt,
                      "limit": 160,    # new higher limit from 202511 onwards, due to changes in image.
                      "lossy_weight": 8,
                      "lossless_weight": 30}
            self.write_params("wrr_chg", params)

    def __define_xon_hysteresis(self):
        if self.is_t2:
            return

        self.log("Autogenerating qos params for test labels {}".format("xon_hysteresis_"))
        cell_size = 384
        packet_size = 1350

        def mb_to_pkt_count(sq_occupancies_mb):
            pkt_counts = []
            cell_per_pkt = math.ceil(packet_size/cell_size)
            for sq_occupancy_mb in sq_occupancies_mb:
                pkt_counts.append(math.ceil(sq_occupancy_mb * 1024 ** 2 / (cell_per_pkt * cell_size)))
            return pkt_counts

        if self.is_large_sms:
            if self.is_deep_buffer:  # 8111/G100
                if self.portSpeedCableLength.find('400000') == 0:
                    # 20*3 + 10.1 = 70.1 MB
                    # 1st flow is to relieve and trigger SQG or Ctr-A region transition
                    # last flow is flow under test
                    sq_occupancies_mb = [20, 20, 20, 10.1]
                    params_1 = {"packet_size": packet_size,
                                "ecn": 1,
                                "dscps":      [3, 3, 4, 3],
                                "pgs":        [3, 3, 4, 3],
                                "queues":     [3, 3, 4, 3],
                                "src_port_i": [0, 1, 1, 2],
                                "dst_port_i": [3, 4, 4, 5],
                                "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
                    self.write_params("xon_hysteresis_1", params_1)

                    # 7 + 20*3 + 8 + 2.6 = 76.6 MB
                    sq_occupancies_mb = [7, 20, 20, 20, 8, 2.6]
                    params_1 = {"packet_size": packet_size,
                                "ecn": 1,
                                "dscps":      [3, 3, 4, 3, 4, 3],
                                "pgs":        [3, 3, 4, 3, 4, 3],
                                "queues":     [3, 3, 4, 3, 4, 3],
                                "src_port_i": [0, 1, 1, 2, 2, 3],
                                "dst_port_i": [4, 5, 5, 6, 6, 7],
                                "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
                    self.write_params("xon_hysteresis_2", params_1)

                    # lossy 7 + 10 = 17 MB
                    # lossless 20*3 + 9 = 69 MB
                    # Ctr-A 86 -> 79 MB
                    sq_occupancies_mb = [7, 10, 20, 20, 20, 9]
                    params_1 = {"packet_size": packet_size,
                                "ecn": 1,
                                "dscps":      [self.dscp_queue1, self.dscp_queue1,
                                               3, 4, 3, 4],
                                "pgs":        [0, 0, 3, 4, 3, 4],
                                "queues":     [1, 1, 3, 4, 3, 4],
                                "src_port_i": [0, 1, 1, 1, 2, 2],
                                "dst_port_i": [3, 4, 4, 4, 5, 5],
                                "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
                    self.write_params("xon_hysteresis_3", params_1)

                    # lossy 2 + 17 = 19 MB
                    # lossless 20*2 + 19 + 7.5 + 2.5 + 0.1 = 69.1 MB
                    # Ctr-A 19 + 69.1 = 88.1 MB -> 86.1 MB
                    sq_occupancies_mb = [2, 17, 20, 20, 19, 7.5, 2.5, 0.1]
                    params_1 = {"packet_size": packet_size,
                                "ecn": 1,
                                "dscps":      [self.dscp_queue1, self.dscp_queue1,
                                               3, 4, 3, 4, 3, 4],
                                "pgs":        [0, 0, 3, 4, 3, 4, 3, 4],
                                "queues":     [1, 1, 3, 4, 3, 4, 3, 4],
                                "src_port_i": [0, 1, 1, 1, 2, 2, 3, 3],
                                "dst_port_i": [4, 5, 5, 5, 6, 6, 7, 7],
                                "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
                    self.write_params("xon_hysteresis_4", params_1)

                    # lossy 2 + 9 = 11 MB
                    # lossless 20*3 + 10 + 4.5 + 2.5 + 0.1 = 77.1 MB
                    # Ctr-A 11 + 77.1 = 88.1 MB -> 86.1 MB
                    sq_occupancies_mb = [2, 9, 20, 20, 20, 10, 4.5, 2.5, 0.1]
                    params_1 = {"packet_size": packet_size,
                                "ecn": 1,
                                "dscps":      [self.dscp_queue1, self.dscp_queue1,
                                               3, 4, 3, 4, 3, 4, 3],
                                "pgs":        [0, 0, 3, 4, 3, 4, 3, 4, 3],
                                "queues":     [1, 1, 3, 4, 3, 4, 3, 4, 3],
                                "src_port_i": [0, 1, 1, 1, 2, 2, 3, 3, 4],
                                "dst_port_i": [5, 6, 6, 6, 7, 7, 8, 8, 9],
                                "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
                    self.write_params("xon_hysteresis_5", params_1)

                    # lossy 3 MB
                    # SQG0: 2 + 20*3 + 10 + 3.4 + 2.6 = 78 MB -> 76 MB
                    # Ctr-A 3 + 78 = 81 MB -> 79 MB
                    sq_occupancies_mb = [2, 3, 20, 20, 20, 10, 3.4, 2.6]
                    params_1 = {"packet_size": packet_size,
                                "ecn": 1,
                                "dscps":      [3, self.dscp_queue1, 3, 4, 3, 4, 3, 4],
                                "pgs":        [3, 0, 3, 4, 3, 4, 3, 4],
                                "queues":     [3, 1, 3, 4, 3, 4, 3, 4],
                                "src_port_i": [0, 1, 1, 1, 2, 2, 3, 3],
                                "dst_port_i": [4, 5, 5, 5, 6, 6, 7, 7],
                                "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
                    self.write_params("xon_hysteresis_6", params_1)

                    # SQG0: 2.5 + 20*3 + 7.5 * 2 + 2.5 + 0.1 = 80.1 MB -> 77.6 MB
                    sq_occupancies_mb = [2.5, 20, 20, 20, 7.5, 7.5, 2.5, 0.1]
                    params_1 = {"packet_size": packet_size,
                                "ecn": 1,
                                "dscps":      [3, 3, 4, 3, 4, 3, 4, 3],
                                "pgs":        [3, 3, 4, 3, 4, 3, 4, 3],
                                "queues":     [3, 3, 4, 3, 4, 3, 4, 3],
                                "src_port_i": [0, 1, 1, 2, 2, 3, 3, 4],
                                "dst_port_i": [5, 6, 6, 7, 7, 8, 8, 9],
                                "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
                    self.write_params("xon_hysteresis_7", params_1)

                    # SQG0: 2 + 20*3 + 8 + 7.5 + 2.5 + 0.1 = 80.1 MB -> 78.1 MB
                    sq_occupancies_mb = [2, 20, 20, 20, 8, 7.5, 2.5, 0.1]
                    params_1 = {"packet_size": packet_size,
                                "ecn": 1,
                                "dscps":      [3, 3, 4, 3, 4, 3, 4, 3],
                                "pgs":        [3, 3, 4, 3, 4, 3, 4, 3],
                                "queues":     [3, 3, 4, 3, 4, 3, 4, 3],
                                "src_port_i": [0, 1, 1, 2, 2, 3, 3, 4],
                                "dst_port_i": [5, 6, 6, 7, 7, 8, 8, 9],
                                "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
                    self.write_params("xon_hysteresis_8", params_1)

                    # Lossy: 2 + 6.5 = 8.5 MB
                    # SQG0: 20*3 + 10 + 7 + 2.5 + 0.1 = 79.6 MB
                    # Ctr-A: 8.5 + 79.6 = 88.1 - 2 = 86.1 MB
                    sq_occupancies_mb = [2, 6.5, 20, 20, 20, 10, 7, 2.5, 0.1]
                    params_1 = {"packet_size": packet_size,
                                "ecn": 1,
                                "dscps":      [self.dscp_queue1, self.dscp_queue1, 3, 4, 3, 4, 3, 4, 3],
                                "pgs":        [0, 0, 3, 4, 3, 4, 3, 4, 3],
                                "queues":     [1, 1, 3, 4, 3, 4, 3, 4, 3],
                                "src_port_i": [0, 1, 1, 1, 2, 2, 3, 3, 4],
                                "dst_port_i": [5, 6, 6, 6, 7, 7, 8, 8, 9],
                                "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
                    self.write_params("xon_hysteresis_9", params_1)

            else:  # 8101/Q200

                # Dynamic Threshold change from -2 to 0 change:
                # ---------------------------------------------
                #
                # The last port in each of these MB-fill lists below is checked to trigger
                # XOFF. The other ports at 5MB are not intended to trigger XOFF, but
                # merely to fill the SQG or counterA without dropping traffic due to the
                # pause threshold at 5MB. If the pause threshold increases for the last
                # port from a reduced threshold to 5MB due to the alpha change, set the
                # number of packets to send on the last port to 5.1MB to trigger
                # XOFF. Required for parametrizations 1, 2, 3, and 6.
                is_maxed = self.dynamic_th is not None and self.dynamic_th >= 0

                # 5*10 + 4 = 54 MB
                sq_occupancies_mb = [5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5.1 if is_maxed else 4]
                params_1 = {"packet_size": packet_size,
                            "ecn": 1,
                            "dscps":      [3, 4, 3, 4, 3,  4,  3,  4,  3,  4,  3],
                            "pgs":        [3, 4, 3, 4, 3,  4,  3,  4,  3,  4,  3],
                            "queues":     [3, 4, 3, 4, 3,  4,  3,  4,  3,  4,  3],
                            "src_port_i": [0, 0, 1, 1, 2,  2,  3,  3,  4,  4,  5],
                            "dst_port_i": [7, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13],
                            "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
                self.write_params("xon_hysteresis_1", params_1)

                # 3 + 2 + 5*9 + 3(3) = 59 MB
                sq_occupancies_mb = [3, 2, 5, 5, 5, 5, 5, 5, 5, 5, 5, 3, 3, 5.1 if is_maxed else 3]
                params_2 = {"packet_size": packet_size,
                            "ecn": 1,
                            "dscps":      [3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4],
                            "pgs":        [3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4],
                            "queues":     [3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4],
                            "src_port_i": [0, 0, 1, 1, 2,  2,  3,  3,  4,  4,  5,  5,  6,  6],
                            "dst_port_i": [7, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14],
                            "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
                self.write_params("xon_hysteresis_2", params_2)

                # Total: 67.5 MB
                # lossy: 5(5) = 25
                # lossless: 3 + 2 + 5(5) + 4 + 3(2) + 2.5 = 42.5
                sq_occupancies_mb = [3, 5, 5, 5, 5, 5, 2, 5, 5, 5, 5, 5, 4, 3, 3, 5.1 if is_maxed else 2.5]
                params_3 = {"packet_size": packet_size,
                            "ecn": 1,
                            "dscps":      [3, self.dscp_queue1, self.dscp_queue0,
                                           self.dscp_queue1, self.dscp_queue0,
                                           self.dscp_queue1, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4],
                            "pgs":        [3, 0, 0, 0, 0, 0, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4],
                            "queues":     [3, 1, 0, 1, 0, 1, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4],
                            "src_port_i": [0, 0, 1, 1, 2,  2,  3,  3,  4,  4,  5,  5,  6,  6,  9,  9],
                            "dst_port_i": [7, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15],
                            "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
                self.write_params("xon_hysteresis_3", params_3)

                # Total: 72.4 MB
                # lossy: 5(5) = 25
                # lossless: 3 + 2 + 5(5) + 4 + 3(2) + 1.5(4) + 1.4 = 47.4
                sq_occupancies_mb = [3, 5, 5, 5, 5, 5, 2, 5, 5, 5, 5, 5, 4, 3, 3, 1.5, 1.5, 1.5, 1.5, 1.4]
                params_4 = {"packet_size": packet_size,
                            "ecn": 1,
                            "dscps":      [3, self.dscp_queue1, self.dscp_queue0,
                                           self.dscp_queue1, self.dscp_queue0,
                                           self.dscp_queue1, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4],
                            "pgs":        [3, 0, 0, 0, 0, 0, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4,  3,  4,  3,  4],
                            "queues":     [3, 1, 0, 1, 0, 1,  3,  4,  3,  4,  3,  4,  3,  4,  3,  4,  3,  4,  3,  4],
                            "src_port_i": [0, 0, 0, 1, 1, 2,  2,  2,  3,  3,  4,  4,  5,  5,  6,  6,  10, 10, 11, 11],
                            "dst_port_i": [7, 8, 8, 9, 9, 12, 12, 12, 13, 13, 14, 14, 15, 15, 16, 16, 17, 17, 18, 18],
                            "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
                self.write_params("xon_hysteresis_4", params_4)

                # Total: 73 MB
                # lossy: 3 + 2 + 5(3) = 20MB
                # lossless: 5(7) + 3(3) + 1.5(6) = 53MB
                sq_occupancies_mb = [3, 2, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 3, 3, 3, 1.5, 1.5, 1.5, 1.5, 1.5, 1.5]
                params_5 = {"packet_size": packet_size,
                            "ecn": 1,
                            "dscps":      [self.dscp_queue1, self.dscp_queue0,
                                           self.dscp_queue1, self.dscp_queue0,
                                           self.dscp_queue1, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4],
                            "pgs":        [0, 0, 0, 0, 0, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3,  4,  3,  4,  3,  4],
                            "queues":     [1, 0, 1, 0, 1, 3, 4, 3, 4,  3,  4,  3,  4,  3,  4,  3,  4,  3,  4,  3,  4],
                            "src_port_i": [0, 0, 1, 1, 2, 2, 2, 3, 3,  4,  4,  5,  5,  6,  6,  9,  9,  10, 10, 11, 11],
                            "dst_port_i": [7, 8, 12, 12, 13, 13, 13, 14, 14, 15, 15, 16, 16, 17, 17,
                                           18, 18, 19, 19, 20, 20],
                            "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
                self.write_params("xon_hysteresis_5", params_5)

                # Total: 64MB MB
                # lossy: 5 MB
                # lossless: 3 + 2 + 5(9) + 3(3) = 59MB
                sq_occupancies_mb = [3, 2, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 3, 3, 5.1 if is_maxed else 3]
                params_6 = {"packet_size": packet_size,
                            "ecn": 1,
                            "dscps":      [3, 4, self.dscp_queue1, 3, 4, 3, 4, 3, 4, 3,
                                           4, 3, 4, 3, 4],
                            "pgs":        [3, 4, 0, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4],
                            "queues":     [3, 4, 1, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4],
                            "src_port_i": [0, 0, 1, 1, 1, 2,  2,  3,  3,  4,  4,  5,  5,  6,  6],
                            "dst_port_i": [7, 8, 9, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14],
                            "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
                self.write_params("xon_hysteresis_6", params_6)

                # 3*2 + 4 + 5*8 + 3(2) + 1(9) = 65 MB
                sq_occupancies_mb = [3, 3, 4, 5, 5, 5, 5, 5, 5, 5, 5, 3, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1]
                params_7 = {"packet_size": packet_size,
                            "ecn": 1,
                            "dscps":      [3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4,  3,  4,  3,  4,  3,  4],
                            "pgs":        [3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4,  3,  4,  3,  4,  3,  4],
                            "queues":     [3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4,  3,  4,  3,  4,  3,  4],
                            "src_port_i": [0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 9, 9, 10, 10, 11, 11, 12, 12],
                            "dst_port_i": [7, 7, 8, 8, 13, 13, 14, 14, 15, 15, 16, 16, 17, 17, 18,
                                           18, 19, 19, 20, 20, 21, 21],
                            "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
                self.write_params("xon_hysteresis_7", params_7)

                # 3 + 2 + 5*9 + 3(2) + 1(9) = 65 MB
                sq_occupancies_mb = [3, 2, 5, 5, 5, 5, 5, 5, 5, 5, 5, 3, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1]
                params_8 = {"packet_size": packet_size,
                            "ecn": 1,
                            "dscps":      [3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4,  3,  4,  3,  4,  3,  4],
                            "pgs":        [3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4,  3,  4,  3,  4,  3,  4],
                            "queues":     [3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4,  3,  4,  3,  4,  3,  4],
                            "src_port_i": [0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 9, 9, 10, 10, 11, 11, 12, 12],
                            "dst_port_i": [7, 8, 13, 13, 14, 14, 15, 15, 16, 16, 17, 17, 18, 18, 19,
                                           19, 20, 20, 21, 21, 22, 22],
                            "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
                self.write_params("xon_hysteresis_8", params_8)

                # Total: 72.5 MB
                # lossy: 5*2 + 4 = 14MB
                # lossless: 5(9) + 3(2) + 1.5(5) = 58.5MB
                sq_occupancies_mb = [5, 5, 4, 5, 5, 5, 5, 5, 5, 5, 5, 5, 3, 3, 1.5, 1.5, 1.5, 1.5, 1.5]
                params_9 = {"packet_size": packet_size,
                            "ecn": 1,
                            "dscps":      [self.dscp_queue1, self.dscp_queue0,
                                           self.dscp_queue1, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4,
                                           3, 4, 3, 4, 3, 4],
                            "pgs":        [0, 0, 0, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3,  4,  3,  4],
                            "queues":     [1, 0, 1, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3, 4, 3,  4,  3,  4],
                            "src_port_i": [0, 0, 1,  1,  1,  2,  2,  3,  3,  4,  4,  5,  5,  6,  6,  9,  9,  10, 10],
                            "dst_port_i": [7, 8, 11, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15, 16, 16, 17, 17, 18, 18],
                            "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
                self.write_params("xon_hysteresis_9", params_9)

        else:  # 8102/Q200

            # 4 + 5*5 + 2.5 = 31.5 MB
            # 1st flow do "tx enable" to trigger SQG transition from region 1 to region 0
            # last flow is target SQ, keep XOFF state after SQG transition
            sq_occupancies_mb = [4, 5, 5, 5, 5, 5, 2.5]
            params_1 = {"packet_size": packet_size,
                        "ecn": 1,
                        "dscps": [3, 3, 3, 3, 3, 3, 3],
                        "pgs":   [3, 3, 3, 3, 3, 3, 3],
                        "queues": [3, 3, 3, 3, 3, 3, 3],
                        "src_port_i": [0, 1, 2, 3, 4, 5, 6],
                        "dst_port_i": [7, 8, 8, 8, 8, 8, 8],
                        "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
            self.write_params("xon_hysteresis_1", params_1)

            # 6*5 + 2.25*3 + 0.8 = 37.55 MB
            # 1st flow do "tx enable" to trigger SQG transition from region 2 to region 1
            # last flow is target SQ, keep XOFF state after SQG transition
            sq_occupancies_mb = [5, 5, 5, 5, 5, 5, 2.25, 2.25, 2.25, 0.8]
            params_2 = {"packet_size": packet_size,
                        "ecn": 1,
                        "dscps":      [3, 3, 3, 3, 3, 3, 3, 3,  3,  3],
                        "pgs":        [3, 3, 3, 3, 3, 3, 3, 3,  3,  3],
                        "queues":     [3, 3, 3, 3, 3, 3, 3, 3,  3,  3],
                        "src_port_i": [0, 1, 2, 3, 4, 5, 6, 9, 10, 11],
                        "dst_port_i": [7, 8, 8, 8, 8, 8, 8, 8,  8,  8],
                        "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
            self.write_params("xon_hysteresis_2", params_2)

            # CTR-A: 20 + 24 = 44MB
            # Lossless: 2 + 3 + 5*2 + 2.25*4 = 24MB
            # Lossy: 5*4 = 20MB
            # 1st flow do "tx enable" to trigger CTR-A transition from region 2 to region 1
            # last flow is target SQ, keep XOFF state after SQG transition
            sq_occupancies_mb = [2, 5, 5, 5, 5, 3, 5, 5, 2.25, 2.25, 2.25, 2.25]
            params_3 = {"packet_size": packet_size,
                        "ecn": 1,
                        "dscps":      [3, self.dscp_queue1, self.dscp_queue1,
                                       self.dscp_queue1, self.dscp_queue1, 3, 3, 3, 3, 3, 3, 3],
                        "pgs":        [3, 0, 0, 0, 0, 3, 3, 3,  3,  3,  3,  3],
                        "queues":     [3, 1, 1, 1, 1, 3, 3, 3,  3,  3,  3,  3],
                        "src_port_i": [0, 1, 2, 3, 4, 5, 6, 9, 10, 11, 12, 13],
                        "dst_port_i": [7, 8, 8, 8, 8, 8, 8, 8,  8,  8,  8,  8],
                        "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
            self.write_params("xon_hysteresis_3", params_3)

            # CTR-A: 25.25 + 20 = 45.25 MB
            # Lossless: 3 + 2 + 5*2 + 2.25*3 + 0.5*7 = 25.25
            # Lossy: 5*4 = 20 MB
            # 1st flow do "tx enable" to trigger CTR-A transition from region 3 to region 2
            # last flow is target SQ, keep XOFF state after SQG transition
            sq_occupancies_mb = [3, 5, 5, 5, 5, 2, 5, 5, 2.25, 2.25, 2.25, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5]
            params_4 = {"packet_size": packet_size,
                        "ecn": 1,
                        "dscps":      [3, self.dscp_queue1, self.dscp_queue1,
                                       self.dscp_queue1, self.dscp_queue1, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3],
                        "pgs":        [3, 0, 0, 0, 0, 3, 3, 3,  3,  3,  3,  3,  3,  3,  3,  3,  3,  3],
                        "queues":     [3, 1, 1, 1, 1, 3, 3, 3,  3,  3,  3,  3,  3,  3,  3,  3,  3,  3],
                        "src_port_i": [0, 1, 2, 3, 4, 5, 6, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19],
                        "dst_port_i": [7, 8, 8, 8, 8, 8, 8, 8,  8,  8,  8,  8,  8,  8,  8,  8,  8,  8],
                        "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
            self.write_params("xon_hysteresis_4", params_4)

            # CTR-A: 46.25 MB
            # Lossless: 5(4) + 2.25*3 + 0.5(9) = 31.25 MB
            # Lossy: 3 + 2 + 5(2) = 15 MB
            # 1st flow do "tx enable" to trigger CTR-A transition from region 3 to region 2
            # SQG in region 1 throughout
            # last flow is target SQ, keep XOFF state after SQG transition
            sq_occupancies_mb = [3, 2, 5, 5, 5, 5, 5, 5, 2.25, 2.25, 2.25, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5, 0.5]
            params_5 = {"packet_size": packet_size,
                        "ecn": 1,
                        "dscps":      [self.dscp_queue1, self.dscp_queue1,
                                       self.dscp_queue1, self.dscp_queue1,
                                       3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3],
                        "pgs":        [0, 0, 0, 0, 3, 3, 3, 3,  3,  3,  3,  3,  3,  3,  3,  3,  3,  3,  3],
                        "queues":     [1, 1, 1, 1, 3, 3, 3, 3,  3,  3,  3,  3,  3,  3,  3,  3,  3,  3,  3],
                        "src_port_i": [0, 1, 2, 3, 4, 5, 6, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20],
                        "dst_port_i": [7, 8, 8, 8, 8, 8, 8, 8,  8,  8,  8,  8,  8,  8,  8,  8,  8,  8,  8],
                        "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
            self.write_params("xon_hysteresis_5", params_5)

            # CTR-A: 37.75 + 4 = 41.75 MB
            # Lossless: 6*5 + 2.25*3 + 1 = 37.75 MB
            # Lossy: 4MB
            # 1st flow do "tx enable" to trigger SQG transition from region 2 to region 1
            # CTR-A must stay in region 1
            # last flow is target SQ, keep XOFF state after SQG transition
            sq_occupancies_mb = [5, 4, 5, 5, 5, 5, 5, 2.25, 2.25, 2.25, 1]
            params_6 = {"packet_size": packet_size,
                        "ecn": 1,
                        "dscps":      [3, self.dscp_queue1, 3, 3, 3, 3, 3, 3, 3, 3, 3],
                        "pgs":        [3, 0, 3, 3, 3, 3, 3, 3,  3,  3,  3],
                        "queues":     [3, 1, 3, 3, 3, 3, 3, 3,  3,  3,  3],
                        "src_port_i": [0, 1, 2, 3, 4, 5, 6, 9, 10, 11, 12],
                        "dst_port_i": [7, 8, 8, 8, 8, 8, 8, 8,  8,  8,  8],
                        "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
            self.write_params("xon_hysteresis_6", params_6)

            # CTR-A = 40.1 + 1.5 = 41.6 MB
            # Lossy: 1.5 MB
            # Lossless: 2.5 + 5*5 + 2.25*4 + 0.62*5 + 0.5 = 40.1 MB
            # 1st flow do "tx enable" to trigger SQG transition from region 3 to region 2
            # CTR-A must stay in region 1
            # last flow is target SQ, keep XOFF state after SQG transition
            sq_occupancies_mb = [2.5, 1.5, 5, 5, 5, 5, 5, 2.25, 2.25, 2.25, 2.25, 0.62, 0.62, 0.62, 0.62, 0.62, 0.5]
            params_8 = {"packet_size": packet_size,
                        "ecn": 1,
                        "dscps":      [3, self.dscp_queue1, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
                                       3, 3, 3, 3, 3],
                        "pgs":        [3, 0, 3, 3, 3, 3, 3, 3,  3,  3,  3,  3,  3,  3,  3,  3,  3],
                        "queues":     [3, 1, 3, 3, 3, 3, 3, 3,  3,  3,  3,  3,  3,  3,  3,  3,  3],
                        "src_port_i": [0, 1, 2, 3, 4, 5, 6, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18],
                        "dst_port_i": [7, 8, 8, 8, 8, 8, 8, 8,  8,  8,  8,  8,  8,  8,  8,  8,  8],
                        "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
            self.write_params("xon_hysteresis_8", params_8)

            # CTR-A: 44.98 MB
            # Lossless: 5*5 + 3.5 + 2.25*2 + 2 + 0.62*4 + 0.5 = 37.98 MB
            # Lossy: 3.5 * 2 = 7MB
            # 1st flow do "tx enable" to trigger CTRA transition from region 3 to region 1
            # SQG must stay in region 2
            # last flow is target SQ, keep XOFF state after SQG transition
            sq_occupancies_mb = [3.5, 3.5, 5, 5, 5, 5, 5, 3.5, 2.25, 2.25, 2, 0.62, 0.62, 0.62, 0.62, 0.5]
            params_9 = {"packet_size": packet_size,
                        "ecn": 1,
                        "dscps":      [self.dscp_queue1, self.dscp_queue1,
                                       3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3],
                        "pgs":        [0, 0, 3, 3, 3, 3, 3, 3,  3,  3,  3,  3,  3,  3,  3,  3],
                        "queues":     [1, 1, 3, 3, 3, 3, 3, 3,  3,  3,  3,  3,  3,  3,  3,  3],
                        "src_port_i": [0, 1, 2, 3, 4, 5, 6, 9, 10, 11, 12, 13, 14, 15, 16, 17],
                        "dst_port_i": [7, 7, 8, 8, 8, 8, 8, 8,  8,  8,  8,  8,  8,  8,  8,  8],
                        "pkt_counts": mb_to_pkt_count(sq_occupancies_mb)}
            self.write_params("xon_hysteresis_9", params_9)

    def __define_pcbb_xoff(self):
        if self.should_autogen(["pcbb_xoff_{}".format(n) for n in range(1, 5)]):
            dscps = [3, 4, 3, 4]
            outer_dscps = [None, None, 2, 6]
            pgs = [3, 4, 2, 6]
            packet_buffs = self.get_buffer_occupancy(self.preferred_packet_size)
            for i in range(4):
                label = "pcbb_xoff_{}".format(i + 1)
                params = {"dscp": dscps[i],
                          "ecn": 1,
                          "pg": pgs[i],
                          "pkts_num_trig_pfc": self.pause_thr // self.buffer_size // packet_buffs,
                          "pkts_num_margin": 4,
                          "packet_size": self.preferred_packet_size}
                outer_dscp = outer_dscps[i]
                if outer_dscp is not None:
                    params["outer_dscp"] = outer_dscp
                self.write_params(label, params)
