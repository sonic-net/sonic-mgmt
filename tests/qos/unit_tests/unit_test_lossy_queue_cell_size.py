import importlib.util
import pathlib
import sys
import types
from unittest.mock import MagicMock

import pytest


SAI_QOS_TESTS_PATH = (
    pathlib.Path(__file__).resolve().parents[2]
    / "saitests"
    / "py3"
    / "sai_qos_tests.py"
)


class _CellSizeReadForbiddenDict(dict):
    """Dict that fails the test if 'cell_size' is ever read."""

    def __getitem__(self, key):
        if key == "cell_size":
            raise AssertionError("cell_size must not be read on this path")
        return super().__getitem__(key)

    def get(self, key, default=None):
        if key == "cell_size":
            raise AssertionError("cell_size must not be read on this path")
        return super().get(key, default)


def _build_ptf_sai_stubs():
    ptf_mod = types.ModuleType("ptf")
    ptf_packet_mod = types.ModuleType("ptf.packet")
    ptf_testutils_mod = types.ModuleType("ptf.testutils")
    ptf_mask_mod = types.ModuleType("ptf.mask")

    for fn_name in (
        "ptf_ports",
        "dp_poll",
        "simple_arp_packet",
        "send_packet",
        "simple_tcp_packet",
        "simple_qinq_tcp_packet",
        "simple_ip_packet",
        "simple_ipv4ip_packet",
        "hex_dump_buffer",
        "verify_packet_any_port",
        "port_to_tuple",
        "simple_udpv6_packet",
    ):
        setattr(ptf_testutils_mod, fn_name, MagicMock(name=fn_name))
    ptf_mask_mod.Mask = MagicMock(name="Mask")
    ptf_mod.packet = ptf_packet_mod
    ptf_mod.testutils = ptf_testutils_mod
    ptf_mod.mask = ptf_mask_mod

    scapy_mod = types.ModuleType("scapy")
    scapy_all_mod = types.ModuleType("scapy.all")
    scapy_all_mod.Ether = MagicMock(name="Ether")
    scapy_all_mod.IP = MagicMock(name="IP")
    scapy_all_mod.IPv6 = MagicMock(name="IPv6")
    scapy_layers_mod = types.ModuleType("scapy.layers")
    scapy_inet6_mod = types.ModuleType("scapy.layers.inet6")
    scapy_inet6_mod.ICMPv6ND_NS = MagicMock(name="ICMPv6ND_NS")
    scapy_inet6_mod.ICMPv6NDOptDstLLAddr = MagicMock(
        name="ICMPv6NDOptDstLLAddr"
    )

    sai_base_mod = types.ModuleType("sai_base_test")

    class _DummyThriftInterfaceDataPlane:
        def assertTrue(self, expr, msg=None):
            assert expr, msg

    sai_base_mod.ThriftInterfaceDataPlane = _DummyThriftInterfaceDataPlane

    texttable_mod = types.ModuleType("texttable")
    texttable_mod.Texttable = MagicMock(name="Texttable")
    macsec_mod = types.ModuleType("macsec")

    switch_mod = types.ModuleType("switch")
    for fn_name in (
        "switch_init",
        "sai_thrift_create_scheduler_profile",
        "sai_thrift_clear_all_counters",
        "sai_thrift_read_port_counters",
        "sai_thrift_read_port_watermarks",
        "sai_thrift_read_pg_counters",
        "sai_thrift_read_pg_drop_counters",
        "sai_thrift_read_pg_shared_watermark",
        "sai_thrift_clear_buffer_pool_watermark",
        "sai_thrift_read_buffer_pool_watermark",
        "sai_thrift_read_headroom_pool_watermark",
        "sai_thrift_read_queue_occupancy",
        "sai_thrift_read_pg_occupancy",
        "sai_thrift_read_port_voq_counters",
        "sai_thrift_get_voq_port_id",
    ):
        setattr(switch_mod, fn_name, MagicMock(name=fn_name))
    switch_mod.port_list = {"src": {0: 100}, "dst": {1: 200}}

    sai_thrift_pkg = types.ModuleType("switch_sai_thrift")
    sai_ttypes_mod = types.ModuleType("switch_sai_thrift.ttypes")
    sai_ttypes_mod.sai_thrift_attribute_value_t = MagicMock()
    sai_ttypes_mod.sai_thrift_attribute_t = MagicMock()
    sai_headers_mod = types.ModuleType("switch_sai_thrift.sai_headers")
    sai_headers_mod.SAI_PORT_ATTR_QOS_SCHEDULER_PROFILE_ID = 1

    return {
        "ptf": ptf_mod,
        "ptf.packet": ptf_packet_mod,
        "ptf.testutils": ptf_testutils_mod,
        "ptf.mask": ptf_mask_mod,
        "scapy": scapy_mod,
        "scapy.all": scapy_all_mod,
        "scapy.layers": scapy_layers_mod,
        "scapy.layers.inet6": scapy_inet6_mod,
        "sai_base_test": sai_base_mod,
        "texttable": texttable_mod,
        "macsec": macsec_mod,
        "switch": switch_mod,
        "switch_sai_thrift": sai_thrift_pkg,
        "switch_sai_thrift.ttypes": sai_ttypes_mod,
        "switch_sai_thrift.sai_headers": sai_headers_mod,
    }


@pytest.fixture
def sai_qos_mod(monkeypatch):
    for mod_name, mod_obj in _build_ptf_sai_stubs().items():
        monkeypatch.setitem(sys.modules, mod_name, mod_obj)

    spec = importlib.util.spec_from_file_location(
        "_ut_sai_qos_tests", str(SAI_QOS_TESTS_PATH)
    )
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "_ut_sai_qos_tests", module)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module.time, "sleep", lambda *_args, **_kwargs: None)
    return module


def _base_params(**overrides):
    params = {
        "dscp": 3,
        "ecn": 1,
        "pg": 0,
        "sonic_version": "SONiC.internal.196110705-89c3b9039b",
        "router_mac": "00:11:22:33:44:55",
        "dst_port_id": 1,
        "dst_port_ip": "192.168.0.2",
        "src_port_id": 0,
        "src_port_ip": "192.168.0.1",
        "src_port_vlan": None,
        "sonic_asic_type": "broadcom",
        "hwsku": "Arista-7060CX-32S-C32",
        "platform_asic": "broadcom",
        "dut_asic": "th",
        "pkts_num_leak_out": 10,
        "pkts_num_trig_egr_drp": 1000,
        "pkts_num_margin": 4,
    }
    params.update(overrides)
    return params


def _make_lossy_test(sai_qos_mod, test_params, wm_base_bytes=2048):
    test = sai_qos_mod.LossyQueueTest()
    test.test_params = test_params
    test.clients = {
        "src": MagicMock(name="src_client"),
        "dst": MagicMock(name="dst_client"),
    }
    test.src_client = test.clients["src"]
    test.dst_client = test.clients["dst"]
    test.dataplane = MagicMock(name="dataplane")
    test.dataplane.get_mac.side_effect = (
        lambda _dev, port_id: f"00:aa:bb:cc:dd:{port_id:02x}"
    )
    test.sai_thrift_port_tx_disable = MagicMock(name="tx_disable")
    test.sai_thrift_port_tx_enable = MagicMock(name="tx_enable")

    sai_qos_mod.initialize_diag_counter = MagicMock()
    sai_qos_mod.capture_diag_counter = MagicMock()
    sai_qos_mod.summarize_diag_counter = MagicMock()
    sai_qos_mod.construct_ip_pkt = MagicMock(
        side_effect=lambda pkt_len, *_a, **_kw: {"pkt_len": pkt_len}
    )
    sai_qos_mod.get_rx_port = MagicMock(return_value=1)
    sai_qos_mod.fill_leakout_plus_one = MagicMock(return_value=True)
    sai_qos_mod.dynamically_compensate_leakout = MagicMock()
    sai_qos_mod.ignore_ingress_drop_caused_by_nonunicast_noise = MagicMock(
        return_value=False
    )
    sai_qos_mod.send_packet = MagicMock()
    sai_qos_mod.sai_thrift_clear_buffer_pool_watermark = MagicMock()
    sai_qos_mod.sai_thrift_read_buffer_pool_watermark = MagicMock(
        return_value=wm_base_bytes
    )

    zero = [0] * 18
    egr_drop = list(zero)
    egr_drop[sai_qos_mod.EGRESS_DROP] = 5
    egr_drop[sai_qos_mod.EGRESS_PORT_BUFFER_DROP] = 5
    src_reads = [(list(zero), []), (list(zero), []), (list(zero), [])]
    dst_reads = [(list(zero), []), (list(zero), []), (egr_drop, [])]

    def _read_counters(client, _asic_type, _port_oid):
        if client is test.src_client:
            return src_reads.pop(0)
        return dst_reads.pop(0)

    sai_qos_mod.sai_thrift_read_port_counters = MagicMock(
        side_effect=_read_counters
    )
    return test


class TestLossyQueueCellSize:
    """Unit tests for conditional cell_size handling in LossyQueueTest."""

    @pytest.mark.parametrize(
        "pkt_override",
        [
            {},
            {"packet_size": None},
            {"packet_size": ""},
            {"packet_size": 64},
            {"packet_size": "64"},
        ],
    )
    @pytest.mark.parametrize(
        "cell_override",
        [
            {},
            {"cell_size": None},
            {"cell_size": ""},
        ],
    )
    def test_64b_path_ignores_missing_or_empty_cell_size(
        self, sai_qos_mod, pkt_override, cell_override
    ):
        """64B non-GR2 path ignores cell_size and keeps packet count."""
        params = _base_params(**pkt_override, **cell_override)
        test = _make_lossy_test(sai_qos_mod, params)

        test.runTest()

        assert sai_qos_mod.construct_ip_pkt.call_args[0][0] == 64
        first_burst = sai_qos_mod.send_packet.call_args_list[0][0][3]
        # Arista-7060CX-32S-C32 uses leakout compensation (leak_out=0):
        # Expected first burst = 0 + 1000 - 1 - 4 = 995
        assert first_burst == 995
        sai_qos_mod.sai_thrift_clear_buffer_pool_watermark.assert_not_called()

    @pytest.mark.parametrize(
        "inactive_overrides",
        [
            {"sonic_asic_type": "broadcom", "dut_asic": "th"},
            {
                "sonic_asic_type": "broadcom",
                "dut_asic": "th",
                "lossy_buf_pool_roid": "0x1800000000049c",
            },
            {
                "sonic_asic_type": "cisco-8000",
                "platform_asic": "cisco-8000",
                "hwsku": "Cisco-8102-C64",
                "dut_asic": "gb",
                "lossy_buf_pool_roid": "0x1800000000049c",
            },
            {
                "sonic_asic_type": "cisco-8000",
                "platform_asic": "cisco-8000",
                "hwsku": "Cisco-8102-C64",
                "dut_asic": "gr2",
            },
            {
                "sonic_asic_type": "cisco-8000",
                "platform_asic": "cisco-8000",
                "hwsku": "Cisco-8102-C64",
                "dut_asic": "gr2",
                "lossy_buf_pool_roid": "",
            },
            {
                "sonic_asic_type": "cisco-8000",
                "platform_asic": "cisco-8000",
                "hwsku": "Cisco-8102-C64",
                "dut_asic": "gr2",
                "lossy_buf_pool_roid": None,
            },
        ],
    )
    def test_inactive_paths_do_not_touch_cell_size_key(
        self, sai_qos_mod, inactive_overrides
    ):
        """Inactive 64B paths never read cell_size from test_params."""
        params = _CellSizeReadForbiddenDict(_base_params(**inactive_overrides))
        test = _make_lossy_test(sai_qos_mod, params)

        test.runTest()

        sai_qos_mod.sai_thrift_clear_buffer_pool_watermark.assert_not_called()

    @pytest.mark.parametrize(
        "bad_cell_size",
        [
            pytest.param(..., id="missing"),
            None,
            "",
            "   ",
            0,
            "0",
            -1,
            "-208",
            "abc",
            "208.5",
            208.5,
            True,
            False,
        ],
    )
    def test_non_64b_rejects_missing_or_invalid_cell_size(
        self, sai_qos_mod, bad_cell_size
    ):
        """Non-64B packet_size raises ValueError on invalid cell_size."""
        overrides = {"packet_size": 128}
        if bad_cell_size is not ...:
            overrides["cell_size"] = bad_cell_size
        params = _base_params(**overrides)
        test = _make_lossy_test(sai_qos_mod, params)

        with pytest.raises(
            ValueError, match="cell_size must be a positive integer"
        ):
            test.runTest()

        sai_qos_mod.send_packet.assert_not_called()

    @pytest.mark.parametrize(
        "packet_size,cell_size,descriptor_size,expected_trig_pkts",
        [
            # (500 + 208 + 0 - 1) // 208 = 3 -> 1000 // 3 = 333
            (500, 208, 0, 333),
            # String inputs: (500 + 208 + 32 - 1) // 208 = 3 -> 333
            ("500", "208", "32", 333),
            # Boundary with desc=0: (416 + 208 - 1) // 208 = 2 -> 500
            (416, 208, 0, 500),
            # Desc=1 pushes 416B into 3rd cell: 624 // 208 = 3 -> 333
            (416, 208, 1, 333),
        ],
    )
    def test_non_64b_valid_cell_size_preserves_occupancy_math(
        self,
        sai_qos_mod,
        packet_size,
        cell_size,
        descriptor_size,
        expected_trig_pkts,
    ):
        """Valid cell_size preserves (len+cell+desc-1)//cell occupancy."""
        params = _base_params(
            sonic_asic_type="mellanox",
            platform_asic="mellanox",
            hwsku="ACS-MSN2700",
            dut_asic="spc1",
            packet_size=packet_size,
            cell_size=cell_size,
            descriptor_size=descriptor_size,
        )
        test = _make_lossy_test(sai_qos_mod, params)

        test.runTest()

        assert sai_qos_mod.construct_ip_pkt.call_args[0][0] == int(packet_size)
        first_burst = sai_qos_mod.send_packet.call_args_list[0][0][3]
        # Mellanox keeps leak_out=10, margin=4 -> 10 + expected - 1 - 4
        assert first_burst == 10 + expected_trig_pkts - 1 - 4

    @pytest.mark.parametrize(
        "bad_cell_size",
        [
            pytest.param(..., id="missing"),
            None,
            "",
            "   ",
            0,
            "0",
            -512,
            "-512",
            "abc",
            "512.0",
            512.0,
            True,
            False,
        ],
    )
    def test_active_cisco_gr2_rejects_invalid_cell_size_before_helper_skip(
        self, sai_qos_mod, bad_cell_size
    ):
        """Active Cisco GR2 fails explicitly before helper warn-and-skip."""
        overrides = {
            "sonic_asic_type": "cisco-8000",
            "platform_asic": "cisco-8000",
            "hwsku": "Cisco-8102-C64",
            "dut_asic": "gr2",
            "lossy_buf_pool_roid": "0x1800000000049c",
            "packet_size": 64,
        }
        if bad_cell_size is not ...:
            overrides["cell_size"] = bad_cell_size
        params = _base_params(**overrides)
        test = _make_lossy_test(sai_qos_mod, params)
        helper_spy = MagicMock(
            wraps=sai_qos_mod.adjust_lossy_pkts_for_cisco_gr2
        )
        sai_qos_mod.adjust_lossy_pkts_for_cisco_gr2 = helper_spy

        with pytest.raises(
            ValueError, match="cell_size must be a positive integer"
        ):
            test.runTest()

        helper_spy.assert_not_called()
        sai_qos_mod.sai_thrift_clear_buffer_pool_watermark.assert_not_called()

    @pytest.mark.parametrize("cell_size_input", [512, "512"])
    def test_active_cisco_gr2_64b_passes_valid_cell_size_to_helper(
        self, sai_qos_mod, cell_size_input
    ):
        """Active Cisco GR2 passes positive int cell_size unchanged."""
        params = _base_params(
            sonic_asic_type="cisco-8000",
            platform_asic="cisco-8000",
            hwsku="Cisco-8102-C64",
            dut_asic="gr2",
            lossy_buf_pool_roid="0x1800000000049c",
            packet_size=64,
            cell_size=cell_size_input,
        )
        # wm=2048, cell_size=512 -> base_units=4 -> adjusted=1000 - 4 = 996
        test = _make_lossy_test(sai_qos_mod, params, wm_base_bytes=2048)
        helper_spy = MagicMock(
            wraps=sai_qos_mod.adjust_lossy_pkts_for_cisco_gr2
        )
        sai_qos_mod.adjust_lossy_pkts_for_cisco_gr2 = helper_spy

        test.runTest()

        helper_spy.assert_called_once_with(
            test,
            "cisco-8000",
            "gr2",
            1000,
            512,
            param_name="pkts_num_trig_egr_drp",
        )
        first_burst = sai_qos_mod.send_packet.call_args_list[0][0][3]
        # leak_out=10, adjusted=996, margin=4 -> 10 + 996 - 1 - 4 = 1001
        assert first_burst == 1001

    def test_active_cisco_gr2_non_64b_combines_watermark_and_cell_occupancy(
        self, sai_qos_mod
    ):
        """Active Cisco GR2 + non-64B subtracts watermark before occupancy."""
        params = _base_params(
            sonic_asic_type="cisco-8000",
            platform_asic="cisco-8000",
            hwsku="Cisco-8102-C64",
            dut_asic="gr2",
            lossy_buf_pool_roid="0x1800000000049c",
            packet_size=1024,
            cell_size=512,
            descriptor_size=16,
        )
        # wm=2048 -> base_units=4 -> adjusted cells=996
        # occupancy = (1024 + 512 + 16 - 1) // 512 = 3 -> 996 // 3 = 332
        test = _make_lossy_test(sai_qos_mod, params, wm_base_bytes=2048)

        test.runTest()

        first_burst = sai_qos_mod.send_packet.call_args_list[0][0][3]
        assert first_burst == 10 + 332 - 1 - 4
