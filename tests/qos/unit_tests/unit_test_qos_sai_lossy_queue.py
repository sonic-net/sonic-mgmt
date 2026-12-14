"""Unit tests for cell_size resolution in TestQosSai.testQosSaiLossyQueue."""

import ast
import copy
import importlib.util
from pathlib import Path
from unittest.mock import Mock

import pytest
import yaml


REPO_ROOT = Path(__file__).resolve().parents[3]
TEST_QOS_SAI_PATH = REPO_ROOT / "tests" / "qos" / "test_qos_sai.py"
TH2_YAML_PATH = REPO_ROOT / "tests" / "qos" / "files" / "qos_params.th2.yaml"
BRCM_GENERATOR_PATH = REPO_ROOT / "tests" / "qos" / "files" / "brcm" / "qos_param_generator.py"


def _load_brcm_generator_cls():
    spec = importlib.util.spec_from_file_location("brcm_qos_param_generator", BRCM_GENERATOR_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.QosParamBroadcom


def _load_lossy_queue_harness_cls():
    tree = ast.parse(TEST_QOS_SAI_PATH.read_text(encoding="utf-8"), filename=str(TEST_QOS_SAI_PATH))
    test_cls = next(
        node for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name == "TestQosSai"
    )
    target_names = ("testQosSaiLossyQueue", "set_test_params_descriptor_size")
    methods = []
    for node in test_cls.body:
        if isinstance(node, ast.FunctionDef) and node.name in target_names:
            fn_node = copy.deepcopy(node)
            fn_node.decorator_list = []
            methods.append(fn_node)
    missing = set(target_names) - {m.name for m in methods}
    if missing:
        raise LookupError("Missing methods {} in {}".format(sorted(missing), TEST_QOS_SAI_PATH))

    def _pytest_assert(condition, message=""):
        assert condition, message

    ns = {"pytest": pytest, "pytest_assert": _pytest_assert, "logger": Mock()}
    exec(compile(ast.Module(body=methods, type_ignores=[]), str(TEST_QOS_SAI_PATH), "exec"), ns)

    class _LossyQueueHarness(object):
        testQosSaiLossyQueue = ns["testQosSaiLossyQueue"]
        set_test_params_descriptor_size = ns["set_test_params_descriptor_size"]

        def __init__(self):
            self.updateTestPortIdIp = Mock()
            self.runPtfTest = Mock()

    return _LossyQueueHarness


def _load_th2_t1_64_lag_params():
    with TH2_YAML_PATH.open("r", encoding="utf-8") as stream:
        data = yaml.safe_load(stream)
    return copy.deepcopy(data["qos_params"]["th2"]["topo-t1-64-lag"])


def _run_brcm_generator_on_th2(topo_params, speed_cable_len):
    QosParamBroadcom = _load_brcm_generator_cls()
    profile_name = "pg_lossless_{}_profile".format(speed_cable_len)
    mmuconfig_stdout = (
        "Pool: ingress_lossless_pool\n"
        "    size 33169344\n"
        "    xoff 7827456\n"
        "    mode dynamic\n"
        "Profile: {}\n"
        "    size 1248\n"
        "    xoff 101088\n"
        "    dynamic_th 0\n"
    ).format(profile_name)
    shell_outputs = {
        "bcmcmd 'g THDI_BUFFER_CELL_LIMIT_SP'": "THDI_BUFFER_CELL_LIMIT_SP(0)[0]=39867\n",
        "bcmcmd 'g MMU_THDM_DB_POOL_SHARED_LIMIT'": (
            "MMU_THDM_DB_POOL_SHARED_LIMIT(0)[0]=19933\n"
            "MMU_THDM_DB_POOL_SHARED_LIMIT(1)[0]=19933\n"
        ),
        "mmuconfig -l": mmuconfig_stdout,
    }
    dut_host = Mock()
    dut_host.shell.side_effect = lambda cmd, **_: {"stdout": shell_outputs.get(cmd, "")}

    dut_config = {"testPortIds": [0, 1, 2, 3], "dualTor": False}
    buffer_config = {
        "BUFFER_POOL": {"egress_lossy_pool": {"size": "16584672", "mode": "dynamic"}},
        "BUFFER_PROFILE": {
            "egress_lossy_profile": {"size": "1664"},
            profile_name: {"size": "1248"},
        },
        "BUFFER_QUEUE": {},
        "BUFFER_PG": {"Ethernet0|3-4": {"profile": "[BUFFER_PROFILE|{}]".format(profile_name)}},
    }
    qpm = QosParamBroadcom({
        "qos_params": topo_params,
        "asic_type": "th2",
        "speed_cable_len": speed_cable_len,
        "dutConfig": dut_config,
        "ingressLosslessProfile": {"xon_offset": "2496", "size": "1248", "static_th": "101088"},
        "ingressLossyProfile": {"static_th": "33169344", "size": "0"},
        "egressLosslessProfile": {"size": "1664"},
        "egressLossyProfile": {"size": "1664", "dynamic_th": "3", "bufferPoolRoid": "0x1"},
        "sharedHeadroomPoolSize": "7827456",
        "dualTor": False,
        "dutTopo": "topo-t1-64-lag",
        "bufferConfig": buffer_config,
        "dutHost": dut_host,
        "testbedTopologyName": "t1-64-lag",
        "selected_profile": "BUFFER_PROFILE_TABLE:{}".format(profile_name),
    })
    return qpm.run()


def _invoke_lossy_queue_boundary(dut_qos_config):
    harness_cls = _load_lossy_queue_harness_cls()
    harness = harness_cls()
    ptfhost = Mock()
    dut_test_params = {
        "basicParams": {
            "router_mac": "00:11:22:33:44:55",
            "sonic_asic_type": "broadcom",
            "sonic_version": "master",
        },
        "hwsku": "Arista-7260CX3-C64",
    }
    dut_config = {
        "testPortIds": [0, 1, 2, 3],
        "testPorts": {
            "dst_port_id": 0,
            "dst_sys_ports": None,
            "dst_port_ip": "192.168.0.2",
            "dst_port_2_id": 1,
            "dst_port_2_ip": "192.168.0.4",
            "src_port_id": 2,
            "src_port_ip": "192.168.0.6",
            "src_port_vlan": 1000,
        },
        "ip_type": "ipv4",
        "dutAsic": "th2",
        "dualTor": False,
    }
    harness.testQosSaiLossyQueue(
        ptfhost=ptfhost,
        get_src_dst_asic_and_duts={"src_dut": Mock()},
        dutTestParams=dut_test_params,
        dutConfig=dut_config,
        dutQosConfig=dut_qos_config,
        ingressLossyProfile={"static_th": "33169344", "size": "0"},
        egressLossyProfile={"bufferPoolRoid": "0x1000000000001"},
        skip_src_dst_different_asic=None,
        change_lag_lacp_timer=None,
        blockGrpcTraffic=None,
        enable_lossy_pg_headroom=False,
    )
    harness.runPtfTest.assert_called_once()
    _, kwargs = harness.runPtfTest.call_args
    assert kwargs["testCase"] == "sai_qos_tests.LossyQueueTest"
    return kwargs["testParams"]


@pytest.mark.parametrize("speed_cable_len", ["100000_40m", "100000_300m"])
def test_th2_cloned_lossy_queue_passes_topology_cell_size_to_ptf(speed_cable_len):
    """TH2 runtime structure after QosParamBroadcom cloning passes topology cell_size=208 without packet_size."""
    topo_params = _load_th2_t1_64_lag_params()
    assert "lossy_queue_1" not in topo_params[speed_cable_len]
    assert "lossy_queue_1" in topo_params

    runtime_params = _run_brcm_generator_on_th2(topo_params, speed_cable_len)

    assert "lossy_queue_1" in runtime_params[speed_cable_len]
    assert "cell_size" not in runtime_params[speed_cable_len]["lossy_queue_1"]
    assert "packet_size" not in runtime_params[speed_cable_len]["lossy_queue_1"]
    assert "cell_size" not in runtime_params[speed_cable_len]
    assert runtime_params["cell_size"] == 208

    test_params = _invoke_lossy_queue_boundary({
        "portSpeedCableLength": speed_cable_len,
        "param": runtime_params,
    })
    assert test_params["cell_size"] == 208
    assert "packet_size" not in test_params


def test_static_fallback_without_speed_queue_uses_topology_cell_size():
    """When speed layer has no lossy_queue_1, fallback qosConfig resolves topology cell_size or queue override."""
    topo_params = _load_th2_t1_64_lag_params()
    speed_cable_len = "100000_40m"
    assert "lossy_queue_1" not in topo_params[speed_cable_len]
    assert "cell_size" not in topo_params["lossy_queue_1"]
    assert topo_params["cell_size"] == 208

    test_params = _invoke_lossy_queue_boundary({
        "portSpeedCableLength": speed_cable_len,
        "param": topo_params,
    })
    assert test_params["cell_size"] == 208
    assert "packet_size" not in test_params

    topo_with_queue_override = copy.deepcopy(topo_params)
    topo_with_queue_override["lossy_queue_1"]["cell_size"] = 512
    override_params = _invoke_lossy_queue_boundary({
        "portSpeedCableLength": speed_cable_len,
        "param": topo_with_queue_override,
    })
    assert override_params["cell_size"] == 512
    assert "packet_size" not in override_params


@pytest.mark.parametrize(
    "topo_cell,speed_cell,queue_cell,packet_size,expected_cell",
    [
        (208, 256, None, None, 256),
        (208, 256, 512, None, 512),
        (208, None, 512, None, 512),
        (208, 256, 512, 300, 512),
        (208, 256, None, 300, 256),
        (208, None, None, 300, 208),
    ],
)
def test_explicit_cell_size_precedence_at_run_ptf_boundary(
    topo_cell, speed_cell, queue_cell, packet_size, expected_cell
):
    """Precedence is lossy_queue_1 -> selected speed qosConfig -> topology dutQosConfig['param']."""
    speed_cable_len = "100000_40m"
    topo_params = _load_th2_t1_64_lag_params()
    runtime_params = _run_brcm_generator_on_th2(topo_params, speed_cable_len)
    runtime_params[speed_cable_len]["lossy_queue_1"] = dict(runtime_params[speed_cable_len]["lossy_queue_1"])

    if topo_cell is None:
        runtime_params.pop("cell_size", None)
    else:
        runtime_params["cell_size"] = topo_cell

    if speed_cell is not None:
        runtime_params[speed_cable_len]["cell_size"] = speed_cell

    if queue_cell is not None:
        runtime_params[speed_cable_len]["lossy_queue_1"]["cell_size"] = queue_cell

    if packet_size is not None:
        runtime_params[speed_cable_len]["lossy_queue_1"]["packet_size"] = packet_size

    test_params = _invoke_lossy_queue_boundary({
        "portSpeedCableLength": speed_cable_len,
        "param": runtime_params,
    })
    assert test_params["cell_size"] == expected_cell
    if packet_size is None:
        assert "packet_size" not in test_params
    else:
        assert test_params["packet_size"] == packet_size


def test_missing_cell_size_is_not_masked_by_default():
    """Do not inject a hardcoded cell_size when all config layers omit it."""
    speed_cable_len = "100000_40m"
    topo_params = _load_th2_t1_64_lag_params()
    runtime_params = _run_brcm_generator_on_th2(topo_params, speed_cable_len)
    runtime_params.pop("cell_size", None)
    runtime_params[speed_cable_len].pop("cell_size", None)
    runtime_params[speed_cable_len]["lossy_queue_1"].pop("cell_size", None)

    test_params = _invoke_lossy_queue_boundary({
        "portSpeedCableLength": speed_cable_len,
        "param": runtime_params,
    })
    assert "cell_size" not in test_params
