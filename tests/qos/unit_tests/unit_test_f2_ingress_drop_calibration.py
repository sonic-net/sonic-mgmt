"""Unit tests for Arista F2 large-headroom Ingress Drop threshold selection."""

import ast
import copy
from pathlib import Path

import pytest
import yaml


TESTS_DIR = Path(__file__).resolve().parents[2]
PROBE_TEST_PATH = TESTS_DIR / "qos" / "test_qos_probe.py"
TH5_YAML_PATH = TESTS_DIR / "qos" / "files" / "qos_params.th5.yaml"
INGRESS_PROBE_PATH = TESTS_DIR / "saitests" / "probe" / "ingress_drop_probing.py"


def _load_test_qos_probe_helpers():
    source = PROBE_TEST_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source)
    cls_node = next(
        node for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name == "TestQosProbe"
    )
    allowed_names = {
        "_DEFAULT_CELL_SIZE",
        "find_cell_size",
        "ProbeParamsResolver",
        "MellanoxProbeParamsResolver",
        "CiscoProbeParamsResolver",
        "_PROBE_RESOLVER_REGISTRY",
        "_THRESHOLD_KEYS",
        "_F2_LARGE_HDRM_HWSKU",
        "_F2_LARGE_HDRM_ASIC",
        "_F2_LARGE_HDRM_TOPO",
        "_F2_LARGE_HDRM_SPEED_CABLE",
        "_F2_LARGE_HDRM_REF_SPEED_CABLE",
        "_F2_LARGE_HDRM_POOL_SIZE",
        "_F2_LARGE_HDRM_POOL_XOFF",
        "get_probe_params",
        "select_ingress_drop_profile_config",
    }
    body = []
    for item in cls_node.body:
        if isinstance(item, (ast.ClassDef, ast.FunctionDef)) and item.name in allowed_names:
            body.append(item)
        elif isinstance(item, ast.Assign):
            targets = {t.id for t in item.targets if isinstance(t, ast.Name)}
            if targets & allowed_names:
                body.append(item)

    isolated_cls = ast.ClassDef(
        name="TestQosProbe",
        bases=[],
        keywords=[],
        body=body,
        decorator_list=[],
    )
    module = ast.Module(body=[isolated_cls], type_ignores=[])
    ast.fix_missing_locations(module)
    ns = {"pytest": pytest}
    exec(compile(module, str(PROBE_TEST_PATH), "exec"), ns)
    return ns["TestQosProbe"]


def _load_expected_threshold_fn():
    source = INGRESS_PROBE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source)
    cls_node = next(
        node for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name == "IngressDropProbing"
    )
    fn_node = next(
        item for item in cls_node.body
        if isinstance(item, ast.FunctionDef) and item.name == "get_expected_threshold"
    )
    module = ast.Module(body=[fn_node], type_ignores=[])
    ast.fix_missing_locations(module)
    ns = {}
    exec(compile(module, str(INGRESS_PROBE_PATH), "exec"), ns)
    return ns["get_expected_threshold"]


class _DummyProbeInstance:
    def __init__(self, test_params):
        self.__dict__.update(test_params)


@pytest.fixture(scope="module")
def th5_f2_params():
    data = yaml.safe_load(TH5_YAML_PATH.read_text(encoding="utf-8"))
    return data["qos_params"]["th5"]["topo-t0-f2-d40u8"]


def _observed_context(th5_f2_params):
    dut_qos_config = {
        "param": copy.deepcopy(th5_f2_params),
        "portSpeedCableLength": "200000_5m",
        "bufferConfig": {
            "BUFFER_POOL": {
                "ingress_lossless_pool": {
                    "mode": "dynamic",
                    "size": "163961572",
                    "type": "ingress",
                    "xoff": "40615616",
                },
                "egress_lossless_pool": {
                    "mode": "static",
                    "size": "163961572",
                    "type": "egress",
                },
            }
        },
    }
    dut_config = {
        "dutAsic": "th5",
        "dutTopo": "topo-t0-f2-d40u8",
    }
    dut_test_params = {
        "hwsku": "Arista-7060X6-64PE-B-P32V128",
        "basicParams": {},
    }
    return dut_qos_config, dut_config, dut_test_params


def _compute_expected_ingress_drop(
    probe_cls, expected_fn, xoff_profile, dut_qos_config, dut_config, dut_test_params
):
    speed_cable = dut_qos_config["portSpeedCableLength"]
    qos_config = dut_qos_config["param"][speed_cable]
    selected = probe_cls.select_ingress_drop_profile_config(
        xoff_profile,
        qos_config[xoff_profile],
        dut_qos_config,
        dut_config,
        dut_test_params,
    )
    test_params = {
        "hwsku": dut_test_params["hwsku"],
        "pkts_num_egr_mem": qos_config["pkts_num_egr_mem"],
        "pkts_num_margin": selected.get("pkts_num_margin"),
    }
    platform_asic = dut_test_params["basicParams"].get("platform_asic")
    test_params.update(
        probe_cls.get_probe_params(platform_asic, selected, dut_qos_config)
    )
    expected_threshold, label = expected_fn(_DummyProbeInstance(test_params))
    return expected_threshold, label, selected, test_params


@pytest.mark.parametrize("xoff_profile", ["xoff_1", "xoff_2"])
def test_observed_f2_large_headroom_yields_117009(th5_f2_params, xoff_profile):
    """Observed 200000_5m + large headroom pool yields 117009 without mutating inputs."""
    probe_cls = _load_test_qos_probe_helpers()
    expected_fn = _load_expected_threshold_fn()
    dut_qos_config, dut_config, dut_test_params = _observed_context(th5_f2_params)

    expected, label, selected, test_params = _compute_expected_ingress_drop(
        probe_cls, expected_fn, xoff_profile, dut_qos_config, dut_config, dut_test_params
    )

    assert expected == 117009
    assert label == "Ingress Drop threshold"
    assert selected["pkts_num_trig_ingr_drp"] == 116802
    assert selected["pkts_num_trig_pfc"] == 115917
    assert test_params["pkts_num_margin"] == 2
    assert dut_qos_config["param"]["200000_5m"][xoff_profile]["pkts_num_trig_ingr_drp"] == 135834
    assert dut_qos_config["param"]["200000_5m"][xoff_profile]["pkts_num_trig_pfc"] == 134949


@pytest.mark.parametrize(
    "mutator,expected_threshold",
    [
        (
            lambda q, c, t: q["bufferConfig"]["BUFFER_POOL"]["ingress_lossless_pool"].update({"xoff": "19032000"}),
            136041,
        ),
        (
            lambda q, c, t: q["bufferConfig"]["BUFFER_POOL"]["ingress_lossless_pool"].update({"size": "150000000"}),
            136041,
        ),
        (
            lambda q, c, t: q["bufferConfig"]["BUFFER_POOL"]["egress_lossless_pool"].update({"size": "150000000"}),
            136041,
        ),
        (
            lambda q, c, t: q.update({"portSpeedCableLength": "200000_300m"}),
            117905,
        ),
        (
            lambda q, c, t: q.update({"portSpeedCableLength": "800000_40m"}),
            138427,
        ),
        (
            lambda q, c, t: c.update({"dutTopo": "topo-t0-f2-d40u8-po2vlan"}),
            136041,
        ),
        (
            lambda q, c, t: c.update({"dutAsic": "td3"}),
            136041,
        ),
        (
            lambda q, c, t: t.update({"hwsku": "Arista-7060X6-64PE-B"}),
            136041,
        ),
    ],
)
def test_non_matching_configs_unchanged(th5_f2_params, mutator, expected_threshold):
    """Non-matching buffer pools, speed/cable profiles, topologies, ASICs, or SKUs stay unchanged."""
    probe_cls = _load_test_qos_probe_helpers()
    expected_fn = _load_expected_threshold_fn()
    dut_qos_config, dut_config, dut_test_params = _observed_context(th5_f2_params)
    mutator(dut_qos_config, dut_config, dut_test_params)

    for xoff_profile in ("xoff_1", "xoff_2"):
        expected, _, selected, _ = _compute_expected_ingress_drop(
            probe_cls, expected_fn, xoff_profile, dut_qos_config, dut_config, dut_test_params
        )
        speed_cable = dut_qos_config["portSpeedCableLength"]
        raw_profile = dut_qos_config["param"][speed_cable][xoff_profile]
        assert expected == expected_threshold
        assert selected is raw_profile
