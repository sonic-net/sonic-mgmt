"""Unit tests for tests/copp/scripts/update_copp_config.py."""
import copy
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT_PATH = Path(__file__).resolve().parents[3] / "copp/scripts/update_copp_config.py"
# copp_cfg.json as rendered by the stock copp_cfg.j2 template on a SONiC DUT.
STOCK_CONFIG = json.loads((Path(__file__).resolve().parent / "copp_cfg.json").read_text())
RATE_LIMIT = "600"


def _load_script():
    spec = importlib.util.spec_from_file_location("update_copp_config", SCRIPT_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


update_copp_config = _load_script()


def _rewrite(tmp_path, config, **kwargs):
    src = tmp_path / "in.json"
    dst = tmp_path / "out.json"
    src.write_text(json.dumps(config))
    update_copp_config.generate_limited_pps_config(RATE_LIMIT, str(src), str(dst), "config_db", "broadcom", **kwargs)
    return json.loads(dst.read_text())


def _limited(out, group):
    return out["COPP_GROUP"][group]["cir"] == RATE_LIMIT and out["COPP_GROUP"][group]["cbs"] == RATE_LIMIT


def test_eapol_trap_moves_to_group_at_stock_rate(tmp_path):
    out = _rewrite(tmp_path, STOCK_CONFIG, isolate_macsec=True)
    group = update_copp_config.MACSEC_TRAP_GROUP

    assert out["COPP_TRAP"]["macsec"]["trap_group"] == group
    assert out["COPP_GROUP"][group] == STOCK_CONFIG["COPP_GROUP"]["queue4_group1"]
    assert out["COPP_TRAP"]["bgp"]["trap_group"] == "queue4_group1"
    assert out["COPP_TRAP"]["lacp"]["trap_group"] == "queue4_group1"
    assert _limited(out, "queue4_group1")


def test_isolation_changes_only_the_eapol_trap(tmp_path):
    baseline = _rewrite(tmp_path, STOCK_CONFIG)
    out = _rewrite(tmp_path, STOCK_CONFIG, isolate_macsec=True)

    del out["COPP_GROUP"][update_copp_config.MACSEC_TRAP_GROUP]
    out["COPP_TRAP"]["macsec"]["trap_group"] = baseline["COPP_TRAP"]["macsec"]["trap_group"]
    assert out == baseline


def test_no_isolation_by_default(tmp_path):
    out = _rewrite(tmp_path, STOCK_CONFIG)

    assert update_copp_config.MACSEC_TRAP_GROUP not in out["COPP_GROUP"]
    assert out["COPP_TRAP"]["macsec"]["trap_group"] == "queue4_group1"


def test_eapol_trap_found_by_trap_id(tmp_path):
    config = copy.deepcopy(STOCK_CONFIG)
    config["COPP_TRAP"]["mka"] = config["COPP_TRAP"].pop("macsec")

    out = _rewrite(tmp_path, config, isolate_macsec=True)
    assert out["COPP_TRAP"]["mka"]["trap_group"] == update_copp_config.MACSEC_TRAP_GROUP


def test_isolation_without_eapol_trap_fails(tmp_path):
    config = copy.deepcopy(STOCK_CONFIG)
    del config["COPP_TRAP"]["macsec"]

    with pytest.raises(ValueError):
        _rewrite(tmp_path, config, isolate_macsec=True)


@pytest.mark.parametrize("supported", [True, False])
def test_neighbor_miss_group(tmp_path, supported):
    out = _rewrite(tmp_path, STOCK_CONFIG, neighbor_miss_trap_supported=supported)

    assert _limited(out, "queue1_group3") != supported


def test_cli_flags(tmp_path):
    src = tmp_path / "in.json"
    dst = tmp_path / "out.json"
    src.write_text(json.dumps(STOCK_CONFIG))

    subprocess.run([sys.executable, str(SCRIPT_PATH), RATE_LIMIT, str(src), str(dst),
                    "--config-format", "config_db", "--asic-type", "broadcom",
                    "--neighbor-miss-trap-supported", "--isolate-macsec"], check=True)

    out = json.loads(dst.read_text())
    assert out["COPP_TRAP"]["macsec"]["trap_group"] == update_copp_config.MACSEC_TRAP_GROUP
    assert not _limited(out, "queue1_group3")
