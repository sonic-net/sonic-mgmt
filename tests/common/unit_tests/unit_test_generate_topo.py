"""Check forwarding capability metadata through topology generation."""

import importlib.util
from pathlib import Path
import shutil

from click.testing import CliRunner
import pytest
import yaml


REPO_ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture
def generator():
    spec = importlib.util.spec_from_file_location("generate_topo", REPO_ROOT / "ansible" / "generate_topo.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def generate(generator, tmp_path, monkeypatch):
    """Run the real CLI and template without overwriting checked-in topologies."""
    templates = tmp_path / "templates"
    templates.mkdir()
    shutil.copy(REPO_ROOT / "ansible" / "templates" / "topo_t0-isolated.j2", templates)
    output_dir = tmp_path / "vars"
    output_dir.mkdir()
    monkeypatch.chdir(tmp_path)

    def run(layout, port_count):
        result = CliRunner().invoke(generator.main, [
            "-r", "t0", "-k", "isolated", "-t", "t0-isolated",
            "-c", str(port_count), "-l", layout,
        ])
        assert result.exit_code == 0, result.output
        outputs = list(output_dir.glob("*.yml"))
        assert len(outputs) == 1
        return outputs[0].read_text()

    return run


def test_isolated_topology_regeneration_preserves_forwarding_capability(generate):
    generated = generate("d960u16s8", 16)
    assert yaml.safe_load(generated)["topology"]["DUT"]["inter_asic_forwarding"] is False
    checked_in = REPO_ROOT / "ansible" / "vars" / "topo_t0-isolated-d960u16s8.yml"
    assert generated == checked_in.read_text()


@pytest.mark.parametrize("forwarding", [None, False, True])
def test_optional_forwarding_capability(generator, generate, forwarding):
    if forwarding is not None:
        generator.hw_port_cfg["c256"]["inter_asic_forwarding"] = forwarding
    dut = yaml.safe_load(generate("c256", 64))["topology"]["DUT"]
    if forwarding is None:
        assert "inter_asic_forwarding" not in dut
    else:
        assert dut["inter_asic_forwarding"] is forwarding
