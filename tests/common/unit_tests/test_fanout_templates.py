"""Offline rendering regressions for SONiC fanout buffer configuration."""

import json
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined
import pytest


pytestmark = pytest.mark.topology("any")


@pytest.fixture(scope="module")
def render_config():
    template_dir = Path(__file__).resolve().parents[3] / "ansible/roles/fanout/templates"
    template = Environment(
        loader=FileSystemLoader(template_dir),
        undefined=StrictUndefined,
        trim_blocks=True,
    ).get_template("sonic_deploy_202405.j2")
    ports = {
        port: {"name": port, "alias": port, "index": str(index), "lanes": str(index)}
        for index, port in enumerate(("Ethernet0", "Ethernet4"))
    }

    def render(hwsku, asic_type="broadcom"):
        return json.loads(template.render(
            inventory_hostname="fanout",
            fanout_hwsku=hwsku,
            fanout_sonic_version={"asic_type": asic_type},
            fanout_port_config=ports,
            device_conn={"fanout": {}},
            device_port_vlans={"fanout": {}},
            device_vlan_list={"fanout": []},
            device_info={"fanout": {
                "ManagementIp": "192.0.2.1/24",
                "ManagementGw": "192.0.2.254",
            }},
        ))

    return render


def test_dell_uses_sdk_default_buffers(render_config):
    """Do not generate Dell buffer assignments referencing undefined profiles."""
    config = render_config("DellEMC-Z9332f-C32")

    assert "BUFFER_PG" not in config
    assert "BUFFER_QUEUE" not in config


def test_mellanox_buffer_dependencies_resolve(render_config):
    """Preserve Mellanox bindings and their buffer profile/pool dependencies."""
    config = render_config("Mellanox-SN4700", asic_type="mellanox")
    profiles = config["BUFFER_PROFILE"]
    expected_ports = {port + "|0-7" for port in config["PORT"]}

    for table in ("BUFFER_PG", "BUFFER_QUEUE"):
        assert set(config[table]) == expected_ports
        for assignment in config[table].values():
            assert assignment["profile"] in profiles
    for profile in profiles.values():
        assert profile["pool"] in config["BUFFER_POOL"]


@pytest.mark.parametrize("hwsku,asic_type", [
    ("Arista-720DT-G48S4", "marvell"),
    ("Nokia-7215", "marvell"),
    ("Arista-7060X6-64PE", "broadcom"),
])
def test_existing_sdk_buffer_exceptions_remain_excluded(render_config, hwsku, asic_type):
    """Keep the existing SDK-default buffer exceptions unchanged."""
    config = render_config(hwsku, asic_type=asic_type)

    assert "BUFFER_PG" not in config
    assert "BUFFER_QUEUE" not in config
