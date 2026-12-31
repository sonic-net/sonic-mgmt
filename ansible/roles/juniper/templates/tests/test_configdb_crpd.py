from copy import deepcopy
from ipaddress import ip_interface
from pathlib import Path

import pytest
import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined


ANSIBLE_DIR = Path(__file__).resolve().parents[4]
TEMPLATES_DIR = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "topology,role,hostname",
    [
        ("t0_crpd", "leaf", "CRPD0100"),
        ("t1_crpd", "spine", "VM0108"),
        ("t1_crpd", "tor", "VM0124"),
    ],
)
def test_optional_interface_config(topology, role, hostname):
    with (ANSIBLE_DIR / "vars" / ("topo_{}.yml".format(topology))).open() as stream:
        topology_vars = yaml.safe_load(stream)

    env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)), undefined=StrictUndefined)
    env.filters["ipaddr"] = lambda value, _: str(ip_interface(value).ip)
    template = env.get_template("configdb-{}-{}.j2".format(topology, role))

    def render(configuration):
        return template.render(
            configuration=configuration,
            configuration_properties=topology_vars["configuration_properties"],
            hostname=hostname,
            ansible_host="192.0.2.1",
            mgmt_prefixlen=24,
            mgmt_gw="192.0.2.254",
            junos_root_hash="hash",
        )

    configuration = deepcopy(topology_vars["configuration"])
    configuration[hostname].pop("bp_interface")
    output = render(configuration)
    assert "input None;" not in output
    assert "eth_bp {" not in output

    configuration[hostname]["ssh_filter"] = "allow-ssh"
    configuration[hostname]["bp_interface"] = {"ipv4": "192.0.2.2/24", "ipv6": "2001:db8::2/64"}
    output = render(configuration)
    assert "input allow-ssh;" in output
    assert "eth_bp {" in output
