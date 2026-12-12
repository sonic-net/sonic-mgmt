"""Focused tests for multi-VRF route announcement inputs."""

from copy import deepcopy
import importlib.util
from pathlib import Path
import subprocess
import sys
from types import ModuleType
from unittest.mock import patch

import pytest
import yaml


pytestmark = [
    pytest.mark.topology("any"),
]


REPO_ROOT = Path(__file__).resolve().parents[3]
ANSIBLE_DIR = REPO_ROOT / "ansible"
MODULE_PATH = REPO_ROOT / "ansible" / "library" / "announce_routes.py"
MULTI_SERVERS_MODULE_PATH = (
    REPO_ROOT / "ansible" / "module_utils" / "multi_servers_utils.py")


class _ModuleExit(BaseException):
    def __init__(self, payload):
        super().__init__()
        self.payload = payload


class _ModuleFailure(BaseException):
    def __init__(self, payload):
        super().__init__()
        self.payload = payload


def _load_announce_routes():
    """Load the Ansible module without requiring an Ansible runtime."""
    multi_servers_spec = importlib.util.spec_from_file_location(
        "multi_servers_utils", MULTI_SERVERS_MODULE_PATH)
    multi_servers_module = importlib.util.module_from_spec(
        multi_servers_spec)
    multi_servers_spec.loader.exec_module(multi_servers_module)

    ansible = ModuleType("ansible")
    module_utils = ModuleType("ansible.module_utils")
    basic = ModuleType("ansible.module_utils.basic")
    debug_utils = ModuleType("ansible.module_utils.debug_utils")
    multi_servers_utils = ModuleType(
        "ansible.module_utils.multi_servers_utils")
    basic.AnsibleModule = object
    debug_utils.config_module_logging = lambda *args, **kwargs: None
    multi_servers_utils.MultiServersUtils = (
        multi_servers_module.MultiServersUtils)
    stubs = {
        "ansible": ansible,
        "ansible.module_utils": module_utils,
        "ansible.module_utils.basic": basic,
        "ansible.module_utils.debug_utils": debug_utils,
        "ansible.module_utils.multi_servers_utils": multi_servers_utils,
    }
    with patch.dict(sys.modules, stubs):
        spec = importlib.util.spec_from_file_location(
            "announce_routes", MODULE_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    return module


def _stock_topology_path(topo_name):
    stock_path = ANSIBLE_DIR / "vars" / "topo_{}.yml".format(topo_name)
    backup_path = Path(str(stock_path) + ".bak")
    return backup_path if backup_path.exists() else stock_path


@pytest.fixture(scope="module")
def rendered_stock_t1_lag_topologies(tmp_path_factory):
    """Render the real stock T1-LAG topology for both converged backends."""
    output_dir = tmp_path_factory.mktemp("rendered-t1-lag")
    stock_path = _stock_topology_path("t1-lag")
    topologies = {
        "ordinary": yaml.safe_load(stock_path.read_text()),
    }
    for backend in ("csonic", "ceos"):
        output_path = output_dir / "topo_t1-lag_{}.yml".format(backend)
        subprocess.run(
            [
                sys.executable,
                "-m",
                "{}_topo_converger".format(backend),
                str(stock_path),
                str(output_path),
            ],
            cwd=str(ANSIBLE_DIR),
            check=True,
            text=True,
            capture_output=True,
        )
        topologies[backend] = yaml.safe_load(output_path.read_text())
    return topologies


def _single_route_per_peer(family, *args, **kwargs):
    """Keep the stock peer path while bounding synthetic route volume."""
    assert family in ("v4", "v6")
    next_hop = args[6] if family == "v4" else args[7]
    prefix = "198.51.100.0/24" if family == "v4" else "2001:db8::/64"
    return [(prefix, next_hop, "")], 0


def _run_announce_routes_main(monkeypatch, topology, dut_interfaces):
    announce_routes = _load_announce_routes()
    params = {
        "topo_name": "t1-lag",
        "ptf_ip": "10.250.0.106",
        "action": "announce",
        "path": "",
        "dut_interfaces": dut_interfaces,
        "adhoc": False,
        "peers_routes_to_change": {},
        "log_path": "",
        "routes_batch_size": 200,
        "upstream_neighbor_groups": 0,
        "downstream_neighbor_groups": 0,
    }
    applied = {}

    class FakeAnsibleModule:
        def __init__(self):
            self.params = params

        def exit_json(self, **payload):
            raise _ModuleExit(payload)

        def fail_json(self, **payload):
            raise _ModuleFailure(payload)

    monkeypatch.setattr(
        announce_routes, "AnsibleModule",
        lambda *args, **kwargs: FakeAnsibleModule())
    monkeypatch.setattr(
        announce_routes, "read_topo",
        lambda topo_name, path: deepcopy(topology))
    monkeypatch.setattr(
        announce_routes, "generate_routes", _single_route_per_peer)
    monkeypatch.setattr(
        announce_routes,
        "change_routes",
        lambda action, ptf_ip, port, routes: applied.setdefault(
            port, list(routes)),
    )

    with pytest.raises(_ModuleExit) as result:
        announce_routes.main()
    return result.value.payload, applied


@pytest.mark.parametrize(
    ("csonic", "v4_next_hops", "v6_next_hops"),
    [
        (True, ("10.10.246.101", "10.10.246.103"),
         ("fc0a::65", "fc0a::67")),
        (False, ("10.10.246.254", "10.10.246.254"),
         ("fc0a::ff", "fc0a::ff")),
    ],
)
def test_multi_vrf_t0_isolates_csonic_next_hop_change(
        csonic, v4_next_hops, v6_next_hops):
    announce_routes = _load_announce_routes()
    topo = {
        "topo_is_multi_vrf": True,
        "topology": {"VMs": {"ARISTA01T1": {"vm_offset": 0}}},
        "configuration_properties": {
            "common": {
                "podset_number": 0,
                "enable_ipv4_routes_generation": True,
                "enable_ipv6_routes_generation": True,
            },
        },
        "configuration": {
            "ARISTA01T1": {"properties": ["common"]},
            "ARISTA02T1": {"properties": ["common"]},
        },
        "convergence_data": {
            "convergence_mapping": {
                "ARISTA01T1": ["ARISTA01T1", "ARISTA02T1"],
            },
            "vm_offset_mapping": {
                "ARISTA01T1": 0,
                "ARISTA02T1": 1,
            },
            "ptf_backplane_addrs": {
                "ARISTA01T1": {
                    "ipv4": "10.10.246.101/31",
                    "ipv6": "fc0a::65/127",
                },
                "ARISTA02T1": {
                    "ipv4": "10.10.246.103/31",
                    "ipv6": "fc0a::67/127",
                },
            },
        },
    }
    if csonic:
        topo["convergence_data"]["vrf_name_mapping"] = {
            "ARISTA01T1": "VrfARISTA01T1",
            "ARISTA02T1": "VrfARISTA02T1",
        }
    generated = {}

    announce_routes.fib_t0(
        topo,
        "10.250.0.102",
        action=announce_routes.GENERATE_WITHOUT_APPLY,
        topo_routes=generated,
    )

    assert generated["ARISTA01T1"]["ipv4"][0][0:2] == (
        "0.0.0.0/0", v4_next_hops[0])
    assert generated["ARISTA02T1"]["ipv4"][0][0:2] == (
        "0.0.0.0/0", v4_next_hops[1])
    assert generated["ARISTA01T1"]["ipv6"][0][0:2] == (
        "::/0", v6_next_hops[0])
    assert generated["ARISTA02T1"]["ipv6"][0][0:2] == (
        "::/0", v6_next_hops[1])


@pytest.mark.parametrize(
    ("mode", "topo_name", "v4_next_hops", "v6_next_hops"),
    [
        ("csonic", "t1-lag", ("10.10.246.101", "10.10.246.103"),
         ("fc0a::65", "fc0a::67")),
        ("csonic", "t1", ("10.10.246.254", "10.10.246.254"),
         ("fc0a::ff", "fc0a::ff")),
        ("ceos", "t1-lag", ("10.10.246.254", "10.10.246.254"),
         ("fc0a::ff", "fc0a::ff")),
        ("ordinary", "t1-lag", ("10.10.246.254", "10.10.246.254"),
         ("fc0a::ff", "fc0a::ff")),
    ],
)
def test_t1_lag_pairs_csonic_ports_with_peer_next_hops_and_preserves_others(
        monkeypatch, mode, topo_name, v4_next_hops, v6_next_hops):
    announce_routes = _load_announce_routes()
    applied = {}
    monkeypatch.setattr(
        announce_routes,
        "change_routes",
        lambda action, ptf_ip, port, routes: applied.setdefault(port, routes),
    )
    topo = {
        "topo_is_multi_vrf": mode != "ordinary",
        "topology": {"VMs": {
            "ARISTA01T2": {"vm_offset": 0},
            "ARISTA03T2": {"vm_offset": 1},
        }},
        "configuration_properties": {
            "common": {
                "podset_number": 0,
                "enable_ipv4_routes_generation": True,
                "enable_ipv6_routes_generation": True,
            },
            "spine": {"swrole": "spine"},
        },
        "configuration": {
            "ARISTA01T2": {
                "properties": ["common", "spine"],
                "vips": {
                    "ipv4": {
                        "prefixes": ["192.0.2.0/24"],
                        "asn": 65200,
                    },
                },
            },
            "ARISTA03T2": {"properties": ["common", "spine"]},
        },
        "convergence_data": {
            "convergence_mapping": {
                "ARISTA01T2": ["ARISTA01T2", "ARISTA03T2"],
            },
            "vm_offset_mapping": {
                "ARISTA01T2": 0,
                "ARISTA03T2": 1,
            },
            "ptf_backplane_addrs": {
                "ARISTA01T2": {
                    "ipv4": "10.10.246.101/31",
                    "ipv6": "fc0a::65/127",
                },
                "ARISTA03T2": {
                    "ipv4": "10.10.246.103/31",
                    "ipv6": "fc0a::67/127",
                },
            },
        },
    }
    if mode == "ordinary":
        topo.pop("convergence_data")
    elif mode == "csonic":
        topo["convergence_data"]["vrf_name_mapping"] = {
            "ARISTA01T2": "VrfARISTA01T2",
            "ARISTA03T2": "VrfARISTA03T2",
        }
    generated = {}

    announce_routes.fib_t1_lag(
        topo,
        "10.250.0.106",
        topo_name,
        action="announce",
        topo_routes=generated,
    )

    assert generated["ARISTA01T2"]["ipv4"][0][0:2] == (
        "0.0.0.0/0", v4_next_hops[0])
    assert generated["ARISTA03T2"]["ipv4"][0][0:2] == (
        "0.0.0.0/0", v4_next_hops[1])
    assert generated["ARISTA01T2"]["ipv6"][0][0:2] == (
        "::/0", v6_next_hops[0])
    assert generated["ARISTA03T2"]["ipv6"][0][0:2] == (
        "::/0", v6_next_hops[1])
    vip = next(
        route for routes in applied.values() for route in routes
        if route[0] == "192.0.2.0/24"
    )
    assert vip[1] == v4_next_hops[0]


def test_rendered_csonic_t1_lag_multi_server_filter_expands_logical_peers(
        monkeypatch, rendered_stock_t1_lag_topologies):
    topology = rendered_stock_t1_lag_topologies["csonic"]
    convergence_data = topology["convergence_data"]
    cases = (
        ("0-15", "ARISTA01T2", "T2", 8),
        ("16-31", "ARISTA01T0", "T0", 16),
    )
    all_peers = set()
    vip_owners = set()

    for dut_interfaces, prime, role, expected_count in cases:
        payload, applied = _run_announce_routes_main(
            monkeypatch, topology, dut_interfaces)
        expected_peers = set(
            convergence_data["convergence_mapping"][prime])
        route_peers = set(payload["topo_routes"])

        assert len(expected_peers) == expected_count
        assert all(peer.endswith(role) for peer in expected_peers)
        assert route_peers == expected_peers
        all_peers.update(route_peers)

        for peer in expected_peers:
            offset = convergence_data["vm_offset_mapping"][peer]
            backplane = convergence_data["ptf_backplane_addrs"][peer]
            expected_v4 = backplane["ipv4"].split("/")[0]
            expected_v6 = backplane["ipv6"].split("/")[0]
            v4_routes = applied[5000 + offset]
            v6_routes = applied[6000 + offset]

            assert [
                route for route in v4_routes
                if route[0] == "198.51.100.0/24"
            ] == [("198.51.100.0/24", expected_v4, "")]
            assert [
                route for route in v6_routes
                if route[0] == "2001:db8::/64"
            ] == [("2001:db8::/64", expected_v6, "")]

            peer_vips = [
                route for route in v4_routes
                if route[0] == "200.0.1.0/26"
            ]
            if peer_vips:
                vip_owners.add(peer)
                assert peer_vips == [
                    ("200.0.1.0/26", expected_v4, 64700),
                ]

    assert len(all_peers) == 24
    assert all_peers == set(topology["configuration"])
    assert vip_owners == {"ARISTA01T0", "ARISTA03T0"}


@pytest.mark.parametrize(
    ("backend", "dut_interfaces", "expected_count"),
    [
        ("ordinary", "0-15", 8),
        ("ordinary", "16-31", 16),
        ("ceos", "0-15", 1),
        ("ceos", "16-31", 1),
    ],
)
def test_multi_server_filter_keeps_direct_names_for_ordinary_and_ceos(
        monkeypatch, rendered_stock_t1_lag_topologies,
        backend, dut_interfaces, expected_count):
    topology = rendered_stock_t1_lag_topologies[backend]
    start, end = (int(value) for value in dut_interfaces.split("-"))
    expected_peers = {
        peer for peer, attributes in topology["topology"]["VMs"].items()
        if start <= attributes["vlans"][0] <= end
    }

    payload, _ = _run_announce_routes_main(
        monkeypatch, topology, dut_interfaces)

    assert len(expected_peers) == expected_count
    assert set(payload["topo_routes"]) == expected_peers
    if backend == "ceos":
        assert "vrf_name_mapping" not in topology["convergence_data"]
    else:
        assert "convergence_data" not in topology
