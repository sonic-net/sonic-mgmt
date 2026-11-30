import ast
import configparser
import fnmatch
import ipaddress
import json
import re
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CASES = ROOT / 'cases'
PTF = CASES / 'ptf'
EXPECTED_SOURCE = {
    'repo': 'SONiC/SAI',
    'branch': 'v1.10-pdx-capability',
    'commit': '3e2e3631b57d8ce9f461ece2e14e451295cb520b',
}


def _load(name):
    return json.loads((CASES / name).read_text(encoding='utf-8'))


def test_cases_have_one_v110_source_identity():
    manifest = _load('manifest.json')

    assert manifest['source_identity'] == EXPECTED_SOURCE
    assert not (ROOT / 'case_manifest.json').exists()
    assert not (ROOT / 'environments' / 'sonic_sonic' / 'case_manifest.json').exists()


def _performance_modules():
    tree = ast.parse((PTF / 'sai_base_test.py').read_text(encoding='utf-8'))
    assignment = next(
        node for node in tree.body
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == 'PERF_MODULES'
            for target in node.targets))
    return set(ast.literal_eval(assignment.value.args[0]))


def test_public_manifest_has_only_performance_and_scale_cases():
    manifest = _load('manifest.json')

    assert manifest['schema_version'] == 2
    assert set(manifest['modules']) == _performance_modules()
    assert len(manifest['modules']) == 7
    assert sum(len(entry['cases']) for entry in manifest['modules'].values()) == 48
    assert 'CollectPortCountersTest' in manifest['modules']['ext_sai_counter_stress_test']['cases']
    assert 'L3VrfScaleTest' in manifest['modules']['ext_sai_l3_scale_base']['cases']
    priorities = Counter(
        metadata['priority']
        for entry in manifest['modules'].values()
        for metadata in entry['cases'].values())
    assert priorities == {'P0': 37, 'P2': 11}


def test_public_sources_do_not_ship_capability_test_modules():
    performance_modules = _performance_modules()
    for path in PTF.glob('*.py'):
        if path.stem in performance_modules:
            continue
        tree = ast.parse(path.read_text(encoding='utf-8'))
        runnable_classes = [
            node.name for node in tree.body
            if isinstance(node, ast.ClassDef) and any(
                isinstance(method, ast.FunctionDef) and method.name == 'runTest'
                for method in node.body)]
        assert not runnable_classes, (path.name, runnable_classes)


def test_resource_scale_cases_are_p0_and_pure_performance_cases_are_p2():
    manifest = _load('manifest.json')
    performance_cases = {
        'ext_sai_counter_stress_test.' + name
        for name in manifest['modules']['ext_sai_counter_stress_test']['cases']
    }
    performance_cases.update({
        'ext_sai_l3_ecmp_scale_test.L3IPv4EcmpMemberOperPerformanceTest',
        'ext_sai_l3_ecmp_scale_test.L3IPv6EcmpMemberOperPerformanceTest',
        'ext_sai_l3_ecmp_scale_test.L3IPv4EcmpRouteFlapTest',
        'ext_sai_l3_ecmp_scale_test.L3IPv6EcmpRouteFlapTest',
    })
    for module, entry in manifest['modules'].items():
        for name, metadata in entry['cases'].items():
            case = '{}.{}'.format(module, name)
            expected = 'P2' if case in performance_cases else 'P0'
            assert metadata['priority'] == expected, case


def test_case_tree_is_a_nested_source_snapshot():
    assert PTF.is_dir()
    assert (PTF / 'sai_base_test.py').is_file()
    assert (PTF / 'sai_utils.py').is_file()
    assert (PTF / 'platform_helper').is_dir()
    assert (PTF / 'resources').is_dir()
    assert not (PTF / '.source_identity').exists()
    assert (PTF / 'attr_map.json').is_file()


def test_case_tree_does_not_vendor_generated_binding():
    assert not any(path.name == 'sai_thrift' for path in CASES.rglob('*'))
    assert not any(path.name == 'sai_rpc.py' for path in CASES.rglob('*'))
    assert not (PTF / 'resources' / 'Jenkinsfile.Saitest').exists()


def test_runtime_capability_map_is_owned_only_by_the_case_package():
    assert (PTF / 'attr_map.json').is_file()
    assert not (ROOT / 'report' / 'metadata' / 'attr_map.json').exists()


def test_case_snapshot_does_not_ship_legacy_generation_or_report_tools():
    removed = {
        'build_capability.py', 'capability_report.py', 'gen_attr_map.py',
        'gen_enum_values.py', 'gen_skeleton.py', 'parse_sai_headers.py',
        'test_build_capability.py', 'test_capability_report.py',
        'test_capture_wiring.py', 'test_gen_attr_map.py',
        'test_gen_enum_values.py', 'test_gen_skeleton.py',
    }

    assert not removed.intersection(
        path.name for path in (PTF / 'tools').iterdir())
    assert (CASES / 'generate_manifest.py').is_file()
    assert (CASES / 'generate_attr_map.py').is_file()


def test_sai_base_has_no_embedded_remote_lifecycle_or_credentials():
    source = (PTF / 'sai_base_test.py').read_text(encoding='utf-8')
    ast.parse(source)

    for forbidden in (
            'AutoAddPolicy', 'RUN_REG', 'start_saiserver', 'kill_saiserver',
            'SSHClient()', '.connect('):
        assert forbidden not in source
    assert not re.search(
        r'(?m)^\s*[A-Z_]*(?:USER|USERNAME|PASSWORD)\s*=\s*[\'\"]',
        source,
    )


def test_scale_timing_ssh_is_explicit_and_rejects_unknown_hosts():
    source = (PTF / 'ext_sai_l3_scale_base.py').read_text(encoding='utf-8')
    ast.parse(source)

    assert 'AutoAddPolicy' not in source
    assert 'RejectPolicy' in source
    assert 'load_system_host_keys' in source
    assert "os.environ.get('SAI_TIMING_SSH_HOST', '')" in source
    assert "os.environ.get('SAI_TIMING_SSH_USER', '')" in source
    assert "os.environ.get('SAI_TIMING_SSH_PASSWORD', '')" in source
    assert "os.environ.get('SAI_TIMING_CONTAINER', '')" in source
    assert not re.search(
        r'(?m)^\s*[A-Z_]*(?:USER|USERNAME|PASSWORD)\s*=\s*[\'\"]',
        source,
    )


def test_ptf_source_has_no_known_embedded_credentials_or_unsafe_host_policy():
    assignment = re.compile(
        r'(?m)^\s*[A-Z_]*(?:USER|USERNAME|PASSWORD)\s*=\s*[\'\"]')
    for path in PTF.rglob('*'):
        if path.is_file():
            source = path.read_bytes()
            assert b'AutoAddPolicy' not in source, path
    for path in PTF.rglob('*.py'):
        source = path.read_text(encoding='utf-8')
        assert assignment.search(source) is None, path
    assert not (PTF / 'resources' / 'Jenkinsfile.Saitest').exists()


def test_example_config_management_addresses_use_documentation_ranges():
    documentation_networks = (
        ipaddress.ip_network('192.0.2.0/24'),
        ipaddress.ip_network('198.51.100.0/24'),
        ipaddress.ip_network('203.0.113.0/24'),
        ipaddress.ip_network('2001:db8::/32'),
    )
    for path in sorted((PTF / 'resources').glob('config_db*.json')):
        config = json.loads(path.read_text(encoding='utf-8'))
        for key, attributes in config.get('MGMT_INTERFACE', {}).items():
            interface = ipaddress.ip_interface(key.split('|', 1)[1])
            gateway = ipaddress.ip_address(attributes['gwaddr'])
            assert any(interface.ip in network for network in documentation_networks), path
            assert any(gateway in network for network in documentation_networks), path


def test_imported_cases_do_not_own_saiserver_lifecycle():
    helper_names = {'start_saiserver', 'kill_saiserver'}
    for path in PTF.rglob('*.py'):
        source = path.read_text(encoding='utf-8')
        tree = ast.parse(source)
        definitions = {
            node.name for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        calls = {
            node.func.id for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        assert not definitions.intersection(helper_names), path
        assert not calls.intersection(helper_names), path
        assert not re.search(
            r'docker\s+exec[^\n]*(?:/usr/sbin/)?saiserver', source, re.IGNORECASE,
        ), path
        assert 'start_saiserver(' not in source, path
        assert 'kill_saiserver(' not in source, path


def test_flake8_exception_is_scoped_to_imported_ptf_source():
    config = configparser.ConfigParser()
    config.read(ROOT.parents[1] / '.flake8')
    rules = config['flake8']['per-file-ignores'].splitlines()
    case_rules = [line.strip() for line in rules if 'tests/ranking/cases' in line]

    assert len(case_rules) == 1
    pattern, ignored = case_rules[0].split(':', 1)
    assert pattern.strip() == 'tests/ranking/cases/ptf/*'
    assert fnmatch.fnmatch(
        'tests/ranking/cases/ptf/config/port_configer.py', pattern.strip())
    assert not fnmatch.fnmatch(
        'tests/ranking/run/run_assets.py', pattern.strip())
    ignored_codes = {code.strip() for code in ignored.split(',')}
    assert {'F403', 'F405'}.issubset(ignored_codes)
    assert 'F821' not in ignored_codes
    assert not any(code.startswith('E9') for code in ignored_codes)


def test_each_selected_case_has_a_top_level_definition():
    manifest = _load('manifest.json')
    for module, configuration in manifest['modules'].items():
        tree = ast.parse((PTF / (module + '.py')).read_text(encoding='utf-8'))
        classes = Counter(node.name for node in tree.body if isinstance(node, ast.ClassDef))
        for case in configuration['cases']:
            assert classes[case] >= 1, '{}.{} has {} definitions'.format(
                module, case, classes[case],
            )
