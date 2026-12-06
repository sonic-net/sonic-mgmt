import json
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize('name,metric_type,unit,operations', [
    ('fdb_scale', 'throughput', 'entries/s', ['flush']),
    ('vlan', 'scale', 'vlans', []),
    ('vlan_member', 'scale', 'members', []),
    ('router_interface', 'scale', 'interfaces', []),
])
def test_capacity_measurements_have_matching_case_and_report_definitions(
        name, metric_type, unit, operations):
    case_registry = json.loads(
        (ROOT / 'cases/ptf/spec_registry.json').read_text())
    report_registry = json.loads(
        (ROOT / 'report/metadata/spec_registry.json').read_text())

    assert case_registry[name] == report_registry[name]
    assert case_registry[name]['metric_type'] == metric_type
    assert case_registry[name]['unit'] == unit
    assert case_registry[name]['operations'] == operations
