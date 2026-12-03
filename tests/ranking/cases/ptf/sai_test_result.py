# Copyright (c) 2025 Clounix (Shanghai) Technology Limited.
#
#    Licensed under the Apache License, Version 2.0 (the "License"); you may
#    not use this file except in compliance with the License. You may obtain
#    a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
#
#    THIS CODE IS PROVIDED ON AN *AS IS* BASIS, WITHOUT WARRANTIES OR
#    CONDITIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED, INCLUDING WITHOUT
#    LIMITATION ANY IMPLIED WARRANTIES OR CONDITIONS OF TITLE, FITNESS
#    FOR A PARTICULAR PURPOSE, MERCHANTABILITY OR NON-INFRINGEMENT.
#
#    See the Apache Version 2.0 License for specific language governing
#    permissions and limitations under the License.


"""
SAI Test Result Collection Module

Provides vendor-agnostic structured result output for SAI tests.
Generates JSON result files that can be parsed by Jenkins or other CI systems.

Components:
    - SpecRegistry: Loads spec definitions (unit/metric_type/direction) from
      spec_registry.json; provides authoritative metric metadata
    - Measurement: Lightweight data carrier used by record_spec()
    - TestResultCollector: Collects test results and writes JSON output

Usage:
    Integrated into SaiHelperBase (sai_base_test.py). Test classes use:
        self.record_spec(spec_name, operation, count, actual_value=value)
        self.mark_test_fail(error_message)
"""

import json
import os
import time
from datetime import datetime, timezone


class CapacityProbe:
    def __init__(self, resource_status=-4, retry_limit=10):
        self.resource_status = resource_status
        self.retry_limit = retry_limit
        self.attempted_count = 0
        self.successful_count = 0
        self.resource_failure_count = 0
        self.error_count = 0
        self.consecutive_resource_failures = 0
        self.exhausted = False

    def observe(self, status):
        self.attempted_count += 1
        if status == 0:
            self.successful_count += 1
            self.consecutive_resource_failures = 0
        elif status == self.resource_status:
            self.resource_failure_count += 1
            self.consecutive_resource_failures += 1
        else:
            self.error_count += 1
            self.consecutive_resource_failures = 0
        if self.consecutive_resource_failures >= self.retry_limit:
            self.exhausted = True
        return self.exhausted

    def details(self):
        return {
            'attempted_count': self.attempted_count,
            'completed_count': self.successful_count,
            'successful_count': self.successful_count,
            'resource_failure_count': self.resource_failure_count,
            'error_count': self.error_count,
            'consecutive_resource_failures': self.consecutive_resource_failures,
            'resource_failure_limit': self.retry_limit,
            'stop_reason': 'resource_exhausted' if self.exhausted else 'workload_limit',
        }



class Measurement:
    """Lightweight data carrier for one record_spec() call.

    Attributes are populated by record_spec() and consumed by
    _record_measurement().
    """

    def __init__(self, spec_name, operation, count, extra=None):
        self.spec_name = spec_name
        self.operation = operation
        self.count = count
        self.actual = None
        self.baseline = None
        self.duration = None
        self.extra = extra if extra is not None else {}


class SpecRegistry:
    """Load spec definitions from spec_registry.json.

    Provides authoritative unit / metric_type / direction for each spec_name,
    so callers never hand-write report metadata.

    is_known() backs the hard check in record_spec: an unregistered spec name
    aborts the test instead of vanishing from the report.
    """

    DEFAULT_UNIT = "unknown"
    DEFAULT_RESULT_TYPE = "performance"
    DEFAULT_METRIC_TYPE = "throughput"
    DEFAULT_DIRECTION = "higher_better"
    RESULT_TYPES = {
        "throughput": "performance",
        "latency": "performance",
        "counter": "performance",
        "scale": "scale",
        "fill_rate": "fill_rate",
    }

    def __init__(self, registry_file_path=None):
        self.specs = {}
        self.file_path = registry_file_path
        if registry_file_path is None:
            # Default to spec_registry.json next to this module
            registry_file_path = os.path.join(
                os.path.dirname(os.path.abspath(__file__)),
                "spec_registry.json")
            self.file_path = registry_file_path
        self._load(registry_file_path)

    def _load(self, file_path):
        if not file_path or not os.path.exists(file_path):
            print(f"[SpecRegistry] Warning: registry file not found: "
                  f"{file_path}")
            return
        try:
            with open(file_path, 'r') as f:
                data = json.load(f)
        except (ValueError, OSError) as e:
            print(f"[SpecRegistry] Warning: failed to parse {file_path}: {e}")
            return

        for key, value in data.items():
            # Skip comment / non-dict entries
            if key.startswith('_') or not isinstance(value, dict):
                continue
            self.specs[key] = value

        print(f"[SpecRegistry] Loaded {len(self.specs)} specs from {file_path}")

    def is_known(self, spec_name):
        return spec_name in self.specs

    def get_unit(self, spec_name):
        spec = self.specs.get(spec_name)
        if spec is None:
            print(f"[SpecRegistry] Warning: unknown spec_name '{spec_name}', "
                  f"using unit='{self.DEFAULT_UNIT}'")
            return self.DEFAULT_UNIT
        return spec.get('unit', self.DEFAULT_UNIT)

    def get_result_type(self, spec_name):
        spec = self.specs.get(spec_name, {})
        if spec.get('result_type') == 'capability':
            return 'capability'
        return self.RESULT_TYPES.get(
            spec.get('metric_type'), self.DEFAULT_RESULT_TYPE)

    def get_metric_type(self, spec_name):
        spec = self.specs.get(spec_name, {})
        if spec.get('result_type') == 'capability':
            return 'capability'
        return spec.get('metric_type', self.DEFAULT_METRIC_TYPE)

    def get_direction(self, spec_name):
        spec = self.specs.get(spec_name, {})
        return spec.get('direction', self.DEFAULT_DIRECTION)


class TestResultCollector:
    """Collect SAI test results and output structured JSON.

    Each test class instance creates one collector. The collector gathers
    individual spec results during test execution and writes a single
    JSON file on finalization.

    Output path: {output_dir}/{test_module}_{test_class}.json
    """

    SCHEMA_VERSION = "1.0"

    def __init__(self, test_class_name, test_module_name,
                 output_dir="/tmp/sai_test_results"):
        """Initialize the result collector.

        Args:
            test_class_name: Name of the test class (e.g., 'L3IPv4SingleHopScaleMask16Test')
            test_module_name: Module name (e.g., 'ext_sai_l3_route_scale_test')
            output_dir: Directory to write result JSON files
        """
        self.schema_version = self.SCHEMA_VERSION
        self.test_class = test_class_name
        self.test_module = test_module_name
        self.start_time = None
        self.end_time = None
        self.overall_result = "PASS"
        self.error_message = None
        self.spec_results = []
        self.attr_rows = []
        self.metadata = {}
        self.output_dir = output_dir

    def set_metadata(self, platform=None, chip=None, sai_version=None,
                     **kwargs):
        """Set test environment metadata.

        Args:
            platform: Platform name (e.g., 'broadcom', 'ctc')
            chip: Chip name (e.g., 'th3', 'tsingma')
            sai_version: SAI API version string
            **kwargs: Additional metadata key-value pairs
        """
        if platform is not None:
            self.metadata['platform'] = platform
        if chip is not None:
            self.metadata['chip'] = chip
        if sai_version is not None:
            self.metadata['sai_version'] = sai_version
        self.metadata.update(kwargs)

    def add_spec_result(self, spec_name, operation, count, actual_value,
                        unit, baseline=None, result=None, duration=None,
                        extra=None, result_type="performance",
                        direction="higher_better"):
        """Record a single spec measurement result.

        Args:
            spec_name: Spec identifier matching spec_registry.json
                       (e.g., 'ipv4_route_scale', 'ecmp_group_scale')
            operation: Operation type (e.g., 'create', 'remove', 'get', 'set',
                       'learn', 'verify')
            count: Number of entries/objects tested
            actual_value: Measured value or capacity count (None on failure)
            unit: Unit of measurement (authoritative value from SpecRegistry)
            baseline: Baseline value passed by the caller (None if unknown)
            result: Explicit result ('PASS'/'FAIL'/'ERROR').
                    If None, auto-determined from baseline + direction.
            duration: Time taken in seconds
            extra: Additional info dict (e.g., mask_length, sai_perf, etc.)
            result_type: 'performance' or 'functional'
            direction: 'higher_better' or 'lower_better', decides PASS/FAIL
                       when comparing actual_value against baseline
        """
        # Auto-determine result if not explicitly provided
        if result is None:
            result = "PASS"
            if (baseline is not None and isinstance(baseline, (int, float))
                    and isinstance(actual_value, (int, float))):
                if direction == "equal":
                    # capability: actual must match the expected value exactly
                    # (e.g. 1 == 1 supported, 0 != 1 unsupported -> FAIL)
                    result = "PASS" if actual_value == baseline else "FAIL"
                elif direction == "lower_better":
                    result = "PASS" if actual_value <= baseline else "FAIL"
                else:
                    result = "PASS" if actual_value >= baseline else "FAIL"

        entry = {
            "spec_name": spec_name,
            "operation": operation,
            "count": count,
            "actual_value": actual_value,
            "unit": unit,
            "baseline": baseline,
            "result": result,
            "result_type": result_type,
            "direction": direction,
        }

        if duration is not None:
            entry["duration_seconds"] = round(duration, 3)

        if extra:
            entry["extra"] = extra
        else:
            entry["extra"] = {}

        self.spec_results.append(entry)

        # Any FAIL or ERROR marks the overall test as failed
        if result in ("FAIL", "ERROR"):
            self.overall_result = "FAIL"

    def mark_fail(self, error_message):
        """Mark the overall test as failed and record the error.

        Args:
            error_message: Description of the failure
        """
        self.overall_result = "FAIL"
        if self.error_message:
            self.error_message += f"\n{error_message}"
        else:
            self.error_message = str(error_message)

    def record_attr_row(self, row):
        """Sink for sai_capture: which attr/op/value this case touched.

        Association only -- the verdict comes from the case outcome, so no
        judgement is applied or stored here.
        """
        self.attr_rows.append(row)

    def _distinct_attr_records(self):
        """Drop repeats: a case may touch one attr many times across its stages,
        and the report-side join only needs the distinct set."""
        seen, uniq = set(), []
        for r in self.attr_rows:
            key = (r.get('attr'), r.get('op'), r.get('value'))
            if key in seen:
                continue
            seen.add(key)
            uniq.append(r)
        return uniq

    def to_dict(self):
        """Convert the collected results to a dictionary."""
        duration = None
        if self.start_time and self.end_time:
            duration = round(self.end_time - self.start_time, 3)

        result = {
            "schema_version": self.schema_version,
            "test_class": self.test_class,
            "test_module": self.test_module,
            "timestamp": datetime.now(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"),
            "duration_seconds": duration,
            "overall_result": self.overall_result,
            "error_message": self.error_message,
            "metadata": self.metadata,
            "spec_results": self.spec_results,
            "attr_records": self._distinct_attr_records(),
        }

        return result

    def write_json(self):
        """Write the result JSON file to the output directory.

        File name: {test_module}_{test_class}.json
        """
        os.makedirs(self.output_dir, exist_ok=True)

        file_name = f"{self.test_module}_{self.test_class}.json"
        file_path = os.path.join(self.output_dir, file_name)

        result_data = self.to_dict()

        with open(file_path, 'w') as f:
            json.dump(result_data, f, indent=4, ensure_ascii=False)

        print(f"\n[RESULT] Test result written to: {file_path}")
        print(f"[RESULT] Overall: {self.overall_result} | "
              f"Specs recorded: {len(self.spec_results)}")

        return file_path
