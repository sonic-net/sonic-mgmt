"""VDM field planning, STATE_DB reads, validation, sampling, and recovery checks."""

import logging
import math
import re
import time
from collections import defaultdict, namedtuple

from tests.transceiver.attribute_parser.attribute_keys import VDM_ATTRIBUTES_KEY
from tests.transceiver.common import scenario_ops
from tests.transceiver.common.attribute_helpers import (
    LANE_NUM_PLACEHOLDER, MEDIA_LANE_MASK_KEY, OPERATIONAL_SUFFIX, THRESHOLD_SUFFIX,
    parse_min_max_range, parse_positive_int, resolve_breakout_lanes,
)
from tests.transceiver.common.db_helpers import (
    STATE_DB_UPDATE_TIME_FIELD,
    check_entry_freshness,
    parse_numeric,
    parse_update_time,
    read_state_db_table_for_ports,
)

logger = logging.getLogger(__name__)

STATE_DB_REAL_VALUE_TABLE = "TRANSCEIVER_VDM_REAL_VALUE"
VDM_THRESHOLD_TABLES = (
    ("lowalarm", "TRANSCEIVER_VDM_LALARM_THRESHOLD"),
    ("lowwarning", "TRANSCEIVER_VDM_LWARN_THRESHOLD"),
    ("highwarning", "TRANSCEIVER_VDM_HWARN_THRESHOLD"),
    ("highalarm", "TRANSCEIVER_VDM_HALARM_THRESHOLD"),
)

HOST_LANE_MASK_KEY = "host_lane_mask"
VDM_BANK_0_MAX_LANE = 8
THRESHOLD_REL_TOLERANCE = 1e-9
UPDATE_ADVANCE_MARGIN_SEC = 5
VDM_RECOVERY_POLL_INTERVAL_SEC = 20
_STATISTIC_FIELD = re.compile(r"^(prefec_ber|errored_frames)_(min|avg|max|curr)_(media_input|host_input)(\d+)$")

VdmMappedField = namedtuple("VdmMappedField", ("source_attr", "attr_value", "lane_domain"))
VdmLaneDomains = namedtuple("VdmLaneDomains", ("media", "host", "data_path", "host_path", "errors"))

MEDIA_QUANTITIES = {
    "laser_temperature_media",
    "esnr_media_input",
    "pam4_level_transition_media_input",
}
HOST_QUANTITIES = {
    "esnr_host_input",
    "pam4_level_transition_host_input",
}

DATA_PATH_QUANTITIES = {
    "biasxi", "biasxq", "biasxp", "biasyi", "biasyq", "biasyp",
    "cdshort", "cdlong", "dgd", "sopmd", "soproc", "pdl", "osnr", "esnr",
    "cfo", "txcurrpower", "rxtotpower", "rxsigpower",
}
for _metric in ("prefec_ber", "errored_frames"):
    for _kind in ("curr", "avg", "min", "max"):
        DATA_PATH_QUANTITIES.add("{}_{}_media_input".format(_metric, _kind))
        DATA_PATH_QUANTITIES.add("{}_{}_host_input".format(_metric, _kind))


def _map_vdm_attributes_to_fields(vdm_attrs, suffix, lane_domains, primary_port):
    """Map one attribute family, preserving explicit-lane overrides."""
    expected_fields = {}
    errors = []
    for attr_name, attr_value in sorted(vdm_attrs.items()):
        if not attr_name.endswith(suffix):
            continue
        quantity = attr_name[:-len(suffix)]
        if quantity.endswith(LANE_NUM_PLACEHOLDER):
            quantity = quantity[:-len(LANE_NUM_PLACEHOLDER)]
            explicit_lane = None
        else:
            match = re.fullmatch(r"(.+?)(\d+)", quantity)
            if not match:
                errors.append("{} has no lane suffix".format(attr_name))
                continue
            quantity, explicit_lane = match.group(1), int(match.group(2))
        if quantity in MEDIA_QUANTITIES:
            domain = "media"
        elif quantity in HOST_QUANTITIES:
            domain = "host"
        elif quantity in DATA_PATH_QUANTITIES:
            domain = "host_path" if quantity.endswith("_host_input") else "data_path"
        else:
            errors.append("unknown VDM attribute {}".format(attr_name))
            continue
        lanes = getattr(lane_domains, domain)
        if explicit_lane is None and not lanes:
            errors.append(
                "{} uses {} but no active lanes/data paths resolved".format(attr_name, LANE_NUM_PLACEHOLDER)
            )
            continue
        if explicit_lane is not None and explicit_lane not in lanes:
            if 1 <= explicit_lane <= VDM_BANK_0_MAX_LANE:
                logger.info(
                    "%s skips %s: lane %d is not active in this lane/data-path domain",
                    primary_port, attr_name, explicit_lane,
                )
                continue
            errors.append("{} targets inactive lane {}".format(attr_name, explicit_lane))
            continue
        if explicit_lane is not None:
            lanes = [explicit_lane]
        for lane in lanes:
            field = "{}{}".format(quantity, lane)
            if explicit_lane is not None or field not in expected_fields:
                expected_fields[field] = VdmMappedField(attr_name, attr_value, domain)
    return expected_fields, errors


def resolve_vdm_lane_domains(
    primary_port,
    port_attributes_dict,
    lport_to_first_subport_mapping,
):
    """Return media/host lanes and host-lane anchors for data and host paths."""
    media = resolve_breakout_lanes(
        primary_port, port_attributes_dict,
        lport_to_first_subport_mapping, MEDIA_LANE_MASK_KEY,
    )
    host = resolve_breakout_lanes(
        primary_port, port_attributes_dict,
        lport_to_first_subport_mapping, HOST_LANE_MASK_KEY,
    )
    host_by_media = defaultdict(list)
    for subport, media_lanes in media.lanes_by_port.items():
        if media_lanes:
            host_by_media[tuple(media_lanes)].extend(host.lanes_by_port.get(subport, []))
    data_path_anchors = {min(lanes) for lanes in host_by_media.values() if lanes}
    host_path_anchors = {min(lanes) for lanes in host.lanes_by_port.values() if lanes}
    errors = list(media.errors) + list(host.errors)

    for domain, lanes in (
        ("media", media.active_lanes),
        ("host", host.active_lanes),
    ):
        unsupported_lanes = sorted(lane for lane in lanes
                                   if lane > VDM_BANK_0_MAX_LANE)
        if unsupported_lanes:
            errors.append(
                "{} {} lane(s) {} exceed the current VDM Bank-0 "
                "limit {}".format(primary_port, domain, unsupported_lanes,
                                  VDM_BANK_0_MAX_LANE)
            )

    return VdmLaneDomains(
        media=media.active_lanes, host=host.active_lanes,
        data_path=sorted(data_path_anchors), host_path=sorted(host_path_anchors), errors=errors,
    )


def build_vdm_field_plan(
    port_attributes_dict, primary_ports, lport_to_first_subport_mapping,
):
    """Build reusable expected REAL_VALUE fields for each primary port."""
    plan_by_port = {}

    for port in primary_ports:
        lane_domains = resolve_vdm_lane_domains(
            port, port_attributes_dict, lport_to_first_subport_mapping,
        )
        errors = list(lane_domains.errors)
        vdm_attrs = port_attributes_dict[port][VDM_ATTRIBUTES_KEY]
        expected_fields, mapping_errors = _map_vdm_attributes_to_fields(
            vdm_attrs, OPERATIONAL_SUFFIX, lane_domains, port,
        )
        errors.extend(mapping_errors)

        if not any(name.endswith(OPERATIONAL_SUFFIX) for name in vdm_attrs):
            logger.info(
                "%s has no configured VDM observables; checking publication and freshness only",
                port,
            )

        max_age_min = parse_numeric(vdm_attrs.get("data_max_age_min"))
        if "data_max_age_min" not in vdm_attrs:
            errors.append("{} missing data_max_age_min in {}".format(port, VDM_ATTRIBUTES_KEY))
        elif max_age_min is None or not math.isfinite(max_age_min) or max_age_min <= 0:
            errors.append(
                "{} has invalid data_max_age_min {}; expected a finite positive number".format(
                    port, vdm_attrs.get("data_max_age_min"),
                )
            )
            max_age_min = None

        plan_by_port[port] = {
            "expected_fields": expected_fields,
            "lane_domains": lane_domains,
            "errors": errors,
            "max_age_min": max_age_min,
        }

    return plan_by_port


def read_vdm_real_values(duthost, ports):
    """Return current VDM REAL_VALUE rows for the requested ports."""
    return read_state_db_table_for_ports(duthost, ports, STATE_DB_REAL_VALUE_TABLE)


def validate_vdm_availability(
    duthost, primary_ports, non_primary_ports, rows, plan_by_port, now_utc=None,
):
    """Validate TC1 freshness, fields, and primary-only publication."""
    failures = []
    checked_fields = 0

    for port in primary_ports:
        plan = plan_by_port[port]
        expected_fields = plan["expected_fields"]
        port_failures = list(plan["errors"])
        row = rows.get(port)
        if row is not None:
            if not row:
                port_failures.append("REAL_VALUE row is missing")
            else:
                if plan["max_age_min"] is not None:
                    if now_utc is None:
                        now_utc = duthost.get_now_time(utc_timezone=True)
                    freshness = check_entry_freshness(
                        row, plan["max_age_min"], now_utc, table_name=STATE_DB_REAL_VALUE_TABLE,
                    )
                    port_failures.extend(freshness["failures"])
                for field, mapped_field in expected_fields.items():
                    value = parse_numeric(row.get(field))
                    if value is None or not math.isfinite(value):
                        port_failures.append(
                            "{} from {} is missing or non-numeric (raw={})".format(
                                field, mapped_field.source_attr, row.get(field),
                            )
                        )
                    else:
                        checked_fields += 1
        if port_failures:
            failures.append("{}:\n  {}".format(port, "\n  ".join(port_failures)))

    for port in non_primary_ports:
        if rows.get(port):
            failures.append(
                "{}: non-primary subport unexpectedly publishes {}".format(
                    port, STATE_DB_REAL_VALUE_TABLE,
                )
            )
    return failures, checked_fields


def validate_vdm_operational_ranges(duthost, primary_ports, rows, plan_by_port, now_utc=None):
    """Validate availability, freshness, and inclusive authored ranges."""
    failures, _ = validate_vdm_availability(
        duthost, primary_ports, [], rows, plan_by_port, now_utc=now_utc,
    )
    checked_fields = 0
    reported_range_errors = set()
    for port in primary_ports:
        row = rows.get(port)
        if row is None:
            failures.append("{}: could not read {} (namespace read failed)".format(
                port, STATE_DB_REAL_VALUE_TABLE,
            ))
        for field, mapped in plan_by_port[port]["expected_fields"].items():
            context = "{}: {} from {} ({} domain)".format(
                port, field, mapped.source_attr, mapped.lane_domain,
            )
            low, high, range_error = parse_min_max_range(mapped, attribute_key=VDM_ATTRIBUTES_KEY)
            if range_error:
                if (port, mapped.source_attr) not in reported_range_errors:
                    reported_range_errors.add((port, mapped.source_attr))
                    failures.append("{}: {}".format(port, range_error))
                continue
            value = parse_numeric(row.get(field)) if row else None
            if value is None or not math.isfinite(value):
                continue
            checked_fields += 1
            if not low <= value <= high:
                failures.append("{} actual={} (raw={!r}) outside expected [{}, {}]".format(
                    context, value, row[field], low, high,
                ))
    return failures, checked_fields


def build_vdm_threshold_plan(port_attributes_dict, primary_ports, field_plan):
    """Attach optional equality expectations to operational-range fields."""
    plans = {}
    for port in primary_ports:
        plan = field_plan[port]
        threshold_fields, errors = _map_vdm_attributes_to_fields(
            port_attributes_dict[port][VDM_ATTRIBUTES_KEY],
            THRESHOLD_SUFFIX, plan["lane_domains"], port,
        )
        matched = {
            field: mapped for field, mapped in threshold_fields.items()
            if field in plan["expected_fields"]
        }
        # Per-lane partial matches are fine; only an attribute with no matching field is an error.
        matched_attrs = {mapped.source_attr for mapped in matched.values()}
        for attr in sorted({mapped.source_attr for mapped in threshold_fields.values()} - matched_attrs):
            errors.append("{} has no matching {} attribute".format(attr, OPERATIONAL_SUFFIX))
        plans[port] = {
            "expected_fields": plan["expected_fields"],
            "threshold_fields": matched,
            "errors": list(plan["errors"]) + errors,
        }
    return plans


def read_vdm_thresholds(duthost, ports):
    """Dump each threshold table once per namespace."""
    ports = list(ports)
    rows_by_severity = {}
    errors = []
    for severity, table in VDM_THRESHOLD_TABLES:
        rows_by_severity[severity], table_errors = read_state_db_table_for_ports(duthost, ports, table)
        errors.extend(table_errors)
    return rows_by_severity, errors


def _parse_vdm_threshold_range(mapped):
    """Parse the configured severities; each value is a finite number or 'N/A'."""
    values = mapped.attr_value
    if not isinstance(values, dict):
        return {}, ["{} must define a severity dict (raw={!r})".format(mapped.source_attr, values)]
    if not values:
        return {}, ["{} must define at least one severity".format(mapped.source_attr)]
    thresholds = {}
    errors = []
    known_severities = {severity for severity, _ in VDM_THRESHOLD_TABLES}
    for severity in sorted(set(values) - known_severities):
        errors.append("{} has unknown severity {}".format(mapped.source_attr, severity))
    for severity, _ in VDM_THRESHOLD_TABLES:
        if severity not in values:
            continue
        raw_value = values[severity]
        if isinstance(raw_value, str) and raw_value.strip().upper() == "N/A":
            thresholds[severity] = "N/A"
            continue
        value = parse_numeric(raw_value)
        if value is None or not math.isfinite(value):
            errors.append("{} requires a finite number or N/A for {} (raw={!r})".format(
                mapped.source_attr, severity, raw_value,
            ))
        else:
            thresholds[severity] = value
    return ({}, errors) if errors else (thresholds, [])


def validate_vdm_thresholds(primary_ports, rows_by_severity, plan_by_port):
    """Compare all expectations and order only severities not marked N/A in inventory."""
    failures = []
    checked_fields = 0
    equality_checks = 0
    for port in primary_ports:
        plan = plan_by_port[port]
        port_failures = list(plan["errors"])
        unread_tables = []
        reported_config_attrs = set()
        for severity, table in VDM_THRESHOLD_TABLES:
            row = rows_by_severity[severity].get(port)
            if row is None:
                unread_tables.append(table)
            elif not row:
                port_failures.append("{} ({}): port row is missing".format(table, severity))
        if unread_tables:
            port_failures.append("namespace read failed for {}".format(", ".join(unread_tables)))
        for field, mapped in plan["expected_fields"].items():
            numeric = {}
            represented = 0
            for severity, table in VDM_THRESHOLD_TABLES:
                row = rows_by_severity[severity].get(port)
                if not row:
                    continue
                raw_value = row.get(field)
                context = "{} ({}) {} from {} (raw={!r})".format(
                    table, severity, field, mapped.source_attr, raw_value,
                )
                if field not in row:
                    port_failures.append("{}: field is missing".format(context))
                elif isinstance(raw_value, str) and raw_value.strip().upper() == "N/A":
                    represented += 1
                else:
                    value = parse_numeric(raw_value)
                    if value is None or not math.isfinite(value):
                        port_failures.append("{}: expected finite numeric value or N/A".format(context))
                    else:
                        numeric[severity] = value
                        represented += 1
            equality = plan["threshold_fields"].get(field)
            expected_values = {}
            if equality is not None:
                expected_values, config_errors = _parse_vdm_threshold_range(equality)
                if config_errors:
                    if equality.source_attr not in reported_config_attrs:
                        reported_config_attrs.add(equality.source_attr)
                        port_failures.extend(config_errors)
                    continue
            ordered = [
                (severity, numeric[severity]) for severity, _ in VDM_THRESHOLD_TABLES
                if severity in numeric and expected_values.get(severity) != "N/A"
            ]
            if represented == len(VDM_THRESHOLD_TABLES):
                if len(ordered) >= 2 or expected_values:
                    checked_fields += 1
                if len(ordered) < 2:
                    logger.debug(
                        "%s %s from %s: reduced threshold hierarchy coverage (%d applicable numeric severities)",
                        port, field, mapped.source_attr, len(ordered),
                    )
            for (low_name, low), (high_name, high) in zip(ordered, ordered[1:]):
                if low >= high:
                    port_failures.append(
                        "{} from {}: invalid hierarchy {}={} >= {}={} (tables {}, {})".format(
                            field, mapped.source_attr, low_name, low, high_name, high,
                            dict(VDM_THRESHOLD_TABLES)[low_name], dict(VDM_THRESHOLD_TABLES)[high_name],
                        )
                    )
            for severity, expected in expected_values.items():
                expected_live = 0.0 if expected == "N/A" else expected
                row = rows_by_severity[severity].get(port)
                raw_value = row.get(field) if row else None
                context = "{} ({}) {} from {} (raw={!r}, configured={!r}, expected={})".format(
                    dict(VDM_THRESHOLD_TABLES)[severity], severity, field,
                    equality.source_attr, raw_value, expected, expected_live,
                )
                if severity not in numeric:
                    port_failures.append("{}: authored threshold requires a finite numeric live value".format(context))
                else:
                    equality_checks += 1
                    if not math.isclose(numeric[severity], expected_live, rel_tol=THRESHOLD_REL_TOLERANCE):
                        port_failures.append("{}: threshold equality mismatch (rel_tol={})".format(
                            context, THRESHOLD_REL_TOLERANCE,
                        ))
        failures.extend("{}: {}".format(port, error) for error in port_failures)
    return failures, checked_fields, equality_checks


def build_vdm_consistency_plan(port_attributes_dict, primary_ports, field_plan):
    """Resolve timing and complete authored statistic families per primary."""
    plans = {}
    for port in primary_ports:
        attrs = port_attributes_dict[port][VDM_ATTRIBUTES_KEY]
        errors = list(field_plan[port]["errors"])
        count, count_error = parse_positive_int(
            "consistency_check_poll_count", attrs.get("consistency_check_poll_count"),
            minimum=2, attribute_key=VDM_ATTRIBUTES_KEY,
        )
        if count_error:
            errors.append(count_error)
        interval, interval_error = parse_positive_int(
            "max_update_time_sec", attrs.get("max_update_time_sec"),
            minimum=1, attribute_key=VDM_ATTRIBUTES_KEY,
        )
        if interval_error:
            errors.append(interval_error)
        checked_attrs = set()
        for mapped in field_plan[port]["expected_fields"].values():
            if mapped.source_attr in checked_attrs:
                continue
            checked_attrs.add(mapped.source_attr)
            _, _, range_error = parse_min_max_range(mapped, attribute_key=VDM_ATTRIBUTES_KEY)
            if range_error:
                errors.append(range_error)
        families = defaultdict(dict)
        for field in field_plan[port]["expected_fields"]:
            match = _STATISTIC_FIELD.fullmatch(field)
            if match:
                metric, kind, side, lane = match.groups()
                families["{}_{}{}".format(metric, side, lane)][kind] = field
        complete_families = {}
        for family, fields in sorted(families.items()):
            if all(kind in fields for kind in ("min", "avg", "max")):
                complete_families[family] = fields
            elif set(fields) != {"curr"}:
                logger.warning(
                    "%s %s: reduced statistic coherence coverage; authored kinds=%s",
                    port, family, sorted(fields),
                )
        plans[port] = {
            "poll_count": count,
            "interval_sec": interval,
            "statistic_families": complete_families,
            "errors": errors,
        }
    return plans


def collect_vdm_samples(duthost, primary_ports, consistency_plan):
    """Read a shared schedule; each primary consumes only its configured prefix."""
    sample_count = max(consistency_plan[port]["poll_count"] for port in primary_ports)
    interval_sec = max(consistency_plan[port]["interval_sec"] for port in primary_ports)
    samples_by_port = {port: [] for port in primary_ports}
    read_failures = []
    for index in range(sample_count):
        sample_ports = [port for port in primary_ports if index < consistency_plan[port]["poll_count"]]
        rows, errors = read_vdm_real_values(duthost, sample_ports)
        now_utc = duthost.get_now_time(utc_timezone=True)
        read_failures.extend("sample {}: {}".format(index + 1, error) for error in errors)
        for port in sample_ports:
            samples_by_port[port].append({"row": rows.get(port), "now_utc": now_utc})
        logger.info(
            "Collected VDM consistency sample %d/%d for %d primary port(s)",
            index + 1, sample_count, len(sample_ports),
        )
        if index + 1 < sample_count:
            time.sleep(interval_sec + UPDATE_ADVANCE_MARGIN_SEC)
    return samples_by_port, read_failures


def _validate_statistic_coherence(port, row, families):
    failures = []
    checked_families = 0
    for family, fields in families.items():
        values = {kind: parse_numeric(row.get(field)) for kind, field in fields.items()}
        # Availability/range validation reports missing and non-finite values.
        if any(values[kind] is None or not math.isfinite(values[kind]) for kind in ("min", "avg", "max")):
            continue
        checked_families += 1
        logger.debug("%s %s statistic tuple: %s", port, family, values)
        if not values["min"] <= values["avg"] <= values["max"]:
            failures.append("{}: {} has incoherent statistic tuple {} (expected min <= avg <= max)".format(
                port, family, values,
            ))
    return failures, checked_families


def validate_vdm_samples(duthost, primary_ports, samples_by_port, field_plan, consistency_plan):
    """Validate every sample at its observation time, including timestamp advancement."""
    failures = []
    checked_samples = 0
    checked_families = 0
    for port in primary_ports:
        plan = consistency_plan[port]
        port_samples = samples_by_port[port][:plan["poll_count"]]
        if len(port_samples) != plan["poll_count"]:
            failures.append("{}: expected {} samples, collected {}".format(
                port, plan["poll_count"], len(port_samples),
            ))
        previous_time = None
        previous_raw = None
        for index, sample in enumerate(port_samples, 1):
            row = sample["row"]
            sample_failures, _ = validate_vdm_operational_ranges(
                duthost, [port], {port: row}, field_plan, now_utc=sample["now_utc"],
            )
            raw_time = row.get(STATE_DB_UPDATE_TIME_FIELD) if row else None
            current_time = parse_update_time(raw_time)
            if previous_time is not None and current_time is not None and current_time <= previous_time:
                sample_failures.append("{}: {} did not advance (prev={!r}, curr={!r})".format(
                    port, STATE_DB_UPDATE_TIME_FIELD, previous_raw, raw_time,
                ))
            previous_time, previous_raw = current_time, raw_time
            if row:
                statistic_failures, count = _validate_statistic_coherence(
                    port, row, plan["statistic_families"],
                )
                sample_failures.extend(statistic_failures)
                checked_families += count
            failures.extend("sample {}: {}".format(index, failure) for failure in sample_failures)
            checked_samples += 1
    return failures, checked_samples, checked_families


def resolve_vdm_recovery_wait(port_attributes_dict, primary_ports):
    """Return ``(wait_sec, errors)``: the largest ``recovery_time_sec`` across primaries."""
    wait_sec = 0
    errors = []
    for port in primary_ports:
        value, error = parse_positive_int(
            "recovery_time_sec",
            port_attributes_dict[port][VDM_ATTRIBUTES_KEY].get("recovery_time_sec"),
            minimum=1, attribute_key=VDM_ATTRIBUTES_KEY,
        )
        if error:
            errors.append("{}: {}".format(port, error))
        else:
            wait_sec = max(wait_sec, value)
    return wait_sec, errors


def _not_published_after(primary_ports, rows, not_before):
    """Return primaries whose row predates ``not_before`` (DUT UTC, second resolution)."""
    failures = []
    for port in primary_ports:
        raw_time = (rows.get(port) or {}).get(STATE_DB_UPDATE_TIME_FIELD)
        published = parse_update_time(raw_time)
        # Missing rows and unparseable timestamps are reported by the availability check.
        if published is not None and published <= not_before:
            failures.append("{}: {} {!r} is not after the operation at {} UTC".format(
                port, STATE_DB_UPDATE_TIME_FIELD, raw_time, not_before,
            ))
    return failures


def poll_vdm_republished(duthost, primary_ports, field_plan, wait_sec, not_before=None, check_ranges=True,
                         label="VDM recovery"):
    """Poll until every primary is published after ``not_before`` with all authored fields.

    ``check_ranges`` also requires each field within its operational range; without it
    only presence, finite values, and freshness are required (e.g. while links are down).
    ``not_before`` is a DUT UTC time taken just before the operation; ``None`` checks the
    current publication only. Returns the failures left when ``wait_sec`` runs out.
    """
    def _check():
        rows, read_errors = read_vdm_real_values(duthost, primary_ports)
        failures = list(read_errors)
        if not_before is not None:
            failures += _not_published_after(primary_ports, rows, not_before)
        if check_ranges:
            port_failures, _ = validate_vdm_operational_ranges(duthost, primary_ports, rows, field_plan)
        else:
            port_failures, _ = validate_vdm_availability(duthost, primary_ports, [], rows, field_plan)
        return failures + port_failures

    return scenario_ops.poll_ports_recovered(_check, wait_sec, VDM_RECOVERY_POLL_INTERVAL_SEC, label)


def verify_vdm_recovered(duthost, port_attributes_dict, primary_ports, field_plan, wait_sec, not_before=None):
    """Confirm VDM recovered: republished after ``not_before``, fresh, and in range, then thresholds valid.

    Threshold tables are read once after the value poll. Returns aggregated failures.
    """
    failures = poll_vdm_republished(
        duthost, primary_ports, field_plan, wait_sec, not_before=not_before,
    )
    threshold_plan = build_vdm_threshold_plan(port_attributes_dict, primary_ports, field_plan)
    rows_by_severity, read_errors = read_vdm_thresholds(duthost, primary_ports)
    threshold_failures, _, _ = validate_vdm_thresholds(primary_ports, rows_by_severity, threshold_plan)
    return failures + read_errors + threshold_failures
