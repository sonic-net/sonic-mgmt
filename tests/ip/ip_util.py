import random
import re
import logging

logger = logging.getLogger(__name__)

# Placeholder value emitted by portstat / intfstat when a counter has not
# been populated in COUNTERS_DB yet (e.g. immediately after clearing counters).
UNAVAILABLE_COUNTER_VALUE = "N/A"


def _format_counter_label(iface=None, column=None):
    if iface is not None and column is not None:
        return "Counter '{}' on '{}'".format(column, iface)
    if column is not None:
        return "Counter '{}'".format(column)
    if iface is not None:
        return "Counter on '{}'".format(iface)
    return "Counter"


def parse_optional_int_counter(value, iface=None, column=None):
    """Parse a counter cell from portstat/intfstat output into int or None.

    Returns None only when the cell is the exact 'N/A' placeholder emitted
    while COUNTERS_DB is not yet populated. Raises ValueError for None, empty
    strings, other non-numeric placeholders (which indicate a column misparse),
    or malformed values.
    """
    if value is None:
        raise ValueError("{} is None".format(_format_counter_label(iface, column)))
    cleaned = str(value).strip().replace(",", "")
    if cleaned == UNAVAILABLE_COUNTER_VALUE:
        return None
    if not cleaned:
        raise ValueError("{} is empty".format(_format_counter_label(iface, column)))
    try:
        return int(cleaned)
    except ValueError as exc:
        raise ValueError(
            "{} has invalid value {!r}".format(_format_counter_label(iface, column), value)
        ) from exc


def require_int_counter(value, iface=None, column=None):
    """Parse a counter cell and require a numeric int value.

    Raises ValueError with interface/column context if the counter is 'N/A'
    or malformed so callers never silently treat unavailable counters as 0.
    """
    parsed = parse_optional_int_counter(value, iface=iface, column=column)
    if parsed is None:
        raise ValueError("{} is {}".format(_format_counter_label(iface, column), UNAVAILABLE_COUNTER_VALUE))
    return parsed


def are_counters_numeric(counter_out, iface_columns):
    """Return True iff every (iface, column) pair has a numeric counter value.

    Returns False if any requested cell is 'N/A' (transiently unavailable).
    Raises KeyError/ValueError if a requested cell is missing or malformed.
    """
    for iface, column in iface_columns:
        if parse_optional_int_counter(counter_out[iface][column], iface=iface, column=column) is None:
            return False
    return True


def sum_ifaces_counts(counter_out, ifaces, column):
    if len(ifaces) == 0:
        return 0
    if len(ifaces) == 1:
        iface = ifaces[0]
        return require_int_counter(counter_out[iface][column], iface=iface, column=column)
    return sum(require_int_counter(counter_out[iface][column], iface=iface, column=column) for iface in ifaces)


def parse_interfaces(output_lines, pc_ports_map):
    """
    Parse the interfaces from 'show ip route' into an array
    """
    route_targets = []
    ifaces = []
    output_lines = output_lines[3:]

    for item in output_lines:
        match = re.search(r"(Ethernet\d+|PortChannel\d+)", item)
        if match:
            route_targets.append(match.group(0))

    for route_target in route_targets:
        if route_target.startswith("Ethernet"):
            ifaces.append(route_target)
        elif route_target.startswith("PortChannel") and route_target in pc_ports_map:
            ifaces.extend(pc_ports_map[route_target])

    return route_targets, ifaces


def random_mac():
    return "02:00:00:%02x:%02x:%02x" % (random.randint(0, 255),
                                        random.randint(0, 255),
                                        random.randint(0, 255))
