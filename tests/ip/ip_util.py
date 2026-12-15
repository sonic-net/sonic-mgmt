import random
import re
import logging

from tests.common.portstat_utilities import parse_portstat
from tests.common.utilities import parse_rif_counters, wait_until

logger = logging.getLogger(__name__)

# Placeholder value emitted by portstat / intfstat when a stat key is absent
# from COUNTERS_DB (either not yet populated by the counter poller, or
# unsupported on the platform).
UNAVAILABLE_COUNTER_VALUE = "N/A"

# Bounded timeout for waiting until post-wait portstat/RIF counters are
# populated (non-'N/A') before evaluating assertions.
COUNTER_READY_TIMEOUT = 10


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
    when a stat key is absent from COUNTERS_DB (either not yet polled or
    unsupported on the platform; strict reads fail if it stays 'N/A'). Raises
    ValueError for None, empty strings, other non-numeric placeholders (which
    indicate a column misparse), or malformed values.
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

    Returns False if any requested cell is 'N/A' (absent from COUNTERS_DB).
    Raises KeyError/ValueError if a requested cell is missing or malformed.
    """
    for iface, column in iface_columns:
        if parse_optional_int_counter(counter_out[iface][column], iface=iface, column=column) is None:
            return False
    return True


def read_counters_when_ready(duthost, portstat_checks, rif_support=False, rif_checks=(),
                             timeout=COUNTER_READY_TIMEOUT):
    """Read portstat (and optional RIF) counters, polling briefly if any
    required cell is transiently 'N/A'.

    Publishes both portstat and RIF snapshots only after both reads succeed in
    the same poll iteration so a failed RIF read cannot pair fresh port
    counters with a stale RIF table. If any required counter stays 'N/A' past
    timeout, the caller's strict require_int_counter / sum_ifaces_counts read
    raises ValueError naming the exact counter and interface.
    """
    snapshot = {"portstat": None, "rif": None}
    last_error = [None]

    def _poll():
        try:
            portstat_out = parse_portstat(duthost.command("portstat")["stdout_lines"])
            rif_counter_out = None
            if rif_support:
                rif_counter_out = parse_rif_counters(
                    duthost.command("show interfaces counters rif")["stdout_lines"])
        except Exception as exc:
            last_error[0] = exc
            raise
        snapshot["portstat"] = portstat_out
        snapshot["rif"] = rif_counter_out
        if not are_counters_numeric(portstat_out, portstat_checks):
            return False
        if rif_support and rif_checks and not are_counters_numeric(rif_counter_out, rif_checks):
            return False
        return True

    if not wait_until(timeout, 1, 0, _poll):
        if snapshot["portstat"] is None or (rif_support and snapshot["rif"] is None):
            raise RuntimeError(
                "Failed to read counter snapshot within {}s timeout (last error: {!r})".format(
                    timeout, last_error[0]
                )
            ) from last_error[0]
        logger.warning("Counters remained 'N/A' after %ss timeout", timeout)
    return snapshot["portstat"], snapshot["rif"]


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
