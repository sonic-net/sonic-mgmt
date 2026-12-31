
"""Utilities for interacting with configurable drop counters."""

import logging
import re
from collections import namedtuple

PORT_INGRESS_COUNTER_TYPE = "PORT_INGRESS_DROPS"
SWITCH_INGRESS_COUNTER_TYPE = "SWITCH_INGRESS_DROPS"

SUPPORTED_COUNTER_TYPES = [PORT_INGRESS_COUNTER_TYPE, SWITCH_INGRESS_COUNTER_TYPE]

_ParserParameters = namedtuple("_ParserParameters", ["leading_rows",
                                                     "header_rows",
                                                     "status_columns"])
_PARSER_PARAMETERS = {
    PORT_INGRESS_COUNTER_TYPE: _ParserParameters(leading_rows=0, header_rows=2, status_columns=2),
    SWITCH_INGRESS_COUNTER_TYPE: _ParserParameters(leading_rows=1, header_rows=2, status_columns=1)
}

_SHOW_CAPABILITIES = "show dropcounters capabilities"
_CREATE_COUNTER = "config dropcounters install {} {} {}"
_DELETE_COUNTER = "config dropcounters delete {}"
_ENABLE_GLOBAL_MONITOR = "config dropcounters enable-monitor"
_DISABLE_GLOBAL_MONITOR = "config dropcounters disable-monitor"
_ENABLE_COUNTER_MONITOR = (
    "config dropcounters enable-monitor -c {} -w {} "
    "-dct {} -ict {}"
)
_DISABLE_COUNTER_MONITOR = "config dropcounters disable-monitor -c {}"
_SHOW_CONFIGURATION = "show dropcounters configuration"
_SHOW_PERSISTENT_DROPS = "show dropcounters persistent-drops {}"

_CONFIG_DB_GLOBAL_MONITOR_STATUS = (
    "sonic-db-cli -s CONFIG_DB HGET 'DEBUG_DROP_MONITOR|CONFIG' status"
)
_CONFIG_DB_COUNTER_FIELD = (
    "sonic-db-cli -s CONFIG_DB HGET 'DEBUG_COUNTER|{}' {}"
)
_DROP_MONITOR_CLI_PROBE = "config dropcounters enable-monitor --help"
_FLEX_COUNTER_DB_MONITOR_PLUGIN = (
    "sonic-db-cli -s FLEX_COUNTER_DB HGET"
    " 'FLEX_COUNTER_GROUP_TABLE:DEBUG_MONITOR_COUNTER' PORT_PLUGIN_LIST"
)
_COUNTERS_DB_MONITOR_STAT_KEYS = (
    "sonic-db-cli -s COUNTERS_DB KEYS 'DEBUG_DROP_MONITOR_STATS|{}|*'"
)
_COUNTERS_DB_INCIDENT_COUNT = (
    "sonic-db-cli -s COUNTERS_DB LLEN 'DEBUG_DROP_MONITOR_STATS|{}|{}|incidents'"
)
_COUNTERS_DB_INCIDENT_CLEAR = (
    "sonic-db-cli -s --authenticate COUNTERS_DB DEL 'DEBUG_DROP_MONITOR_STATS|{}|{}|incidents'"
)
_COUNTERS_DB_FIRST_INCIDENT = (
    "sonic-db-cli -s COUNTERS_DB LINDEX 'DEBUG_DROP_MONITOR_STATS|{}|{}|incidents' 0"
)
_COUNTERS_DB_PREV_DROP_COUNT = (
    "sonic-db-cli -s COUNTERS_DB HGET 'DEBUG_DROP_MONITOR_STATS|{}|{}' prev_drop_count"
)
_DUT_UNIX_TIME = "date +%s"


def get_device_capabilities(dut):
    """
    Fetch the drop counter capabilities for the given device.

    Args:
        dut (SonicHost): The device to query for drop counter capabilities.

    Returns:
        A Dictionary containing 1) A Dictionary that maps from supported counter types to the
        number of support counters of that type, and 2) a Dictionary that maps from supported
        counter types to drop reasons that are supported for that type.

        If drop counters are not supported on this device, then an empty dictionary will be
        returned, like this: `{"counters": {}, "reasons": {}}`.

        If any other error occurs, then None will be returned.

    """

    output = dut.command(_SHOW_CAPABILITIES)

    if output["rc"] == 2:
        return {"counters": {}, "reasons": {}}
    elif output["rc"]:
        return None

    if "does not support drop counters" in output["stdout"]:
        return {"counters": {}, "reasons": {}}

    if dut.is_multi_asic:
        return _get_multi_asic_device_capabilities(output)

    counters = {}
    reasons = {}

    # Delete the header.
    output = output["stdout_lines"][2:]

    # Extract the supported counter types and quantities from the first
    # part of the output. We'll parse until we hit the empty line.
    line = output.pop(0)
    while line:
        line = line.split()

        counters[line[0]] = int(line[1])
        reasons[line[0]] = []
        line = output.pop(0)

    # Extract the supported drop reasons from the second part of the output.
    curr_type = []
    for line in output:
        if not line:
            continue
        elif line in counters:
            curr_type = reasons[line]
        else:
            curr_type.append(line.strip())

    return {"counters": counters, "reasons": reasons}


def create_drop_counter(dut, counter_name, counter_type, drop_reasons):
    """
    Create a drop counter on the target device.

    Args:
        dut (SonicHost): The target device.
        counter_name (str): The name of the counter to be created.
        counter_type (str): The type of counter to create.
        drop_reasons (List[str]): The drop reasons to add to the counter.

    Raises:
        RunAnsibleModuleFail: If the given counter name is already in use.

    """
    dut.command(_CREATE_COUNTER.format(counter_name, counter_type, ",".join(drop_reasons)))


def delete_drop_counter(dut, counter_name):
    """
    Delete the drop counter from the target device.

    Args:
        dut (SonicHost): The target device.
        counter_name (str): The name of the counter to be created.

    """
    dut.command(_DELETE_COUNTER.format(counter_name))


def get_drop_counts(dut, counter_type, counter_name, interface):
    """
    Get the count for a given counter on a given interface.

    Note:
        For SWITCH level counters on multi-ASIC devices, "interface" selects the ingress ASIC.
        The "interface" field is ignored for SWITCH level counters on single-ASIC devices.

    Args:
        dut (SonicHost): The target device.
        counter_type (str): The type of counter being queried.
        counter_name (str): The name of the counter to query.
        interface (str): The interface to query.

    Returns:
        The number of drops on the specified counter, or "None" if the counter type is not
        supported or the counter is not found.

    """
    if counter_type not in SUPPORTED_COUNTER_TYPES:
        return None

    bind_point = interface if "PORT" in counter_type else dut.hostname

    if dut.is_multi_asic:
        counts = _get_multi_asic_drop_counts(dut, counter_type, interface)
    else:
        output = dut.command("show dropcounters counts -t {}".format(counter_type))["stdout_lines"]
        counts = _parse_drop_counts(counter_type, output)

    # A counter only shows up in the output once it has been installed in hardware.
    # Return None (as this function documents) instead of raising TypeError, so callers
    # can retry and then fail with a meaningful message.
    count = counts.get(bind_point.upper(), {}).get(counter_name)
    if count is None:
        logging.warning("Counter %s not found for %s in '%s' counts: %s",
                        counter_name, bind_point.upper(), counter_type, counts)
        return None

    return int(count)


def enable_global_monitor(dut):
    return dut.command(_ENABLE_GLOBAL_MONITOR)


def disable_global_monitor(dut):
    return dut.command(_DISABLE_GLOBAL_MONITOR)


def enable_counter_monitor(
    dut,
    counter_name,
    window,
    drop_count_threshold,
    incident_count_threshold,
):
    return dut.command(
        _ENABLE_COUNTER_MONITOR.format(
            counter_name,
            window,
            drop_count_threshold,
            incident_count_threshold,
        )
    )


def disable_counter_monitor(dut, counter_name):
    return dut.command(_DISABLE_COUNTER_MONITOR.format(counter_name))


def show_dropcounter_configuration(dut):
    return dut.command(_SHOW_CONFIGURATION)


def show_persistent_drops(dut, counter_name):
    return dut.command(_SHOW_PERSISTENT_DROPS.format(counter_name), module_ignore_errors=True)


def get_global_monitor_status(dut):
    return dut.command(_CONFIG_DB_GLOBAL_MONITOR_STATUS)["stdout"].strip()


def get_counter_config_field(dut, counter_name, field):
    return dut.command(_CONFIG_DB_COUNTER_FIELD.format(counter_name, field))["stdout"].strip()


def _checked_stdout(dut, command, description):
    """
    Run a query on the DUT and return its stripped stdout, raising when the command itself
    failed.

    The monitor state is only ever read to decide whether an incident is present or has
    been purged. Treating a failed query as empty output would turn "the DUT could not
    answer" into "there are no incidents", which silently satisfies exactly the assertions
    these tests rely on, so failures are surfaced instead.
    """
    output = dut.command(command, module_ignore_errors=True)
    if output["rc"] != 0:
        raise RuntimeError("{} failed (rc={}): {}".format(
            description, output["rc"], output.get("stderr", "").strip()))
    return output["stdout"].strip()


def get_incident_count(dut, counter_name, port):
    """
    Get the number of currently tracked (i.e. not yet outside the configured window)
    incidents for a given counter/port pair.
    """
    description = "Reading the incident count for {}/{}".format(counter_name, port)
    stdout = _checked_stdout(
        dut, _COUNTERS_DB_INCIDENT_COUNT.format(counter_name, port), description)
    # LLEN reports 0 for a missing key, so a non-numeric answer means the query did not
    # actually run and must not be rounded down to "no incidents".
    if not stdout.isdigit():
        raise RuntimeError("{} returned a non-numeric response: {!r}".format(description, stdout))
    return int(stdout)


def get_first_incident_timestamp(dut, counter_name, port):
    """
    Unix timestamp (DUT clock) of the oldest tracked incident, or None when there is none.

    The monitor stamps incidents using the Redis clock on the DUT, so this is the only
    sound reference point for reasoning about when the configured window expires.
    """
    stdout = _checked_stdout(
        dut, _COUNTERS_DB_FIRST_INCIDENT.format(counter_name, port),
        "Reading the oldest incident timestamp for {}/{}".format(counter_name, port))
    return int(stdout) if stdout else None


def get_monitor_prev_drop_count(dut, counter_name, port):
    """
    The drop count the monitor recorded for this counter/port on its most recent poll.

    The plugin rewrites this field on every poll, so a change in its value is proof that a
    poll has completed. An empty response is legitimate here: the field does not exist
    until the monitor has polled the port for the first time.
    """
    stdout = _checked_stdout(
        dut, _COUNTERS_DB_PREV_DROP_COUNT.format(counter_name, port),
        "Reading prev_drop_count for {}/{}".format(counter_name, port))
    return int(stdout) if stdout else 0


def clear_monitor_incidents(dut, counter_name, port):
    """Clear tracked incidents for this counter/port and verify the list is empty."""
    description = "Clearing monitor incidents for {}/{}".format(counter_name, port)
    _checked_stdout(dut, _COUNTERS_DB_INCIDENT_CLEAR.format(counter_name, port), description)
    if get_incident_count(dut, counter_name, port) != 0:
        raise RuntimeError("{} did not empty the incident list".format(description))


def get_dut_unix_timestamp(dut):
    """Current unix time on the DUT, i.e. the same clock the monitor stamps incidents with."""
    return int(_checked_stdout(dut, _DUT_UNIX_TIME, "Reading the DUT clock"))


def is_drop_monitor_supported(dut):
    """
    Check whether the DUT supports the configurable drop counter monitor feature.

    Two independent things have to be in place, and either can be missing on an image
    that predates the feature or on a platform that does not build it in:

    1. The `config dropcounters enable-monitor` CLI, provided by sonic-utilities.
    2. The monitor plugin itself: orchagent loads drop_monitor.lua at start up and
       registers its SHA as PORT_PLUGIN_LIST on the DEBUG_MONITOR_COUNTER flex
       counter group.

    Returns:
        A (supported, reason) tuple. `reason` is an empty string when supported, and
        otherwise explains which part is missing, for use as a skip message.
    """
    cli = dut.command(_DROP_MONITOR_CLI_PROBE, module_ignore_errors=True)
    if cli["rc"] != 0:
        return False, "the 'config dropcounters enable-monitor' CLI is not available"

    plugin = dut.command(_FLEX_COUNTER_DB_MONITOR_PLUGIN, module_ignore_errors=True)
    if plugin["rc"] != 0 or not plugin["stdout"].strip():
        return False, ("orchagent did not register the drop monitor plugin "
                       "(DEBUG_MONITOR_COUNTER has no PORT_PLUGIN_LIST)")

    return True, ""


def get_monitored_ports(dut, counter_name):
    """
    Get the set of DUT ports that the drop monitor is actually polling.
    """
    output = dut.command(_COUNTERS_DB_MONITOR_STAT_KEYS.format(counter_name),
                         module_ignore_errors=True)
    ports = set()
    for key in output.get("stdout_lines", []):
        fields = key.strip().split("|")
        # Skip the per-port incident lists: <table>|<counter>|<port>|incidents
        if len(fields) == 3:
            ports.add(fields[2])
    return ports


def _parse_drop_counts(counter_type, counts_output):
    leading_rows = _PARSER_PARAMETERS[counter_type].leading_rows
    header_rows = _PARSER_PARAMETERS[counter_type].header_rows
    status_columns = _PARSER_PARAMETERS[counter_type].status_columns

    # Skip any leading rows in the output
    trimmed_output = counts_output[leading_rows:]

    # Skip over the status columns to get the counter names
    counter_names = trimmed_output[0].split()[status_columns:]

    # Skip over the header rows to get to the actual counts
    interface_counts = trimmed_output[header_rows:]

    counts_dict = {}
    for row in interface_counts:
        tokens = row.split()

        interface = tokens[0].upper()
        counts_dict[interface] = {}

        # Skip over the status columns so the counter names and drop counts line up
        drop_counts = tokens[status_columns:]

        for i in range(len(drop_counts)):   # pylint: disable=consider-using-enumerate
            counts_dict[interface][counter_names[i]] = drop_counts[i]

    return counts_dict


def _get_multi_asic_device_capabilities(output):
    # Each ASIC prints its own capability table and supported reasons.
    blocks = re.split(r"^For namespace:.*$", output["stdout"], flags=re.MULTILINE)
    capabilities = [_parse_asic_capabilities(block.strip().splitlines())
                    for block in blocks if block.strip()]

    if not capabilities:
        return None

    # The install command runs on all ASICs, so require common support.
    common = capabilities[0]
    for capability in capabilities[1:]:
        for counter_type in list(common["counters"]):
            if counter_type not in capability["counters"]:
                del common["counters"][counter_type]
                del common["reasons"][counter_type]
                continue
            common["counters"][counter_type] = min(
                common["counters"][counter_type], capability["counters"][counter_type])
            common["reasons"][counter_type] = [
                reason for reason in common["reasons"][counter_type]
                if reason in capability["reasons"][counter_type]]
    return common


def _parse_asic_capabilities(output):
    counters = {}
    reasons = {}

    # Delete the header.
    output = output[2:]

    # Extract the supported counter types and quantities from the first
    # part of the output. We'll parse until we hit the empty line.
    line = output.pop(0)
    while line:
        line = line.split()

        counters[line[0]] = int(line[1])
        reasons[line[0]] = []
        line = output.pop(0)

    # Extract the supported drop reasons from the second part of the output.
    curr_type = []
    for line in output:
        if not line:
            continue
        elif line in counters:
            curr_type = reasons[line]
        else:
            curr_type.append(line.strip())

    return {"counters": counters, "reasons": reasons}


def _get_multi_asic_drop_counts(dut, counter_type, interface):
    command = "show dropcounters counts -t {}".format(counter_type)
    if counter_type == SWITCH_INGRESS_COUNTER_TYPE:
        # Switch-level rows share the DUT hostname; read the receiving ASIC.
        asic = dut.get_port_asic_instance(interface)
        command += " " + asic.cli_ns_option
    output = dut.command(command)["stdout_lines"]
    return _parse_multi_asic_drop_counts(counter_type, output)


def _parse_multi_asic_drop_counts(counter_type, counts_output):
    status_columns = _PARSER_PARAMETERS[counter_type].status_columns
    header = "IFACE" if "PORT" in counter_type else "DEVICE"
    counter_names = None
    counts_dict = {}
    for row in counts_output:
        tokens = row.split()
        if not tokens or tokens[0].startswith("-"):
            continue
        if tokens[0] == header:
            # Each ASIC repeats the header; column names can differ by ASIC.
            counter_names = tokens[status_columns:]
            continue

        interface = tokens[0].upper()
        counts_dict[interface] = {}

        # Skip over the status columns so the counter names and drop counts line up
        drop_counts = tokens[status_columns:]

        for i in range(len(drop_counts)):   # pylint: disable=consider-using-enumerate
            counts_dict[interface][counter_names[i]] = drop_counts[i]

    return counts_dict
