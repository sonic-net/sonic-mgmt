"""Centralized sfputil / show CLI command wrappers for transceiver tests.

Lives at the location reserved by
``docs/testplan/transceiver/diagrams/file_organization.md`` for
"CLI command wrappers (sfputil, config interface)".

Two layers, both driven from the same source of truth for command spelling:

1. **Command-string builders** (``*_cmd``) — pure string assembly, no I/O.
   Useful when the caller needs the raw command (e.g. to embed in a
   bash script run on the DUT, or to inspect the raw output rather
   than the parsed form).

2. **Parsed wrappers** — run the command on the DUT with
   ``module_ignore_errors=True``, check rc, check non-empty stdout,
   feed it through the appropriate ``cli_parser_helper`` parser, and
   return a ``(parsed, err)`` tuple.

   ``err`` is ``None`` on success.  On any rc / empty / parse failure it
   is a short, single-line string describing the failure with rc and
   stderr context, so the caller can write:

       fields, err = cli_helpers.sfputil_show_eeprom(duthost, port)
       if err:
           all_failures.append(f"{port}: {err}")
           continue

   matching the per-port aggregation pattern used across the
   transceiver test suite.

The wrappers intentionally do NOT raise on command failure — every
transceiver test aggregates per-port failures into a single
``pytest.fail`` at the end, and an exception inside the loop would
short-circuit that pattern.
"""
import json
import time

from tests.transceiver.common.cli_parser_helper import (
    parse_fwversion,
    parse_hexdump,
    parse_lpmode,
    parse_read_eeprom,
    RC_FAILURE,
)
# parse_eeprom is the pre-existing baseline parser and stays in utils/.
from tests.transceiver.utils.cli_parser_helper import parse_eeprom


# ──────────────────────────────────────────────────────────────────────
# Command-string prefixes — single source of truth for command spelling
#
# Convention: NO ``sudo`` prefix on sfputil invocations.  ``sfputil`` is a
# Click wrapper that handles privilege escalation internally on the
# platforms the transceiver suite runs on, and ``tests/transceiver/common/
# prerequisites.py`` (which uses bare ``sfputil show presence``) is the
# pre-existing convention in this tree.  Picking the bare form here means
# a testbed without passwordless sudo behaves uniformly across the entire
# suite instead of silently splitting "works" from "fails" along the
# sudo-vs-bare seam.  If a future subcommand genuinely needs sudo for raw
# I2C access, prepend it on that single wrapper (not blanket-applied
# here).
# ──────────────────────────────────────────────────────────────────────

SFPUTIL_SHOW_EEPROM = "sfputil show eeprom"
SFPUTIL_SHOW_EEPROM_HEXDUMP = "sfputil show eeprom-hexdump"
SFPUTIL_READ_EEPROM = "sfputil read-eeprom"
SFPUTIL_SHOW_FWVERSION = "sfputil show fwversion"
SFPUTIL_SHOW_PRESENCE = "sfputil show presence"
SFPUTIL_RESET = "sfputil reset"
SFPUTIL_SHOW_LPMODE = "sfputil show lpmode"
SFPUTIL_LPMODE = "sfputil lpmode"
SHOW_TRANSCEIVER_INFO = "show interfaces transceiver info"
SHOW_TRANSCEIVER_PRESENCE = "show interfaces transceiver presence"
SFPUTIL_FIRMWARE_DOWNLOAD = "sfputil firmware download"
SFPUTIL_FIRMWARE_RUN = "sfputil firmware run"
SFPUTIL_FIRMWARE_COMMIT = "sfputil firmware commit"

# Max characters of stdout/stderr echoed into a failure message.  Some sfputil
# errors dump the full 500+ port list, which would bury the failure summary in
# the terminal; 200 chars is enough to carry the actual error line (e.g.
# "Error: invalid port ..." / "Root privileges are required") while keeping the
# aggregated per-port failure report readable.
CLI_ERROR_DETAIL_MAX_CHARS = 200
TIMEOUT_RC = 124
FW_RUN_DELAY_SEC = 10

# Success markers for the firmware sfputil commands
FW_DOWNLOAD_SUCCESS_MARKER = "Firmware download complete success"
FW_RUN_SUCCESS_MARKER = "Firmware run in mode=0 success"
FW_COMMIT_SUCCESS_MARKER = "Firmware commit successful"
SFPUTIL_RESET_SUCCESS_MARKER = "OK"
SFPUTIL_LPMODE_SUCCESS_MARKER = "OK"
FW_DOWNLOAD_INTERRUPT_SIGNALS = {"sigkill": 9}


# ──────────────────────────────────────────────────────────────────────
# Multi-ASIC namespace support
#
# The DB-backed ``show interfaces transceiver`` command takes a namespace;
# they accept a ``namespace`` kwarg and
# emit ``-n <ns>`` when it is truthy (``asicN``, from e.g.
# ``duthost.get_namespace_from_asic_id`` / ``asichost.namespace``).  On a
# single-ASIC DUT the value is ``None``/``""`` and no flag is emitted, so the
# command stays byte-identical to the pre-namespace form.  Both commands' ``-n``
# is a Choice type that rejects an unknown value (on a single-ASIC DUT the only
# valid choice is the empty string), hence emitting the flag only when truthy.
#
# The ``sfputil`` family takes NO namespace argument: sfputil reaches the SFP via
# the platform API (global logical-port map) and resolves the correct ASIC's
# hardware from the port name alone, so no ASIC scoping is needed.  (Note
# ``sfputil read-eeprom``/``eeprom-hexdump`` do use ``-n``, but it is the
# ``--page`` option, unrelated to namespaces.)
# ──────────────────────────────────────────────────────────────────────


def _ns_flag(namespace):
    """Return ``" -n <namespace>"`` for a truthy namespace, else ``""``."""
    return f" -n {namespace}" if namespace else ""


def _as_decimal_int(value):
    """Coerce ``value`` (an int or a ``"0x.."``/decimal string) to an int.

    ``sfputil read-eeprom``'s ``-o/--offset`` and ``-s/--size`` are
    ``click.IntRange`` options that accept only decimal integers (unlike
    ``-n/--page``, which takes hex), so a hex string like ``"0x5C"`` from an
    SFF-8472 callsite must be normalized before interpolation.  ``int(value, 0)``
    parses both ``"0x5C"`` (hex) and ``"92"`` (decimal); an int passes through.
    """
    return value if isinstance(value, int) else int(value, 0)


# ──────────────────────────────────────────────────────────────────────
# Command-string builders (pure string assembly, no I/O)
# ──────────────────────────────────────────────────────────────────────


def sfputil_show_eeprom_cmd(port=None, dom=False):
    """Return ``sfputil show eeprom [-d]`` (all ports) or ``... -p <port>``.

    DOM has no CLI subcommand of its own; ``-d/--dom`` appends the Digital
    Optical Monitoring values to the EEPROM dump.
    """
    cmd = SFPUTIL_SHOW_EEPROM + (" -d" if dom else "")
    return f"{cmd} -p {port}" if port else cmd


def sfputil_show_eeprom_hexdump_cmd(port, page=None):
    """Return ``sfputil show eeprom-hexdump -p <port>`` with optional ``-n <page>``."""
    cmd = f"{SFPUTIL_SHOW_EEPROM_HEXDUMP} -p {port}"
    if page is not None:
        cmd += f" -n {page}"
    return cmd


def sfputil_read_eeprom_cmd(port, *, offset, size, page=None, wire_addr=None):
    """Return ``sfputil read-eeprom -p <port> [--wire-addr <A0h|A2h>] -n <page> -o <off> -s <sz>``.

    ``-n/--page`` is a ``required=True`` option on ``sfputil read-eeprom``, so it
    is ALWAYS emitted (defaulting to page 0 when ``page`` is None) — even for a
    ``--wire-addr`` read.  The SFF-8472 A0h/A2h path in particular needs both
    ``--wire-addr`` and ``-n 0`` together (``get_overall_offset_sff8472``
    requires ``page == 0``), so ``wire_addr`` and ``page`` are emitted alongside
    each other rather than as alternatives.

    ``offset`` and ``size`` may be passed as ints or hex strings (e.g.
    ``"0x5C"``); they are normalized to decimal because ``-o/--offset`` and
    ``-s/--size`` are decimal-only ``IntRange`` options.
    """
    cmd = f"{SFPUTIL_READ_EEPROM} -p {port}"
    if wire_addr is not None:
        cmd += f" --wire-addr {wire_addr}"
    # offset/size go to -o/-s (decimal-only IntRange); normalize hex strings.
    cmd += (
        f" -n {0 if page is None else page}"
        f" -o {_as_decimal_int(offset)} -s {_as_decimal_int(size)}"
    )
    return cmd


def sfputil_show_fwversion_cmd(port):
    """Return ``sfputil show fwversion <port>``."""
    return f"{SFPUTIL_SHOW_FWVERSION} {port}"


def sfputil_show_presence_cmd(port=None):
    """Return ``sfputil show presence`` (all ports) or ``... -p <port>``."""
    return f"{SFPUTIL_SHOW_PRESENCE} -p {port}" if port else SFPUTIL_SHOW_PRESENCE


def show_interfaces_transceiver_info_cmd(port=None, namespace=None):
    """Return ``show interfaces transceiver info [-n <ns>] [<port>]``."""
    cmd = SHOW_TRANSCEIVER_INFO + _ns_flag(namespace)
    if port:
        cmd += f" {port}"
    return cmd


def show_interfaces_transceiver_presence_cmd(port=None, namespace=None):
    """Return ``show interfaces transceiver presence [-n <ns>] [<port>]``."""
    cmd = SHOW_TRANSCEIVER_PRESENCE + _ns_flag(namespace)
    if port:
        cmd += f" {port}"
    return cmd


# ──────────────────────────────────────────────────────────────────────
# Parsed wrappers (run + rc check + empty check + parse → (parsed, err))
# ──────────────────────────────────────────────────────────────────────


def _error_detail(result):
    """Build a truncated ``stdout: ...; stderr: ...`` detail from a command result.

    sfputil (and the CDB python snippet) write error text to STDOUT on a
    non-zero exit, so both streams are surfaced; each is truncated to
    ``CLI_ERROR_DETAIL_MAX_CHARS`` because some sfputil errors dump the full
    500+ port list.
    """
    stdout = " ".join(result.get("stdout_lines") or []).strip()
    stderr = (result.get("stderr") or "").strip()
    parts = []
    if stdout:
        parts.append(f"stdout: {stdout[:CLI_ERROR_DETAIL_MAX_CHARS]}")
    if stderr:
        parts.append(f"stderr: {stderr[-CLI_ERROR_DETAIL_MAX_CHARS:]}")
    return "; ".join(parts) if parts else "no stdout/stderr"


def _run_and_parse(duthost, cmd, parser=None):
    """Shared run + rc + empty + parse pipeline.

    Returns ``(parsed, err)``:
      - ``(parser(stdout_lines), None)`` on success when ``parser`` is given
      - ``(stdout_lines, None)`` on success when ``parser`` is None
      - ``(None, "<cmd> failed with rc=... (stdout: ...)")`` on non-zero rc
      - ``(None, "<cmd> returned empty output")`` when stdout is empty

    ``cmd`` is echoed verbatim into the error message, so it doubles as the
    human-readable label (e.g. ``sfputil show eeprom -p Ethernet0``).

    sfputil writes its error text to STDOUT (not stderr) on a non-zero exit —
    verified on hardware: ``Error: invalid port ...`` and ``Root privileges are
    required`` both land on stdout with an empty stderr.  The failure message
    therefore surfaces stdout (and stderr too, for any command that does use
    it); both are truncated because some sfputil errors dump the full 500+ port
    list.

    Contract note: on rc 0 this intentionally does NOT gate on the parser
    recognizing any rows — non-zero rc and empty stdout are the only failure
    signals here.  A command that exits 0 while printing an unparseable error
    banner returns ``(parser(stdout_lines), None)`` (typically an empty / rowless
    result); catching that is the caller's responsibility via the suite-wide
    per-port aggregation — the per-port tests treat a missing ``parsed[port]`` /
    field as a failure, and TC8 (``test_error_handling.py``) compares the parsed
    status against the exact ``"Not present"`` / ``"SFP EEPROM not detected"``
    tokens.  Keeping the "recognized row" check in the callers lets this pipeline
    stay generic across the CLIs' differing output shapes.
    """
    result = duthost.command(cmd, module_ignore_errors=True)
    if result.get("rc", RC_FAILURE) != 0:
        return None, f"{cmd} failed with rc={result.get('rc')} ({_error_detail(result)})"
    stdout_lines = result.get("stdout_lines", [])
    if not stdout_lines:
        return None, f"{cmd} returned empty output"
    if parser is None:
        return stdout_lines, None
    return parser(stdout_lines), None


def sfputil_show_eeprom(duthost, port=None):
    """Run ``sfputil show eeprom [-p <port>]`` → ``(eeprom_by_port_dict, err)``.

    Output shape: ``{port_name: {cli_field: value}}`` via ``parse_eeprom``.
    """
    cmd = sfputil_show_eeprom_cmd(port)
    return _run_and_parse(duthost, cmd, parse_eeprom)


def sfputil_show_eeprom_hexdump(duthost, port, page=None):
    """Run ``sfputil show eeprom-hexdump -p <port> [-n <page>]`` → ``(section_dict, err)``.

    Output shape: section-keyed byte map via ``parse_hexdump`` (e.g.
    ``{"upper_page_00": {byte_offset: byte_value}, ...}``).
    """
    cmd = sfputil_show_eeprom_hexdump_cmd(port, page)
    return _run_and_parse(duthost, cmd, parse_hexdump)


def sfputil_read_eeprom(duthost, port, *, offset, size, page=None, wire_addr=None):
    """Run ``sfputil read-eeprom -p <port> ...`` → ``({offset: byte_int}, err)``.

    See ``sfputil_read_eeprom_cmd`` for the argument semantics.  ``page`` and
    ``wire_addr`` are NOT mutually exclusive: ``-n/--page`` is always required by
    sfputil (defaults to 0 here), and the SFF-8472 A0h/A2h path needs both
    ``wire_addr`` and ``page=0`` together.
    """
    cmd = sfputil_read_eeprom_cmd(
        port, offset=offset, size=size, page=page, wire_addr=wire_addr,
    )
    return _run_and_parse(duthost, cmd, parse_read_eeprom)


def sfputil_show_fwversion(duthost, port):
    """Run ``sfputil show fwversion <port>`` → ``({field: value}, err)``.

    Output shape: ``{cli_field: value}`` via ``parse_fwversion`` — the
    ``Key: Value`` block sfputil prints (``Active Firmware`` / ``Inactive
    Firmware`` / ``Running Image`` / ``Committed Image`` / ``Image A/B
    Version`` / ``Factory Image Version``).  ``Running Image`` and ``Committed
    Image`` are bank letters (A/B); the firmware fields are version strings.

    This is the only source of truth for running/committed bank state: those
    fields are NOT exposed by ``show interfaces transceiver info`` (which
    reports only ``Active Firmware`` / ``Inactive Firmware`` versions).
    """
    return _run_and_parse(duthost, sfputil_show_fwversion_cmd(port), parse_fwversion)


_CDB_FW_MGMT_FEATURE_BATCH_PYCODE = (
    "import sonic_platform.platform as P\n"
    "chassis = P.Platform().get_chassis()\n"
    "for idx in {indices}:\n"
    "    try:\n"
    "        info = chassis.get_sfp(idx).get_xcvr_api().get_module_fw_mgmt_feature()['info']\n"
    "        val = next((l.split()[-1] for l in info.splitlines() if 'Abort CMD102h supported' in l), 'UNKNOWN')\n"
    "        print('%d %s' % (idx, val))\n"
    "    except Exception as exc:\n"
    "        print('%d ERROR %s' % (idx, ' '.join(str(exc).split())))\n"
)


def get_module_cdb_abort_support_map(duthost, physical_indices):
    """Return ``{physical_index: (abort_supported, err)}``.

    Each module's result is ``(True|False, None)`` on success, or
    ``(None, "<error>")`` when that module raised, has no CDB, or its flag could
    not be extracted.

    ``physical_indices`` is an iterable of 1-based physical SFP indices (the
    CONFIG_DB ``index`` field / ``get_physical_port_indices`` value), which is
    what ``chassis.get_sfp()`` expects.
    """
    indices = []
    for idx in physical_indices:
        idx = int(idx)
        if idx not in indices:
            indices.append(idx)
    if not indices:
        return {}

    pycode = _CDB_FW_MGMT_FEATURE_BATCH_PYCODE.format(indices=indices)
    result = duthost.shell('python3 -c "{}"'.format(pycode), module_ignore_errors=True)
    if result.get("rc", RC_FAILURE) != 0:
        err = f"Get module firmware features failed with rc={result.get('rc')} ({_error_detail(result)})"
        return {idx: (None, err) for idx in indices}

    results = {}
    for line in result.get("stdout_lines", []):
        parts = line.strip().split(None, 2)
        if len(parts) < 2 or not parts[0].isdigit():
            continue
        idx, token = int(parts[0]), parts[1]
        if token == "ERROR":
            detail = parts[2] if len(parts) > 2 else "unknown error"
            results[idx] = (None, f"get_module_fw_mgmt_feature raised: {detail}")
        elif token in ("True", "False"):
            results[idx] = (token == "True", None)
        else:
            results[idx] = (None, "'Abort CMD102h supported' not found in reply")

    for idx in indices:
        results.setdefault(idx, (None, f"no get_module_fw_mgmt_feature output for physical index {idx}"))
    return results


def set_dom_polling(duthost, port, enable, namespace=None):
    """Enable/disable DOM polling on ``port`` via the ``config`` CLI.

    Runs ``config interface [-n <ns>] transceiver dom <port> (enable|disable)``.
    On multi-ASIC the ``-n <namespace>`` option is mandatory and must follow
    ``config interface``, so it cannot use the trailing ``_ns_flag`` used by
    the ``show`` commands.  The CLI only accepts the first subport / non-breakout port.
    Returns ``None`` on success, or a short error string.
    """
    action = "enable" if enable else "disable"
    cmd = f"config interface{_ns_flag(namespace)} transceiver dom {port} {action}"
    result = duthost.command(cmd, module_ignore_errors=True)
    if result.get("rc", RC_FAILURE) != 0:
        return f"{cmd} failed with rc={result.get('rc')} ({_error_detail(result)})"
    return None


def config_interface_shutdown(duthost, port, namespace=None):
    """Run ``sudo config interface [-n <ns>] shutdown <port>``.

    On multi-ASIC the ``-n <namespace>`` option is mandatory and must follow
    ``config interface``, so it cannot use the trailing ``_ns_flag`` used by
    the ``show`` commands (see :func:`set_dom_polling`).
    Returns ``None`` on success, or a short error string.
    """
    cmd = f"sudo config interface{_ns_flag(namespace)} shutdown {port}"
    result = duthost.shell(cmd, module_ignore_errors=True)
    if result.get("rc", RC_FAILURE) != 0:
        return f"{cmd} failed with rc={result.get('rc')} ({_error_detail(result)})"
    return None


def config_interface_startup(duthost, port, namespace=None):
    """Run ``sudo config interface [-n <ns>] startup <port>``.

    See :func:`config_interface_shutdown` for the namespace-placement note.
    Returns ``None`` on success, or a short error string.
    """
    cmd = f"sudo config interface{_ns_flag(namespace)} startup {port}"
    result = duthost.shell(cmd, module_ignore_errors=True)
    if result.get("rc", RC_FAILURE) != 0:
        return f"{cmd} failed with rc={result.get('rc')} ({_error_detail(result)})"
    return None


def config_interface_transceiver_frequency(duthost, port, frequency, namespace=None):
    """Run ``sudo config interface [-n <ns>] transceiver frequency <port> <frequency>``.

    See :func:`config_interface_shutdown` for the namespace-placement note.
    Returns ``None`` on success, or a short error string.
    """
    cmd = f"sudo config interface{_ns_flag(namespace)} transceiver frequency {port} {frequency}"
    result = duthost.shell(cmd, module_ignore_errors=True)
    if result.get("rc", RC_FAILURE) != 0:
        return f"{cmd} failed with rc={result.get('rc')} ({_error_detail(result)})"
    return None


def config_interface_transceiver_tx_power(duthost, port, tx_power, namespace=None):
    """Run ``sudo config interface [-n <ns>] transceiver tx_power <port> [--] <tx_power>``.

    A negative ``tx_power`` is preceded by ``--`` so Click doesn't parse it as an option.

    Returns:
        str or None: error string, or ``None`` on success.
    """
    value = f"-- {tx_power}" if tx_power < 0 else str(tx_power)
    cmd = f"sudo config interface{_ns_flag(namespace)} transceiver tx_power {port} {value}"
    result = duthost.shell(cmd, module_ignore_errors=True)
    if result.get("rc", RC_FAILURE) != 0:
        return f"{cmd} failed with rc={result.get('rc')} ({_error_detail(result)})"
    return None


# Timed on the DUT so host round trips don't count. No sleep between polls:
# each EEPROM read paces the loop, and a sleep would widen the bounds.
# No double quotes: the code is wrapped in python3 -c "...".
# A read that is empty or lacks a checked lane (get_datapath_state() returns None
# when the EEPROM read fails) is "no data": it is counted and polling continues.
# The transition is only seen once every checked lane has left DataPathActivated.
_TX_DISABLE_TIMED_PYCODE = (
    "import json, time\n"
    "import sonic_platform.platform as P\n"
    "api = P.Platform().get_chassis().get_sfp({idx}).get_xcvr_api()\n"
    "keys = ['DP%dState' % lane for lane in {lanes}]\n"
    "def read_activated():\n"
    "    states = api.get_datapath_state()\n"
    "    if not states or any(k not in states for k in keys):\n"
    "        return None, states\n"
    "    return [k for k in keys if states[k] == 'DataPathActivated'], states\n"
    "out = {{'min_ms': None, 'max_ms': None, 'reads': 0, 'failed_reads': 0}}\n"
    "activated, states = read_activated()\n"
    "if activated is None:\n"
    "    out['error'] = 'DataPath state unreadable before Tx disable: %r' % (states,)\n"
    "elif len(activated) != len(keys):\n"
    "    out['error'] = 'DataPath not activated before Tx disable: %s' % states\n"
    "else:\n"
    "    t_start = time.monotonic()\n"
    "    ok = api.tx_disable(True)\n"
    "    t_done = time.monotonic()\n"
    "    out['disable_call_ms'] = (t_done - t_start) * 1000\n"
    "    if not ok:\n"
    "        out['error'] = 'tx_disable(True) returned %r' % (ok,)\n"
    "    else:\n"
    "        last_activated_start = None\n"
    "        while True:\n"
    "            t_read = time.monotonic()\n"
    "            activated, states = read_activated()\n"
    "            t_read_end = time.monotonic()\n"
    "            out['reads'] += 1\n"
    "            out['read_ms'] = (t_read_end - t_read) * 1000\n"
    "            if activated is None:\n"
    "                out['failed_reads'] += 1\n"
    "            elif not activated:\n"
    "                if last_activated_start is not None:\n"
    "                    out['min_ms'] = (last_activated_start - t_done) * 1000\n"
    "                else:\n"
    "                    out['min_ms'] = 0.0\n"
    "                out['max_ms'] = (t_read_end - t_start) * 1000\n"
    "                break\n"
    "            else:\n"
    "                last_activated_start = t_read\n"
    "            if t_read_end - t_done >= {poll_limit_sec}:\n"
    "                if last_activated_start is not None:\n"
    "                    out['min_ms'] = (last_activated_start - t_done) * 1000\n"
    "                break\n"
    "out['states'] = states\n"
    "print(json.dumps(out))\n"
)


def time_tx_disable_dp_transition(duthost, physical_index, lanes, poll_limit_sec):
    """Disable Tx on one module and bound, on the DUT, how long its DataPath takes to
    leave DataPathActivated.

    Checks every lane in ``lanes`` is activated, calls ``api.tx_disable(True)``, then
    polls ``api.get_datapath_state()`` until every one of those lanes has left
    DataPathActivated or ``poll_limit_sec`` passes. Tx is left disabled.

    A poll only shows the state at some instant during its read, so the transition
    time is reported as bounds, not a single value. ``min_ms`` runs from the end of
    the ``tx_disable`` call to the start of the last read that still saw an
    activated lane. ``max_ms`` runs from the start of the ``tx_disable`` call to the
    end of the read that saw none.

    Args:
        duthost: DUT host object.
        physical_index: 1-based physical SFP index.
        lanes: 1-based host lane numbers to check (the module's OR-ed host lane mask).
        poll_limit_sec: how long to poll after ``tx_disable`` returns.

    Returns:
        tuple: ``(timing, err)``.
            timing: dict, or ``None`` on error:
                min_ms: earliest the transition can have taken; when no transition
                    was seen, the time polled with lanes still activated, or
                    ``None`` if no read after ``tx_disable`` succeeded.
                max_ms: latest it can have taken; ``None`` if no transition was seen.
                read_ms: duration of the last poll's read (the measurement resolution).
                reads: number of polls after ``tx_disable``.
                failed_reads: polls whose read was empty or lacked a checked lane;
                    they are ignored and polling continues.
                disable_call_ms: duration of the ``tx_disable`` call.
                states: last ``{DP<n>State: state}`` read.
            err: error string, or ``None`` on success. An unreadable DataPath state
                before ``tx_disable`` is an error.
    """
    pycode = _TX_DISABLE_TIMED_PYCODE.format(
        idx=int(physical_index), lanes=sorted(int(lane) for lane in lanes),
        poll_limit_sec=float(poll_limit_sec),
    )
    result = duthost.shell('python3 -c "{}"'.format(pycode), module_ignore_errors=True)
    if result.get("rc", RC_FAILURE) != 0:
        return None, f"timed tx_disable failed with rc={result.get('rc')} ({_error_detail(result)})"
    stdout_lines = result.get("stdout_lines") or []
    try:
        timing = json.loads(stdout_lines[-1])
    except (IndexError, ValueError):
        return None, f"timed tx_disable produced no parsable result ({_error_detail(result)})"
    if timing.get("error"):
        return None, timing["error"]
    return timing, None


_TX_DISABLE_BATCH_PYCODE = (
    "import sonic_platform.platform as P\n"
    "chassis = P.Platform().get_chassis()\n"
    "for idx in {indices}:\n"
    "    try:\n"
    "        ok = chassis.get_sfp(idx).get_xcvr_api().tx_disable({disable})\n"
    "        print('%d %s' % (idx, 'OK' if ok else 'FAILED'))\n"
    "    except Exception as exc:\n"
    "        print('%d ERROR %s' % (idx, ' '.join(str(exc).split())))\n"
)


def set_modules_tx_disable(duthost, physical_indices, disable):
    """Call ``api.tx_disable(disable)`` on every module in one ``python3 -c``.

    Args:
        duthost: DUT host object.
        physical_indices: 1-based physical SFP indices.
        disable: ``True`` disables Tx, ``False`` re-enables it.

    Returns:
        dict: ``{physical_index: err}`` for each module that failed; empty if all succeeded.
    """
    indices = sorted({int(idx) for idx in physical_indices})
    if not indices:
        return {}
    pycode = _TX_DISABLE_BATCH_PYCODE.format(indices=indices, disable=bool(disable))
    result = duthost.shell('python3 -c "{}"'.format(pycode), module_ignore_errors=True)
    if result.get("rc", RC_FAILURE) != 0:
        err = f"tx_disable({disable}) failed with rc={result.get('rc')} ({_error_detail(result)})"
        return {idx: err for idx in indices}
    status = {}
    for line in result.get("stdout_lines") or []:
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            status[int(parts[0])] = parts[1]
    return {
        idx: f"tx_disable({disable}) on module {idx}: {status.get(idx, 'no result')}"
        for idx in indices if status.get(idx) != "OK"
    }


def show_interfaces_transceiver_info(duthost, port=None, namespace=None):
    """Run ``show interfaces transceiver info [-n <ns>] [<port>]`` → ``({port: {field: value}}, err)``."""
    cmd = show_interfaces_transceiver_info_cmd(port, namespace=namespace)
    return _run_and_parse(duthost, cmd, parse_eeprom)


_CDB_FW_ABORT_PYCODE = (
    "import sonic_platform.platform as P\n"
    "api = P.Platform().get_chassis().get_sfp({idx}).get_xcvr_api()\n"
    "cdb = getattr(api, 'cdb', None)\n"
    "if cdb is None:\n"
    "    cdb = getattr(api, 'cdb_fw_hdlr', None)\n"
    "print(cdb.abort_fw_download() if cdb is not None else 'NO_CDB')\n"
)


def _run_firmware_cmd(duthost, cmd, timeout_sec, success_marker):
    """Run ``cmd`` under a hard ``timeout``; returns ``(elapsed_sec, rc, err)``.

    ``err`` is ``None`` only when rc is 0 AND ``success_marker`` is in stdout.
    """
    wrapped = f"timeout {timeout_sec} {cmd}"
    start = time.time()
    result = duthost.command(wrapped, module_ignore_errors=True)
    elapsed = round(time.time() - start, 1)
    rc = result.get("rc", RC_FAILURE)
    if rc == TIMEOUT_RC:
        return elapsed, rc, f"{cmd} timed out after {timeout_sec}s"
    if rc != 0:
        return elapsed, rc, f"{cmd} failed with rc={rc} ({_error_detail(result)})"
    stdout = "\n".join(result.get("stdout_lines") or [])
    if success_marker and success_marker not in stdout:
        return elapsed, rc, (
            f"{cmd} did not report success ('{success_marker}' absent; "
            f"{_error_detail(result)})"
        )
    return elapsed, rc, None


def sfputil_firmware_download(duthost, port, fwfile, timeout_sec):
    """Run ``sfputil firmware download <port> "<fwfile>"``

    Returns ``(elapsed_sec, rc, err)``.
    """
    cmd = f'{SFPUTIL_FIRMWARE_DOWNLOAD} {port} "{fwfile}"'
    return _run_firmware_cmd(duthost, cmd, timeout_sec, FW_DOWNLOAD_SUCCESS_MARKER)


_FW_DOWNLOAD_INTERRUPT_PYCODE = (
    "import errno, os, pty, re, select, time\n"
    "argv = {argv}\n"
    "pid, master_fd = pty.fork()\n"
    "if pid == 0:\n"
    "    os.execvp(argv[0], argv)\n"
    "deadline = time.time() + {timeout_sec}\n"
    "tail = ''\n"
    "reached = 0\n"
    "outcome = 'RUNNING'\n"
    "try:\n"
    "    while True:\n"
    "        remaining = deadline - time.time()\n"
    "        if remaining <= 0:\n"
    "            outcome = 'TIMEOUT'\n"
    "            break\n"
    "        ready, _, _ = select.select([master_fd], [], [], remaining)\n"
    "        if not ready:\n"
    "            continue\n"
    "        try:\n"
    "            chunk = os.read(master_fd, 4096)\n"
    "        except OSError as exc:\n"
    "            if exc.errno == errno.EIO:\n"
    "                outcome = 'COMPLETED'\n"
    "                break\n"
    "            raise\n"
    "        if not chunk:\n"
    "            outcome = 'COMPLETED'\n"
    "            break\n"
    "        tail = (tail + chunk.decode(errors='replace'))[-4096:]\n"
    "        percentages = [int(value) for value in re.findall(r'(\\d{{1,3}})%', tail)]\n"
    "        if percentages:\n"
    "            reached = max(reached, max(percentages))\n"
    "        if reached >= {percentage}:\n"
    "            outcome = 'INTERRUPTED'\n"
    "            break\n"
    "finally:\n"
    "    try:\n"
    "        if outcome != 'COMPLETED':\n"
    "            try:\n"
    "                os.kill(pid, {signum} if outcome == 'INTERRUPTED' else 9)\n"
    "            except ProcessLookupError:\n"
    "                pass\n"
    "        _, status = os.waitpid(pid, 0)\n"
    "    finally:\n"
    "        os.close(master_fd)\n"
    "returncode = -os.WTERMSIG(status) if os.WIFSIGNALED(status) else os.WEXITSTATUS(status)\n"
    "print('RESULT|%s|%d|%d' % (outcome, reached, returncode))\n"
)


def sfputil_firmware_download_interrupted(
    duthost, port, fwfile, percentage, timeout_sec, method
):
    """Start ``sfputil firmware download`` and interrupt it at ``percentage`` of the binary.

    Returns ``(reached_percentage, elapsed_sec, err)``; ``err`` is set when the
    download could not be interrupted at the requested progress point.
    """
    signum = FW_DOWNLOAD_INTERRUPT_SIGNALS[method]

    pycode = _FW_DOWNLOAD_INTERRUPT_PYCODE.format(
        argv=SFPUTIL_FIRMWARE_DOWNLOAD.split() + [port, fwfile],
        timeout_sec=timeout_sec,
        percentage=percentage,
        signum=signum,
    )
    start = time.time()
    result = duthost.shell(
        'python3 -c "{}"'.format(pycode),
        module_ignore_errors=True,
    )
    elapsed = round(time.time() - start, 1)
    if result.get("rc", RC_FAILURE) != 0:
        return None, elapsed, (
            f"interrupted firmware download failed with rc={result.get('rc')} ({_error_detail(result)})"
        )

    stdout_lines = result.get("stdout_lines") or []
    status = next(
        (line.strip() for line in reversed(stdout_lines) if line.strip().startswith("RESULT|")),
        "",
    )
    parts = status.split("|")
    if len(parts) == 4 and parts[0] == "RESULT":
        outcome, reached, returncode = parts[1:]
        reached = int(reached)
        returncode = int(returncode)
        if outcome == "INTERRUPTED":
            if returncode != -signum:
                return None, elapsed, (
                    f"firmware download exited with rc={returncode}, expected signal {signum}"
                )
            return reached, elapsed, None
        if outcome == "COMPLETED":
            return None, elapsed, (
                f"firmware download exited with rc={returncode} before reaching {percentage}%"
            )
        if outcome == "TIMEOUT":
            return None, elapsed, (
                f"firmware download did not reach {percentage}% within {timeout_sec}s"
            )
    return None, elapsed, (
        "unexpected interrupted download output: "
        + (status or " ".join(stdout_lines).strip())
    )


def sfputil_firmware_run(duthost, port, timeout_sec):
    """Run ``sfputil firmware run --delay <delay_sec> <port>`` returns ``(elapsed_sec, err)``."""
    cmd = f"{SFPUTIL_FIRMWARE_RUN} --delay {FW_RUN_DELAY_SEC} {port}"
    elapsed, _, err = _run_firmware_cmd(duthost, cmd, timeout_sec, FW_RUN_SUCCESS_MARKER)
    return elapsed, err


def sfputil_firmware_commit(duthost, port, timeout_sec):
    """Run ``sfputil firmware commit <port>`` returns ``(elapsed_sec, err)``."""
    cmd = f"{SFPUTIL_FIRMWARE_COMMIT} {port}"
    elapsed, _, err = _run_firmware_cmd(duthost, cmd, timeout_sec, FW_COMMIT_SUCCESS_MARKER)
    return elapsed, err


def sfputil_reset(duthost, port, timeout_sec=60):
    """Run ``sfputil reset <port>`` returns ``(elapsed_sec, err)``."""
    cmd = f"{SFPUTIL_RESET} {port}"
    elapsed, _, err = _run_firmware_cmd(duthost, cmd, timeout_sec, SFPUTIL_RESET_SUCCESS_MARKER)
    return elapsed, err


def sfputil_show_lpmode(duthost, port=None):
    """Run ``sfputil show lpmode`` for one port or all ports."""
    cmd = SFPUTIL_SHOW_LPMODE
    if port is not None:
        cmd = f"{cmd} -p {port}"
    return _run_and_parse(duthost, cmd, parse_lpmode)


def sfputil_set_lpmode(duthost, port, low_power, timeout_sec=60):
    """Run ``sfputil lpmode on|off <port>`` returns ``(elapsed_sec, err)``."""
    cmd = f"{SFPUTIL_LPMODE} {'on' if low_power else 'off'} {port}"
    elapsed, _, err = _run_firmware_cmd(duthost, cmd, timeout_sec, SFPUTIL_LPMODE_SUCCESS_MARKER)
    return elapsed, err


def issue_cdb_fw_abort(duthost, physical_index):
    """``status`` is the raw ``abort_fw_download()`` reply."""
    pycode = _CDB_FW_ABORT_PYCODE.format(idx=int(physical_index))
    result = duthost.shell('python3 -c "{}"'.format(pycode), module_ignore_errors=True)
    if result.get("rc", RC_FAILURE) != 0:
        return None, f"CDB abort failed with rc={result.get('rc')} ({_error_detail(result)})"
    status = " ".join(result.get("stdout_lines") or []).strip()
    if status == "NO_CDB":
        return None, "CDB not supported on module"
    return status, None
