"""Syslog watermark + scan helpers.

Mirrors ``dmesg_helpers.py``'s watermark/scan shape, but over
``/var/log/syslog`` line positions rather than dmesg's monotonic timestamps.
Used to assert the ABSENCE of a specific message pattern over an operation
window — e.g. confirming a transceiver reset generates no xcvrd OIR
(``Got SFP removed/inserted event``) log line.

Rotation: the watermark keeps the last line seen as well as the line count. A scan
looks for that line at the same position in ``/var/log/syslog`` and, after a
rotation (create or copytruncate), in ``/var/log/syslog.1``, then reads both files
from there. If the line is in neither file (e.g. two rotations), the scan returns an
error instead of reporting no matches.
"""
import logging
import shlex

logger = logging.getLogger(__name__)

_SYSLOG_PATH = "/var/log/syslog"
_ROTATED_SYSLOG_PATH = _SYSLOG_PATH + ".1"
_WATERMARK_LOST_MARKER = "__TRANSCEIVER_SYSLOG_WATERMARK_LOST__"


def capture_syslog_line_watermark(duthost):
    """Capture the current end of ``/var/log/syslog``.

    Count and last line come from one read, so no line can be logged in between.

    Args:
        duthost: DUT host object.

    Returns:
        tuple: ``(watermark, err)``.
            watermark: ``(line_count, last_line)`` to pass to
                :func:`scan_new_syslog_lines`, or ``None`` on error.
            err: error string, or ``None`` on success.
    """
    result = duthost.shell(
        f"awk '{{l=$0}} END{{print NR; print l}}' {_SYSLOG_PATH}", module_ignore_errors=True,
    )
    if result.get("rc", 1) != 0:
        return None, (
            f"failed to capture syslog watermark: {(result.get('stderr') or '').strip()}"
        )
    lines = (result.get("stdout") or "").split("\n", 1)
    try:
        line_count = int(lines[0].strip())
    except ValueError:
        return None, "could not parse syslog line-count watermark"
    return (line_count, lines[1] if len(lines) > 1 else ""), None


def scan_new_syslog_lines(duthost, watermark, grep_pattern):
    """Return lines logged to syslog since ``watermark`` that match ``grep_pattern``.

    Follows one rotation of ``/var/log/syslog`` into ``/var/log/syslog.1``.

    Args:
        duthost: DUT host object.
        watermark: ``(line_count, last_line)`` from :func:`capture_syslog_line_watermark`.
        grep_pattern: bare ``grep -E`` regex; it is shell-quoted here.

    Returns:
        tuple: ``(matching_lines, err)``.
            matching_lines: matching lines; empty when nothing new matches or on error.
            err: error string, or ``None`` on success. Set when the watermark line is
                found in neither file, since lines may then have been missed.
    """
    if watermark is None:
        return [], "no syslog watermark captured - cannot scan for new lines"
    line_count, last_line = watermark
    quoted_last = shlex.quote(last_line)

    def anchor_check(path):
        """Build the shell test that the watermark line is still at its position in ``path``.

        Built per path rather than via ``str.format`` because ``last_line`` is raw syslog
        text and may contain ``{``/``}``.

        Args:
            path: syslog file to check.

        Returns:
            str: shell test expression; ``"true"`` when the watermark file was empty.
        """
        # An empty file has no line to anchor on; any current content is new.
        if line_count == 0:
            return "true"
        return f'[ "$(sed -n {line_count}p {path})" = {quoted_last} ]'

    cmd = (
        f"{{ if {anchor_check(_SYSLOG_PATH)}; then "
        f"tail -n +{line_count + 1} {_SYSLOG_PATH}; "
        f"elif {anchor_check(_ROTATED_SYSLOG_PATH)}; then "
        f"tail -n +{line_count + 1} {_ROTATED_SYSLOG_PATH}; cat {_SYSLOG_PATH}; "
        f"else echo {_WATERMARK_LOST_MARKER}; fi; }} "
        # Anchor the marker: Ansible logs this whole command to syslog before running it,
        # and an unanchored marker pattern would match that log line.
        f"| grep -E -e {shlex.quote(grep_pattern)} -e '^{_WATERMARK_LOST_MARKER}$'"
    )
    result = duthost.shell(cmd, module_ignore_errors=True)
    # grep exits 1 when nothing matches.
    if result.get("rc", 1) not in (0, 1):
        return [], f"failed to scan syslog for new lines: {(result.get('stderr') or '').strip()}"
    lines = [line for line in result.get("stdout_lines", []) if line.strip()]
    if _WATERMARK_LOST_MARKER in lines:
        return [], (
            f"syslog watermark line {line_count} not found in {_SYSLOG_PATH} or "
            f"{_ROTATED_SYSLOG_PATH} (rotated more than once?) - cannot scan for new lines"
        )
    return lines, None
