"""
Unit tests for tests/common/connections/line_watch.py.

Follows the repo unit-test convention (unit_test_*.py, run with --noconftest).
"""

import os
import sys

import pytest

_TEST_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.dirname(_TEST_DIR)))
)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from tests.common.connections.line_watch import LineWatch, PortInUseException  # noqa: E402

# The login banner a BJW SONiC console server sends before its answer.
BANNER = "Linux bjw-can-7215-10 6.1.0-29-2-arm64 #1 SMP Debian 6.1.123-1 (2025-01-02) aarch64\r\n\r\n"


@pytest.mark.parametrize("notice", [
    "Cannot connect: line [4] is busy",
    "Cannot connect: line [78] is busy",
    "Cannot connect: line [104] is busy",
    "Port is in use. Closing connection...",
    "Sorry, port is busy!",
])
def test_busy_notice_raises(notice):
    watch = LineWatch()
    with pytest.raises(PortInUseException, match="Console server refused the session: "):
        watch.feed(notice + "\r\n")
    assert isinstance(watch.error, PortInUseException)


def test_busy_notice_after_the_banner():
    watch = LineWatch()
    watch.feed(BANNER)
    watch.feed("")
    with pytest.raises(PortInUseException):
        watch.feed("Cannot connect: line [14] is busy\r\n")


def test_busy_notice_split_across_reads():
    watch = LineWatch()
    watch.feed("Cannot connect: li")
    with pytest.raises(PortInUseException):
        watch.feed("ne [14] is busy\r\n")


def test_other_text_does_not_raise():
    watch = LineWatch()
    for text in (BANNER, "Successful connection to line [14]\r\nPress ^A ^X to disconnect\r\n", "sonic login: "):
        watch.feed(text)
    assert watch.error is None


def test_raises_once():
    watch = LineWatch()
    with pytest.raises(PortInUseException):
        watch.feed("Cannot connect: line [14] is busy\r\n")
    # The connection reads on while it closes; the watch does not raise again.
    watch.feed("Cannot connect: line [14] is busy\r\n")


@pytest.mark.parametrize("notice", [
    "Successful connection to line [14]\r\nPress ^A ^X to disconnect\r\n",
    "You are now master for the port\r\n",
])
def test_line_connected_notice_is_noted(notice):
    watch = LineWatch()
    watch.feed(BANNER)
    assert not watch.line_connected
    watch.feed(notice)
    assert watch.line_connected


def test_line_connected_notice_split_across_reads():
    watch = LineWatch()
    watch.feed("Successful connection to li")
    watch.feed("ne [14]\r\n")
    assert watch.line_connected
